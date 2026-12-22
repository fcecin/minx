#include <minx/blog.h>
LOG_MODULE_DISABLED("rudp_stream")

#include <minx/rudp/rudp_stream.h>

#include <algorithm>
#include <limits>

namespace minx {

RudpStream::RudpStream(executor_type ex) : ex_(std::move(ex)) {
  LOGTRACE << "RudpStream";
}

RudpStream::~RudpStream() {
  LOGTRACE << "~RudpStream";
  detach();
}

// ---------------------------------------------------------------------------
// Rudp::ChannelHandler overrides
// ---------------------------------------------------------------------------

void RudpStream::onOpened() {
  LOGTRACE << "onOpened" << VAR(channelId());
  if (closed_)
    return;
  if (persistent_ && rudp()) {
    rudp()->setChannelPersistent(peer(), channelId(), true);
  }
  // Inform Rudp of any custom receive-buffer cap before HS_OPEN / HS_ACCEPT
  // is serialized on the wire.
  syncReceiveWindow();
  drainPendingWrite();
  closeAfterDrain();
}

void RudpStream::onEstablished() {
  established_ = true;
  closeAfterDrain();
}

void RudpStream::onReliableMessage(const Bytes& msg) {
  if (closed_) {
    LOGTRACE << "onReliableMessage dropped: closed" << VAR(msg.size());
    return;
  }
  if (msg.empty())
    return;

  appendInbound(msg.data(), msg.size());
  LOGTRACE << "onReliableMessage appended" << VAR(msg.size())
           << VAR(inboundBytes_);

  if (pendingReader_) {
    auto reader = std::move(pendingReader_);
    pendingReader_ = nullptr;
    reader(boost::system::error_code{});
  }
  // Report remaining unread occupancy after any pending reader drained.
  syncReceiveWindow();
}

void RudpStream::onUnreliableMessage(const Bytes& msg) {
  if (closed_)
    return;
  if (unreliableSink_) {
    unreliableSink_(msg);
  }
}

void RudpStream::onWritable() {
  if (closed_)
    return;
  drainPendingWrite();
}

void RudpStream::onClosed(Rudp::CloseReason reason) {
  if (closed_)
    return;
  LOGTRACE << "onClosed" << VAR(channelId()) << VAR(reason);
  closed_ = true;
  closeReason_ = reason;

  const auto ec = closeReasonToError(reason);

  if (inboundBytes_ == 0) {
    std::vector<char>().swap(inboundRing_);
    ringHead_ = 0;
  }

  if (pendingReader_) {
    auto r = std::move(pendingReader_);
    pendingReader_ = nullptr;
    r(ec);
  }

  if (pendingWriteHandler_) {
    auto h = std::move(pendingWriteHandler_);
    pendingWriteHandler_ = nullptr;
    const std::size_t pushed = pendingWriteOffset_;
    pendingWriteBuf_.clear();
    pendingWriteOffset_ = 0;
    boost::asio::post(ex_, [h = std::move(h), ec, pushed]() mutable {
      h(ec, pushed);
    });
  }
}

// ---------------------------------------------------------------------------
// Application controls
// ---------------------------------------------------------------------------

void RudpStream::setUnreliableSink(UnreliableSink sink) {
  unreliableSink_ = std::move(sink);
}

void RudpStream::setMaxReceiveBufferBytes(std::size_t maxBytes) {
  maxRecvBufferBytes_ = maxBytes;
  if (!closed_) {
    syncReceiveWindow();
  }
}

void RudpStream::close(Rudp::CloseReason reason) {
  doClose(/*tearDownChannel=*/true, reason);
}

void RudpStream::shutdown(std::chrono::microseconds timeout,
                          Rudp::CloseReason reason) {
  if (closed_ || shutdownPending_)
    return;
  shutdownPending_ = true;
  shutdownTimeout_ = timeout;
  shutdownReason_ = reason;
  LOGTRACE << "shutdown" << VAR(channelId()) << VAR(timeout.count());
  closeAfterDrain();
}

void RudpStream::closeAfterDrain() {
  if (!shutdownPending_ || closed_ || pendingWriteHandler_ || !rudp())
    return;
  if (!established_ && pushedBytes_)
    return;
  rudp()->closeChannel(peer(), channelId(), shutdownReason_, shutdownTimeout_);
}

void RudpStream::detach() { doClose(/*tearDownChannel=*/false); }

void RudpStream::setPersistent(bool persistent) {
  persistent_ = persistent;
  if (!closed_ && rudp())
    rudp()->setChannelPersistent(peer(), channelId(), persistent_);
}

void RudpStream::setKeepAlive(std::chrono::microseconds interval) {
  if (!closed_ && rudp())
    rudp()->setChannelKeepAlive(peer(), channelId(), interval);
}

void RudpStream::doClose(bool tearDownChannel, Rudp::CloseReason reason) {
  if (closed_)
    return;
  closed_ = true;
  LOGTRACE << "doClose" << VAR(channelId()) << VAR(tearDownChannel);

  if (inboundBytes_ == 0) {
    std::vector<char>().swap(inboundRing_);
    ringHead_ = 0;
  }

  if (pendingReader_) {
    auto reader = std::move(pendingReader_);
    pendingReader_ = nullptr;
    reader(boost::asio::error::eof);
  }

  if (pendingWriteHandler_) {
    auto h = std::move(pendingWriteHandler_);
    pendingWriteHandler_ = nullptr;
    const std::size_t pushed = pendingWriteOffset_;
    pendingWriteBuf_.clear();
    pendingWriteOffset_ = 0;
    boost::asio::post(ex_, [h = std::move(h), pushed]() mutable {
      h(boost::asio::error::eof, pushed);
    });
  }

  if (tearDownChannel) {
    if (rudp()) {
      rudp()->closeChannel(peer(), channelId(), reason);
    }
  } else {
    std::vector<char>().swap(inboundRing_);
    ringHead_ = 0;
    inboundBytes_ = 0;
    if (rudp()) {
      rudp()->updateReceiveBuffer(peer(), channelId(), 0, 0);
    }
  }
}

// ---------------------------------------------------------------------------
// Flow-control feedback & byte-pump helpers
// ---------------------------------------------------------------------------

void RudpStream::appendInbound(const char* data, std::size_t len) {
  if (len == 0)
    return;

  const std::size_t needed = inboundBytes_ + len;
  if (needed > inboundRing_.size()) {
    std::size_t newCap = inboundRing_.empty() ? 2048 : inboundRing_.size();
    while (newCap < needed) {
      if (newCap > std::numeric_limits<std::size_t>::max() / 2) {
        newCap = needed;
        break;
      }
      newCap *= 2;
    }
    std::vector<char> next(newCap);
    if (inboundBytes_ > 0) {
      const std::size_t first =
        std::min(inboundBytes_, inboundRing_.size() - ringHead_);
      std::memcpy(next.data(), inboundRing_.data() + ringHead_, first);
      if (inboundBytes_ > first) {
        std::memcpy(next.data() + first, inboundRing_.data(),
                    inboundBytes_ - first);
      }
    }
    inboundRing_ = std::move(next);
    ringHead_ = 0;
  }

  const std::size_t cap = inboundRing_.size();
  const std::size_t tail = (ringHead_ + inboundBytes_) % cap;
  const std::size_t first = std::min(len, cap - tail);
  std::memcpy(inboundRing_.data() + tail, data, first);
  if (len > first) {
    std::memcpy(inboundRing_.data(), data + first, len - first);
  }
  inboundBytes_ += len;
}

void RudpStream::syncReceiveWindow() {
  if (!closed_ && rudp()) {
    rudp()->updateReceiveBuffer(peer(), channelId(), inboundBytes_,
                                maxRecvBufferBytes_);
  }
}

void RudpStream::drainPendingWrite() {
  if (!pendingWriteHandler_)
    return;
  pushPendingWrite();
  if (rudp())
    rudp()->sendIfQuiet(peer(), channelId());
}

void RudpStream::pushPendingWrite() {
  const std::size_t total = pendingWriteBuf_.size();
  const uint8_t* src = pendingWriteBuf_.data();

  while (pendingWriteOffset_ < total) {
    const std::size_t remaining = total - pendingWriteOffset_;
    const std::size_t take =
      std::min(static_cast<std::size_t>(Rudp::MAX_MESSAGE_SIZE), remaining);

    Bytes chunk;
    chunk.resize(take);
    std::memcpy(chunk.data(), src + pendingWriteOffset_, take);

    if (!rudp() ||
        !rudp()->push(peer(), channelId(), chunk, /*reliable=*/true)) {
      LOGTRACE << "write deferred" << VAR(pendingWriteOffset_) << VAR(total);
      return;
    }
    pendingWriteOffset_ += take;
    pushedBytes_ = true;
  }

  const std::size_t bytesWritten = total;
  auto h = std::move(pendingWriteHandler_);
  pendingWriteHandler_ = nullptr;
  pendingWriteBuf_.clear();
  pendingWriteOffset_ = 0;
  boost::asio::post(ex_, [h = std::move(h), bytesWritten]() mutable {
    h(boost::system::error_code{}, bytesWritten);
  });

  closeAfterDrain();
}

// ---------------------------------------------------------------------------
// CloseReason → error_code mapping
// ---------------------------------------------------------------------------

boost::system::error_code
RudpStream::closeReasonToError(Rudp::CloseReason reason) {
  switch (reason) {
  case Rudp::CloseReason::PEER_CLOSED:
    return boost::asio::error::eof;
  case Rudp::CloseReason::APPLICATION:
  case Rudp::CloseReason::IDLE:
  case Rudp::CloseReason::HANDSHAKE_FAILED:
  case Rudp::CloseReason::REORDER_BREACH:
  case Rudp::CloseReason::PEER_RESTART:
  case Rudp::CloseReason::SEQNO_EXHAUSTED:
  case Rudp::CloseReason::ABORTED:
    return boost::asio::error::operation_aborted;
  }
  return boost::asio::error::operation_aborted;
}

// ---------------------------------------------------------------------------
// Completion-posting helpers
// ---------------------------------------------------------------------------

void RudpStream::postError(ErasedHandler h, boost::system::error_code ec) {
  boost::asio::post(ex_, [h = std::move(h), ec]() mutable { h(ec, 0); });
}

void RudpStream::postRead(ErasedHandler h, std::size_t copied) {
  boost::asio::post(ex_, [h = std::move(h), copied]() mutable {
    h(boost::system::error_code{}, copied);
  });
}

} // namespace minx
