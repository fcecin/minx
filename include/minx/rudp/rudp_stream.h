#ifndef _MINX_RUDP_STREAM_H_
#define _MINX_RUDP_STREAM_H_

/**
 * ==========================================================================
 * NOTE: RUDP is an experimental protocol.
 * ==========================================================================
 *
 * RudpStream — Asio AsyncStream adapter for a single RUDP channel.
 *
 * Wraps one Rudp channel as a boost::asio::AsyncStream so libraries
 * that operate over Asio (Boost.Beast HTTP / WebSocket, in-memory
 * pipes, ad-hoc serializers) can read/write through RUDP without
 * knowing anything about RUDP's wire format.
 *
 * In RUDP v1, RudpStream transparently feeds its unread inbound buffer
 * occupancy back into Rudp's end-to-end flow control (rwnd), so a slow
 * reader smoothly throttles the remote sender instead of growing memory
 * without bound.
 *
 * --- Threading ---
 *
 * NOT thread-safe. RudpStream and its Rudp must be touched from the
 * same thread (typically a single io_context).
 */

#include <minx/rudp/rudp.h>
#include <minx/types.h>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/post.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace minx {

class RudpStream : public Rudp::ChannelHandler {
public:
  using executor_type = boost::asio::any_io_executor;

  explicit RudpStream(executor_type ex);
  ~RudpStream() override;

  RudpStream(const RudpStream&) = delete;
  RudpStream& operator=(const RudpStream&) = delete;
  RudpStream(RudpStream&&) = delete;
  RudpStream& operator=(RudpStream&&) = delete;

  // -----------------------------------------------------------------------
  // Rudp::ChannelHandler overrides — called by Rudp directly
  // -----------------------------------------------------------------------

  void onOpened() override;
  void onEstablished() override;
  void onReliableMessage(const Bytes& msg) override;
  void onUnreliableMessage(const Bytes& msg) override;
  void onWritable() override;
  void onClosed(Rudp::CloseReason reason) override;

  // -----------------------------------------------------------------------
  // Application controls
  // -----------------------------------------------------------------------

  using UnreliableSink = std::function<void(const Bytes& msg)>;
  void setUnreliableSink(UnreliableSink sink);

  /// Optional override for the stream's advertised receive flow-control
  /// window (bytes). 0 (default) inherits RudpConfig::maxReorderBytesPerChannel.
  void setMaxReceiveBufferBytes(std::size_t maxBytes);

  void close();

  void shutdown(std::chrono::microseconds timeout);

  void detach();

  void setPersistent(bool persistent = true);

  bool is_open() const noexcept { return !closed_; }

  std::optional<Rudp::CloseReason> getCloseReason() const noexcept {
    return closeReason_;
  }

  std::size_t available() const noexcept { return inboundBytes_; }

  // -----------------------------------------------------------------------
  // Asio AsyncStream concept
  // -----------------------------------------------------------------------

  executor_type get_executor() const noexcept { return ex_; }

  template <typename MutableBufferSequence, typename ReadHandler>
  auto async_read_some(const MutableBufferSequence& buffers,
                       ReadHandler&& handler) {
    return boost::asio::async_initiate<
      ReadHandler, void(boost::system::error_code, std::size_t)>(
      [this](auto&& h, const MutableBufferSequence& bufs) {
        startRead(bufs, std::forward<decltype(h)>(h));
      },
      handler, buffers);
  }

  template <typename ConstBufferSequence, typename WriteHandler>
  auto async_write_some(const ConstBufferSequence& buffers,
                        WriteHandler&& handler) {
    return boost::asio::async_initiate<
      WriteHandler, void(boost::system::error_code, std::size_t)>(
      [this](auto&& h, const ConstBufferSequence& bufs) {
        startWrite(bufs, std::forward<decltype(h)>(h));
      },
      handler, buffers);
  }

private:
  using ErasedHandler =
    std::function<void(boost::system::error_code, std::size_t)>;

  template <typename Handler> static ErasedHandler eraseHandler(Handler&& h) {
    auto holder =
      std::make_shared<std::decay_t<Handler>>(std::forward<Handler>(h));
    return ErasedHandler(
      [holder](boost::system::error_code ec, std::size_t n) mutable {
        (*holder)(ec, n);
      });
  }

  template <typename MutableBufferSequence>
  std::size_t drainToBuffers(const MutableBufferSequence& buffers) {
    const std::size_t capacity = boost::asio::buffer_size(buffers);
    const std::size_t take = std::min(capacity, inboundBytes_);
    if (take == 0)
      return 0;

    std::vector<boost::asio::const_buffer> slices;
    std::size_t remaining = take;
    std::size_t offset = frontOffset_;
    for (const auto& chunk : inboundChunks_) {
      if (remaining == 0)
        break;
      const std::size_t avail = chunk.size() - offset;
      const std::size_t use = std::min(avail, remaining);
      slices.emplace_back(chunk.data() + offset, use);
      remaining -= use;
      offset = 0;
    }

    const std::size_t copied = boost::asio::buffer_copy(buffers, slices);

    std::size_t toConsume = copied;
    while (toConsume > 0 && !inboundChunks_.empty()) {
      const std::size_t avail = inboundChunks_.front().size() - frontOffset_;
      if (toConsume < avail) {
        frontOffset_ += toConsume;
        toConsume = 0;
      } else {
        toConsume -= avail;
        inboundChunks_.pop_front();
        frontOffset_ = 0;
      }
    }
    inboundBytes_ = (inboundBytes_ >= copied) ? (inboundBytes_ - copied) : 0;
    syncReceiveWindow();
    return copied;
  }

  void syncReceiveWindow();
  void drainPendingWrite();
  void doClose(bool tearDownChannel);
  static boost::system::error_code closeReasonToError(Rudp::CloseReason r);
  void postError(ErasedHandler h, boost::system::error_code ec);
  void postRead(ErasedHandler h, std::size_t copied);

  template <typename MutableBufferSequence, typename Handler>
  void startRead(const MutableBufferSequence& buffers, Handler&& handler) {
    auto erased = eraseHandler(std::forward<Handler>(handler));

    if (boost::asio::buffer_size(buffers) == 0) {
      postRead(std::move(erased), 0);
      return;
    }

    if (pendingReader_) {
      // Replace any abandoned/superseded read cleanly by aborting the prior
      // handler instead of silently dropping it.
      auto prev = std::move(pendingReader_);
      pendingReader_ = nullptr;
      prev(boost::asio::error::operation_aborted);
    }

    if (inboundBytes_ > 0) {
      const std::size_t copied = drainToBuffers(buffers);
      postRead(std::move(erased), copied);
      return;
    }

    if (closed_) {
      postError(std::move(erased),
                closeReason_ ? closeReasonToError(*closeReason_)
                             : boost::asio::error::eof);
      return;
    }

    pendingReader_ = [this, buffers, handler = std::move(erased)](
                       boost::system::error_code ec) mutable {
      if (ec) {
        postError(std::move(handler), ec);
        return;
      }
      const std::size_t copied = drainToBuffers(buffers);
      postRead(std::move(handler), copied);
    };
  }

  template <typename ConstBufferSequence, typename Handler>
  void startWrite(const ConstBufferSequence& buffers, Handler&& handler) {
    auto erased = eraseHandler(std::forward<Handler>(handler));

    if (closed_ || shutdownPending_) {
      postError(std::move(erased),
                closeReason_ ? closeReasonToError(*closeReason_)
                             : boost::asio::error::eof);
      return;
    }

    if (pendingWriteHandler_) {
      postError(std::move(erased), boost::asio::error::in_progress);
      return;
    }

    const std::size_t total = boost::asio::buffer_size(buffers);
    pendingWriteBuf_.assign(total, 0);
    boost::asio::buffer_copy(
      boost::asio::buffer(pendingWriteBuf_.data(), pendingWriteBuf_.size()),
      buffers);
    pendingWriteOffset_ = 0;
    pendingWriteHandler_ = std::move(erased);

    drainPendingWrite();
  }

  // ---- Members ----

  executor_type ex_;

  std::deque<Bytes> inboundChunks_;
  std::size_t frontOffset_ = 0;
  std::size_t inboundBytes_ = 0;
  std::size_t maxRecvBufferBytes_ = 0;
  std::function<void(boost::system::error_code)> pendingReader_;

  std::vector<uint8_t> pendingWriteBuf_;
  std::size_t pendingWriteOffset_ = 0;
  ErasedHandler pendingWriteHandler_;

  UnreliableSink unreliableSink_;
  std::optional<Rudp::CloseReason> closeReason_;
  bool closed_ = false;

  bool shutdownPending_ = false;
  std::chrono::microseconds shutdownTimeout_{0};

  bool established_ = false;
  bool pushedBytes_ = false;
  bool persistent_ = false;

  void closeAfterDrain();
};

} // namespace minx

#endif
