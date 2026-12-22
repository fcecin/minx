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
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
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

  /// The other side reads eof at the end, or operation_aborted when `reason` is
  /// ABORTED.
  void close(Rudp::CloseReason reason = Rudp::CloseReason::APPLICATION);

  void shutdown(std::chrono::microseconds timeout,
                Rudp::CloseReason reason = Rudp::CloseReason::APPLICATION);

  void detach();

  void setPersistent(bool persistent = true);

  /// Rudp::setChannelKeepAlive for the channel of this stream.
  void setKeepAlive(std::chrono::microseconds interval);

  bool is_open() const noexcept { return !closed_; }

  std::optional<Rudp::CloseReason> getCloseReason() const noexcept {
    return closeReason_;
  }

  std::size_t available() const noexcept { return inboundBytes_; }

  std::size_t inboundCapacity() const noexcept {
    return inboundRing_.capacity();
  }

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

    const std::size_t cap = inboundRing_.size();
    const std::size_t first = std::min(take, cap - ringHead_);
    const std::size_t second = take - first;
    const std::array<boost::asio::const_buffer, 2> slices{
      boost::asio::const_buffer(inboundRing_.data() + ringHead_, first),
      boost::asio::const_buffer(inboundRing_.data(), second),
    };
    const std::size_t copied = boost::asio::buffer_copy(buffers, slices);

    ringHead_ = (ringHead_ + copied) % cap;
    inboundBytes_ = (inboundBytes_ >= copied) ? (inboundBytes_ - copied) : 0;
    if (inboundBytes_ == 0) {
      ringHead_ = 0;
      if (closed_) {
        std::vector<char>().swap(inboundRing_);
      }
    }
    syncReceiveWindow();
    return copied;
  }

  void appendInbound(const char* data, std::size_t len);
  void syncReceiveWindow();
  void drainPendingWrite();
  void pushPendingWrite();
  void doClose(bool tearDownChannel,
               Rudp::CloseReason reason = Rudp::CloseReason::APPLICATION);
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

  std::vector<char> inboundRing_;
  std::size_t ringHead_ = 0;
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
  Rudp::CloseReason shutdownReason_ = Rudp::CloseReason::APPLICATION;

  bool established_ = false;
  bool pushedBytes_ = false;
  bool persistent_ = false;

  void closeAfterDrain();
};

} // namespace minx

#endif
