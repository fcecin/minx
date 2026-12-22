#include <minx/proxy/tcp_server.h>

LOG_MODULE_DISABLED("tcp_server")

namespace minx {

namespace asio = boost::asio;
using tcp = asio::ip::tcp;


TcpSession::TcpSession(tcp::socket sock, TcpServer& server, size_t maxMsgSize)
    : sock_(std::move(sock)), server_(server), maxMsgSize_(maxMsgSize),
      bodyBuf_(maxMsgSize) {
  boost::system::error_code ec;
  auto ep = sock_.remote_endpoint(ec);
  if (!ec) {
    label_ = ep.address().to_string() + ":" + std::to_string(ep.port());
  }
}

void TcpSession::start() {
  LOGDEBUG << "session start" << VAR(label_);
  readHeader();
}

void TcpSession::close() {
  if (closed_)
    return;
  closed_ = true;
  writeQueue_.clear();
  framePool_.clear();
  boost::system::error_code ec;
  sock_.shutdown(tcp::socket::shutdown_both, ec);
  sock_.close(ec);
  LOGDEBUG << "session closed" << VAR(label_);
  if (auto self = weak_from_this().lock()) {
    server_.removeSession(self);
  }
}

TcpSession::FrameBuf TcpSession::acquireFrame(size_t len) {
  size_t totalLen = TCP_FRAME_HEADER_SIZE + len;
  if (!framePool_.empty()) {
    auto buf = std::move(framePool_.back());
    framePool_.pop_back();
    buf->resize(totalLen);
    return buf;
  }
  return std::make_shared<std::vector<uint8_t>>(totalLen);
}

void TcpSession::releaseFrame(FrameBuf buf) {
  if (framePool_.size() < FRAME_POOL_MAX_SIZE) {
    framePool_.push_back(std::move(buf));
  }
}

void TcpSession::send(const uint8_t* data, size_t len) {
  LOGTRACE << "send" << VAR(len) << VAR(closed_) << VAR(label_);
  if (closed_ || len == 0 || len > maxMsgSize_)
    return;

  if (writeQueue_.size() >= WRITE_QUEUE_MAX_SIZE) {
    LOGDEBUG << "write queue full, closing slow client" << VAR(label_);
    close();
    return;
  }

  auto frame = acquireFrame(len);
  (*frame)[0] = static_cast<uint8_t>((len >> 8) & 0xFF);
  (*frame)[1] = static_cast<uint8_t>(len & 0xFF);
  std::memcpy(frame->data() + TCP_FRAME_HEADER_SIZE, data, len);

  writeQueue_.push_back(std::move(frame));
  if (!writing_) {
    doWrite();
  }
}

void TcpSession::doWrite() {
  if (closed_ || writeQueue_.empty()) {
    writing_ = false;
    return;
  }
  writing_ = true;
  auto frame = writeQueue_.front();
  writeQueue_.pop_front();

  auto self = shared_from_this();
  asio::async_write(
    sock_, asio::buffer(*frame),
    [this, self, frame](boost::system::error_code ec, size_t n) mutable {
      LOGTRACE << "doWrite cb" << SVAR(ec) << VAR(n) << VAR(label_);
      if (!closed_) {
        releaseFrame(std::move(frame));
      }
      if (ec) {
        close();
        return;
      }
      doWrite();
    });
}

void TcpSession::send(const std::vector<uint8_t>& data) {
  send(data.data(), data.size());
}

void TcpSession::readHeader() {
  // Possible TODO: arm an optional per-session read/idle timer here if
  // TcpServer ever needs slowloris / idle-connection eviction (requires a
  // keepalive protocol for long-lived idle MinxProxyClient sessions).
  if (closed_) {
    LOGTRACE << "readHeader skip (closed)" << VAR(label_);
    return;
  }
  LOGTRACE << "readHeader begin" << VAR(label_);
  auto self = shared_from_this();
  asio::async_read(
    sock_, asio::buffer(headerBuf_, TCP_FRAME_HEADER_SIZE),
    [this, self](boost::system::error_code ec, size_t n) {
      LOGTRACE << "readHeader cb" << SVAR(ec) << VAR(n) << VAR(label_);
      if (closed_)
        return;
      if (ec) {
        close();
        return;
      }
      uint16_t len = (static_cast<uint16_t>(headerBuf_[0]) << 8) |
                     static_cast<uint16_t>(headerBuf_[1]);
      if (len == 0 || len > maxMsgSize_) {
        LOGDEBUG << "bad frame length" << VAR(len) << VAR(label_);
        close();
        return;
      }
      readBody(len);
    });
}

void TcpSession::readBody(uint16_t len) {
  if (closed_)
    return;
  LOGTRACE << "readBody begin" << VAR(len) << VAR(label_);
  auto self = shared_from_this();
  asio::async_read(sock_, asio::buffer(bodyBuf_, len),
                   [this, self, len](boost::system::error_code ec, size_t n) {
                     LOGTRACE << "readBody cb" << SVAR(ec) << VAR(n)
                              << VAR(label_);
                     if (closed_)
                       return;
                     if (ec) {
                       close();
                       return;
                     }
                     server_.handler_.onMessage(self, bodyBuf_.data(), len);
                     readHeader();
                   });
}


TcpServer::TcpServer(asio::io_context& io, const tcp::endpoint& listenEp,
                     TcpServerHandler& handler, size_t maxMsgSize,
                     size_t maxClients)
    : io_(io), acceptor_(io), acceptRetry_(io), handler_(handler),
      maxClients_(maxClients), maxMsgSize_(maxMsgSize) {
  acceptor_.open(listenEp.protocol());
  acceptor_.set_option(asio::socket_base::reuse_address(true));
  if (listenEp.protocol() == tcp::v6()) {
    boost::system::error_code v6ec;
    acceptor_.set_option(asio::ip::v6_only(false), v6ec);
  }
  acceptor_.bind(listenEp);
  acceptor_.listen();
  port_ = acceptor_.local_endpoint().port();
  LOGINFO << "listening on " << acceptor_.local_endpoint();
  accept();
}

TcpServer::~TcpServer() { stop(); }

void TcpServer::stop() {
  if (!*alive_)
    return;
  *alive_ = false;
  boost::system::error_code ec;
  acceptor_.close(ec);
  acceptRetry_.cancel();
  auto sessions = std::move(sessions_);
  sessions_.clear();
  for (auto& s : sessions) {
    s->close();
  }
}

void TcpServer::accept() {
  if (!*alive_)
    return;
  acceptor_.async_accept(
    [this, alive = alive_](boost::system::error_code ec, tcp::socket sock) {
      if (!*alive)
        return;
      if (ec) {
        if (ec == asio::error::operation_aborted || !acceptor_.is_open())
          return;
        LOGERROR << "accept error" << SVAR(ec);
        ++acceptErrors_;
        acceptRetry_.expires_after(acceptRetryPause_);
        acceptRetry_.async_wait([this, alive](boost::system::error_code tec) {
          if (!tec && *alive) accept();
        });
        return;
      }

      // Possible TODO: optional per-IP connection cap alongside maxClients_
      // if exposed directly to untrusted public traffic (mind NAT / loopback).
      if (sessions_.size() >= maxClients_) {
        LOGWARNING << "connection limit reached (" << maxClients_
                   << "), rejecting";
        boost::system::error_code cec;
        sock.close(cec);
      } else {
        boost::system::error_code ndec;
        sock.set_option(tcp::no_delay(true), ndec);
        auto session =
          std::make_shared<TcpSession>(std::move(sock), *this, maxMsgSize_);
        sessions_.insert(session);
        handler_.onConnect(session);
        session->start();
      }

      accept();
    });
}

void TcpServer::removeSession(const TcpSessionPtr& session) {
  if (sessions_.erase(session) > 0) {
    handler_.onDisconnect(session);
  }
}

} // namespace minx
