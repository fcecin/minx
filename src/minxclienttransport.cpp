#include <minx/proxy/minxclienttransport.h>

#include <minx/blog.h>

LOG_MODULE_DISABLED("minx_client_transport")

namespace minx {

// =============================================================================
// Construction
// =============================================================================

MinxClientTransport::MinxClientTransport(
  MinxListener* listener,
  const boost::asio::ip::udp::endpoint& serverEndpoint,
  const MinxConfig& config)
  : listener_(listener),
    serverAddr_(serverEndpoint.address(), serverEndpoint.port()) {
  udp_ = std::make_unique<Minx>(listener, config);
}

MinxClientTransport::MinxClientTransport(
  MinxListener* listener,
  const boost::asio::ip::tcp::endpoint& proxyEndpoint)
  : listener_(listener), proxyEndpoint_(proxyEndpoint) {
  tcp_ = std::make_unique<MinxProxyClient>(listener);
}

MinxClientTransport::~MinxClientTransport() { stop(); }

// =============================================================================
// Lifecycle
// =============================================================================

bool MinxClientTransport::start(uint16_t localPort) {
  if (udp_) {
    if (started_)
      return true;
    netIO_.restart();
    taskIO_.restart();
    taskIOWorkGuard_ = std::make_unique<
      boost::asio::executor_work_guard<IOContext::executor_type>>(
      taskIO_.get_executor());
    const SockAddr localAddr(serverAddr_.protocol(), localPort);
    if (udp_->openSocket(localAddr, netIO_, taskIO_) == 0) {
      taskIOWorkGuard_.reset();
      return false;
    }
    started_ = true;
    try {
      netIOThread_ = std::thread([this]() { runIOContext(netIO_); });
      taskIOThread_ = std::thread([this]() { runIOContext(taskIO_); });
    } catch (...) { // the system gives no more threads
      stop();
      throw;
    }
    return true;
  }
  if (tcp_) {
    return tcp_->connect(proxyEndpoint_);
  }
  return false;
}

void MinxClientTransport::stop() {
  if (udp_) {
    if (!started_)
      return;
    started_ = false;
    // After a start that got no thread, nobody else runs the handlers.
    udp_->closeSocket(/*shouldPoll=*/!taskIOThread_.joinable());
    if (taskIOWorkGuard_) {
      taskIOWorkGuard_->reset();
      taskIOWorkGuard_.reset();
    }
    netIO_.stop();
    taskIO_.stop();
    if (netIOThread_.joinable())
      netIOThread_.join();
    if (taskIOThread_.joinable())
      taskIOThread_.join();
    netIO_.restart();
    taskIO_.restart();
  }
  if (tcp_) {
    tcp_->disconnect();
  }
}

// =============================================================================
// Send methods
// =============================================================================

void MinxClientTransport::sendGetInfo(const MinxGetInfo& msg) {
  if (udp_) udp_->sendGetInfo(serverAddr_, msg);
  else if (tcp_) tcp_->sendGetInfo(serverAddr_, msg);
}

void MinxClientTransport::sendMessage(const MinxMessage& msg) {
  if (udp_) udp_->sendMessage(serverAddr_, msg);
  else if (tcp_) tcp_->sendMessage(serverAddr_, msg);
}

void MinxClientTransport::sendProveWork(const MinxProveWork& msg) {
  if (udp_) udp_->sendProveWork(serverAddr_, msg);
  else if (tcp_) tcp_->sendProveWork(serverAddr_, msg);
}

bool MinxClientTransport::setRemoteEndpoint(
  const boost::asio::ip::udp::endpoint& serverEndpoint) {
  if (!udp_) return false;
  serverAddr_ = SockAddr(serverEndpoint.address(), serverEndpoint.port());
  return true;
}

bool MinxClientTransport::setRemoteEndpoint(
  const boost::asio::ip::tcp::endpoint& proxyEndpoint) {
  if (!tcp_) return false;
  // disconnect() restarts the io_context for the reconnect.
  tcp_->disconnect();
  proxyEndpoint_ = proxyEndpoint;
  return tcp_->connect(proxyEndpoint_);
}

uint64_t MinxClientTransport::generatePassword() {
  if (udp_) return udp_->generatePassword();
  if (tcp_) return tcp_->generatePassword();
  return 0;
}

// =============================================================================
// PoW mining
// =============================================================================

void MinxClientTransport::setUseDataset(bool useDataset) {
  useDataset_ = useDataset;
  if (udp_) udp_->setUseDataset(useDataset);
  if (tcp_) tcp_->setUseDataset(useDataset);
}

void MinxClientTransport::createPoWEngine(const Hash& key) {
  if (udp_) udp_->createPoWEngine(key);
  else if (tcp_) tcp_->createPoWEngine(key);
}

bool MinxClientTransport::checkPoWEngine(const Hash& key) {
  if (udp_) return udp_->checkPoWEngine(key);
  if (tcp_) return tcp_->checkPoWEngine(key);
  return false;
}

std::optional<MinxProveWork>
MinxClientTransport::proveWork(const Hash& myKey, const Hash& hdata,
                               const Hash& targetKey, int difficulty,
                               int numThreads, uint64_t startNonce,
                               uint64_t maxIters) {
  if (udp_)
    return udp_->proveWork(myKey, hdata, targetKey, difficulty, numThreads,
                           startNonce, maxIters);
  if (tcp_)
    return tcp_->proveWork(myKey, hdata, targetKey, difficulty, numThreads,
                           startNonce, maxIters);
  return {};
}

} // namespace minx
