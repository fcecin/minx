#include "minx_mock.h"

#include <boost/test/unit_test.hpp>
#include <random>

namespace minx_test {

minx::Hash makeKey() {
  minx::Hash h;
  for (auto& b : h)
    b = rand() % 255;
  return h;
}

TestNode::TestNode(std::string n, std::string ip, uint16_t port)
    : name(n), addr(boost::asio::ip::make_address(ip), port),
      key(makeKey()) {
  minx::MinxConfig cfg;
  cfg.trustLoopback = true;
  minx = std::make_unique<minx::Minx>(&listener, cfg);
  minx->setExtensionHandler(
    [this](const minx::SockAddr& a, const minx::Bytes& d) {
      listener.handleExtension(a, d);
    });
}

TestNode::TestNode(std::string n, std::string ip, uint16_t port,
                   const minx::MinxConfig& config)
    : name(n), addr(boost::asio::ip::make_address(ip), port),
      key(makeKey()) {
  minx = std::make_unique<minx::Minx>(&listener, config);
  minx->setExtensionHandler(
    [this](const minx::SockAddr& a, const minx::Bytes& d) {
      listener.handleExtension(a, d);
    });
}

TestNode::~TestNode() {
  if (minx)
    minx->closeSocket();
}

void TestNode::createPoWEngine(const minx::Hash& engineKey,
                               const std::string& logLabel) {
  BOOST_TEST_MESSAGE("Node [" << name << "]: Initializing " << logLabel
                              << "...");
  auto start_time = std::chrono::high_resolution_clock::now();
  minx->createPoWEngine(engineKey);
  if (!waitUntil([&]() { return minx->checkPoWEngine(engineKey); },
                 std::chrono::minutes(10)))
    throw std::runtime_error("PoW engine is not ready");
  auto end_time = std::chrono::high_resolution_clock::now();
  auto duration_ms =
    std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time)
      .count();
  BOOST_TEST_MESSAGE("Node [" << name << "]: " << logLabel
                              << " READY. Took: " << duration_ms << " ms");
}

void TestNode::createServerPoWEngine(bool useDataset) {
  minx->setUseDataset(useDataset);
  minx->setServerKey(key);
  std::string modeStr =
    useDataset ? "SERVER Engine (Full Dataset)" : "SERVER Engine (Cache Only)";
  createPoWEngine(key, modeStr);
}

void TestNode::createClientPoWEngine(const minx::Hash& targetKey,
                                     bool useDataset) {
  minx->setUseDataset(useDataset);
  std::string modeStr =
    useDataset ? "CLIENT Engine (Full Dataset)" : "CLIENT Engine (Cache Only)";
  createPoWEngine(targetKey, modeStr);
}

void TestNode::startNetwork(int minDiff) {
  minx->setMinimumDifficulty(minDiff);
  boundPort_ = minx->openSocket(addr, netio, taskio);
  if (boundPort_ != 0)
    addr.port(boundPort_); // port 0 lets the system choose
}

bool TestNode::poll() {
  bool any = false;
  bool net_busy, task_busy;
  do {
    net_busy = (netio.poll_one() > 0);
    task_busy = (taskio.poll_one() > 0);
    any = any || net_busy || task_busy;
  } while (net_busy || task_busy);
  return any;
}

void TestNode::processPoW() {
  minx->updatePoWSpendCache();
  minx->verifyPoWs();
}

MinxMockFixture::MinxMockFixture() {}
MinxMockFixture::~MinxMockFixture() {}

void MinxMockFixture::registerNode(TestNode& node) {
  activeNodes.push_back(&node);
}

bool MinxMockFixture::pollAll() {
  bool any = false;
  for (auto* node : activeNodes) {
    any = node->poll() || any;
    if (node->minx->getVerifyPoWQueueSize() > 0 &&
        node->minx->checkPoWEngine(node->key)) {
      node->processPoW();
      any = true;
    }
  }
  return any;
}

void MinxMockFixture::waitForCondition(std::function<bool()> predicate,
                                       int timeoutSecs) {
  using namespace std::chrono_literals;
  const auto end =
    std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSecs);
  std::chrono::microseconds pause = 50us;
  while (!predicate()) {
    if (std::chrono::steady_clock::now() >= end) {
      throw std::runtime_error("Timeout waiting for condition");
    }
    if (pollAll()) {
      pause = 50us; // more work can come at once
      continue;
    }
    // Only another thread can go on now: a proxy, a client or a PoW engine.
    std::this_thread::sleep_for(pause);
    pause = std::min<std::chrono::microseconds>(pause * 2, 2ms);
  }
}

void MinxMockFixture::fence(TestNode& node) {
  // Each node puts its packets on the wire.
  while (pollAll()) {
  }
  const auto loopback =
    node.addr.address().is_v6()
      ? minx::IPAddr(boost::asio::ip::address_v6::loopback())
      : minx::IPAddr(boost::asio::ip::address_v4::loopback());
  const minx::SockAddr to(loopback, node.boundPort());
  boost::asio::io_context io;
  boost::asio::ip::udp::socket sender(io, minx::SockAddr(to.protocol(), 0));
  const int before = node.listener.fences;
  node.listener.fencePort = sender.local_endpoint().port();
  const std::array<uint8_t, 1> packet{0x00};
  sender.send_to(boost::asio::buffer(packet), to);
  waitForCondition([&]() { return node.listener.fences > before; }, 60);
}

minx::MinxProveWork MinxMockFixture::mineValidPoW(TestNode& miner,
                                                  const minx::Hash& targetKey,
                                                  int diff,
                                                  uint64_t spassword) {
  auto res = miner.minx->proveWork(miner.key, {}, targetKey, diff);
  if (!res)
    throw std::runtime_error("Mining failed");
  minx::MinxProveWork msg = *res;
  minx::MinxProveWork finalMsg = {
    0,         0,          spassword,     res->ckey, res->hdata,
    res->time, res->nonce, res->solution, {}};
  return finalMsg;
}

} // namespace minx_test