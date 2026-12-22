#include <boost/test/unit_test.hpp>

#include "minx_mock.h"
#include <minx/proxy/minxproxy.h>
#include <minx/proxy/minxproxyclient.h>
#include <minx/proxy/tcp_server.h>

#include <boost/asio.hpp>
#include <boost/endian/conversion.hpp>

#include <atomic>
#include <chrono>
#include <cstring>
#include <thread>
#include <vector>

using namespace minx_test;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;

// Minimal TCP client for talking to the proxy.
class ProxyTestClient {
public:
  ProxyTestClient() : sock_(io_) {}

  void connect(uint16_t port) {
    sock_.connect(
      tcp::endpoint(asio::ip::make_address("127.0.0.1"), port));
  }

  void sendRaw(const uint8_t* data, size_t len) {
    uint8_t header[2];
    header[0] = static_cast<uint8_t>((len >> 8) & 0xFF);
    header[1] = static_cast<uint8_t>(len & 0xFF);
    asio::write(sock_, asio::buffer(header, 2));
    asio::write(sock_, asio::buffer(data, len));
  }

  void sendGetInfo(uint64_t gpassword) {
    std::vector<uint8_t> buf;
    buf.push_back(minx::MINX_GET_INFO);
    buf.push_back(0); // version
    uint64_t gpw_be = boost::endian::native_to_big(gpassword);
    buf.insert(buf.end(), reinterpret_cast<uint8_t*>(&gpw_be),
               reinterpret_cast<uint8_t*>(&gpw_be) + 8);
    sendRaw(buf.data(), buf.size());
  }

  void sendInit(uint64_t gpassword) {
    std::vector<uint8_t> buf;
    buf.push_back(minx::MINX_INIT);
    buf.push_back(0); // version
    uint64_t gpw_be = boost::endian::native_to_big(gpassword);
    buf.insert(buf.end(), reinterpret_cast<uint8_t*>(&gpw_be),
               reinterpret_cast<uint8_t*>(&gpw_be) + 8);
    sendRaw(buf.data(), buf.size());
  }

  void sendProveWork(uint64_t gpassword, uint64_t spassword,
                     const minx::Hash& ckey, const minx::Hash& hdata,
                     uint64_t time, uint64_t nonce,
                     const minx::Hash& solution) {
    std::vector<uint8_t> buf;
    buf.push_back(minx::MINX_PROVE_WORK);
    buf.push_back(0); // version
    auto append64 = [&](uint64_t v) {
      uint64_t be = boost::endian::native_to_big(v);
      buf.insert(buf.end(), reinterpret_cast<uint8_t*>(&be),
                 reinterpret_cast<uint8_t*>(&be) + 8);
    };
    append64(gpassword);
    append64(spassword);
    buf.insert(buf.end(), ckey.begin(), ckey.end());
    buf.insert(buf.end(), hdata.begin(), hdata.end());
    append64(time);
    append64(nonce);
    buf.insert(buf.end(), solution.begin(), solution.end());
    sendRaw(buf.data(), buf.size());
  }

  std::vector<uint8_t> recvMsg() {
    uint8_t header[2];
    asio::read(sock_, asio::buffer(header, 2));
    uint16_t len = (static_cast<uint16_t>(header[0]) << 8) |
                   static_cast<uint16_t>(header[1]);
    std::vector<uint8_t> buf(len);
    asio::read(sock_, asio::buffer(buf));
    return buf;
  }

  bool hasData() { return sock_.available() > 0; }

  void close() {
    boost::system::error_code ec;
    sock_.shutdown(tcp::socket::shutdown_both, ec);
    sock_.close(ec);
  }

  void sendMessage(uint64_t gpassword, uint64_t spassword,
                   const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> buf;
    buf.push_back(minx::MINX_MESSAGE);
    buf.push_back(0); // version
    auto append64 = [&](uint64_t v) {
      uint64_t be = boost::endian::native_to_big(v);
      buf.insert(buf.end(), reinterpret_cast<uint8_t*>(&be),
                 reinterpret_cast<uint8_t*>(&be) + 8);
    };
    append64(gpassword);
    append64(spassword);
    buf.insert(buf.end(), payload.begin(), payload.end());
    sendRaw(buf.data(), buf.size());
  }

  tcp::socket& socket() { return sock_; }

private:
  asio::io_context io_;
  tcp::socket sock_;
};

// Simulated packet loss for all proxy tests (basis points, 500 = 5%).
static constexpr uint16_t PROXY_TEST_PACKET_LOSS_BPS = 500;

inline minx::MinxConfig testServerConfig() {
  minx::MinxConfig cfg;
  cfg.trustLoopback = true;
  return cfg;
}

inline minx::MinxProxyConfig testProxyConfig() {
  minx::MinxProxyConfig cfg;
  cfg.packetLossBps = PROXY_TEST_PACKET_LOSS_BPS;
  cfg.channelTimeout = std::chrono::seconds(3);
  cfg.sweepInterval = std::chrono::seconds(1);
  return cfg;
}

// Fixture: server node polling. Proxy runs its own thread.
struct ProxyTestFixture : MinxMockFixture {

  void pollAllWithProxy(int cycles = 1) {
    for (int i = 0; i < cycles; ++i) {
      for (auto* node : activeNodes) {
        node->poll();
        if (node->minx->checkPoWEngine(node->key))
          node->processPoW();
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  }

  void waitForProxy(std::function<bool()> predicate, int timeoutSecs = 30) {
    auto start = std::chrono::steady_clock::now();
    while (!predicate()) {
      pollAllWithProxy();
      if (std::chrono::steady_clock::now() - start >
          std::chrono::seconds(timeoutSecs)) {
        BOOST_FAIL("Timeout waiting for proxy condition");
      }
    }
  }
};

BOOST_FIXTURE_TEST_SUITE(MinxProxySuite, ProxyTestFixture)

BOOST_AUTO_TEST_CASE(TestProxyGetInfo) {
  BOOST_TEST_MESSAGE("--- Proxy: GET_INFO through proxy ---");

  // Server on UDP.
  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  // Server responds to GET_INFO with INFO.
  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    BOOST_TEST_MESSAGE("Server: got GET_INFO");
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  // Proxy.
  auto proxyCfg = testProxyConfig();
  proxyCfg.maxClients = 10;
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  // Wait for proxy to get its initial INFO cache.
  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);
  BOOST_TEST_MESSAGE("Proxy has cached INFO");

  // TCP client connects and sends GET_INFO.
  auto proxyPort = proxy.port();
  ProxyTestClient client;
  client.connect(proxyPort);
  pollAllWithProxy(5);

  uint64_t clientGPw = 0xDEADBEEF;
  client.sendGetInfo(clientGPw);

  // Poll until client has data.
  waitForProxy([&]() { return client.hasData(); }, 10);

  auto reply = client.recvMsg();
  BOOST_REQUIRE(reply.size() >= 1 + 1 + 8 + 8 + 32 + 1); // INFO min size
  BOOST_TEST(reply[0] == minx::MINX_INFO);

  // Check spassword matches our gpassword.
  uint64_t replySPw;
  std::memcpy(&replySPw, &reply[10], 8);
  replySPw = boost::endian::big_to_native(replySPw);
  BOOST_TEST(replySPw == clientGPw);

  // Check server key.
  minx::Hash replyKey;
  std::memcpy(replyKey.data(), &reply[18], 32);
  BOOST_CHECK_EQUAL_COLLECTIONS(replyKey.begin(), replyKey.end(),
                                serverNode.key.begin(), serverNode.key.end());

  client.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: GET_INFO test complete ---");
}

BOOST_AUTO_TEST_CASE(TestProxyMultipleClientsGetInfo) {
  BOOST_TEST_MESSAGE("--- Proxy: Multiple clients GET_INFO ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.maxClients = 10;
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);

  // Two clients send GET_INFO.
  auto proxyPort = proxy.port();
  ProxyTestClient c1;
  ProxyTestClient c2;
  c1.connect(proxyPort);
  c2.connect(proxyPort);
  pollAllWithProxy(5);

  uint64_t gpw1 = 0x1111, gpw2 = 0x2222;
  c1.sendGetInfo(gpw1);
  c2.sendGetInfo(gpw2);

  waitForProxy([&]() { return c1.hasData() && c2.hasData(); }, 10);

  auto r1 = c1.recvMsg();
  auto r2 = c2.recvMsg();

  // Each client should get their own spassword back.
  uint64_t spw1, spw2;
  std::memcpy(&spw1, &r1[10], 8);
  spw1 = boost::endian::big_to_native(spw1);
  std::memcpy(&spw2, &r2[10], 8);
  spw2 = boost::endian::big_to_native(spw2);

  BOOST_TEST(spw1 == gpw1);
  BOOST_TEST(spw2 == gpw2);

  c1.close();
  c2.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Multiple clients GET_INFO complete ---");
}

BOOST_AUTO_TEST_CASE(TestProxyFullPoWFlow) {
  BOOST_TEST_MESSAGE("--- Proxy: Full PoW flow ---");

  // Server.
  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startFull(false, 1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  serverNode.listener.onProveWork = [&](const minx::SockAddr& addr,
                                        const minx::MinxProveWork& msg,
                                        int /*diff*/) {
    BOOST_TEST_MESSAGE("Server: Validated PROVE_WORK!");
    // Respond to keep the proxy channel's ticket chain alive.
    serverNode.minx->sendMessage(
      addr, {0, serverNode.minx->generatePassword(), msg.gpassword, {}});
  };

  // Proxy.
  auto proxyCfg = testProxyConfig();
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);

  // Client mines a valid PoW using the test infrastructure.
  TestNode clientMiner("ClientMiner", "127.0.0.1", 0);
  registerNode(clientMiner);
  clientMiner.createClientPoWEngine(serverNode.key, true);

  BOOST_TEST_MESSAGE("Client: Mining...");
  auto powMsg = mineValidPoW(clientMiner, serverNode.key, 1, 0);

  // TCP client sends the PROVE_WORK through proxy.
  auto proxyPort = proxy.port();
  ProxyTestClient client;
  client.connect(proxyPort);
  pollAllWithProxy(5);

  uint64_t clientGPw = 0xCAFE;
  client.sendProveWork(clientGPw, 0, powMsg.ckey, powMsg.hdata, powMsg.time,
                       powMsg.nonce, powMsg.solution);

  waitForProxy([&]() { return client.hasData(); }, 10);

  BOOST_TEST(serverNode.listener.stats.proveWork == 1);
  BOOST_TEST(serverNode.minx->getLastError() == 0);
  auto reply = client.recvMsg();
  BOOST_REQUIRE(reply.size() >= 18);
  BOOST_TEST(reply[0] == minx::MINX_MESSAGE);
  // spassword should echo the client's original gpassword (0xCAFE).
  uint64_t spw;
  std::memcpy(&spw, &reply[10], 8);
  spw = boost::endian::big_to_native(spw);
  BOOST_TEST(spw == 0xCAFEu);

  client.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Full PoW flow complete ---");
}

BOOST_AUTO_TEST_CASE(TestProxyClientDisconnectCleansUp) {
  BOOST_TEST_MESSAGE("--- Proxy: Client disconnect cleanup ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.maxClients = 10;
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);

  auto proxyPort = proxy.port();
  ProxyTestClient client;
  client.connect(proxyPort);
  waitForProxy([&]() { return proxy.clientCount() == 1; }, 10);

  client.close();
  waitForProxy([&]() { return proxy.clientCount() == 0; }, 10);
  BOOST_TEST(proxy.clientCount() == 0);

  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Client disconnect cleanup complete ---");
}

// -----------------------------------------------------------------------
// Cached GET_INFO: client GET_INFO served from cache, not forwarded
// to the server again.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyCachedGetInfo) {
  BOOST_TEST_MESSAGE("--- Proxy: Cached GET_INFO ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.maxClients = 10;
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);

  // Record server GET_INFO count after proxy warmup.
  int baseGetInfo = serverNode.listener.stats.getInfo.load();
  BOOST_TEST_MESSAGE("Base getInfo count after warmup: " << baseGetInfo);

  auto proxyPort = proxy.port();

  // Client 1 sends GET_INFO — should be served from cache.
  ProxyTestClient c1;
  c1.connect(proxyPort);
  pollAllWithProxy(5);
  c1.sendGetInfo(0x1111);
  waitForProxy([&]() { return c1.hasData(); }, 10);
  auto r1 = c1.recvMsg();
  BOOST_TEST(r1[0] == minx::MINX_INFO);

  // Client 2 also sends GET_INFO — also from cache.
  ProxyTestClient c2;
  c2.connect(proxyPort);
  pollAllWithProxy(5);
  c2.sendGetInfo(0x2222);
  waitForProxy([&]() { return c2.hasData(); }, 10);
  auto r2 = c2.recvMsg();
  BOOST_TEST(r2[0] == minx::MINX_INFO);

  // Server getInfo count should NOT have increased beyond warmup.
  pollAllWithProxy(10);
  int finalGetInfo = serverNode.listener.stats.getInfo.load();
  BOOST_TEST_MESSAGE("Final getInfo count: " << finalGetInfo << " (was "
                                             << baseGetInfo << ")");
  BOOST_TEST(finalGetInfo == baseGetInfo);

  c1.close();
  c2.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Cached GET_INFO complete ---");
}

// -----------------------------------------------------------------------
// INIT swallowed: proxy handles INIT locally, never forwards to server.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyInitSwallowed) {
  BOOST_TEST_MESSAGE("--- Proxy: INIT swallowed ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  auto proxyCfg = testProxyConfig();
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);

  // Client sends INIT through proxy.
  ProxyTestClient client;
  client.connect(proxy.port());
  pollAllWithProxy(5);

  client.sendInit(0xBEEF);

  // Poll plenty to give it time to propagate (if it were forwarded).
  pollAllWithProxy(50);

  // Server should have received 0 INITs.
  BOOST_TEST(serverNode.listener.stats.init == 0);

  client.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: INIT swallowed complete ---");
}

// -----------------------------------------------------------------------
// Max clients: reject connections beyond the configured limit.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyMaxClientsRejection) {
  BOOST_TEST_MESSAGE("--- Proxy: Max clients rejection ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.maxClients = 1; // Only allow 1 client
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);
  auto proxyPort = proxy.port();

  // Client 1 connects OK.
  ProxyTestClient c1;
  c1.connect(proxyPort);
  waitForProxy([&]() { return proxy.clientCount() == 1; }, 10);

  // Client 1 can get data.
  c1.sendGetInfo(0x1111);
  waitForProxy([&]() { return c1.hasData(); }, 10);
  auto r1 = c1.recvMsg();
  BOOST_TEST(r1[0] == minx::MINX_INFO);

  // Client 2 should be rejected (maxClients=1).
  ProxyTestClient c2;
  c2.connect(proxyPort);
  pollAllWithProxy(10);

  // Proxy should still have only 1 client.
  BOOST_TEST(proxy.clientCount() == 1);

  c1.close();
  c2.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Max clients rejection complete ---");
}

// -----------------------------------------------------------------------
// Client disconnect: client disconnects, proxy cleans up, new client works.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyClientDisconnectAndReconnect) {
  BOOST_TEST_MESSAGE("--- Proxy: Client disconnect and reconnect ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.maxClients = 10;
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);
  auto proxyPort = proxy.port();

  // Client 1 connects, gets INFO, then disconnects.
  {
    ProxyTestClient c1;
    c1.connect(proxyPort);
    waitForProxy([&]() { return proxy.clientCount() == 1; }, 10);

    c1.sendGetInfo(0x1111);
    waitForProxy([&]() { return c1.hasData(); }, 10);
    auto r1 = c1.recvMsg();
    BOOST_TEST(r1[0] == minx::MINX_INFO);

    c1.close();
  }

  waitForProxy([&]() { return proxy.clientCount() == 0; }, 10);
  BOOST_TEST(proxy.clientCount() == 0);

  // New client connects and works fine.
  ProxyTestClient c2;
  c2.connect(proxyPort);
  waitForProxy([&]() { return proxy.clientCount() == 1; }, 10);

  c2.sendGetInfo(0x2222);
  waitForProxy([&]() { return c2.hasData(); }, 10);
  auto r2 = c2.recvMsg();
  BOOST_TEST(r2[0] == minx::MINX_INFO);

  // Verify spassword is correct for the new client.
  uint64_t spw2;
  std::memcpy(&spw2, &r2[10], 8);
  spw2 = boost::endian::big_to_native(spw2);
  BOOST_TEST(spw2 == 0x2222u);

  c2.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Client disconnect and reconnect complete ---");
}

// -----------------------------------------------------------------------
// Multiple concurrent PROVE_WORK: two clients mine and submit.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyMultipleConcurrentProveWork) {
  BOOST_TEST_MESSAGE("--- Proxy: Multiple concurrent PoW ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startFull(false, 1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  serverNode.listener.onProveWork = [&](const minx::SockAddr& addr,
                                        const minx::MinxProveWork& msg,
                                        int /*diff*/) {
    BOOST_TEST_MESSAGE("Server: Validated PROVE_WORK!");
    serverNode.minx->sendMessage(
      addr, {0, serverNode.minx->generatePassword(), msg.gpassword, {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.maxClients = 10;
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);

  // Two miners produce valid PoWs.
  TestNode miner1("Miner1", "127.0.0.1", 0);
  TestNode miner2("Miner2", "127.0.0.1", 0);
  registerNode(miner1);
  registerNode(miner2);
  miner1.createClientPoWEngine(serverNode.key, true);
  miner2.createClientPoWEngine(serverNode.key, true);

  BOOST_TEST_MESSAGE("Mining PoW 1...");
  auto pow1 = mineValidPoW(miner1, serverNode.key, 1, 0);
  BOOST_TEST_MESSAGE("Mining PoW 2...");
  auto pow2 = mineValidPoW(miner2, serverNode.key, 1, 0);

  // Two TCP clients submit PoWs through proxy.
  auto proxyPort = proxy.port();
  ProxyTestClient c1;
  ProxyTestClient c2;
  c1.connect(proxyPort);
  c2.connect(proxyPort);
  pollAllWithProxy(5);

  c1.sendProveWork(0xCAFE, 0, pow1.ckey, pow1.hdata, pow1.time, pow1.nonce,
                   pow1.solution);
  c2.sendProveWork(0xBEEF, 0, pow2.ckey, pow2.hdata, pow2.time, pow2.nonce,
                   pow2.solution);

  waitForProxy([&]() { return c1.hasData() && c2.hasData(); }, 10);

  BOOST_TEST(serverNode.listener.stats.proveWork >= 2);
  BOOST_TEST(serverNode.minx->getLastError() == 0);
  auto r1 = c1.recvMsg();
  auto r2 = c2.recvMsg();
  BOOST_REQUIRE(r1.size() >= 18);
  BOOST_REQUIRE(r2.size() >= 18);
  BOOST_TEST(r1[0] == minx::MINX_MESSAGE);
  BOOST_TEST(r2[0] == minx::MINX_MESSAGE);
  // Each response's spassword should echo the respective client's gpassword.
  uint64_t spw1, spw2;
  std::memcpy(&spw1, &r1[10], 8);
  spw1 = boost::endian::big_to_native(spw1);
  std::memcpy(&spw2, &r2[10], 8);
  spw2 = boost::endian::big_to_native(spw2);
  // One should be 0xCAFE, the other 0xBEEF (order may vary).
  BOOST_TEST((spw1 == 0xCAFEu || spw1 == 0xBEEFu));
  BOOST_TEST((spw2 == 0xCAFEu || spw2 == 0xBEEFu));
  BOOST_TEST(spw1 != spw2);

  c1.close();
  c2.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Multiple concurrent PoW complete ---");
}

// -----------------------------------------------------------------------
// MESSAGE relay: a MINX_MESSAGE gets relayed through the proxy with
// payload preserved.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyMessageRelay) {
  BOOST_TEST_MESSAGE("--- Proxy: MESSAGE relay ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  minx::Bytes receivedPayload;
  serverNode.listener.onMessage = [&](const minx::SockAddr& addr,
                                      const minx::MinxMessage& msg) {
    BOOST_TEST_MESSAGE("Server: Received MESSAGE through proxy");
    receivedPayload = msg.data;
    // Respond to keep the proxy channel's ticket chain alive.
    serverNode.minx->sendMessage(
      addr, {0, serverNode.minx->generatePassword(), msg.gpassword, {}});
  };

  auto proxyCfg = testProxyConfig();
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);

  ProxyTestClient client;
  client.connect(proxy.port());
  pollAllWithProxy(5);

  // Send MESSAGE with a payload.
  std::vector<uint8_t> payload = {0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE};
  client.sendMessage(0xAAAA, 0, payload);

  waitForProxy([&]() { return serverNode.listener.stats.message >= 1; }, 10);

  BOOST_TEST(serverNode.listener.stats.message >= 1);
  // Bytes is vector<char>, so cast for comparison.
  std::vector<uint8_t> gotPayload(receivedPayload.begin(),
                                  receivedPayload.end());
  BOOST_CHECK_EQUAL_COLLECTIONS(gotPayload.begin(), gotPayload.end(),
                                payload.begin(), payload.end());

  // Verify the server's response made it back to the client.
  waitForProxy([&]() { return client.hasData(); }, 10);
  auto reply = client.recvMsg();
  BOOST_REQUIRE(reply.size() >= 18);
  BOOST_TEST(reply[0] == minx::MINX_MESSAGE);
  // spassword should echo the client's original gpassword (0xAAAA).
  uint64_t spw;
  std::memcpy(&spw, &reply[10], 8);
  spw = boost::endian::big_to_native(spw);
  BOOST_TEST(spw == 0xAAAAu);

  client.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: MESSAGE relay complete ---");
}

// =======================================================================
// ADVANCED / STRESS TESTS
// =======================================================================

// -----------------------------------------------------------------------
// Stress: many clients simultaneously request GET_INFO.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyStressManyClients) {
  BOOST_TEST_MESSAGE("--- Proxy: Stress many clients ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  std::atomic<int> messageCount{0};
  serverNode.listener.onMessage = [&](const minx::SockAddr& addr,
                                      const minx::MinxMessage& msg) {
    ++messageCount;
    // Respond to keep proxy channels flowing.
    serverNode.minx->sendMessage(
      addr, {0, serverNode.minx->generatePassword(), msg.gpassword, {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.maxClients = 100;
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);
  auto proxyPort = proxy.port();

  constexpr int N = 50;
  constexpr int ROUNDS = 5;
  std::vector<std::unique_ptr<ProxyTestClient>> clients;
  clients.reserve(N);

  // Connect all clients.
  for (int i = 0; i < N; ++i) {
    clients.push_back(std::make_unique<ProxyTestClient>());
    clients.back()->connect(proxyPort);
  }
  waitForProxy([&]() { return proxy.clientCount() == N; }, 10);

  // Phase 1: All clients send GET_INFO and verify cached INFO response.
  for (int round = 0; round < ROUNDS; ++round) {
    for (int i = 0; i < N; ++i) {
      uint64_t gpw = static_cast<uint64_t>((round << 16) | (i + 1));
      clients[i]->sendGetInfo(gpw);
    }
    waitForProxy(
      [&]() {
        for (auto& c : clients)
          if (!c->hasData())
            return false;
        return true;
      },
      10);
    for (int i = 0; i < N; ++i) {
      auto reply = clients[i]->recvMsg();
      BOOST_REQUIRE(reply.size() >= 18);
      BOOST_TEST(reply[0] == minx::MINX_INFO);
      uint64_t spw;
      std::memcpy(&spw, &reply[10], 8);
      spw = boost::endian::big_to_native(spw);
      uint64_t expectedGpw = static_cast<uint64_t>((round << 16) | (i + 1));
      BOOST_TEST(spw == expectedGpw);
    }
  }

  // Phase 2: All clients send MESSAGE × ROUNDS, wait for server to receive.
  for (int round = 0; round < ROUNDS; ++round) {
    for (int i = 0; i < N; ++i) {
      uint64_t gpw = static_cast<uint64_t>((round << 16) | (i + 1));
      std::vector<uint8_t> payload = {
        static_cast<uint8_t>(round), static_cast<uint8_t>(i & 0xFF),
        static_cast<uint8_t>((i >> 8) & 0xFF), 0xAA};
      clients[i]->sendMessage(gpw, 0, payload);
    }
  }

  // Forward-path loss: server receives expectedDeliveries of total sent.
  int totalSent = N * ROUNDS;
  int expectedAtServer = static_cast<int>(
    minx::expectedDeliveries(totalSent, PROXY_TEST_PACKET_LOSS_BPS));
  waitForProxy([&]() { return messageCount.load() >= expectedAtServer; }, 30);
  BOOST_TEST(messageCount.load() == expectedAtServer);

  // Drain any MESSAGE responses that arrived at clients.
  pollAllWithProxy(20);

  // Disconnect half the clients, verify proxy tracks correctly.
  for (int i = 0; i < N / 2; ++i) {
    clients[i]->close();
  }
  waitForProxy(
    [&]() { return proxy.clientCount() == static_cast<size_t>(N - N / 2); },
    10);
  BOOST_TEST(proxy.clientCount() == static_cast<size_t>(N - N / 2));

  // Drain any buffered MESSAGE responses from Phase 2.
  for (int i = N / 2; i < N; ++i) {
    while (clients[i]->hasData())
      clients[i]->recvMsg();
  }

  // Remaining clients still work (GET_INFO served from cache).
  for (int i = N / 2; i < N; ++i) {
    clients[i]->sendGetInfo(0xFACE);
  }
  waitForProxy(
    [&]() {
      for (int i = N / 2; i < N; ++i)
        if (!clients[i]->hasData())
          return false;
      return true;
    },
    10);
  for (int i = N / 2; i < N; ++i) {
    auto reply = clients[i]->recvMsg();
    BOOST_TEST(reply[0] == minx::MINX_INFO);
  }

  for (int i = N / 2; i < N; ++i)
    clients[i]->close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Stress many clients complete ---");
}

// -----------------------------------------------------------------------
// Stress: rapid connect/disconnect cycles, proxy stays healthy.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyStressRapidConnectDisconnect) {
  BOOST_TEST_MESSAGE("--- Proxy: Stress rapid connect/disconnect ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.maxClients = 100;
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);
  auto proxyPort = proxy.port();

  // 30 cycles of connect, send GET_INFO, get response, disconnect.
  constexpr int CYCLES = 30;
  for (int i = 0; i < CYCLES; ++i) {
    ProxyTestClient client;
    client.connect(proxyPort);
    pollAllWithProxy(3);

    client.sendGetInfo(static_cast<uint64_t>(0x2000 + i));
    waitForProxy([&]() { return client.hasData(); }, 10);

    auto reply = client.recvMsg();
    BOOST_TEST(reply[0] == minx::MINX_INFO);

    client.close();
    pollAllWithProxy(3);
  }

  // Proxy should be clean — 0 clients remaining.
  waitForProxy([&]() { return proxy.clientCount() == 0; }, 10);
  BOOST_TEST(proxy.clientCount() == 0);

  // One more client should work fine after the stress.
  ProxyTestClient finalClient;
  finalClient.connect(proxyPort);
  pollAllWithProxy(5);
  finalClient.sendGetInfo(0xF1A1);
  waitForProxy([&]() { return finalClient.hasData(); }, 10);
  auto reply = finalClient.recvMsg();
  BOOST_TEST(reply[0] == minx::MINX_INFO);

  finalClient.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Stress rapid connect/disconnect complete ---");
}

// -----------------------------------------------------------------------
// Max clients: slot frees up after disconnect, new client can connect.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyMaxClientsReconnectAfterSlotFrees) {
  BOOST_TEST_MESSAGE("--- Proxy: Max clients reconnect after slot frees ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.maxClients = 2;
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);
  auto proxyPort = proxy.port();

  // Fill both slots.
  ProxyTestClient c1, c2;
  c1.connect(proxyPort);
  c2.connect(proxyPort);
  waitForProxy([&]() { return proxy.clientCount() == 2; }, 10);

  // Third client should be rejected.
  ProxyTestClient c3;
  c3.connect(proxyPort);
  pollAllWithProxy(10);
  BOOST_TEST(proxy.clientCount() == 2);
  c3.close();

  // Free one slot.
  c1.close();
  waitForProxy([&]() { return proxy.clientCount() == 1; }, 10);

  // New client should now be accepted.
  ProxyTestClient c4;
  c4.connect(proxyPort);
  waitForProxy([&]() { return proxy.clientCount() == 2; }, 10);

  // New client can get data.
  c4.sendGetInfo(0x4444);
  waitForProxy([&]() { return c4.hasData(); }, 10);
  auto reply = c4.recvMsg();
  BOOST_TEST(reply[0] == minx::MINX_INFO);

  c2.close();
  c4.close();
  proxy.stop();
  BOOST_TEST_MESSAGE(
    "--- Proxy: Max clients reconnect after slot frees complete ---");
}

// -----------------------------------------------------------------------
// Malformed message: proxy doesn't crash, other clients still work.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyMalformedMessage) {
  BOOST_TEST_MESSAGE("--- Proxy: Malformed message ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.maxClients = 10;
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);
  auto proxyPort = proxy.port();

  // Bad client sends various malformed messages.
  ProxyTestClient badClient;
  badClient.connect(proxyPort);
  pollAllWithProxy(5);

  // 1-byte message (too short for any valid MINX message).
  uint8_t tiny[] = {0xFF};
  badClient.sendRaw(tiny, 1);
  pollAllWithProxy(10);

  // Unknown message type with valid length.
  uint8_t unknown[] = {0x42, 0x00, 0x00, 0x00, 0x00,
                       0x00, 0x00, 0x00, 0x00, 0x00};
  badClient.sendRaw(unknown, sizeof(unknown));
  pollAllWithProxy(10);

  // Good client should still work fine.
  ProxyTestClient goodClient;
  goodClient.connect(proxyPort);
  pollAllWithProxy(5);

  goodClient.sendGetInfo(0x600D);
  waitForProxy([&]() { return goodClient.hasData(); }, 10);
  auto reply = goodClient.recvMsg();
  BOOST_TEST(reply[0] == minx::MINX_INFO);

  badClient.close();
  goodClient.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Malformed message complete ---");
}

// A frame from the proxy with a payload over MAX_DATA_SIZE is dropped.
BOOST_AUTO_TEST_CASE(TestProxyClientDropsOversizedFrame) {
  asio::io_context io;
  tcp::acceptor acceptor(
    io, tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
  MinxMockListener listener;
  minx::MinxProxyClient client(&listener, false);
  BOOST_REQUIRE(client.connect(acceptor.local_endpoint()));
  tcp::socket proxySide(io);
  acceptor.accept(proxySide);

  auto sendFrame = [&](const std::vector<uint8_t>& body) {
    uint8_t header[2] = {static_cast<uint8_t>(body.size() >> 8),
                         static_cast<uint8_t>(body.size() & 0xFF)};
    asio::write(proxySide, asio::buffer(header, 2));
    asio::write(proxySide, asio::buffer(body));
  };
  std::vector<uint8_t> info(1 + minx::MinxInfo::SIZE, 0);
  info[0] = minx::MINX_INFO;
  std::vector<uint8_t> oversizedInfo = info;
  oversizedInfo.resize(info.size() + minx::MAX_DATA_SIZE + 1, 0x77);
  std::vector<uint8_t> oversizedMessage(
    1 + minx::MinxMessage::SIZE + minx::MAX_DATA_SIZE + 1, 0x77);
  oversizedMessage[0] = minx::MINX_MESSAGE;
  sendFrame(oversizedInfo);
  sendFrame(oversizedMessage);
  sendFrame(info);

  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (listener.stats.info < 1 &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  BOOST_TEST(listener.stats.info == 1);
  BOOST_TEST(listener.stats.message == 0);
  client.disconnect();
}

BOOST_AUTO_TEST_CASE(TestProxyClientNoticesClosedLinkAndReconnects) {
  asio::io_context io;
  tcp::acceptor acceptor(
    io, tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
  MinxMockListener listener;
  minx::MinxProxyClient client(&listener, false);
  BOOST_REQUIRE(client.connect(acceptor.local_endpoint()));
  {
    tcp::socket proxySide(io);
    acceptor.accept(proxySide);
    proxySide.close();
  }
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (client.isConnected() && std::chrono::steady_clock::now() < deadline)
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  BOOST_TEST(!client.isConnected());

  BOOST_REQUIRE(client.connect(acceptor.local_endpoint()));
  tcp::socket proxySide2(io);
  bool accepted = false;
  acceptor.async_accept(proxySide2, [&](const boost::system::error_code& ec) {
    accepted = !ec;
  });
  io.run_for(std::chrono::seconds(2));
  BOOST_TEST(accepted);
  if (accepted) {
    std::vector<uint8_t> info(1 + minx::MinxInfo::SIZE, 0);
    info[0] = minx::MINX_INFO;
    uint8_t header[2] = {static_cast<uint8_t>(info.size() >> 8),
                         static_cast<uint8_t>(info.size() & 0xFF)};
    asio::write(proxySide2, asio::buffer(header, 2));
    asio::write(proxySide2, asio::buffer(info));
    deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (listener.stats.info < 1 && std::chrono::steady_clock::now() < deadline)
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    BOOST_TEST(listener.stats.info == 1);
  }
  client.disconnect();
}

// One client cannot fill the request queue while no channel is ready.
BOOST_AUTO_TEST_CASE(TestProxyQueueBoundedPerClient) {
  asio::io_context io;
  asio::ip::udp::socket silent(
    io, asio::ip::udp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
  auto proxyCfg = testProxyConfig();
  proxyCfg.packetLossBps = 0;
  proxyCfg.maxClients = 10;
  minx::MinxProxy proxy(tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0),
                        silent.local_endpoint(), proxyCfg);

  ProxyTestClient client;
  client.connect(proxy.port());
  constexpr size_t kFrames = 400;
  for (size_t i = 0; i < kFrames; ++i)
    client.sendMessage(i + 1, 0, std::vector<uint8_t>(16, 0x11));
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
  while (proxy.queuedCount() < kFrames &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  BOOST_TEST(proxy.queuedCount() > 0u);
  BOOST_TEST(proxy.queuedCount() <= proxyCfg.maxQueuePerClient);
  client.close();
  proxy.stop();
}

// One oversized frame must not stop the proxy io thread.
BOOST_AUTO_TEST_CASE(TestProxyOversizedMessageDropped) {
  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.packetLossBps = 0;
  proxyCfg.maxClients = 10;
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.readyChannelCount() > 0; }, 10);
  auto proxyPort = proxy.port();

  ProxyTestClient badClient;
  badClient.connect(proxyPort);
  pollAllWithProxy(5);
  badClient.sendMessage(0x1234, 0x5678,
                        std::vector<uint8_t>(minx::MAX_DATA_SIZE + 1, 0xEE));
  std::vector<uint8_t> work;
  work.push_back(minx::MINX_PROVE_WORK);
  work.resize(1 + minx::MinxProveWork::SIZE + minx::MAX_DATA_SIZE + 1, 0);
  badClient.sendRaw(work.data(), work.size());
  pollAllWithProxy(20);

  BOOST_TEST(serverNode.listener.stats.message == 0);

  ProxyTestClient goodClient;
  goodClient.connect(proxyPort);
  pollAllWithProxy(5);
  goodClient.sendGetInfo(0x600D);
  waitForProxy([&]() { return goodClient.hasData(); }, 5);
  auto reply = goodClient.recvMsg();
  BOOST_TEST(reply[0] == minx::MINX_INFO);

  badClient.close();
  goodClient.close();
  proxy.stop();
}

// -----------------------------------------------------------------------
// Burst messages from single client: rapid-fire many messages.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyBurstMessagesFromSingleClient) {
  BOOST_TEST_MESSAGE("--- Proxy: Burst messages from single client ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  std::atomic<int> messageCount{0};
  serverNode.listener.onMessage = [&](const minx::SockAddr& addr,
                                      const minx::MinxMessage& msg) {
    ++messageCount;
    // Respond to keep proxy channels flowing.
    serverNode.minx->sendMessage(
      addr, {0, serverNode.minx->generatePassword(), msg.gpassword, {}});
  };

  auto proxyCfg = testProxyConfig();
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);

  ProxyTestClient client;
  client.connect(proxy.port());
  pollAllWithProxy(5);

  // Burst 100 messages.
  constexpr int N = 100;
  std::vector<uint8_t> payload = {0x01, 0x02, 0x03, 0x04};
  for (int i = 0; i < N; ++i) {
    client.sendMessage(static_cast<uint64_t>(0x3000 + i), 0, payload);
  }

  // Forward-path loss: server receives expectedDeliveries(N) messages.
  int expectedAtServer =
    static_cast<int>(minx::expectedDeliveries(N, PROXY_TEST_PACKET_LOSS_BPS));
  waitForProxy([&]() { return messageCount.load() >= expectedAtServer; }, 10);
  BOOST_TEST(messageCount.load() == expectedAtServer);

  // Return-path loss: client receives expectedDeliveries of what the server
  // got.
  int expected = static_cast<int>(
    minx::expectedDeliveries(expectedAtServer, PROXY_TEST_PACKET_LOSS_BPS));
  int responsesRead = 0;
  {
    auto start = std::chrono::steady_clock::now();
    while (true) {
      pollAllWithProxy();
      while (client.hasData()) {
        auto reply = client.recvMsg();
        BOOST_REQUIRE(reply.size() >= 18);
        BOOST_TEST(reply[0] == minx::MINX_MESSAGE);
        uint64_t spw;
        std::memcpy(&spw, &reply[10], 8);
        spw = boost::endian::big_to_native(spw);
        BOOST_TEST((spw >= 0x3000u && spw < static_cast<uint64_t>(0x3000 + N)));
        ++responsesRead;
        start = std::chrono::steady_clock::now();
      }
      if (std::chrono::steady_clock::now() - start > std::chrono::seconds(5))
        break;
    }
  }
  BOOST_TEST_MESSAGE("Burst: " << responsesRead << " of " << N
                               << " responses (expected " << expected << ")");
  BOOST_TEST(responsesRead == expected);

  client.close();
  proxy.stop();
  BOOST_TEST_MESSAGE(
    "--- Proxy: Burst messages from single client complete ---");
}

// -----------------------------------------------------------------------
// Interleaved message types: mix GET_INFO, INIT, MESSAGE from same client.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyInterleavedMessageTypes) {
  BOOST_TEST_MESSAGE("--- Proxy: Interleaved message types ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  std::atomic<int> messageCount{0};
  serverNode.listener.onMessage = [&](const minx::SockAddr& addr,
                                      const minx::MinxMessage& msg) {
    ++messageCount;
    // Respond to keep proxy channels flowing.
    serverNode.minx->sendMessage(
      addr, {0, serverNode.minx->generatePassword(), msg.gpassword, {}});
  };

  auto proxyCfg = testProxyConfig();
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);

  ProxyTestClient client;
  client.connect(proxy.port());
  pollAllWithProxy(5);

  std::vector<uint8_t> payload = {0xAA, 0xBB};

  // Rapid interleaved: GET_INFO, INIT, MESSAGE, GET_INFO, MESSAGE, INIT
  client.sendGetInfo(0x5001);
  client.sendInit(0x5002);
  client.sendMessage(0x5003, 0, payload);
  client.sendGetInfo(0x5004);
  client.sendMessage(0x5005, 0, payload);
  client.sendInit(0x5006);

  // Wait for both GET_INFO responses (and drain any MESSAGE responses).
  int infoCount = 0;
  int msgResponseCount = 0;
  auto start = std::chrono::steady_clock::now();
  while (infoCount < 2 || msgResponseCount < 2) {
    pollAllWithProxy();
    if (client.hasData()) {
      auto reply = client.recvMsg();
      if (!reply.empty()) {
        if (reply[0] == minx::MINX_INFO)
          ++infoCount;
        else if (reply[0] == minx::MINX_MESSAGE)
          ++msgResponseCount;
      }
    }
    if (std::chrono::steady_clock::now() - start > std::chrono::seconds(30))
      BOOST_FAIL("Timeout waiting for interleaved responses");
  }
  BOOST_TEST(infoCount == 2);

  // Wait for both MESSSAGEs to arrive at server.
  waitForProxy([&]() { return messageCount >= 2; }, 10);
  BOOST_TEST(messageCount >= 2);

  // INITs should not have been forwarded.
  BOOST_TEST(serverNode.listener.stats.init == 0);

  client.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Interleaved message types complete ---");
}

// -----------------------------------------------------------------------
// Pending sweep: stale pending requests get cleaned up by the timer.
// -----------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(TestProxyChannelRecoveryAfterTimeout) {
  BOOST_TEST_MESSAGE("--- Proxy: Channel recovery after timeout ---");

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  // Server responds to GET_INFO but does NOT respond to MESSAGE.
  // This means channels that forward messages will never get new tickets
  // and must timeout + re-handshake.
  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };
  // Deliberately no onMessage handler — server silently drops messages.

  auto proxyCfg = testProxyConfig();
  proxyCfg.numChannels = 4;
  proxyCfg.channelTimeout = std::chrono::seconds(1);
  proxyCfg.sweepInterval = std::chrono::seconds(1);
  auto proxyListenEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  auto proxyUpstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(proxyListenEp, proxyUpstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);
  waitForProxy([&]() { return proxy.readyChannelCount() == 4; }, 10);

  ProxyTestClient client;
  client.connect(proxy.port());
  pollAllWithProxy(5);

  // Send messages — these consume channels but get no responses.
  std::vector<uint8_t> payload = {0x01};
  for (int i = 0; i < 4; ++i) {
    client.sendMessage(static_cast<uint64_t>(0x6000 + i), 0, payload);
  }
  pollAllWithProxy(5);

  // All channels should be busy now.
  BOOST_TEST(proxy.readyChannelCount() == 0u);
  BOOST_TEST_MESSAGE(
    "Ready channels after sending: " << proxy.readyChannelCount());

  // Wait for channels to timeout and re-handshake back to READY.
  waitForProxy([&]() { return proxy.readyChannelCount() == 4; }, 15);
  BOOST_TEST(proxy.readyChannelCount() == 4u);
  BOOST_TEST_MESSAGE(
    "Ready channels after recovery: " << proxy.readyChannelCount());

  // Proxy should still be functional.
  client.sendGetInfo(0x7777);
  waitForProxy([&]() { return client.hasData(); }, 10);
  auto reply = client.recvMsg();
  BOOST_TEST(reply[0] == minx::MINX_INFO);

  client.close();
  proxy.stop();
  BOOST_TEST_MESSAGE("--- Proxy: Channel recovery after timeout complete ---");
}

// The upstream node forgets a ticket that is not spent. An idle channel gets a
// new one in time.
BOOST_AUTO_TEST_CASE(TestProxyRefreshesIdleTickets) {
  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);
  std::atomic<int> asked{0};
  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    ++asked;
    serverNode.minx->sendInfo(addr, {0, serverNode.minx->generatePassword(),
                                     msg.gpassword, 1, serverNode.key, {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.packetLossBps = 0;
  proxyCfg.numChannels = 2;
  proxyCfg.ticketRefresh = std::chrono::seconds(1);
  const auto listenEp = tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  const auto upstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(listenEp, upstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.readyChannelCount() == 2; }, 10);
  waitForProxy([&]() { return asked.load() >= 6; }, 15);
  waitForProxy([&]() { return proxy.readyChannelCount() == 2; }, 10);
  proxy.stop();
}

// A request with no response does not hold the ticket of its channel: other
// requests go on, and a late response still finds its client.
BOOST_AUTO_TEST_CASE(TestProxySilentRequestFreesItsChannel) {
  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);
  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0, serverNode.minx->generatePassword(),
                                     msg.gpassword, 1, serverNode.key, {}});
  };
  // The payload 0x01 gets no response at once. The test answers it later.
  std::atomic<uint64_t> silent{0};
  minx::SockAddr from;
  serverNode.listener.onMessage = [&](const minx::SockAddr& addr,
                                      const minx::MinxMessage& msg) {
    if (!msg.data.empty() && msg.data[0] == 0x01) {
      from = addr;
      silent = msg.gpassword;
      return;
    }
    serverNode.minx->sendMessage(
      addr, {0, serverNode.minx->generatePassword(), msg.gpassword, msg.data});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.packetLossBps = 0;
  proxyCfg.numChannels = 1;
  proxyCfg.channelTimeout = std::chrono::seconds(30);
  const auto listenEp = tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  const auto upstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(listenEp, upstreamEp, proxyCfg);
  waitForProxy([&]() { return proxy.readyChannelCount() == 1; }, 10);

  ProxyTestClient quiet, other;
  quiet.connect(proxy.port());
  other.connect(proxy.port());
  quiet.sendMessage(0x7001, 0, {0x01});
  waitForProxy([&]() { return silent.load() != 0; }, 10);

  other.sendMessage(0x7002, 0, {0x02});
  waitForProxy([&]() { return other.hasData(); }, 5);
  BOOST_TEST(other.recvMsg().back() == 0x02);

  serverNode.minx->sendMessage(
    from, {0, serverNode.minx->generatePassword(), silent.load(), {'o', 'k'}});
  waitForProxy([&]() { return quiet.hasData(); }, 5);
  BOOST_TEST(quiet.recvMsg().back() == 'k');
  proxy.stop();
}

// Regression (H1): MinxProxy must bind its local UDP socket to a protocol-matched
// wildcard address (0.0.0.0 / ::), not the remote upstream IP, so pointing at a
// non-local upstream IP does not fail with EADDRNOTAVAIL.
BOOST_AUTO_TEST_CASE(TestProxyBindsWildcardUdpForRemoteUpstream) {
  auto proxyCfg = testProxyConfig();
  proxyCfg.numChannels = 1;
  proxyCfg.packetLossBps = 0;

  // Non-local RFC 5737 TEST-NET-1 IPv4 upstream: binding to this IP directly fails.
  const auto listenEp = tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  const auto remoteUpstream =
    boost::asio::ip::udp::endpoint(asio::ip::make_address("192.0.2.1"), 9999);
  BOOST_REQUIRE_NO_THROW({
    minx::MinxProxy proxy(listenEp, remoteUpstream, proxyCfg);
    BOOST_TEST(proxy.port() != 0u);
    proxy.stop();
  });

  // Also verify IPv6 upstream end-to-end works through wildcard :: binding.
  TestNode serverV6("ServerV6", "::1", 0, testServerConfig());
  registerNode(serverV6);
  serverV6.startNetwork(1);
  serverV6.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                    const minx::MinxGetInfo& msg) {
    serverV6.minx->sendInfo(addr, {0, serverV6.minx->generatePassword(),
                                   msg.gpassword, 1, serverV6.key, {}});
  };
  const auto v6Upstream = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("::1"), serverV6.boundPort());
  minx::MinxProxy proxyV6(listenEp, v6Upstream, proxyCfg);
  waitForProxy([&]() { return proxyV6.hasCachedInfo(); }, 10);
  BOOST_TEST(proxyV6.hasCachedInfo());
  proxyV6.stop();
}

// Regression (H3):
// 1) Unsolicited UDP MINX_INFO from another sender (or unmatched spassword from
//    upstream) must NOT overwrite cachedInfo_ / upstreamSkey_.
// 2) Upstream MINX_PROVE_WORK replies matching a pending request must be
//    forwarded to the TCP client (not leaked into an undrained minx_.work_).
BOOST_AUTO_TEST_CASE(TestProxyRejectsSpoofedInfoAndForwardsUpstreamProveWork) {
  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);

  std::atomic<bool> haveProxyAddr{false};
  minx::SockAddr proxyUdpAddr;
  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    if (!haveProxyAddr.exchange(true)) {
      proxyUdpAddr = addr;
    }
    serverNode.minx->sendInfo(addr, {0, serverNode.minx->generatePassword(),
                                     msg.gpassword, 1, serverNode.key, {}});
  };
  serverNode.listener.onMessage = [&](const minx::SockAddr& addr,
                                      const minx::MinxMessage& msg) {
    // Reply to a client's MESSAGE with a MINX_PROVE_WORK from upstream.
    minx::Hash ckey{}, hdata{}, sol{};
    ckey[0] = 0x42;
    sol[0] = 0x99;
    serverNode.minx->sendProveWork(
      addr, {0, serverNode.minx->generatePassword(), msg.gpassword, ckey, hdata,
             12345, 67890, sol, {'o', 'k'}});
  };

  TestNode attackerNode("Attacker", "127.0.0.1", 0, testServerConfig());
  registerNode(attackerNode);
  attackerNode.startNetwork(1);

  auto proxyCfg = testProxyConfig();
  proxyCfg.packetLossBps = 0;
  proxyCfg.numChannels = 2;
  const auto listenEp = tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0);
  const auto upstreamEp = boost::asio::ip::udp::endpoint(
    asio::ip::make_address("127.0.0.1"), serverNode.boundPort());
  minx::MinxProxy proxy(listenEp, upstreamEp, proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo() && haveProxyAddr.load(); }, 10);

  // Send spoofed INFO from a stranger AND unsolicited INFO (unmatched spassword)
  // from the upstream port. Neither may poison cachedInfo_!
  attackerNode.minx->sendInfo(
    proxyUdpAddr, {0, 0x1111, 0x2222, 9, attackerNode.key, {}});
  serverNode.minx->sendInfo(
    proxyUdpAddr, {0, 0x3333, 0x4444, 9, attackerNode.key, {}});
  pollAllWithProxy(20);

  ProxyTestClient client;
  client.connect(proxy.port());
  pollAllWithProxy(5);

  client.sendGetInfo(0xABCD);
  waitForProxy([&]() { return client.hasData(); }, 10);
  auto infoReply = client.recvMsg();
  BOOST_REQUIRE(infoReply.size() >= 1 + minx::MinxInfo::SIZE);
  BOOST_CHECK_EQUAL(infoReply[0], minx::MINX_INFO);
  minx::Hash gotKey;
  std::memcpy(gotKey.data(), &infoReply[18], 32);
  BOOST_CHECK_EQUAL_COLLECTIONS(gotKey.begin(), gotKey.end(),
                                serverNode.key.begin(), serverNode.key.end());

  // Now send a MESSAGE so upstream replies with MINX_PROVE_WORK; client must
  // receive the forwarded MINX_PROVE_WORK cleanly.
  client.sendMessage(0x5555, 0, {0x01, 0x02});
  waitForProxy([&]() { return client.hasData(); }, 10);
  auto pwReply = client.recvMsg();
  BOOST_REQUIRE(pwReply.size() >= 1 + minx::MinxProveWork::SIZE);
  BOOST_CHECK_EQUAL(pwReply[0], minx::MINX_PROVE_WORK);

  client.close();
  proxy.stop();
}

// Regression (H5 + H8 + M2): sweep must update queuedCount() AFTER erasing
// disconnected clients' queued requests, and stop() must exit cleanly even
// when sweepTimer_ is active.
BOOST_AUTO_TEST_CASE(TestProxySweepClearsQueuedCountForClosedClient) {
  asio::io_context io;
  asio::ip::udp::socket silent(
    io, asio::ip::udp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
  auto proxyCfg = testProxyConfig();
  proxyCfg.packetLossBps = 0;
  proxyCfg.numChannels = 1;
  proxyCfg.sweepInterval = std::chrono::seconds(1);
  proxyCfg.channelTimeout = std::chrono::seconds(10);

  minx::MinxProxy proxy(tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0),
                        silent.local_endpoint(), proxyCfg);

  ProxyTestClient client;
  client.connect(proxy.port());
  for (size_t i = 0; i < 10; ++i) {
    client.sendMessage(i + 1, 0, std::vector<uint8_t>(8, 0x22));
  }
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (proxy.queuedCount() < 10 &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  BOOST_REQUIRE_EQUAL(proxy.queuedCount(), 10u);

  // Disconnect client and wait for the 1s sweep to drop its queued entries.
  client.close();
  deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (proxy.queuedCount() > 0 &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  BOOST_CHECK_EQUAL(proxy.queuedCount(), 0u);
  BOOST_CHECK_EQUAL(proxy.clientCount(), 0u);
  BOOST_CHECK_EQUAL(proxy.pendingCount(), 1u); // initial handshake channel

  proxy.stop();
}

// Regression:
// 1) Oversized incoming MINX_PROVE_WORK frames (> MAX_DATA_SIZE) are dropped.
// 2) Duplicate createPoWEngine(key) skips rebuilding an existing engine.
BOOST_AUTO_TEST_CASE(TestProxyClientOversizedProveWorkAndDuplicatePowEngine) {
  asio::io_context io;
  tcp::acceptor acceptor(
    io, tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
  MinxMockListener listener;
  minx::MinxProxyClient client(&listener, /*useDataset=*/false);
  BOOST_REQUIRE(client.connect(acceptor.local_endpoint()));
  tcp::socket proxySide(io);
  acceptor.accept(proxySide);

  auto sendFrame = [&](const std::vector<uint8_t>& body) {
    uint8_t header[2] = {static_cast<uint8_t>(body.size() >> 8),
                         static_cast<uint8_t>(body.size() & 0xFF)};
    asio::write(proxySide, asio::buffer(header, 2));
    asio::write(proxySide, asio::buffer(body));
  };

  std::vector<uint8_t> oversizedPw(
    1 + minx::MinxProveWork::SIZE + minx::MAX_DATA_SIZE + 1, 0x55);
  oversizedPw[0] = minx::MINX_PROVE_WORK;
  std::vector<uint8_t> validPw(1 + minx::MinxProveWork::SIZE, 0);
  validPw[0] = minx::MINX_PROVE_WORK;

  sendFrame(oversizedPw);
  sendFrame(validPw);

  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (listener.stats.proveWork < 1 &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  BOOST_CHECK_EQUAL(listener.stats.proveWork, 1);
  client.disconnect();

  // Duplicate createPoWEngine with same key must keep the already-ready engine.
  minx::Hash key{};
  key[0] = 0x7E;
  client.createPoWEngine(key);
  deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
  while (!client.checkPoWEngine(key) &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  BOOST_REQUIRE(client.checkPoWEngine(key));
  client.createPoWEngine(key); // duplicate key -> no-op
  BOOST_CHECK(client.checkPoWEngine(key));
}

// Regression (Fable #9): MinxProxy::verifyProveWork() must rebuild its cached
// PoWEngine when upstream rotates its server key in a newer INFO response.
BOOST_AUTO_TEST_CASE(TestProxyVerifyProveWorkRebuildsEngineOnKeyChange) {
  minx::Hash key1{};
  key1[0] = 0x11;
  minx::Hash key2{};
  key2[0] = 0x22;
  std::atomic<bool> useKey2{false};
  std::atomic<bool> dropNextTicket{false};

  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);
  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    const auto& skey = useKey2.load(std::memory_order_acquire) ? key2 : key1;
    uint64_t gpw = serverNode.minx->generatePassword();
    serverNode.minx->sendInfo(addr, {0, gpw, msg.gpassword, 1, skey, {}});
  };
  serverNode.listener.onMessage = [&](const minx::SockAddr& addr,
                                      const minx::MinxMessage& msg) {
    // Replying with gpassword=0 forces the proxy channel to re-handshake via
    // GET_INFO and pick up the rotated upstream key immediately.
    uint64_t nextGpw = dropNextTicket.load(std::memory_order_acquire)
                         ? 0
                         : serverNode.minx->generatePassword();
    serverNode.minx->sendMessage(addr, {0, nextGpw, msg.gpassword, msg.data});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.packetLossBps = 0;
  proxyCfg.numChannels = 1;
  proxyCfg.powFullDataset = false;
  minx::MinxProxy proxy(
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0),
    asio::ip::udp::endpoint(asio::ip::make_address("127.0.0.1"),
                            serverNode.boundPort()),
    proxyCfg);

  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);

  // Mine valid difficulty-1 proofs for key1 and key2 using MinxProxyClient.
  MinxMockListener dummyL;
  minx::MinxProxyClient miner(&dummyL, /*useDataset=*/false);
  auto mineFor = [&](const minx::Hash& skey) {
    miner.createPoWEngine(skey);
    auto d = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (!miner.checkPoWEngine(skey) && std::chrono::steady_clock::now() < d) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    BOOST_REQUIRE(miner.checkPoWEngine(skey));
    minx::Hash ckey{}, hdata{};
    ckey[0] = 0xAA;
    hdata[0] = 0xBB;
    auto pw = miner.proveWork(ckey, hdata, skey, /*difficulty=*/1, 1, 0, 10000);
    BOOST_REQUIRE(pw.has_value());
    return *pw;
  };
  const auto pw1 = mineFor(key1);
  const auto pw2 = mineFor(key2);

  // Wait for proxy's lazy PoWEngine for key1 to finish init and verify pw1.
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
  bool verified1 = false;
  while (!verified1 && std::chrono::steady_clock::now() < deadline) {
    verified1 = proxy.verifyProveWork(pw1);
    if (!verified1)
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  BOOST_REQUIRE(verified1);
  BOOST_TEST(!proxy.verifyProveWork(pw2));

  // Rotate upstream key to key2 and trigger channel re-handshake via gpassword=0.
  useKey2.store(true, std::memory_order_release);
  dropNextTicket.store(true, std::memory_order_release);
  ProxyTestClient client;
  client.connect(proxy.port());
  client.sendMessage(77, 0, {1, 2, 3});
  waitForProxy([&]() { return client.hasData(); }, 10);
  auto reply = client.recvMsg();
  BOOST_REQUIRE(!reply.empty());

  // Wait until cached INFO reflects key2 (skey starts at byte 18 of MINX_INFO).
  deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  bool sawKey2 = false;
  while (!sawKey2 && std::chrono::steady_clock::now() < deadline) {
    pollAllWithProxy();
    client.sendGetInfo(88);
    waitForProxy([&]() { return client.hasData(); }, 5);
    auto info = client.recvMsg();
    if (info.size() >= 18 + 32 &&
        std::memcmp(info.data() + 18, key2.data(), 32) == 0) {
      sawKey2 = true;
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }
  BOOST_REQUIRE(sawKey2);
  client.close();

  // verifyProveWork() must detect upstreamSkey_ changed, rebuild PoWEngine, and
  // now accept pw2 while rejecting pw1.
  deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
  bool verified2 = false;
  while (!verified2 && std::chrono::steady_clock::now() < deadline) {
    verified2 = proxy.verifyProveWork(pw2);
    if (!verified2)
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  BOOST_TEST(verified2);
  BOOST_TEST(!proxy.verifyProveWork(pw1));

  proxy.stop();
}

// Regression: MinxProxyClient must reconnect cleanly after disconnect() is
// called from inside a listener callback on the IO thread, and send frames
// cleanly via gathered write + TCP_NODELAY.
BOOST_AUTO_TEST_CASE(TestProxyClientReconnectAfterCallbackDisconnect) {
  TestNode serverNode("Server", "127.0.0.1", 0, testServerConfig());
  registerNode(serverNode);
  serverNode.startNetwork(1);
  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    serverNode.minx->sendInfo(addr, {0,
                                     serverNode.minx->generatePassword(),
                                     msg.gpassword,
                                     1,
                                     serverNode.key,
                                     {}});
  };

  auto proxyCfg = testProxyConfig();
  proxyCfg.packetLossBps = 0;
  proxyCfg.numChannels = 2;
  minx::MinxProxy proxy(
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0),
    asio::ip::udp::endpoint(asio::ip::make_address("127.0.0.1"),
                            serverNode.boundPort()),
    proxyCfg);
  waitForProxy([&]() { return proxy.hasCachedInfo(); }, 10);

  const auto proxyEp =
    tcp::endpoint(asio::ip::make_address("127.0.0.1"), proxy.port());
  MinxMockListener listener;
  minx::MinxProxyClient client(&listener, /*useDataset=*/false);

  std::atomic<bool> disconnectOnFirstInfo{true};
  listener.onInfo = [&](const minx::SockAddr&, const minx::MinxInfo&) {
    if (disconnectOnFirstInfo.exchange(false)) {
      client.disconnect();
    }
  };

  BOOST_REQUIRE(client.connect(proxyEp));
  client.sendGetInfo({}, {0, 1001, {}});
  waitForProxy([&]() { return listener.stats.info == 1 && !client.isConnected(); },
               5);

  // Reconnect from app thread after IO-thread callback called disconnect().
  BOOST_REQUIRE(client.connect(proxyEp));
  client.sendGetInfo({}, {0, 1002, {}});
  waitForProxy([&]() { return listener.stats.info == 2; }, 5);
  BOOST_TEST(client.isConnected());

  client.disconnect();
  proxy.stop();
}

// Regression (Scan #2 L2): reconnecting a MinxProxyClient after (1) a
// back-to-back multi-frame burst where a callback disconnects on frame 1, or
// (2) a partial 1-byte TCP header followed by disconnect() from the app thread
// must never leak stale completions or composed async_read continuations onto
// the new connection's socket/headerBuf_.
BOOST_AUTO_TEST_CASE(TestProxyClientReconnectNoStaleReadOrPartialOpLeak) {
  asio::io_context io;
  tcp::acceptor acceptor(
    io, tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
  const auto ep = acceptor.local_endpoint();

  auto makeMsgFrame = [](uint64_t tag, char fillByte) {
    std::vector<uint8_t> body(1 + minx::MinxMessage::SIZE + 4, 0);
    body[0] = minx::MINX_MESSAGE;
    body[1] = 0; // version
    uint64_t beTag = boost::endian::native_to_big(tag);
    std::memcpy(&body[2], &beTag, 8);  // gpassword
    std::memcpy(&body[10], &beTag, 8); // spassword
    std::memset(&body[18], fillByte, 4);
    std::vector<uint8_t> framed;
    framed.push_back(static_cast<uint8_t>((body.size() >> 8) & 0xFF));
    framed.push_back(static_cast<uint8_t>(body.size() & 0xFF));
    framed.insert(framed.end(), body.begin(), body.end());
    return framed;
  };

  std::mutex recMu;
  std::vector<uint64_t> receivedTags;
  std::atomic<bool> disconnectInCallback{false};

  MinxMockListener listener;
  minx::MinxProxyClient client(&listener, /*useDataset=*/false);
  listener.onMessage = [&](const minx::SockAddr&, const minx::MinxMessage& m) {
    {
      std::lock_guard lock(recMu);
      receivedTags.push_back(m.gpassword);
    }
    if (disconnectInCallback.exchange(false, std::memory_order_acq_rel)) {
      client.disconnect();
    }
  };

  // Part 1: 15 rounds of back-to-back 2-frame bursts where callback disconnects
  // on frame 1, followed immediately by reconnect and receiving frame 3.
  for (uint64_t round = 1; round <= 15; ++round) {
    {
      std::lock_guard lock(recMu);
      receivedTags.clear();
    }
    disconnectInCallback.store(true, std::memory_order_release);

    BOOST_REQUIRE(client.connect(ep));
    tcp::socket s1(io);
    acceptor.accept(s1);

    // Coalesce frame 1 + frame 2 into a single TCP write so frame 2 is already
    // sitting in the kernel receive buffer when frame 1's callback runs!
    auto f1 = makeMsgFrame(round * 100 + 1, 'A');
    auto f2 = makeMsgFrame(round * 100 + 2, 'B');
    std::vector<uint8_t> both = f1;
    both.insert(both.end(), f2.begin(), f2.end());
    asio::write(s1, asio::buffer(both));

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (client.isConnected() &&
           std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    BOOST_REQUIRE(!client.isConnected());
    s1.close();

    // Immediately reconnect and send frame 3 on the new socket.
    BOOST_REQUIRE(client.connect(ep));
    tcp::socket s2(io);
    acceptor.accept(s2);
    auto f3 = makeMsgFrame(round * 100 + 3, 'C');
    asio::write(s2, asio::buffer(f3));

    deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline) {
      {
        std::lock_guard lock(recMu);
        if (receivedTags.size() >= 2 && receivedTags.back() == round * 100 + 3)
          break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    {
      std::lock_guard lock(recMu);
      // Must have received ONLY frame 1 (conn 1) and frame 3 (conn 2) — NEVER
      // frame 2 leaking from conn 1 or corrupted framing on conn 2!
      BOOST_REQUIRE_EQUAL(receivedTags.size(), 2u);
      BOOST_TEST(receivedTags[0] == round * 100 + 1);
      BOOST_TEST(receivedTags[1] == round * 100 + 3);
    }
    BOOST_TEST(client.isConnected());
    client.disconnect();
    s2.close();
  }

  // Part 2: partial 1-byte TCP header in flight when app calls disconnect(),
  // then immediate reconnect — verifies no composed async_read continuation
  // steals a byte from connection #2's socket.
  for (uint64_t round = 1; round <= 10; ++round) {
    {
      std::lock_guard lock(recMu);
      receivedTags.clear();
    }
    BOOST_REQUIRE(client.connect(ep));
    tcp::socket s1(io);
    acceptor.accept(s1);

    // Send just 1 byte of the 2-byte length header so asio::async_read's
    // composed read_op reads 1 byte and waits for the 2nd byte!
    const uint8_t oneByte[1] = {0x00};
    asio::write(s1, asio::buffer(oneByte, 1));
    std::this_thread::sleep_for(std::chrono::milliseconds(5));

    client.disconnect();
    s1.close();

    // Reconnect and send a clean frame — must arrive completely uncorrupted!
    BOOST_REQUIRE(client.connect(ep));
    tcp::socket s2(io);
    acceptor.accept(s2);
    const uint64_t expectedTag = 9000 + round;
    auto f = makeMsgFrame(expectedTag, 'Z');
    asio::write(s2, asio::buffer(f));

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline) {
      {
        std::lock_guard lock(recMu);
        if (!receivedTags.empty())
          break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    {
      std::lock_guard lock(recMu);
      BOOST_REQUIRE_EQUAL(receivedTags.size(), 1u);
      BOOST_TEST(receivedTags[0] == expectedTag);
    }
    client.disconnect();
    s2.close();
  }
}

BOOST_AUTO_TEST_SUITE_END()
