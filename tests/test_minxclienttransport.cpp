#include <boost/test/unit_test.hpp>

#include <minx/proxy/minxclienttransport.h>

#include "minx_mock.h"
#include "no_new_threads.h"

#include <atomic>
#include <stdexcept>
#include <system_error>

using namespace minx_test;

BOOST_FIXTURE_TEST_SUITE(MinxClientTransportSuite, MinxMockFixture)

BOOST_AUTO_TEST_CASE(TestUdpRemoteRedirect) {
  BOOST_TEST_MESSAGE("--- Starting UDP Remote Redirect Test ---");

  TestNode serverA("ServerA", "::1", 0);
  registerNode(serverA);
  serverA.startNetwork(1);
  serverA.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                   const minx::MinxGetInfo& msg) {
    serverA.minx->sendInfo(addr, {0, serverA.minx->generatePassword(),
                                  msg.gpassword, 1, serverA.key, {}});
  };

  TestNode serverB("ServerB", "::1", 0);
  registerNode(serverB);
  serverB.startNetwork(1);
  serverB.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                   const minx::MinxGetInfo& msg) {
    serverB.minx->sendInfo(addr, {0, serverB.minx->generatePassword(),
                                  msg.gpassword, 1, serverB.key, {}});
  };

  MinxMockListener clientListener;
  std::atomic<bool> gotA{false}, gotB{false};
  clientListener.onInfo = [&](const minx::SockAddr&,
                              const minx::MinxInfo& msg) {
    if (msg.skey == serverA.key)
      gotA = true;
    else if (msg.skey == serverB.key)
      gotB = true;
  };

  const auto loopback = boost::asio::ip::address_v6::loopback();
  minx::MinxClientTransport client(
    &clientListener, minx::SockAddr(loopback, serverA.boundPort()));
  client.setUseDataset(false);
  BOOST_TEST(client.start(0));

  BOOST_TEST_MESSAGE("Client: GET_INFO to ServerA");
  client.sendGetInfo({0, client.generatePassword(), {}});
  waitForCondition([&]() { return gotA.load(); }, 5);
  BOOST_TEST(gotA.load());

  BOOST_TEST_MESSAGE("Client: re-point to ServerB");
  BOOST_TEST(client.setRemoteEndpoint(
    minx::SockAddr(loopback, serverB.boundPort())));

  client.sendGetInfo({0, client.generatePassword(), {}});
  waitForCondition([&]() { return gotB.load(); }, 5);
  BOOST_TEST(gotB.load());

  BOOST_TEST(serverA.listener.stats.getInfo == 1);
  BOOST_TEST(serverB.listener.stats.getInfo >= 1);

  client.stop();

  BOOST_TEST_MESSAGE("--- UDP Remote Redirect Test Complete ---");
}

// A listener callback that throws must not stop the transport's io threads.
BOOST_AUTO_TEST_CASE(TestListenerThrowKeepsTransportRunning) {
  TestNode server("Server", "::1", 0);
  registerNode(server);
  server.startNetwork(1);
  server.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                  const minx::MinxGetInfo& msg) {
    server.minx->sendInfo(addr, {0, server.minx->generatePassword(),
                                 msg.gpassword, 1, server.key, {}});
  };
  minx::SockAddr serverAddr(boost::asio::ip::address_v6::loopback(),
                            server.boundPort());

  MinxMockListener clientListener;
  std::atomic<int> infos{0};
  clientListener.onInfo = [&](const minx::SockAddr&, const minx::MinxInfo&) {
    if (infos.fetch_add(1) == 0)
      throw std::runtime_error("listener failure");
  };
  minx::MinxClientTransport client(&clientListener, serverAddr);
  BOOST_TEST(client.start(0));

  client.sendGetInfo({0, client.generatePassword(), {}});
  waitForCondition([&]() { return infos.load() >= 1; }, 5);
  client.sendGetInfo({0, client.generatePassword(), {}});
  waitForCondition([&]() { return infos.load() >= 2; }, 5);
  BOOST_TEST(infos.load() == 2);
  client.stop();
}

BOOST_AUTO_TEST_CASE(TestWrongModeReturnsFalse) {
  BOOST_TEST_MESSAGE("--- Starting Wrong Mode Test ---");

  MinxMockListener l;
  boost::asio::ip::udp::endpoint udpEp(boost::asio::ip::address_v6::loopback(),
                                       9400);
  boost::asio::ip::tcp::endpoint tcpEp(boost::asio::ip::address_v6::loopback(),
                                       9401);

  minx::MinxClientTransport udpClient(&l, udpEp);
  BOOST_TEST(udpClient.setRemoteEndpoint(udpEp));
  BOOST_TEST(!udpClient.setRemoteEndpoint(tcpEp));

  minx::MinxClientTransport tcpClient(&l, tcpEp);
  BOOST_TEST(!tcpClient.setRemoteEndpoint(udpEp));

  BOOST_TEST_MESSAGE("--- Wrong Mode Test Complete ---");
}

// Regression (H9): UDP MinxClientTransport must match the local socket protocol
// to serverAddr_ (supporting IPv4 endpoints), guard double start(), and
// restart IOContexts so stop() -> start() cycles work.
BOOST_AUTO_TEST_CASE(TestUdpIpv4AndStopRestartCycle) {
  TestNode server("ServerV4", "127.0.0.1", 0);
  registerNode(server);
  server.startNetwork(1);
  server.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                  const minx::MinxGetInfo& msg) {
    server.minx->sendInfo(addr, {0, server.minx->generatePassword(),
                                 msg.gpassword, 1, server.key, {}});
  };
  minx::SockAddr serverAddr(boost::asio::ip::address_v4::loopback(),
                            server.boundPort());

  MinxMockListener clientListener;
  std::atomic<int> infos{0};
  clientListener.onInfo = [&](const minx::SockAddr&, const minx::MinxInfo&) {
    ++infos;
  };

  minx::MinxClientTransport client(&clientListener, serverAddr);
  client.setUseDataset(false);
  BOOST_REQUIRE(client.start(0));
  BOOST_REQUIRE(client.start(0)); // double start() must be a safe no-op

  client.sendGetInfo({0, client.generatePassword(), {}});
  waitForCondition([&]() { return infos.load() >= 1; }, 5);
  BOOST_CHECK_EQUAL(infos.load(), 1);

  // Stop and restart must work cleanly (restarting netIO_ and taskIO_).
  client.stop();
  BOOST_REQUIRE(client.start(0));
  client.sendGetInfo({0, client.generatePassword(), {}});
  waitForCondition([&]() { return infos.load() >= 2; }, 5);
  BOOST_CHECK_EQUAL(infos.load(), 2);

  client.stop();
}

#ifdef __GLIBC__
// A start that gets no thread gives the socket back. The next start works.
BOOST_AUTO_TEST_CASE(TestStartWithNoThread) {
  MinxMockListener l;
  minx::MinxClientTransport client(
    &l, minx::SockAddr(boost::asio::ip::address_v6::loopback(), 9));
  client.setUseDataset(false);
  {
    NoNewThreads none;
    BOOST_CHECK_THROW(client.start(0), std::system_error);
  }
  BOOST_TEST(client.start(0));
  client.stop();
}
#endif

BOOST_AUTO_TEST_SUITE_END()
