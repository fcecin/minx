#include <boost/test/unit_test.hpp>

#include <minx/minxrunner.h>
#include <minx/stdext.h>

#include "minx_mock.h"

using namespace minx_test;

BOOST_FIXTURE_TEST_SUITE(MinxMockValidationSuite, MinxMockFixture)

BOOST_AUTO_TEST_CASE(TestFullHandshakeAndMining) {
  BOOST_TEST_MESSAGE("--- Starting Happy Path Test ---");

  TestNode serverNode("Server", "127.0.0.1", 9000);
  registerNode(serverNode);
  serverNode.startFull(false, 1);

  serverNode.listener.onGetInfo = [&](const minx::SockAddr& addr,
                                      const minx::MinxGetInfo& msg) {
    BOOST_TEST_MESSAGE("Server: Received GET_INFO, sending INFO");
    minx::MinxInfo infoMsg = {
      0, serverNode.minx->generatePassword(), msg.gpassword, 1, serverNode.key,
      {}};
    serverNode.minx->sendInfo(addr, infoMsg);
  };

  serverNode.listener.onProveWork = [&](const minx::SockAddr& /*addr*/,
                                        const minx::MinxProveWork& /*msg*/,
                                        int /*diff*/) {
    BOOST_TEST_MESSAGE("Server: Validated PROVE_WORK successfully!");
  };

  TestNode clientNode("Client", "127.0.0.1", 9001);
  registerNode(clientNode);

  clientNode.startNetwork(1);

  minx::Hash capturedServerKey;
  bool infoReceived = false;

  clientNode.listener.onInfo = [&](const minx::SockAddr& /*addr*/,
                                   const minx::MinxInfo& msg) {
    BOOST_TEST_MESSAGE("Client: Received INFO, capturing Server Key");
    capturedServerKey = msg.skey;
    infoReceived = true;
  };

  BOOST_TEST_MESSAGE("Client: Sending GET_INFO");
  clientNode.minx->sendGetInfo(serverNode.addr,
                               {0, clientNode.minx->generatePassword(), {}});

  waitForCondition([&]() { return infoReceived; }, 5);
  BOOST_TEST(infoReceived == true);

  BOOST_CHECK_EQUAL_COLLECTIONS(capturedServerKey.begin(),
                                capturedServerKey.end(), serverNode.key.begin(),
                                serverNode.key.end());

  clientNode.createClientPoWEngine(capturedServerKey, true);

  BOOST_TEST_MESSAGE("Client: Waiting for VM initialization...");
  waitForCondition(
    [&]() { return clientNode.minx->checkPoWEngine(capturedServerKey); }, 30);

  BOOST_TEST_MESSAGE("Client: Mining...");
  auto powMsg = mineValidPoW(clientNode, capturedServerKey, 1, 0);

  clientNode.minx->sendProveWork(serverNode.addr, powMsg);

  waitForCondition([&]() { return serverNode.listener.stats.proveWork > 0; },
                   5);

  BOOST_TEST(serverNode.listener.stats.proveWork == 1);
  BOOST_TEST(serverNode.minx->getLastError() == 0);

  BOOST_TEST_MESSAGE("--- Happy Path Test Complete ---");
}

BOOST_AUTO_TEST_CASE(TestDoubleSpendRejection) {
  BOOST_TEST_MESSAGE("--- Starting Double Spend Test ---");

  TestNode serverNode("Server", "127.0.0.1", 9000);
  registerNode(serverNode);
  serverNode.startFull(false, 1);

  TestNode clientNode("Client", "127.0.0.1", 9001);
  registerNode(clientNode);
  clientNode.startNetwork(1);

  serverNode.listener.onGetInfo = [&](auto addr, auto msg) {
    serverNode.minx->sendInfo(addr,
                              {0, 0, msg.gpassword, 1, serverNode.key, {}});
  };

  auto res = serverNode.minx->proveWork(clientNode.key, {}, serverNode.key, 1);
  if (!res)
    BOOST_FAIL("Mining failed");

  minx::MinxProveWork powMsg = {
    0, 0, 0, res->ckey, res->hdata, res->time, res->nonce, res->solution, {}};

  BOOST_TEST_MESSAGE("Client: Sending PoW #1 (Original)");
  clientNode.minx->sendProveWork(serverNode.addr, powMsg);
  waitForCondition([&]() { return serverNode.listener.stats.proveWork == 1; });

  BOOST_TEST(serverNode.minx->getLastError() == 0);

  BOOST_TEST_MESSAGE("Client: Sending PoW #2 (Replay Attack)");
  clientNode.minx->sendProveWork(serverNode.addr, powMsg);

  pollAll(10);

  BOOST_TEST(serverNode.listener.stats.proveWork == 1,
             "Listener count should not increase for double spend");

  BOOST_TEST(serverNode.minx->getLastError() == minx::MINX_ERROR_DOUBLE_SPEND,
             "Server last error should be DOUBLE_SPEND (7)");

  BOOST_TEST_MESSAGE("--- Double Spend Test Complete ---");
}

BOOST_AUTO_TEST_CASE(TestBannedIP) {
  BOOST_TEST_MESSAGE("--- Starting IP Ban Test ---");

  minx::MinxConfig cfg;
  cfg.trustLoopback = false;
  TestNode serverNode("Server", "127.0.0.1", 9000, cfg);
  registerNode(serverNode);
  serverNode.startNetwork();

  TestNode clientNode("Client", "127.0.0.1", 9001);
  registerNode(clientNode);
  clientNode.startNetwork();

  BOOST_TEST_MESSAGE("Server: Banning Client IP "
                     << clientNode.addr.address().to_string());
  serverNode.minx->banAddress(clientNode.addr.address());

  BOOST_TEST_MESSAGE("Client: Sending GET_INFO (Expect Silence)");
  clientNode.minx->sendGetInfo(serverNode.addr, {0, 0, {}});

  pollAll(20);

  BOOST_TEST(serverNode.listener.stats.getInfo == 0,
             "Banned IP should not trigger listener callbacks");

  BOOST_TEST_MESSAGE("--- IP Ban Test Complete ---");
}

// A dual-stack socket reports a v4 sender as ::ffff:a.b.c.d. trustLoopback
// must trust ::ffff:127.0.0.1 as it trusts 127.0.0.1 and ::1.
BOOST_AUTO_TEST_CASE(TestTrustLoopbackV4MappedSender) {
  minx::MinxConfig cfg;
  cfg.trustLoopback = true;
  TestNode serverNode("Server", "::", 0, cfg);
  registerNode(serverNode);
  serverNode.startNetwork();

  TestNode clientNode("Client", "127.0.0.1", 0);
  registerNode(clientNode);
  clientNode.startNetwork();

  minx::SockAddr serverV4(boost::asio::ip::make_address("127.0.0.1"),
                          serverNode.boundPort());
  clientNode.minx->sendMessage(serverV4, {0, 0, 0, {(char)0xAB}});
  waitForCondition(
    [&]() { return serverNode.listener.stats.message >= 1; }, 3);

  BOOST_TEST(serverNode.listener.stats.message == 1);
}

BOOST_AUTO_TEST_CASE(TestNoTrustLoopbackV4MappedSender) {
  minx::MinxConfig cfg;
  cfg.trustLoopback = false;
  TestNode serverNode("Server", "::", 0, cfg);
  registerNode(serverNode);
  serverNode.startNetwork();

  TestNode clientNode("Client", "127.0.0.1", 0);
  registerNode(clientNode);
  clientNode.startNetwork();

  minx::SockAddr serverV4(boost::asio::ip::make_address("127.0.0.1"),
                          serverNode.boundPort());
  clientNode.minx->sendMessage(serverV4, {0, 0, 0, {(char)0xAB}});
  pollAll(20);

  BOOST_TEST(serverNode.listener.stats.message == 0);
}

BOOST_AUTO_TEST_CASE(TestApplicationMessage) {
  BOOST_TEST_MESSAGE("--- Starting App Message Test ---");

  TestNode serverNode("Server", "127.0.0.1", 9000);
  registerNode(serverNode);
  serverNode.startNetwork();

  TestNode clientNode("Client", "127.0.0.1", 9001);
  registerNode(clientNode);
  clientNode.startNetwork();

  const minx::Bytes secretPayload = {(char)0xDE, (char)0xAD, (char)0xBE,
                                     (char)0xEF};

  const uint8_t appCode = 0xAA;
  bool msgReceived = false;

  serverNode.listener.onApplication =
    [&](const minx::SockAddr& /*addr*/, uint8_t code, const minx::Bytes& data) {
      BOOST_TEST_MESSAGE("Server: Received App Message");
      BOOST_TEST(code == appCode);
      BOOST_TEST(data == secretPayload);
      msgReceived = true;
    };

  clientNode.minx->sendApplication(serverNode.addr, secretPayload, appCode);

  waitForCondition([&]() { return msgReceived; });

  BOOST_TEST(msgReceived == true);
  BOOST_TEST(serverNode.listener.stats.application == 1);

  BOOST_TEST_MESSAGE("--- App Message Test Complete ---");
}

// A payload over MAX_DATA_SIZE is dropped, not thrown out of taskIO.
BOOST_AUTO_TEST_CASE(TestOversizedPayloadDropped) {
  TestNode serverNode("Server", "127.0.0.1", 0);
  registerNode(serverNode);
  serverNode.startNetwork();
  minx::SockAddr serverAddr(boost::asio::ip::make_address("127.0.0.1"),
                            serverNode.boundPort());

  boost::asio::io_context io;
  boost::asio::ip::udp::socket raw(
    io, boost::asio::ip::udp::endpoint(boost::asio::ip::udp::v4(), 0));
  const uint8_t codes[] = {0x00, minx::MINX_INIT, minx::MINX_MESSAGE,
                           minx::MINX_GET_INFO, minx::MINX_INFO,
                           minx::MINX_PROVE_WORK, minx::MINX_EXTENSION};
  for (uint8_t code : codes) {
    std::vector<uint8_t> pkt(minx::MAX_DATA_SIZE + 200, 0);
    pkt[0] = code;
    raw.send_to(boost::asio::buffer(pkt), serverAddr);
  }
  BOOST_CHECK_NO_THROW(pollAll(30));

  auto& stats = serverNode.listener.stats;
  BOOST_TEST(stats.application == 0);
  BOOST_TEST(stats.init == 0);
  BOOST_TEST(stats.message == 0);
  BOOST_TEST(stats.getInfo == 0);
  BOOST_TEST(stats.info == 0);
  BOOST_TEST(stats.extension == 0);
  BOOST_TEST(serverNode.minx->getVerifyPoWQueueSize() == 0u);

  std::vector<uint8_t> ok(1 + minx::MAX_DATA_SIZE, 0x5A);
  ok[0] = 0x01;
  raw.send_to(boost::asio::buffer(ok), serverAddr);
  waitForCondition([&]() { return stats.application >= 1; }, 3);
  BOOST_TEST(stats.application == 1);
}

BOOST_AUTO_TEST_CASE(TestParallelPoWBurst) {
  BOOST_TEST_MESSAGE("--- Starting Parallel Burst Test (Multi-threaded) ---");

  const int NUM_EXTRA_CLIENTS = 16;
  const int POWS_PER_CLIENT = 5;
  const int TOTAL_EXPECTED = NUM_EXTRA_CLIENTS * POWS_PER_CLIENT;
  const int TEST_DIFFICULTY = 1;
  const int NUM_THREADS = 16;

  TestNode serverNode("Server", "127.0.0.1", 9000);

  serverNode.startFull(false, TEST_DIFFICULTY);
  serverNode.minx->updatePoWSpendCache();

  std::atomic<int> processedCount{0};
  serverNode.listener.onProveWork = [&](const minx::SockAddr&,
                                        const minx::MinxProveWork&,
                                        int) { processedCount++; };

  std::vector<std::unique_ptr<TestNode>> fleet;
  for (int i = 0; i < NUM_EXTRA_CLIENTS; ++i) {
    auto node = std::make_unique<TestNode>("Bot_" + std::to_string(i),
                                           "127.0.0.1", 9010 + i);

    node->startNetwork(TEST_DIFFICULTY);
    fleet.push_back(std::move(node));
  }

  struct PendingPacket {
    minx::MinxProveWork msg;
    TestNode* sender;
  };
  std::vector<PendingPacket> burstQueue;

  BOOST_TEST_MESSAGE("Step 1: Pre-mining " << TOTAL_EXPECTED
                                           << " solutions with difficulty "
                                           << TEST_DIFFICULTY << "...");

  for (int i = 0; i < NUM_EXTRA_CLIENTS; ++i) {
    auto& bot = fleet[i];
    for (int j = 0; j < POWS_PER_CLIENT; ++j) {
      uint64_t uniqueTicket = (i * 10000) + j + 1;
      serverNode.minx->allocatePassword(uniqueTicket);

      minx::Hash uniqueHdata;
      std::fill(uniqueHdata.begin(), uniqueHdata.end(), 0);
      std::memcpy(uniqueHdata.data(), &uniqueTicket, sizeof(uniqueTicket));

      auto res = serverNode.minx->proveWork(bot->key, uniqueHdata,
                                            serverNode.key, TEST_DIFFICULTY);
      if (!res)
        BOOST_FAIL("Mining failed");

      minx::MinxProveWork msg = {
        0,         0,          uniqueTicket,  res->ckey, res->hdata,
        res->time, res->nonce, res->solution, {}};
      burstQueue.push_back({msg, bot.get()});
    }
  }

  BOOST_TEST_MESSAGE("Step 2: Bursting " << burstQueue.size() << " packets...");
  for (auto& packet : burstQueue) {
    packet.sender->minx->sendProveWork(serverNode.addr, packet.msg);
  }

  BOOST_TEST_MESSAGE("Step 3: Ingesting packets (Network Only)...");

  auto ingestStart = std::chrono::steady_clock::now();
  while (std::chrono::steady_clock::now() - ingestStart <
         std::chrono::seconds(1)) {

    serverNode.poll();

    for (auto& bot : fleet)
      bot->poll();

    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }

  BOOST_TEST_MESSAGE("Step 4: Launching " << NUM_THREADS
                                          << " parallel verifiers...");

  std::vector<std::thread> verifierThreads;
  std::mutex mm;
  for (int i = 0; i < NUM_THREADS; ++i) {
    verifierThreads.emplace_back([&, i]() {
      int myCount = 0;
      while (true) {
        int result = serverNode.minx->verifyPoWs(1);

        if (result < 0) {
          std::lock_guard lock(mm);
          BOOST_TEST_MESSAGE("Thread " << i << " ERROR: " << result);
          break;
        }
        if (result == 0)
          break;

        myCount += result;
      }
      std::lock_guard lock(mm);
      BOOST_TEST_MESSAGE("Thread "
                         << i << " finished. Verified hashes: " << myCount);
    });
  }

  for (auto& t : verifierThreads)
    t.join();

  BOOST_TEST(serverNode.listener.stats.proveWork == TOTAL_EXPECTED,
             "Expected " << TOTAL_EXPECTED << ", Got "
                         << serverNode.listener.stats.proveWork);

  BOOST_TEST_MESSAGE("Verified " << serverNode.listener.stats.proveWork << "/"
                                 << TOTAL_EXPECTED << " hashes.");

  BOOST_TEST(serverNode.minx->getLastError() == 0);

  BOOST_TEST_MESSAGE("--- Parallel Burst Test Complete ---");
}

BOOST_AUTO_TEST_CASE(TestSampledSpamBlocking) {
  minx::MinxConfig cfg;
  cfg.spamThreshold = 2;
  cfg.spamSampleRate = 4;
  cfg.trustLoopback = true; // bypass tickets, but NOT spam (isConnected=false)

  TestNode serverNode("Server", "127.0.0.1", 9100, cfg);
  registerNode(serverNode);
  serverNode.startNetwork();

  TestNode clientNode("Client", "127.0.0.1", 9101);
  registerNode(clientNode);
  clientNode.startNetwork();

  const int TOTAL = 200;
  for (int i = 0; i < TOTAL; ++i) {
    minx::MinxMessage msg{0, 0, 0, {(char)0xAB}};
    clientNode.minx->sendMessage(serverNode.addr, msg);
  }

  waitForCondition([&]() { return serverNode.listener.stats.message >= 1; }, 3);

  pollAll(50);

  int received = serverNode.listener.stats.message;
  BOOST_TEST_MESSAGE("Received " << received << " / " << TOTAL);
  BOOST_TEST(received > 0, "Should receive some messages");
  BOOST_TEST(received < TOTAL, "Should have dropped some messages");
}

BOOST_AUTO_TEST_CASE(TestNoSamplingWhenDisabled) {
  minx::MinxConfig cfg;
  cfg.spamThreshold = 2;
  cfg.spamSampleRate = 0;
  cfg.trustLoopback = false;

  TestNode serverNode("Server", "127.0.0.1", 9110, cfg);
  registerNode(serverNode);
  serverNode.startNetwork();

  TestNode clientNode("Client", "127.0.0.1", 9111);
  registerNode(clientNode);
  clientNode.startNetwork();

  serverNode.listener.onIsConnected = [](const minx::SockAddr&) {
    return true;
  };

  const int TOTAL = 200;
  for (int i = 0; i < TOTAL; ++i) {
    minx::MinxMessage msg{0, 0, 0, {(char)0xAB}};
    clientNode.minx->sendMessage(serverNode.addr, msg);
  }

  waitForCondition([&]() { return serverNode.listener.stats.message >= 1; }, 3);

  pollAll(50);

  int received = serverNode.listener.stats.message;
  BOOST_TEST_MESSAGE("Received " << received << " / " << TOTAL);
  BOOST_TEST(received == TOTAL,
             "All messages should pass when sampling is disabled");
}

BOOST_AUTO_TEST_CASE(TestInitStillFilteredIndependently) {
  minx::MinxConfig cfg;
  cfg.spamThreshold = 2;
  cfg.spamSampleRate = 0;
  cfg.trustLoopback = false;

  TestNode serverNode("Server", "127.0.0.1", 9120, cfg);
  registerNode(serverNode);
  serverNode.startNetwork();

  TestNode clientNode("Client", "127.0.0.1", 9121);
  registerNode(clientNode);
  clientNode.startNetwork();

  const int TOTAL = 100;
  for (int i = 0; i < TOTAL; ++i) {
    minx::MinxInit msg{0, 0, {}};
    clientNode.minx->sendInit(serverNode.addr, msg);
  }

  waitForCondition([&]() { return serverNode.listener.stats.init >= 1; }, 3);

  pollAll(50);

  int received = serverNode.listener.stats.init;
  BOOST_TEST_MESSAGE("INIT received " << received << " / " << TOTAL);
  BOOST_TEST(received > 0, "Should receive some INITs");
  BOOST_TEST(received < TOTAL,
             "INIT should be rate-limited by amplification filter");
}

// Helper: build a raw EXTENSION payload in the std-extension wire format
// — 8 bytes of routing key (uint64 big-endian) followed by body — and
// return it as a minx::Bytes that can be handed to Minx::sendExtension.
static minx::Bytes makeStdExtPacket(uint64_t key,
                                    const std::vector<uint8_t>& body) {
  minx::Bytes out;
  minx::MinxStdExtensions::appendKey(out, key);
  for (uint8_t b : body)
    out.push_back(static_cast<char>(b));
  return out;
}

BOOST_AUTO_TEST_CASE(TestStdExtensionsBuilderDispatch) {
  BOOST_TEST_MESSAGE("--- Starting StdExtensions Builder Dispatch Test ---");

  // Round-trip the key helpers before touching the network.
  {
    using SE = minx::MinxStdExtensions;
    constexpr uint64_t composed = SE::makeKey(0x0107, 0xCE53AABBCCDDULL);
    static_assert(composed == 0x0107CE53AABBCCDDULL);
    static_assert(SE::metaOf(composed) == 0x0107);
    static_assert(SE::idOf(composed) == 0xCE53AABBCCDDULL);
    // makeKey must mask high bits of the id argument
    static_assert(SE::makeKey(0x0001, 0xFFFFCE53AABBCCDDULL) ==
                  0x0001CE53AABBCCDDULL);
    // appendKey + readKey round-trip via boost::endian
    minx::Bytes buf;
    SE::appendKey(buf, composed);
    BOOST_TEST(buf.size() == SE::KEY_SIZE);
    BOOST_TEST(SE::readKey(buf) == composed);
    // readKey on a too-short buffer returns 0
    minx::Bytes shortBuf;
    shortBuf.push_back((char)0xAA);
    BOOST_TEST(SE::readKey(shortBuf) == 0u);
  }

  TestNode serverNode("Server", "127.0.0.1", 9200);
  registerNode(serverNode);
  serverNode.startNetwork();

  TestNode clientNode("Client", "127.0.0.1", 9201);
  registerNode(clientNode);
  clientNode.startNetwork();

  // Two distinct extensions, registered with the canonical "high 2 bytes
  // zero" form. Wire packets will arrive with non-zero meta in the high
  // bytes and must still dispatch correctly thanks to the KEY_MASK.
  const uint64_t KEY_A = 0xCE53AABBCCDDULL; // 0x0000CE53AABBCCDD
  const uint64_t KEY_B = 0xFF1122334455ULL; // 0x0000FF1122334455
  // A third key that nobody registers — must be dropped silently.
  const uint64_t KEY_UNKNOWN = 0xDEADBEEF0001ULL;

  std::atomic<int> handlerACalls{0};
  std::atomic<int> handlerBCalls{0};
  std::atomic<uint64_t> lastKeyA{0};
  std::atomic<uint64_t> lastKeyB{0};
  minx::Bytes lastPayloadA;
  minx::Bytes lastPayloadB;
  std::mutex payloadMutex;

  // Scope the builder explicitly to prove it can die immediately after
  // build() and the closure inside Minx still works.
  {
    minx::MinxStdExtensions stdExt;

    stdExt.registerExtension(KEY_A,
                             [&](const minx::SockAddr& /*addr*/, uint64_t key,
                                 const minx::Bytes& payload) {
                               ++handlerACalls;
                               lastKeyA = key;
                               std::lock_guard<std::mutex> lock(payloadMutex);
                               lastPayloadA = payload;
                             });

    stdExt.registerExtension(KEY_B,
                             [&](const minx::SockAddr& /*addr*/, uint64_t key,
                                 const minx::Bytes& payload) {
                               ++handlerBCalls;
                               lastKeyB = key;
                               std::lock_guard<std::mutex> lock(payloadMutex);
                               lastPayloadB = payload;
                             });

    // Registering with junk in the high 2 bytes must collapse to the
    // same masked entry — the second register replaces, not duplicates.
    stdExt.registerExtension(
      0xFFFFCE53AABBCCDDULL,
      [&](const minx::SockAddr&, uint64_t, const minx::Bytes&) {
        ++handlerACalls; // sentinel: should never actually fire if the
                         // real KEY_A handler below replaces it
      });
    stdExt.registerExtension(KEY_A,
                             [&](const minx::SockAddr& /*addr*/, uint64_t key,
                                 const minx::Bytes& payload) {
                               ++handlerACalls;
                               lastKeyA = key;
                               std::lock_guard<std::mutex> lock(payloadMutex);
                               lastPayloadA = payload;
                             });

    BOOST_TEST(stdExt.size() == 2); // A and B, masked-collapsed

    // Move-consume the builder. After this, stdExt is an empty husk.
    serverNode.minx->setExtensionHandler(std::move(stdExt).build());
  } // stdExt dies here — closure inside Minx must keep working

  // Send packet for KEY_A with meta=0x0107 packed into the high 2 bytes
  // of the wire key. The router must mask, find KEY_A, dispatch.
  {
    auto pkt =
      makeStdExtPacket(0x0107CE53AABBCCDDULL, {0xDE, 0xAD, 0xBE, 0xEF});
    clientNode.minx->sendExtension(serverNode.addr, pkt);
  }

  // Send packet for KEY_B with meta=0x0203 in the high 2 bytes.
  {
    auto pkt = makeStdExtPacket(0x0203FF1122334455ULL, {0x11, 0x22, 0x33});
    clientNode.minx->sendExtension(serverNode.addr, pkt);
  }

  // Send packet for an unknown key — must be silently dropped, even with
  // junk in the meta bytes.
  {
    auto pkt = makeStdExtPacket(0xFFFFULL << 48 | KEY_UNKNOWN, {0x99});
    clientNode.minx->sendExtension(serverNode.addr, pkt);
  }

  // Send a too-short packet (only 4 bytes of the 8-byte key) — drop.
  {
    minx::Bytes shortPkt;
    shortPkt.push_back((char)0x00);
    shortPkt.push_back((char)0x00);
    shortPkt.push_back((char)0xCE);
    shortPkt.push_back((char)0x53);
    clientNode.minx->sendExtension(serverNode.addr, shortPkt);
  }

  waitForCondition([&]() { return handlerACalls == 1 && handlerBCalls == 1; },
                   5);

  // Drain a few cycles to let any rogue callbacks land if the dispatcher
  // is leaky.
  pollAll(20);

  BOOST_TEST(handlerACalls == 1);
  BOOST_TEST(handlerBCalls == 1);
  // Handler must receive the FULL unmasked wire key, including the meta.
  BOOST_TEST(lastKeyA.load() == 0x0107CE53AABBCCDDULL);
  BOOST_TEST(lastKeyB.load() == 0x0203FF1122334455ULL);

  {
    std::lock_guard<std::mutex> lock(payloadMutex);
    BOOST_TEST(lastPayloadA.size() == 4u);
    BOOST_TEST(lastPayloadB.size() == 3u);
    BOOST_TEST((uint8_t)lastPayloadA[0] == 0xDE);
    BOOST_TEST((uint8_t)lastPayloadA[3] == 0xEF);
    BOOST_TEST((uint8_t)lastPayloadB[0] == 0x11);
    BOOST_TEST((uint8_t)lastPayloadB[2] == 0x33);
  }

  BOOST_TEST_MESSAGE("--- StdExtensions Builder Dispatch Test Complete ---");
}

BOOST_AUTO_TEST_CASE(TestStdExtensionsBoundsAndNullHandler) {
  using SE = minx::MinxStdExtensions;
  minx::Bytes buf;
  SE::appendKey(buf, 0x0102CE53AABBCCDDULL);
  // Large offset must not wrap offset + KEY_SIZE and read out of bounds.
  BOOST_TEST(SE::readKey(buf, std::numeric_limits<size_t>::max() - 3) == 0u);
  BOOST_TEST(SE::readKey(buf, buf.size()) == 0u);

  // Registering an empty handler must not leave a callable that throws
  // std::bad_function_call on dispatch.
  SE stdExt;
  stdExt.registerExtension(0xCE53AABBCCDDULL, nullptr);
  BOOST_TEST(stdExt.size() == 0u);
  auto handler = std::move(stdExt).build();
  BOOST_CHECK_NO_THROW(handler(minx::SockAddr{}, buf));
}

// Concurrent sends from multiple threads must serialize socket_->async_send_to
// onto netIOStrand_ safely while netIO is running receives and sends.
BOOST_AUTO_TEST_CASE(TestConcurrentMultiThreadSend) {
  MinxMockListener srvListener;
  std::atomic<int> received{0};
  srvListener.onApplication = [&](const minx::SockAddr&, uint8_t,
                                  const minx::Bytes&) { ++received; };

  minx::MinxConfig cfg;
  cfg.trustLoopback = true;
  minx::Minx server(&srvListener, cfg);
  minx::IOContext srvNet, srvTask;
  uint16_t srvPort = server.openSocket(
    minx::SockAddr(boost::asio::ip::make_address("127.0.0.1"), 0), srvNet,
    srvTask);
  BOOST_REQUIRE(srvPort > 0);
  std::thread srvNetT([&]() { minx::runIOContext(srvNet); });
  std::thread srvTaskT([&]() { minx::runIOContext(srvTask); });

  MinxMockListener cliListener;
  minx::Minx client(&cliListener, cfg);
  minx::IOContext cliNet, cliTask;
  uint16_t cliPort = client.openSocket(
    minx::SockAddr(boost::asio::ip::make_address("127.0.0.1"), 0), cliNet,
    cliTask);
  BOOST_REQUIRE(cliPort > 0);
  std::thread cliNetT([&]() { minx::runIOContext(cliNet); });
  std::thread cliTaskT([&]() { minx::runIOContext(cliTask); });

  const minx::SockAddr dst(boost::asio::ip::make_address("127.0.0.1"), srvPort);
  constexpr int kThreads = 4;
  constexpr int kPerThread = 50;
  std::vector<std::thread> senders;
  for (int t = 0; t < kThreads; ++t) {
    senders.emplace_back([&, t]() {
      const minx::Bytes payload = {static_cast<char>(t), 0x42};
      for (int i = 0; i < kPerThread; ++i) {
        client.sendApplication(dst, payload, 0x10);
      }
    });
  }
  for (auto& t : senders)
    t.join();

  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (received.load() < kThreads * kPerThread &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  BOOST_TEST(received.load() == kThreads * kPerThread);

  client.closeSocket(false);
  cliNet.stop();
  cliTask.stop();
  cliNetT.join();
  cliTaskT.join();

  server.closeSocket(false);
  srvNet.stop();
  srvTask.stop();
  srvNetT.join();
  srvTaskT.join();
}

// Multi-threaded taskIO burst through a tiny recv ring buffer with sampled spam
// scoring exercises atomic RecvSlot::busy_ acquire/release and spamSampleCounter_.
BOOST_AUTO_TEST_CASE(TestSmallRecvRingMultiThreadTaskIO) {
  MinxMockListener srvListener;
  std::atomic<int> received{0};
  srvListener.onApplication = [&](const minx::SockAddr&, uint8_t,
                                  const minx::Bytes& data) {
    BOOST_TEST(data.size() == 2u);
    ++received;
  };

  minx::MinxConfig srvCfg;
  srvCfg.trustLoopback = true;
  srvCfg.recvBuffersSize = 4;
  srvCfg.spamThreshold = 65535;
  srvCfg.spamSampleRate = 2;

  minx::Minx server(&srvListener, srvCfg);
  minx::IOContext srvNet, srvTask;
  uint16_t srvPort = server.openSocket(
    minx::SockAddr(boost::asio::ip::make_address("127.0.0.1"), 0), srvNet,
    srvTask);
  BOOST_REQUIRE(srvPort > 0);
  std::thread srvNetT([&]() { minx::runIOContext(srvNet); });
  std::vector<std::thread> srvTaskThreads;
  for (int i = 0; i < 4; ++i)
    srvTaskThreads.emplace_back([&]() { minx::runIOContext(srvTask); });

  MinxMockListener cliListener;
  minx::Minx client(&cliListener, minx::MinxConfig{.trustLoopback = true});
  minx::IOContext cliNet, cliTask;
  BOOST_REQUIRE(client.openSocket(
                  minx::SockAddr(boost::asio::ip::make_address("127.0.0.1"), 0),
                  cliNet, cliTask) > 0);
  std::thread cliNetT([&]() { minx::runIOContext(cliNet); });
  std::thread cliTaskT([&]() { minx::runIOContext(cliTask); });

  const minx::SockAddr dst(boost::asio::ip::make_address("127.0.0.1"), srvPort);
  constexpr int kPackets = 120;
  for (int i = 0; i < kPackets; ++i) {
    client.sendApplication(dst, {static_cast<char>(i & 0xFF), 0x55}, 0x11);
  }

  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (received.load() < kPackets &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  BOOST_TEST(received.load() == kPackets);

  client.closeSocket(false);
  cliNet.stop();
  cliTask.stop();
  cliNetT.join();
  cliTaskT.join();

  server.closeSocket(false);
  srvNet.stop();
  srvTask.stop();
  srvNetT.join();
  for (auto& t : srvTaskThreads)
    t.join();
}

// closeSocket() returns when its handlers have ended, and not after a fixed pause.
// This thread runs the handlers itself, so each close ends with its own poll.
BOOST_AUTO_TEST_CASE(TestCloseSocketHasNoFixedPause) {
  MinxMockListener listener;
  minx::Minx node(&listener, minx::MinxConfig{.trustLoopback = true});
  minx::IOContext net, task;
  const minx::SockAddr any(boost::asio::ip::make_address("127.0.0.1"), 0);
  const auto start = std::chrono::steady_clock::now();
  for (int i = 0; i < 50; ++i) {
    BOOST_REQUIRE(node.openSocket(any, net, task) > 0);
    node.closeSocket(true);
    net.restart();
    task.restart();
  }
  BOOST_TEST((std::chrono::steady_clock::now() - start <
              std::chrono::milliseconds(250)));
}

// The owner can stop its contexts before it closes the socket, or destroys the node.
BOOST_AUTO_TEST_CASE(TestCloseSocketOnStoppedContexts) {
  MinxMockListener listener;
  minx::IOContext net, task;
  minx::Minx node(&listener, minx::MinxConfig{.trustLoopback = true});
  const minx::SockAddr any(boost::asio::ip::make_address("127.0.0.1"), 0);
  BOOST_REQUIRE(node.openSocket(any, net, task) > 0);
  net.stop();
  task.stop();
  node.closeSocket(true);
  BOOST_TEST(node.openSocket(any, net, task) > 0);
}

// Regression: calling closeSocket() while no socket is open must not leave
// socketClosing_ stuck true and silently break a subsequent openSocket().
BOOST_AUTO_TEST_CASE(TestCloseSocketWhenClosedAllowsReopen) {
  TestNode serverNode("Server", "127.0.0.1", 0);
  registerNode(serverNode);
  // Close before ever opening.
  serverNode.minx->closeSocket();
  serverNode.startNetwork();
  BOOST_REQUIRE(serverNode.boundPort() > 0);

  TestNode clientNode("Client", "127.0.0.1", 0);
  registerNode(clientNode);
  clientNode.minx->closeSocket();
  clientNode.startNetwork();

  minx::SockAddr srvAddr(boost::asio::ip::make_address("127.0.0.1"),
                         serverNode.boundPort());
  clientNode.minx->sendApplication(srvAddr, {(char)0x42}, 0x05);
  waitForCondition([&]() { return serverNode.listener.stats.application == 1; },
                   3);
  BOOST_TEST(serverNode.listener.stats.application == 1);

  // Double-close and reopen on the same Minx instance.
  serverNode.minx->closeSocket();
  serverNode.minx->closeSocket();
  serverNode.netio.restart();
  serverNode.taskio.restart();
  serverNode.startNetwork();
  BOOST_REQUIRE(serverNode.boundPort() > 0);

  minx::SockAddr srvAddr2(boost::asio::ip::make_address("127.0.0.1"),
                          serverNode.boundPort());
  clientNode.minx->sendApplication(srvAddr2, {(char)0x43}, 0x05);
  waitForCondition([&]() { return serverNode.listener.stats.application == 2; },
                   3);
  BOOST_TEST(serverNode.listener.stats.application == 2);
}

// Regression: MinxRunner::stop() must pass shouldPoll=false to closeSocket()
// so listener callbacks never run on the stop() caller thread.
BOOST_AUTO_TEST_CASE(TestMinxRunnerStopDoesNotPollOnCallerThread) {
  const auto callerId = std::this_thread::get_id();
  std::atomic<bool> ranOnCaller{false};
  std::atomic<int> received{0};

  MinxMockListener srvListener;
  srvListener.onApplication = [&](const minx::SockAddr&, uint8_t,
                                  const minx::Bytes&) {
    if (std::this_thread::get_id() == callerId)
      ranOnCaller = true;
    ++received;
  };

  minx::MinxRunner runner(&srvListener, minx::MinxConfig{.trustLoopback = true},
                          /*taskThreads=*/1, /*powThreads=*/1);
  uint16_t port =
    runner.start(boost::asio::ip::make_address("127.0.0.1"), 0);
  BOOST_REQUIRE(port > 0);

  boost::asio::io_context io;
  boost::asio::ip::udp::socket raw(
    io, boost::asio::ip::udp::endpoint(boost::asio::ip::udp::v4(), 0));
  minx::SockAddr dst(boost::asio::ip::make_address("127.0.0.1"), port);
  const std::array<uint8_t, 2> pkt{0x01, 0xAB};
  for (int i = 0; i < 64; ++i) {
    raw.send_to(boost::asio::buffer(pkt), dst);
  }
  runner.stop();
  BOOST_TEST(ranOnCaller.load() == false);
  static_assert(std::has_virtual_destructor_v<minx::MinxListener>);
}

// Regression (Fable #6): if isConnected() throws inside onReceivePacket(),
// the receive slot's busy_ flag must still be cleared so the ring buffer never
// wedges permanently when wrapping back to that slot.
BOOST_AUTO_TEST_CASE(TestOnReceivePacketThrowClearsSlotBusy) {
  struct ThrowingConnectedListener : public minx::MinxListener {
    std::atomic<int> calls{0};
    std::atomic<int> apps{0};
    bool isConnected(const minx::SockAddr&) override {
      if (calls.fetch_add(1) == 0) {
        throw std::runtime_error("transient isConnected error");
      }
      return false;
    }
    void incomingApplication(const minx::SockAddr&, uint8_t,
                             const minx::Bytes&) override {
      ++apps;
    }
  };

  ThrowingConnectedListener listener;
  minx::MinxConfig cfg{};
  cfg.recvBuffersSize = 1; // single slot: leaking busy_ wedges immediately
  cfg.trustLoopback = true;
  minx::Minx srv(&listener, cfg);

  minx::IOContext netio, taskio;
  uint16_t port =
    srv.openSocket(boost::asio::ip::make_address("127.0.0.1"), 0, netio, taskio);
  BOOST_REQUIRE(port > 0);

  boost::asio::io_context clientIo;
  boost::asio::ip::udp::socket raw(
    clientIo, boost::asio::ip::udp::endpoint(boost::asio::ip::udp::v4(), 0));
  minx::SockAddr dst(boost::asio::ip::make_address("127.0.0.1"), port);
  const std::array<uint8_t, 2> pkt{0x05, 0x77};

  // Packet 1 triggers the throw inside onReceivePacket().
  raw.send_to(boost::asio::buffer(pkt), dst);
  bool caught = false;
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  while (!caught && std::chrono::steady_clock::now() < deadline) {
    try {
      netio.poll();
    } catch (const std::runtime_error&) {
      caught = true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  BOOST_REQUIRE(caught);

  // Packet 2 must reuse slot 0 and be delivered cleanly (not stuck on 1ms retry).
  raw.send_to(boost::asio::buffer(pkt), dst);
  deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  while (listener.apps.load() < 1 &&
         std::chrono::steady_clock::now() < deadline) {
    netio.poll();
    taskio.poll();
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  BOOST_TEST(listener.apps.load() == 1);
  srv.closeSocket(true);
}

// Regression (Fable #7): doSocketSend() invoked by an in-flight handler during
// closeSocket() must return immediately via the pre-lock socketClosing_ check
// rather than stalling 3s per send (or re-locking socketStateMutex_ on the
// closeSocket(true) polling thread).
BOOST_AUTO_TEST_CASE(TestDoSocketSendDuringCloseSocketDoesNotStall) {
  std::atomic<bool> handlerEntered{false};
  std::atomic<bool> allowSend{false};
  std::atomic<int> sendsAttempted{0};

  MinxMockListener srvListener;
  minx::Minx srv(&srvListener, minx::MinxConfig{.trustLoopback = true});
  minx::SockAddr dummyDst(boost::asio::ip::make_address("127.0.0.1"), 9);
  srvListener.onApplication = [&](const minx::SockAddr&, uint8_t,
                                  const minx::Bytes&) {
    handlerEntered.store(true, std::memory_order_release);
    while (!allowSend.load(std::memory_order_acquire)) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    // 3 sends while closeSocket() holds socketStateMutex_ and socketClosing_==true.
    // Without the pre-lock check, this stalls 3 * 3s = 9s!
    for (int i = 0; i < 3; ++i) {
      srv.sendApplication(dummyDst, {(char)i}, 0x05);
      ++sendsAttempted;
    }
  };

  minx::IOContext netio, taskio;
  uint16_t port =
    srv.openSocket(boost::asio::ip::make_address("127.0.0.1"), 0, netio, taskio);
  BOOST_REQUIRE(port > 0);
  std::thread netT([&]() { minx::runIOContext(netio); });
  std::thread taskT([&]() { minx::runIOContext(taskio); });

  boost::asio::io_context clientIo;
  boost::asio::ip::udp::socket raw(
    clientIo, boost::asio::ip::udp::endpoint(boost::asio::ip::udp::v4(), 0));
  minx::SockAddr dst(boost::asio::ip::make_address("127.0.0.1"), port);
  const std::array<uint8_t, 2> pkt{0x05, 0x33};
  raw.send_to(boost::asio::buffer(pkt), dst);

  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  while (!handlerEntered.load(std::memory_order_acquire) &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  BOOST_REQUIRE(handlerEntered.load());

  // Release the handler's sends slightly after closeSocket() enters and sets
  // socketClosing_ = true while holding exclusive socketStateMutex_.
  std::thread releaser([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    allowSend.store(true, std::memory_order_release);
  });

  const auto t0 = std::chrono::steady_clock::now();
  srv.closeSocket(/*shouldPoll=*/false);
  const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now() - t0)
                           .count();

  releaser.join();
  netio.stop();
  taskio.stop();
  netT.join();
  taskT.join();

  BOOST_TEST(sendsAttempted.load() == 3);
  BOOST_TEST(elapsedMs < 1500,
             "closeSocket stalled while handler sent during shutdown: "
               << elapsedMs << "ms");
}

// Regression (Scan #2 L3): verifyPoWs() must honor isConnected() and
// trustLoopback when checking ipFilter_, matching onReceivePacket()'s contract
// so a /24 or /56 prefix ban does not silently discard queued PoW from an
// already-connected peer (while still dropping disconnected banned senders).
BOOST_AUTO_TEST_CASE(TestVerifyPoWsHonorsIsConnectedOnBannedPrefix) {
  minx::MinxConfig cfg;
  cfg.trustLoopback = false; // allow banning 127.0.0.1 in ipFilter_

  TestNode serverNode("Server", "127.0.0.1", 9260, cfg);
  registerNode(serverNode);
  serverNode.startFull(/*fullMode=*/false, /*difficulty=*/1);
  serverNode.minx->updatePoWSpendCache();

  TestNode clientNode("Client", "127.0.0.1", 9261);
  registerNode(clientNode);
  clientNode.startNetwork(/*difficulty=*/1);

  std::atomic<bool> connected{true};
  serverNode.listener.onIsConnected = [&](const minx::SockAddr&) {
    return connected.load(std::memory_order_acquire);
  };

  // Ban the loopback prefix (simulating another host in the same /24).
  serverNode.minx->banAddress(clientNode.addr.address());

  auto sendMinedPoW = [&](uint64_t ticket) {
    serverNode.minx->allocatePassword(ticket);
    minx::Hash hdata{};
    std::memcpy(hdata.data(), &ticket, sizeof(ticket));
    auto res = serverNode.minx->proveWork(clientNode.key, hdata, serverNode.key,
                                          /*difficulty=*/1);
    BOOST_REQUIRE(res.has_value());
    minx::MinxProveWork msg{0,        0,          ticket,        res->ckey,
                            res->hdata, res->time, res->nonce, res->solution,
                            {}};
    clientNode.minx->sendProveWork(serverNode.addr, msg);
  };

  auto pollNetworkUntilQueued = [&]() {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (serverNode.minx->getVerifyPoWQueueSize() < 1 &&
           std::chrono::steady_clock::now() < deadline) {
      clientNode.poll();
      serverNode.poll();
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  };

  // 1) Connected peer on a banned prefix: packet enters work queue AND
  // verifyPoWs() must verify and deliver it.
  sendMinedPoW(101);
  pollNetworkUntilQueued();
  BOOST_REQUIRE_EQUAL(serverNode.minx->getVerifyPoWQueueSize(), 1u);
  BOOST_TEST(serverNode.minx->verifyPoWs() == 1);
  BOOST_TEST(serverNode.listener.stats.proveWork == 1);

  // 2) Same peer loses connected status while work is queued: verifyPoWs()
  // must drop the queued item because the prefix is banned.
  sendMinedPoW(102);
  pollNetworkUntilQueued();
  BOOST_REQUIRE_EQUAL(serverNode.minx->getVerifyPoWQueueSize(), 1u);
  connected.store(false, std::memory_order_release);
  BOOST_TEST(serverNode.minx->verifyPoWs() == 1);
  BOOST_TEST(serverNode.listener.stats.proveWork == 1); // unchanged (dropped)
}

BOOST_AUTO_TEST_SUITE_END()