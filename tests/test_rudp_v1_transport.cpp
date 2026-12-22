// =============================================================================
//  test_rudp_v1_transport.cpp — TCP-grade transport verification for RUDP v1:
//    - Discrete-event bottleneck link simulator (bandwidth, propagation RTT,
//      tail-drop router queue, random loss, reordering, competing flows)
//    - RTT estimation, Slow Start, CUBIC CA, PRR, EDT pacing
//    - Multi-range SACK recovery, tail-loss PTO, reordering tolerance
//    - End-to-end flow control (rwnd + ZWP + proactive window updates)
//    - Multi-flow fairness over a shared bottleneck queue
// =============================================================================

#include <boost/test/unit_test.hpp>

#include <minx/buffer.h>
#include <minx/rudp/rudp.h>
#include <minx/rudp/rudp_stream.h>
#include <minx/stdext.h>
#include <minx/types.h>

#include <boost/asio/buffer.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/endian/conversion.hpp>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <limits>
#include <memory>
#include <queue>
#include <random>
#include <vector>

using minx::Bytes;
using minx::MinxStdExtensions;
using minx::Rudp;
using minx::RudpConfig;
using minx::RudpStream;
using minx::SockAddr;

namespace {

SockAddr makeAddr(uint16_t port) {
  return SockAddr(boost::asio::ip::make_address("127.0.0.1"), port);
}

// =============================================================================
// SimLink — directional bottleneck link with serialization, tail-drop queue,
// propagation delay, optional random loss, and optional packet reordering.
// =============================================================================

struct SimPacket {
  uint64_t arriveUs = 0;
  uint64_t seq = 0;
  size_t dstFlow = 0;
  bool aToB = true;
  SockAddr from;
  Bytes bytes;

  bool operator>(const SimPacket& o) const {
    if (arriveUs != o.arriveUs)
      return arriveUs > o.arriveUs;
    return seq > o.seq;
  }
};

struct LinkConfig {
  uint64_t bandwidthBps = 20'000'000ULL; // bits/sec (default 20 Mbps)
  uint64_t oneWayDelayUs = 25'000ULL;    // 25 ms one-way (50 ms RTT)
  size_t queueCapacityBytes = 256 * 1024;
  double randomLossProb = 0.0;
  size_t reorderEveryN = 0;       // if > 0, add reorderDelayUs to every Nth pkt
  uint64_t reorderDelayUs = 0;
  uint64_t rngSeed = 0x51A1C0DEULL;
};

struct DirectionalBottleNeck {
  LinkConfig cfg;
  std::mt19937_64 rng;
  uint64_t txBusyUntilUs = 0;
  size_t queuedBytes = 0;
  // Track departure times of queued packets so queuedBytes stays exact.
  std::deque<std::pair<uint64_t, size_t>> queueDepartures;
  uint64_t enqueuedCount = 0;
  uint64_t queueDrops = 0;
  uint64_t randomDrops = 0;
  uint64_t txSeq = 0;

  explicit DirectionalBottleNeck(LinkConfig c) : cfg(c), rng(c.rngSeed) {}

  void drainDeparted(uint64_t nowUs) {
    while (!queueDepartures.empty() && queueDepartures.front().first <= nowUs) {
      const size_t sz = queueDepartures.front().second;
      queuedBytes = (queuedBytes >= sz) ? (queuedBytes - sz) : 0;
      queueDepartures.pop_front();
    }
  }

  // Returns delivery timestamp, or std::nullopt if dropped.
  std::optional<uint64_t> enqueue(uint64_t nowUs, size_t wireBytes) {
    drainDeparted(nowUs);
    ++enqueuedCount;

    if (cfg.randomLossProb > 0.0) {
      std::uniform_real_distribution<double> dist(0.0, 1.0);
      if (dist(rng) < cfg.randomLossProb) {
        ++randomDrops;
        return std::nullopt;
      }
    }

    if (queuedBytes + wireBytes > cfg.queueCapacityBytes) {
      ++queueDrops;
      return std::nullopt;
    }

    const uint64_t startTx = std::max(nowUs, txBusyUntilUs);
    const uint64_t serUs =
      (cfg.bandwidthBps > 0)
        ? std::max<uint64_t>(
            1ULL, (static_cast<uint64_t>(wireBytes) * 8ULL * 1'000'000ULL) /
                    cfg.bandwidthBps)
        : 0ULL;
    const uint64_t departUs = startTx + serUs;
    txBusyUntilUs = departUs;
    queuedBytes += wireBytes;
    queueDepartures.emplace_back(departUs, wireBytes);

    uint64_t extraDelay = 0;
    if (cfg.reorderEveryN > 0 && (enqueuedCount % cfg.reorderEveryN) == 0) {
      extraDelay = cfg.reorderDelayUs;
    }
    return departUs + cfg.oneWayDelayUs + extraDelay;
  }
};

// Simple counting handler for bulk throughput tests.
struct BulkHandler : public Rudp::ChannelHandler {
  uint64_t expectedIdx = 0;
  uint64_t receivedMsgs = 0;
  uint64_t receivedBytes = 0;
  bool orderError = false;
  bool closed = false;
  std::optional<Rudp::CloseReason> closeReason;
  std::function<void()> onWritableCb;

  void onReliableMessage(const Bytes& m) override {
    if (m.size() >= 4) {
      minx::ConstBuffer rb(m);
      const uint32_t idx = rb.get<uint32_t>();
      if (idx != expectedIdx) {
        orderError = true;
      }
      ++expectedIdx;
    }
    ++receivedMsgs;
    receivedBytes += m.size();
  }

  void onWritable() override {
    if (onWritableCb)
      onWritableCb();
  }

  void onClosed(Rudp::CloseReason r) override {
    closed = true;
    closeReason = r;
  }
};

struct BulkListener : public Rudp::Listener {
  std::function<void(const SockAddr&, const Bytes&)> sendCb;
  std::shared_ptr<BulkHandler> accepted;
  std::vector<Rudp::AbuseSignal> abuses;

  void onSend(const SockAddr& peer, const Bytes& bytes) override {
    if (sendCb)
      sendCb(peer, bytes);
  }
  std::shared_ptr<Rudp::ChannelHandler> onAccept(const SockAddr&,
                                                 uint32_t) override {
    accepted = std::make_shared<BulkHandler>();
    return accepted;
  }
  void onAbuse(const SockAddr&, uint32_t, Rudp::AbuseSignal sig) override {
    abuses.push_back(sig);
  }
};

Bytes makeBulkMsg(uint32_t idx, size_t size = Rudp::MAX_MESSAGE_SIZE) {
  Bytes out;
  out.resize(size);
  minx::Buffer b(out);
  b.put<uint32_t>(idx);
  for (size_t i = 4; i < size; ++i) {
    out[i] = static_cast<char>((idx + i) & 0xFF);
  }
  return out;
}

void feedPacket(Rudp& dst, const SockAddr& from, const Bytes& wireBytes,
                uint64_t nowUs) {
  if (wireBytes.size() < MinxStdExtensions::KEY_SIZE)
    return;
  uint64_t be;
  std::memcpy(&be, wireBytes.data(), MinxStdExtensions::KEY_SIZE);
  const uint64_t key = boost::endian::big_to_native(be);
  Bytes payload(wireBytes.begin() + MinxStdExtensions::KEY_SIZE,
                wireBytes.end());
  dst.onPacket(from, key, payload, nowUs);
}

// Single-flow discrete-event runner.
struct SingleFlowSim {
  DirectionalBottleNeck fwd;
  DirectionalBottleNeck rev;
  std::priority_queue<SimPacket, std::vector<SimPacket>, std::greater<>> pq;
  uint64_t nowUs = 1'000'000ULL; // start at 1.0 s
  uint64_t seqCounter = 0;

  BulkListener aliceL;
  BulkListener bobL;
  std::unique_ptr<Rudp> alice;
  std::unique_ptr<Rudp> bob;
  SockAddr aAddr = makeAddr(20000);
  SockAddr bAddr = makeAddr(20001);

  std::function<bool(size_t pktIndex)> dropFwdPredicate;
  size_t fwdCount = 0;

  SingleFlowSim(LinkConfig fwdCfg, LinkConfig revCfg, RudpConfig aliceCfg = {},
                RudpConfig bobCfg = {})
      : fwd(fwdCfg), rev(revCfg) {
    aliceCfg.rngSeed = aliceCfg.rngSeed ? aliceCfg.rngSeed : 0xA11CE1;
    bobCfg.rngSeed = bobCfg.rngSeed ? bobCfg.rngSeed : 0xB0B001;
    alice = std::make_unique<Rudp>(&aliceL, aliceCfg);
    bob = std::make_unique<Rudp>(&bobL, bobCfg);

    aliceL.sendCb = [this](const SockAddr&, const Bytes& bytes) {
      ++fwdCount;
      if (dropFwdPredicate && dropFwdPredicate(fwdCount)) {
        return;
      }
      if (auto arr = fwd.enqueue(nowUs, bytes.size())) {
        pq.push({*arr, ++seqCounter, 0, true, aAddr, bytes});
      }
    };
    bobL.sendCb = [this](const SockAddr&, const Bytes& bytes) {
      if (auto arr = rev.enqueue(nowUs, bytes.size())) {
        pq.push({*arr, ++seqCounter, 0, false, bAddr, bytes});
      }
    };
  }

  // Advance event loop until stopPred() returns true or nowUs >= maxTimeUs.
  void runUntil(uint64_t maxTimeUs, const std::function<bool()>& stopPred) {
    alice->tick(nowUs);
    bob->tick(nowUs);
    while (nowUs < maxTimeUs && !stopPred()) {
      uint64_t nextT = maxTimeUs;
      if (!pq.empty()) {
        nextT = std::min(nextT, pq.top().arriveUs);
      }
      const uint64_t aD = alice->nextDeadlineUs();
      const uint64_t bD = bob->nextDeadlineUs();
      if (aD > 0)
        nextT = std::min(nextT, aD);
      if (bD > 0)
        nextT = std::min(nextT, bD);

      if (nextT < nowUs)
        nextT = nowUs;
      nowUs = nextT;

      // Deliver all packets due at nowUs.
      while (!pq.empty() && pq.top().arriveUs <= nowUs) {
        SimPacket sp = pq.top();
        pq.pop();
        if (sp.aToB) {
          feedPacket(*bob, sp.from, sp.bytes, nowUs);
        } else {
          feedPacket(*alice, sp.from, sp.bytes, nowUs);
        }
      }

      if (alice->nextDeadlineUs() <= nowUs) {
        alice->tick(nowUs);
      }
      if (bob->nextDeadlineUs() <= nowUs) {
        bob->tick(nowUs);
      }

      // Guard against zero-progress spin if a deadline equals nowUs while
      // blocked externally.
      if (pq.empty() && alice->nextDeadlineUs() == nowUs &&
          bob->nextDeadlineUs() == nowUs) {
        nowUs += 1'000;
      }
    }
  }
};

} // namespace

BOOST_AUTO_TEST_SUITE(RudpV1TransportSuite)

// ---------------------------------------------------------------------------
// 1. RTT estimation converges accurately on a 40 ms RTT link
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpV1RttEstimationAccuracy) {
  LinkConfig link;
  link.bandwidthBps = 100'000'000ULL; // 100 Mbps (tiny serialization delay)
  link.oneWayDelayUs = 20'000ULL;     // 40 ms RTT
  link.queueCapacityBytes = 1024 * 1024;

  SingleFlowSim sim(link, link);
  auto aliceH = std::make_shared<BulkHandler>();
  BOOST_REQUIRE(sim.alice->registerChannel(sim.bAddr, 1, aliceH));

  uint32_t nextToPush = 0;
  const uint32_t TOTAL = 100;
  auto pushMore = [&]() {
    while (nextToPush < TOTAL) {
      if (!sim.alice->push(sim.bAddr, 1, makeBulkMsg(nextToPush), true))
        break;
      ++nextToPush;
    }
  };
  aliceH->onWritableCb = pushMore;
  pushMore();

  const uint64_t startUs = sim.nowUs;
  sim.runUntil(startUs + 5'000'000ULL, [&]() {
    return sim.bobL.accepted && sim.bobL.accepted->receivedMsgs == TOTAL;
  });

  BOOST_REQUIRE(sim.bobL.accepted);
  BOOST_REQUIRE_EQUAL(sim.bobL.accepted->receivedMsgs, TOTAL);
  BOOST_TEST(!sim.bobL.accepted->orderError);

  auto st = sim.alice->transportStatsFor(sim.bAddr, 1);
  BOOST_REQUIRE(st.has_value());
  BOOST_TEST_MESSAGE("40ms RTT test: srtt=" << st->srttUs
                                            << "us minRtt=" << st->minRttUs
                                            << "us cwnd=" << st->cwndBytes);
  // 40ms propagation + tiny serialization (~100us): should sit right near 40ms.
  BOOST_TEST(st->minRttUs >= 39'000u);
  BOOST_TEST(st->minRttUs <= 45'000u);
  BOOST_TEST(st->srttUs >= 39'000u);
  BOOST_TEST(st->srttUs <= 55'000u);
  BOOST_TEST(sim.aliceL.abuses.empty());
  BOOST_TEST(sim.bobL.abuses.empty());
}

// ---------------------------------------------------------------------------
// 2. Slow Start + CUBIC Congestion Avoidance over 20 Mbps / 50 ms RTT link
//    using the DEFAULT RudpConfig (baseTickInterval = 100ms!).
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpV1SlowStartAndCubicCongestionControl) {
  LinkConfig fwd;
  fwd.bandwidthBps = 20'000'000ULL;     // 20 Mbps = 2.5 MB/s
  fwd.oneWayDelayUs = 25'000ULL;        // 50 ms RTT -> BDP = 125 KB
  fwd.queueCapacityBytes = 128 * 1024;  // ~1 BDP tail-drop buffer

  LinkConfig rev = fwd;
  rev.queueCapacityBytes = 256 * 1024;

  // Default RudpConfig (baseTickInterval = 100ms!) — proves transparent upgrade.
  SingleFlowSim sim(fwd, rev);
  auto aliceH = std::make_shared<BulkHandler>();
  BOOST_REQUIRE(sim.alice->registerChannel(sim.bAddr, 1, aliceH));

  // Transfer ~4 MB (3400 full-MTU messages).
  const uint32_t TOTAL = 3400;
  uint32_t nextToPush = 0;
  auto pushMore = [&]() {
    while (nextToPush < TOTAL) {
      if (!sim.alice->push(sim.bAddr, 1, makeBulkMsg(nextToPush), true))
        break;
      ++nextToPush;
    }
  };
  aliceH->onWritableCb = pushMore;
  pushMore();

  const uint64_t startUs = sim.nowUs;
  uint64_t peakCwnd = 0;
  sim.runUntil(startUs + 10'000'000ULL, [&]() {
    if (auto st = sim.alice->transportStatsFor(sim.bAddr, 1)) {
      peakCwnd = std::max(peakCwnd, st->cwndBytes);
    }
    return sim.bobL.accepted && sim.bobL.accepted->receivedMsgs == TOTAL;
  });

  BOOST_REQUIRE(sim.bobL.accepted);
  BOOST_REQUIRE_EQUAL(sim.bobL.accepted->receivedMsgs, TOTAL);
  BOOST_TEST(!sim.bobL.accepted->orderError);

  const double elapsedSec = static_cast<double>(sim.nowUs - startUs) / 1e6;
  const double goodputMbps =
    (static_cast<double>(sim.bobL.accepted->receivedBytes) * 8.0) /
    (elapsedSec * 1e6);
  auto st = sim.alice->transportStatsFor(sim.bAddr, 1);
  BOOST_REQUIRE(st.has_value());

  BOOST_TEST_MESSAGE("20Mbps/50ms CUBIC: elapsed="
                     << elapsedSec << "s goodput=" << goodputMbps
                     << "Mbps peakCwnd=" << peakCwnd
                     << " pktsSent=" << st->packetsSent
                     << " lost=" << st->packetsLost
                     << " retx=" << st->packetsRetransmitted
                     << " qDrops=" << sim.fwd.queueDrops);

  // Must open cwnd well past IW10 (12.8 KB) to fill the 125 KB BDP pipe.
  BOOST_TEST(peakCwnd >= 100'000u);
  // Must achieve high TCP-grade utilization (>= 70% of 20 Mbps = 14 Mbps,
  // including handshake + slow start ramp!).
  BOOST_TEST(goodputMbps >= 14.0);
  // Retransmit ratio must stay very low (unlike v0 blind retransmit storms).
  BOOST_TEST(st->packetsRetransmitted * 20 <= st->packetsSent);
  BOOST_TEST(sim.aliceL.abuses.empty());
  BOOST_TEST(sim.bobL.abuses.empty());
}

// ---------------------------------------------------------------------------
// 3. High-BDP WAN: 100 Mbps, 100 ms RTT (BDP = 1.25 MB, ~1000 packets!)
//    Far beyond v0's 32-message porosity bitmap.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpV1HighBdpWanUtilization) {
  LinkConfig fwd;
  fwd.bandwidthBps = 100'000'000ULL;     // 100 Mbps = 12.5 MB/s
  fwd.oneWayDelayUs = 50'000ULL;         // 100 ms RTT -> BDP = 1.25 MB
  fwd.queueCapacityBytes = 1500 * 1024;  // ~1.2 BDP
  fwd.randomLossProb = 0.0;              // congestion-limited high-BDP fiber WAN

  LinkConfig rev = fwd;

  // Give enough reorder/send buffer for > 1 BDP (2048 msgs / 4 MB).
  RudpConfig cfg;
  cfg.maxReorderMessagesPerChannel = 2048;
  cfg.maxReorderBytesPerChannel = 4 * 1024 * 1024;

  SingleFlowSim sim(fwd, rev, cfg, cfg);
  auto aliceH = std::make_shared<BulkHandler>();
  BOOST_REQUIRE(sim.alice->registerChannel(sim.bAddr, 1, aliceH));

  // Transfer ~10 MB (8200 full-MTU messages).
  const uint32_t TOTAL = 8200;
  uint32_t nextToPush = 0;
  auto pushMore = [&]() {
    while (nextToPush < TOTAL) {
      if (!sim.alice->push(sim.bAddr, 1, makeBulkMsg(nextToPush), true))
        break;
      ++nextToPush;
    }
  };
  aliceH->onWritableCb = pushMore;
  pushMore();

  const uint64_t startUs = sim.nowUs;
  uint64_t peakCwnd = 0;
  sim.runUntil(startUs + 10'000'000ULL, [&]() {
    if (auto st = sim.alice->transportStatsFor(sim.bAddr, 1)) {
      peakCwnd = std::max(peakCwnd, st->cwndBytes);
    }
    return sim.bobL.accepted && sim.bobL.accepted->receivedMsgs == TOTAL;
  });

  BOOST_REQUIRE(sim.bobL.accepted);
  BOOST_REQUIRE_EQUAL(sim.bobL.accepted->receivedMsgs, TOTAL);
  BOOST_TEST(!sim.bobL.accepted->orderError);

  const double elapsedSec = static_cast<double>(sim.nowUs - startUs) / 1e6;
  const double goodputMbps =
    (static_cast<double>(sim.bobL.accepted->receivedBytes) * 8.0) /
    (elapsedSec * 1e6);
  auto st = sim.alice->transportStatsFor(sim.bAddr, 1);
  BOOST_REQUIRE(st.has_value());

  BOOST_TEST_MESSAGE("100Mbps/100ms WAN: elapsed="
                     << elapsedSec << "s goodput=" << goodputMbps
                     << "Mbps peakCwnd=" << peakCwnd
                     << " lost=" << st->packetsLost
                     << " retx=" << st->packetsRetransmitted);

  BOOST_TEST(peakCwnd >= 400'000u);
  BOOST_TEST(goodputMbps >= 45.0);
  BOOST_TEST(sim.aliceL.abuses.empty());
  BOOST_TEST(sim.bobL.abuses.empty());
}

// ---------------------------------------------------------------------------
// 4. Lossy link (5% random loss, 40 ms RTT): clean recovery, no storm
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpV1LossyLinkRecoveryAndEfficiency) {
  LinkConfig fwd;
  fwd.bandwidthBps = 20'000'000ULL;
  fwd.oneWayDelayUs = 20'000ULL; // 40 ms RTT
  fwd.queueCapacityBytes = 512 * 1024;
  fwd.randomLossProb = 0.05;     // 5% sustained random loss
  fwd.rngSeed = 0x555555;

  LinkConfig rev = fwd;
  rev.randomLossProb = 0.02;     // 2% ACK loss too!
  rev.rngSeed = 0x666666;

  SingleFlowSim sim(fwd, rev);
  auto aliceH = std::make_shared<BulkHandler>();
  BOOST_REQUIRE(sim.alice->registerChannel(sim.bAddr, 1, aliceH));

  const uint32_t TOTAL = 800; // ~977 KB
  uint32_t nextToPush = 0;
  auto pushMore = [&]() {
    while (nextToPush < TOTAL) {
      if (!sim.alice->push(sim.bAddr, 1, makeBulkMsg(nextToPush), true))
        break;
      ++nextToPush;
    }
  };
  aliceH->onWritableCb = pushMore;
  pushMore();

  const uint64_t startUs = sim.nowUs;
  sim.runUntil(startUs + 15'000'000ULL, [&]() {
    return sim.bobL.accepted && sim.bobL.accepted->receivedMsgs == TOTAL;
  });

  BOOST_REQUIRE(sim.bobL.accepted);
  BOOST_REQUIRE_EQUAL(sim.bobL.accepted->receivedMsgs, TOTAL);
  BOOST_TEST(!sim.bobL.accepted->orderError);

  auto st = sim.alice->transportStatsFor(sim.bAddr, 1);
  BOOST_REQUIRE(st.has_value());
  BOOST_TEST_MESSAGE("5% loss test: elapsed="
                     << (sim.nowUs - startUs) / 1e6
                     << "s pktsSent=" << st->packetsSent
                     << " retx=" << st->packetsRetransmitted
                     << " rDrops=" << sim.fwd.randomDrops);

  // Under 5% loss, total packets sent should be close to TOTAL / 0.95 (~842),
  // well below 1.25 * TOTAL (proving selective range-ACK retransmission).
  BOOST_TEST(st->packetsSent <= static_cast<uint64_t>(TOTAL * 1.25));
  BOOST_TEST(sim.aliceL.abuses.empty());
  BOOST_TEST(sim.bobL.abuses.empty());
}

// ---------------------------------------------------------------------------
// 5. Mild packet reordering (1-2 slots) must NOT trigger false loss
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpV1ReorderingToleranceNoFalseLoss) {
  LinkConfig fwd;
  fwd.bandwidthBps = 50'000'000ULL;
  fwd.oneWayDelayUs = 20'000ULL; // 40 ms RTT
  fwd.queueCapacityBytes = 512 * 1024;
  // Delay every 5th packet by 300 us — reorders by ~1-2 packets at 50 Mbps
  // (serialization ~200us/pkt), safely inside kPacketThreshold = 3 and
  // timeThreshold = 45ms.
  fwd.reorderEveryN = 5;
  fwd.reorderDelayUs = 300ULL;

  LinkConfig rev = fwd;
  rev.reorderEveryN = 0;

  SingleFlowSim sim(fwd, rev);
  auto aliceH = std::make_shared<BulkHandler>();
  BOOST_REQUIRE(sim.alice->registerChannel(sim.bAddr, 1, aliceH));

  const uint32_t TOTAL = 200;
  uint32_t nextToPush = 0;
  auto pushMore = [&]() {
    while (nextToPush < TOTAL) {
      if (!sim.alice->push(sim.bAddr, 1, makeBulkMsg(nextToPush), true))
        break;
      ++nextToPush;
    }
  };
  aliceH->onWritableCb = pushMore;
  pushMore();

  const uint64_t startUs = sim.nowUs;
  sim.runUntil(startUs + 5'000'000ULL, [&]() {
    return sim.bobL.accepted && sim.bobL.accepted->receivedMsgs == TOTAL;
  });

  BOOST_REQUIRE(sim.bobL.accepted);
  BOOST_REQUIRE_EQUAL(sim.bobL.accepted->receivedMsgs, TOTAL);
  BOOST_TEST(!sim.bobL.accepted->orderError);

  auto st = sim.alice->transportStatsFor(sim.bAddr, 1);
  BOOST_REQUIRE(st.has_value());
  BOOST_TEST_MESSAGE("Reorder test: lost=" << st->packetsLost
                                           << " retx=" << st->packetsRetransmitted);
  BOOST_TEST(st->packetsLost == 0u);
  BOOST_TEST(st->packetsRetransmitted == 0u);
}

// ---------------------------------------------------------------------------
// 6. Tail loss: dropping the LAST packet of a burst recovers swiftly via PTO
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpV1TailLossPtoRecovery) {
  LinkConfig link;
  link.bandwidthBps = 50'000'000ULL;
  link.oneWayDelayUs = 20'000ULL; // 40 ms RTT
  link.queueCapacityBytes = 512 * 1024;

  SingleFlowSim sim(link, link);
  auto aliceH = std::make_shared<BulkHandler>();
  BOOST_REQUIRE(sim.alice->registerChannel(sim.bAddr, 1, aliceH));

  // Packet 1 is HS_OPEN, packets 2..6 are the 5 full-MTU messages.
  // Drop packet 6 (the very last data packet — tail loss!).
  sim.dropFwdPredicate = [](size_t idx) { return idx == 6; };

  for (uint32_t i = 0; i < 5; ++i) {
    BOOST_REQUIRE(sim.alice->push(sim.bAddr, 1, makeBulkMsg(i), true));
  }

  const uint64_t startUs = sim.nowUs;
  sim.runUntil(startUs + 2'000'000ULL, [&]() {
    return sim.bobL.accepted && sim.bobL.accepted->receivedMsgs == 5;
  });

  BOOST_REQUIRE(sim.bobL.accepted);
  BOOST_REQUIRE_EQUAL(sim.bobL.accepted->receivedMsgs, 5u);
  BOOST_TEST(!sim.bobL.accepted->orderError);

  // Must recover in well under 500 ms (40 ms RTT + ~150 ms PTO + 40 ms RTT).
  const uint64_t elapsedUs = sim.nowUs - startUs;
  auto st = sim.alice->transportStatsFor(sim.bAddr, 1);
  BOOST_REQUIRE(st.has_value());
  BOOST_TEST_MESSAGE("Tail loss recovery: elapsed=" << elapsedUs
                                                    << "us ptoCount=" << st->ptoCount);
  BOOST_TEST(elapsedUs < 500'000u);
  BOOST_TEST(st->ptoCount >= 1u);
}

// ---------------------------------------------------------------------------
// 7. Multi-range SACK recovery: drop 5 non-adjacent packets out of 30;
//    only the 5 dropped packets should be retransmitted.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpV1MultiRangeAckEncoding) {
  LinkConfig link;
  link.bandwidthBps = 100'000'000ULL;
  link.oneWayDelayUs = 20'000ULL; // 40 ms RTT
  link.queueCapacityBytes = 1024 * 1024;

  SingleFlowSim sim(link, link);
  auto aliceH = std::make_shared<BulkHandler>();
  BOOST_REQUIRE(sim.alice->registerChannel(sim.bAddr, 1, aliceH));

  // Drop 5 non-adjacent forward packets (creates multiple disjoint SACK holes).
  sim.dropFwdPredicate = [](size_t idx) {
    return idx == 3 || idx == 7 || idx == 12 || idx == 18 || idx == 25;
  };

  const uint32_t TOTAL = 30;
  for (uint32_t i = 0; i < TOTAL; ++i) {
    BOOST_REQUIRE(sim.alice->push(sim.bAddr, 1, makeBulkMsg(i), true));
  }

  const uint64_t startUs = sim.nowUs;
  sim.runUntil(startUs + 2'000'000ULL, [&]() {
    return sim.bobL.accepted && sim.bobL.accepted->receivedMsgs == TOTAL;
  });

  BOOST_REQUIRE(sim.bobL.accepted);
  BOOST_REQUIRE_EQUAL(sim.bobL.accepted->receivedMsgs, TOTAL);
  BOOST_TEST(!sim.bobL.accepted->orderError);

  auto st = sim.alice->transportStatsFor(sim.bAddr, 1);
  BOOST_REQUIRE(st.has_value());
  BOOST_TEST_MESSAGE("Multi-range SACK: sent=" << st->packetsSent
                                               << " retx=" << st->packetsRetransmitted);
  // Exactly 5 dropped packets → retransmissions should be ~5 (no Go-Back-N!).
  BOOST_TEST(st->packetsRetransmitted >= 5u);
  BOOST_TEST(st->packetsRetransmitted <= 7u);
}

// ---------------------------------------------------------------------------
// 8. End-to-end RudpStream flow control (rwnd + ZWP + proactive window update)
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpV1RudpStreamFlowControlSlowReader) {
  boost::asio::io_context io;

  struct StreamListener : public Rudp::Listener {
    std::function<void(const SockAddr&, const Bytes&)> sendCb;
    std::shared_ptr<RudpStream> inbound;
    std::vector<Rudp::AbuseSignal> abuses;
    void onSend(const SockAddr& peer, const Bytes& bytes) override {
      if (sendCb)
        sendCb(peer, bytes);
    }
    std::shared_ptr<Rudp::ChannelHandler> onAccept(const SockAddr&,
                                                   uint32_t) override {
      return inbound;
    }
    void onAbuse(const SockAddr&, uint32_t, Rudp::AbuseSignal s) override {
      abuses.push_back(s);
    }
  };

  LinkConfig link;
  link.bandwidthBps = 50'000'000ULL;
  link.oneWayDelayUs = 10'000ULL; // 20 ms RTT
  link.queueCapacityBytes = 512 * 1024;
  DirectionalBottleNeck fwd(link), rev(link);
  std::priority_queue<SimPacket, std::vector<SimPacket>, std::greater<>> pq;
  uint64_t nowUs = 1'000'000ULL;
  uint64_t seq = 0;

  StreamListener aliceL, bobL;
  RudpConfig cfg;
  cfg.channelInactivityTimeout = std::chrono::seconds(2);
  cfg.rngSeed = 0xF1001;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xF1002;
  Rudp bob(&bobL, cfg);

  SockAddr aAddr = makeAddr(21000), bAddr = makeAddr(21001);
  aliceL.sendCb = [&](const SockAddr&, const Bytes& bytes) {
    if (auto arr = fwd.enqueue(nowUs, bytes.size()))
      pq.push({*arr, ++seq, 0, true, aAddr, bytes});
  };
  bobL.sendCb = [&](const SockAddr&, const Bytes& bytes) {
    if (auto arr = rev.enqueue(nowUs, bytes.size()))
      pq.push({*arr, ++seq, 0, false, bAddr, bytes});
  };

  auto aliceStream = std::make_shared<RudpStream>(io.get_executor());
  auto bobStream = std::make_shared<RudpStream>(io.get_executor());
  // Tight 16 KB receive buffer on Bob!
  constexpr size_t BOB_RECV_LIMIT = 16 * 1024;
  bobStream->setMaxReceiveBufferBytes(BOB_RECV_LIMIT);
  bobL.inbound = bobStream;

  BOOST_REQUIRE(alice.registerChannel(bAddr, 1, aliceStream));

  // Alice writes 200 KB of patterned data.
  constexpr size_t TOTAL_BYTES = 200 * 1024;
  std::vector<uint8_t> txData(TOTAL_BYTES);
  for (size_t i = 0; i < TOTAL_BYTES; ++i) {
    txData[i] = static_cast<uint8_t>((i * 31 + 7) & 0xFF);
  }
  bool writeDone = false;
  boost::system::error_code writeEc;
  size_t writeLen = 0;
  aliceStream->async_write_some(
    boost::asio::buffer(txData),
    [&](boost::system::error_code ec, size_t n) {
      writeDone = true;
      writeEc = ec;
      writeLen = n;
    });

  auto stepUntil = [&](uint64_t targetUs, const std::function<bool()>& stop) {
    alice.tick(nowUs);
    bob.tick(nowUs);
    while (nowUs < targetUs && !stop()) {
      uint64_t nextT = targetUs;
      if (!pq.empty())
        nextT = std::min(nextT, pq.top().arriveUs);
      if (alice.nextDeadlineUs() > 0)
        nextT = std::min(nextT, alice.nextDeadlineUs());
      if (bob.nextDeadlineUs() > 0)
        nextT = std::min(nextT, bob.nextDeadlineUs());
      if (nextT < nowUs)
        nextT = nowUs;
      nowUs = nextT;

      while (!pq.empty() && pq.top().arriveUs <= nowUs) {
        auto sp = pq.top();
        pq.pop();
        if (sp.aToB)
          feedPacket(bob, sp.from, sp.bytes, nowUs);
        else
          feedPacket(alice, sp.from, sp.bytes, nowUs);
      }
      if (alice.nextDeadlineUs() <= nowUs)
        alice.tick(nowUs);
      if (bob.nextDeadlineUs() <= nowUs)
        bob.tick(nowUs);
      io.restart();
      io.poll();
    }
  };

  // Phase 1: Bob does NOT read for 2.5 seconds (> channelInactivityTimeout=2s!).
  // Flow control must cap Bob's buffered bytes at <= BOB_RECV_LIMIT, AND ZWP
  // probes must keep the channel alive past the 2-second inactivity timeout!
  stepUntil(nowUs + 2'500'000ULL, []() { return false; });

  BOOST_TEST(alice.isEstablished(bAddr, 1));
  BOOST_TEST(bob.isEstablished(aAddr, 1));
  BOOST_TEST(bobStream->available() > 0u);
  BOOST_TEST(bobStream->available() <= BOB_RECV_LIMIT);
  BOOST_TEST(aliceL.abuses.empty());
  BOOST_TEST(bobL.abuses.empty());

  // Phase 2: Bob drains in 4 KB chunks until all 200 KB arrive.
  std::vector<uint8_t> rxData;
  rxData.reserve(TOTAL_BYTES);
  std::array<uint8_t, 4096> chunk{};
  bool readInFlight = false;

  std::function<void()> startNextRead = [&]() {
    if (rxData.size() >= TOTAL_BYTES || readInFlight)
      return;
    readInFlight = true;
    bobStream->async_read_some(
      boost::asio::buffer(chunk),
      [&](boost::system::error_code ec, size_t n) {
        readInFlight = false;
        BOOST_REQUIRE(!ec);
        rxData.insert(rxData.end(), chunk.data(), chunk.data() + n);
        if (rxData.size() < TOTAL_BYTES)
          startNextRead();
      });
  };
  startNextRead();

  stepUntil(nowUs + 5'000'000ULL,
            [&]() { return rxData.size() >= TOTAL_BYTES && writeDone; });

  BOOST_REQUIRE(writeDone);
  BOOST_TEST(!writeEc);
  BOOST_TEST(writeLen == TOTAL_BYTES);
  BOOST_REQUIRE_EQUAL(rxData.size(), TOTAL_BYTES);
  BOOST_TEST(rxData == txData);
  BOOST_TEST(aliceL.abuses.empty());
  BOOST_TEST(bobL.abuses.empty());
}

// ---------------------------------------------------------------------------
// 9. Competing flows fairness over a shared 20 Mbps / 40 ms RTT bottleneck
//    Flow 2 joins 1 second after Flow 1 has saturated the link.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpV1CompetingFlowsFairness) {
  LinkConfig fwdCfg;
  fwdCfg.bandwidthBps = 20'000'000ULL;    // 20 Mbps shared bottleneck
  fwdCfg.oneWayDelayUs = 20'000ULL;       // 40 ms RTT -> BDP = 100 KB
  fwdCfg.queueCapacityBytes = 128 * 1024; // ~1.25 BDP tail-drop

  LinkConfig revCfg = fwdCfg;
  revCfg.queueCapacityBytes = 512 * 1024;

  DirectionalBottleNeck sharedFwd(fwdCfg);
  DirectionalBottleNeck sharedRev(revCfg);
  std::priority_queue<SimPacket, std::vector<SimPacket>, std::greater<>> pq;
  uint64_t nowUs = 1'000'000ULL;
  uint64_t seq = 0;

  struct Flow {
    BulkListener aL, bL;
    std::unique_ptr<Rudp> a, b;
    std::shared_ptr<BulkHandler> aH;
    SockAddr aAddr, bAddr;
    uint32_t nextIdx = 0;
    uint64_t bytesAtJoin = 0;
    bool active = false;
  };

  Flow flows[2];
  for (size_t i = 0; i < 2; ++i) {
    flows[i].aAddr = makeAddr(static_cast<uint16_t>(22000 + i * 2));
    flows[i].bAddr = makeAddr(static_cast<uint16_t>(22001 + i * 2));
    RudpConfig ac, bc;
    ac.rngSeed = 0xFA10 + i * 2;
    bc.rngSeed = 0xFA11 + i * 2;
    flows[i].a = std::make_unique<Rudp>(&flows[i].aL, ac);
    flows[i].b = std::make_unique<Rudp>(&flows[i].bL, bc);
    flows[i].aL.sendCb = [&, i](const SockAddr&, const Bytes& bytes) {
      if (auto arr = sharedFwd.enqueue(nowUs, bytes.size()))
        pq.push({*arr, ++seq, i, true, flows[i].aAddr, bytes});
    };
    flows[i].bL.sendCb = [&, i](const SockAddr&, const Bytes& bytes) {
      if (auto arr = sharedRev.enqueue(nowUs, bytes.size()))
        pq.push({*arr, ++seq, i, false, flows[i].bAddr, bytes});
    };
  }

  auto topUp = [&](size_t i) {
    if (!flows[i].active)
      return;
    while (flows[i].a->push(flows[i].bAddr, 1, makeBulkMsg(flows[i].nextIdx),
                            true)) {
      ++flows[i].nextIdx;
    }
  };

  auto startFlow = [&](size_t i) {
    flows[i].active = true;
    flows[i].aH = std::make_shared<BulkHandler>();
    flows[i].aH->onWritableCb = [&, i]() { topUp(i); };
    BOOST_REQUIRE(flows[i].a->registerChannel(flows[i].bAddr, 1, flows[i].aH));
    topUp(i);
    flows[i].a->tick(nowUs);
    flows[i].b->tick(nowUs);
  };

  auto runUntil = [&](uint64_t endUs) {
    while (nowUs < endUs) {
      uint64_t nextT = endUs;
      if (!pq.empty())
        nextT = std::min(nextT, pq.top().arriveUs);
      for (size_t i = 0; i < 2; ++i) {
        if (!flows[i].active)
          continue;
        if (flows[i].a->nextDeadlineUs() > 0)
          nextT = std::min(nextT, flows[i].a->nextDeadlineUs());
        if (flows[i].b->nextDeadlineUs() > 0)
          nextT = std::min(nextT, flows[i].b->nextDeadlineUs());
      }
      if (nextT < nowUs)
        nextT = nowUs;
      nowUs = nextT;

      while (!pq.empty() && pq.top().arriveUs <= nowUs) {
        auto sp = pq.top();
        pq.pop();
        auto& f = flows[sp.dstFlow];
        if (sp.aToB)
          feedPacket(*f.b, sp.from, sp.bytes, nowUs);
        else
          feedPacket(*f.a, sp.from, sp.bytes, nowUs);
      }
      for (size_t i = 0; i < 2; ++i) {
        if (!flows[i].active)
          continue;
        if (flows[i].a->nextDeadlineUs() <= nowUs)
          flows[i].a->tick(nowUs);
        if (flows[i].b->nextDeadlineUs() <= nowUs)
          flows[i].b->tick(nowUs);
        topUp(i);
      }
    }
  };

  // Flow 0 runs alone for 1.5 s to saturate the 20 Mbps pipe.
  startFlow(0);
  runUntil(nowUs + 1'500'000ULL);
  BOOST_REQUIRE(flows[0].bL.accepted);

  // Flow 1 joins; measure both flows over the next 8 seconds of competition.
  startFlow(1);
  // Warm up 1 s after join so Flow 1 finishes slow start, then measure 7 s.
  runUntil(nowUs + 1'000'000ULL);
  BOOST_REQUIRE(flows[1].bL.accepted);
  const uint64_t f0Start = flows[0].bL.accepted->receivedBytes;
  const uint64_t f1Start = flows[1].bL.accepted->receivedBytes;
  const uint64_t mStart = nowUs;

  runUntil(nowUs + 7'000'000ULL);

  const double dt = static_cast<double>(nowUs - mStart) / 1e6;
  const double mbps0 =
    static_cast<double>(flows[0].bL.accepted->receivedBytes - f0Start) * 8.0 /
    (dt * 1e6);
  const double mbps1 =
    static_cast<double>(flows[1].bL.accepted->receivedBytes - f1Start) * 8.0 /
    (dt * 1e6);
  const double totalMbps = mbps0 + mbps1;
  const double jain =
    ((mbps0 + mbps1) * (mbps0 + mbps1)) / (2.0 * (mbps0 * mbps0 + mbps1 * mbps1));

  BOOST_TEST_MESSAGE("Fairness test (20Mbps shared): flow0="
                     << mbps0 << "Mbps flow1=" << mbps1
                     << "Mbps total=" << totalMbps << "Mbps Jain=" << jain);

  BOOST_TEST(!flows[0].bL.accepted->orderError);
  BOOST_TEST(!flows[1].bL.accepted->orderError);
  BOOST_TEST(totalMbps >= 14.0); // >= 70% link utilization
  BOOST_TEST(jain >= 0.85);      // strong fairness between competing CUBIC flows
  BOOST_TEST(std::min(mbps0, mbps1) >= 4.0);
}

// ---------------------------------------------------------------------------
// 10. Version gate: v0 wire packets are cleanly dropped by v1
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpV1RejectsV0PacketsCleanly) {
  BulkListener bobL;
  Rudp bob(&bobL);
  SockAddr aAddr = makeAddr(23000);

  // Build a v0 HS_OPEN packet.
  Bytes body;
  body.resize(25);
  minx::Buffer fb(body);
  fb.put<uint32_t>(1);
  fb.put<uint8_t>(Rudp::HS_OPEN);
  fb.put<uint64_t>(0x1234567890ABCDEFULL);
  fb.put<uint32_t>(0xFFFFFFFFu);
  fb.put<uint32_t>(0xFFFFFFFFu);
  body.resize(fb.getSize() + 4);

  bob.onPacket(aAddr, Rudp::KEY_V0_HANDSHAKE, body, 1000);
  bob.onPacket(aAddr, Rudp::KEY_V0_CHANNEL, body, 1000);

  BOOST_TEST(bob.peerCount() == 0u);
  BOOST_TEST(!bobL.accepted);
  BOOST_TEST(bobL.abuses.empty());
}

// A graceful close gives a slow peer all the bytes. Its timeout ends a channel
// whose peer takes nothing, and not one whose peer takes the bytes slowly.
BOOST_AUTO_TEST_CASE(TestRudpV1GracefulCloseGivesASlowPeerAllBytes) {
  LinkConfig link;
  link.bandwidthBps = 1'000'000ULL;  // 1 Mbit/s
  link.oneWayDelayUs = 25'000ULL;    // 50 ms RTT
  link.queueCapacityBytes = 64 * 1024;

  SingleFlowSim sim(link, link);
  auto aliceH = std::make_shared<BulkHandler>();
  BOOST_REQUIRE(sim.alice->registerChannel(sim.bAddr, 1, aliceH));

  // 1.2 MB fit in the send buffer, and take about 10 s on this link.
  const uint32_t TOTAL = 1000;
  for (uint32_t i = 0; i < TOTAL; ++i)
    BOOST_REQUIRE(sim.alice->push(sim.bAddr, 1, makeBulkMsg(i), true));

  const uint64_t startUs = sim.nowUs;
  sim.runUntil(startUs + 1'000'000ULL, [&]() {
    return sim.alice->isEstablished(sim.bAddr, 1);
  });
  BOOST_REQUIRE(sim.alice->isEstablished(sim.bAddr, 1));

  // The timeout that CES gives (kRudpStreamCloseTimeout).
  sim.alice->closeChannel(sim.bAddr, 1, Rudp::CloseReason::APPLICATION,
                          std::chrono::seconds(3));
  sim.runUntil(startUs + 60'000'000ULL, [&]() {
    return sim.bobL.accepted && sim.bobL.accepted->closed;
  });

  BOOST_REQUIRE(sim.bobL.accepted);
  BOOST_TEST(sim.bobL.accepted->closed);
  BOOST_TEST(aliceH->closed);
  BOOST_TEST(!sim.bobL.accepted->orderError);
  BOOST_TEST(sim.bobL.accepted->receivedMsgs == TOTAL);
}

BOOST_AUTO_TEST_SUITE_END()
