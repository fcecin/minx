#include <minx/blog.h>
LOG_MODULE_DISABLED("rudp")

#include <minx/rudp/rudp.h>

#include <minx/buffer.h>
#include <minx/minx.h> // for Minx::banAddress on the abuse-feedback path

#include <crc32c/crc32c.h>

#include <algorithm>
#include <cmath>
#include <limits>
#include <span>

namespace minx {

namespace {

// Bumps Rudp::dispatchDepth_ for a ChannelHandler callback so a re-entrant
// closeChannel()/gc() defers teardown instead of freeing state a dispatch
// loop still holds. Balanced on scope exit.
struct DepthGuard {
  unsigned& depth;
  explicit DepthGuard(unsigned& d) : depth(d) { ++depth; }
  ~DepthGuard() { --depth; }
  DepthGuard(const DepthGuard&) = delete;
  DepthGuard& operator=(const DepthGuard&) = delete;
};

// 32-bit sequence / packet numbers close before wraparound; upper layer reopens.
constexpr uint32_t SEQNO_CLOSE_THRESHOLD = 0xFFFF0000u;

// Time / scaling constants.
constexpr uint64_t USEC_PER_SEC = 1'000'000ULL;
constexpr uint64_t TOKEN_SCALE = USEC_PER_SEC;

// RFC 9002 recovery & RTT constants.
constexpr uint64_t INITIAL_RTT_US = 100'000ULL;          // 100 ms
constexpr uint64_t TIMER_GRANULARITY_US = 1'000ULL;      // 1 ms
constexpr uint64_t DEFAULT_MAX_ACK_DELAY_US = 25'000ULL; // 25 ms
constexpr uint32_t PACKET_THRESHOLD = 3;                 // RFC 9002 kPacketThreshold
constexpr uint64_t MAX_PTO_US = 10'000'000ULL;           // 10 s PTO backoff ceiling
constexpr uint64_t ACK_DELAY_UNIT_US = 16ULL;            // wire ack_delay granularity

// RFC 9438 CUBIC & pacing constants.
constexpr uint64_t MSS = Rudp::MAX_PACKET_SIZE;         // 1280 bytes
constexpr uint64_t INITIAL_CWND = 10 * MSS;             // IW10 = 12,800 bytes
constexpr uint64_t MIN_CWND = 2 * MSS;                  // 2,560 bytes
constexpr uint64_t MAX_CWND = 64ULL * 1024 * 1024;      // 64 MB safety ceiling
constexpr double CUBIC_BETA = 0.7;
constexpr double CUBIC_FAST_CONVERGENCE_FACTOR = 0.85;  // (1 + beta) / 2
constexpr double CUBIC_C = 0.4;
constexpr double CUBIC_ALPHA_AIMD = 3.0 * (1.0 - CUBIC_BETA) / (1.0 + CUBIC_BETA);

// RFC 9406 HyStart++ slow-start exit constants.
constexpr uint32_t HYSTART_MIN_RTT_SAMPLES = 8;
constexpr uint64_t HYSTART_MIN_RTT_THRESH_US = 4'000ULL;   // 4 ms
constexpr uint64_t HYSTART_MAX_RTT_THRESH_US = 16'000ULL;  // 16 ms
constexpr uint64_t HYSTART_CSS_GROWTH_DIVISOR = 4;
constexpr uint32_t HYSTART_CSS_ROUNDS = 5;
constexpr uint64_t HYSTART_MIN_CWND = 16 * MSS;

// Per-call send burst cap so one wakeup never starves other channels or
// overwhelms the kernel UDP SNDBUF in a single synchronous burst.
constexpr size_t MAX_PACKETS_PER_EMIT = 64;

// Zero-window probe bounds.
constexpr uint64_t ZWP_MIN_US = 100'000ULL;  // 100 ms
constexpr uint64_t ZWP_MAX_US = 2'000'000ULL; // 2 s

// When an HS_CLOSE goes out again, counted from the first one.
constexpr uint64_t CLOSE_AGAIN_US[] = {250'000ULL, 2'000'000ULL};

// Wire body sizes (excluding 8-byte stdext routing key and 4-byte CRC trailer).
constexpr size_t HANDSHAKE_HEADER_SIZE = 4 + 1;
// channel_id(4) + kind(1) + nonce(8) + rate(4) + burst(4) + init_max_data(4) +
// init_rwnd_msgs(2) + max_ack_delay_units(2)
constexpr size_t HANDSHAKE_OPEN_BODY_SIZE = HANDSHAKE_HEADER_SIZE + 8 + 4 + 4 + 4 + 2 + 2; // 29
// HS_ACCEPT adds session_token(8) binding ACCEPT to OPEN's initiator nonce.
constexpr size_t HANDSHAKE_ACCEPT_BODY_SIZE = HANDSHAKE_OPEN_BODY_SIZE + 8; // 37
// channel_id(4) + kind(1) + session_token(8)
constexpr size_t HANDSHAKE_CLOSE_BODY_SIZE = HANDSHAKE_HEADER_SIZE + 8; // 13
// channel_id(4) + token(8) + pkt_num(4) + flags(1) + max_data(8) + rwnd_msgs(2) + solid_ack(4) + reliable_count(1)
constexpr size_t CHANNEL_FIXED_BODY_HEADER = Rudp::CHANNEL_HEADER_SIZE - MinxStdExtensions::KEY_SIZE; // 32

constexpr uint64_t NO_DEADLINE = std::numeric_limits<uint64_t>::max();

} // namespace

// ===========================================================================
// CRC32C wire integrity
// ===========================================================================

static uint32_t computeCrc32cOverKeyAndBody(
    uint64_t key, const uint8_t* body, size_t bodyLen) {
  Bytes keyBytes;
  keyBytes.resize(MinxStdExtensions::KEY_SIZE);
  Buffer kb(keyBytes);
  kb.put<uint64_t>(key);
  uint32_t acc = ::crc32c_value(
    reinterpret_cast<const uint8_t*>(keyBytes.data()),
    MinxStdExtensions::KEY_SIZE);
  if (bodyLen > 0)
    acc = ::crc32c_extend(acc, body, bodyLen);
  return acc;
}

static void appendCrc32cTrailer(Bytes& pkt) {
  const auto* data = reinterpret_cast<const uint8_t*>(pkt.data());
  uint32_t crc = ::crc32c_value(data, pkt.size());
  const size_t oldSize = pkt.size();
  pkt.resize(oldSize + Rudp::CRC_SIZE);
  Buffer tail(pkt);
  tail.setWritePos(oldSize);
  tail.put<uint32_t>(crc);
}

// Zero-copy verification: returns a span over the body (without the 4-byte
// trailer) on success, or std::nullopt on too-short / CRC mismatch.
static std::optional<std::span<const uint8_t>> verifyCrc32cTrailer(
    uint64_t key, const Bytes& payload) {
  if (payload.size() < Rudp::CRC_SIZE)
    return std::nullopt;
  const size_t bodyLen = payload.size() - Rudp::CRC_SIZE;
  const auto* data = reinterpret_cast<const uint8_t*>(payload.data());
  const uint32_t expected = computeCrc32cOverKeyAndBody(key, data, bodyLen);
  ConstBuffer tail(payload);
  tail.setReadPos(bodyLen);
  const uint32_t got = tail.get<uint32_t>();
  if (expected != got)
    return std::nullopt;
  return std::span<const uint8_t>(data, bodyLen);
}

static std::vector<char> readSliceBytes(ConstBuffer& buf, size_t len) {
  const size_t start = buf.getReadPos();
  const auto backing = buf.getBackingSpan();
  const char* first = reinterpret_cast<const char*>(backing.data() + start);
  std::vector<char> result(first, first + len);
  buf.setReadPos(start + len);
  return result;
}

// ===========================================================================
// RxAckTracker — disjoint descending packet-number intervals
// ===========================================================================

std::pair<bool, bool> Rudp::RxAckTracker::record(uint32_t pktNum,
                                                 uint64_t nowUs,
                                                 uint32_t curOutPktNum) {
  if (pktNum < prunedFloor) {
    return {false, false};
  }
  if (ranges.empty()) {
    ranges.push_back(Range{pktNum, pktNum, curOutPktNum});
    largestPkt = pktNum;
    largestPktTimeUs = nowUs;
    return {true, false};
  }

  // O(1) hot path: strictly next in-order packet.
  const uint64_t topHigh = ranges[0].second;
  if (static_cast<uint64_t>(pktNum) == topHigh + 1) {
    ranges[0].second = pktNum;
    ranges[0].dirtyAtPkt = curOutPktNum;
    largestPkt = pktNum;
    largestPktTimeUs = nowUs;
    return {true, false};
  }

  // Jump ahead of highest seen → gap created.
  if (pktNum > ranges[0].second) {
    ranges.insert(ranges.begin(), Range{pktNum, pktNum, curOutPktNum});
    if (ranges.size() > MAX_TRACKED_RANGES) {
      ranges.resize(MAX_TRACKED_RANGES);
    }
    largestPkt = pktNum;
    largestPktTimeUs = nowUs;
    return {true, true};
  }

  // Out-of-order or duplicate (pktNum <= ranges[0].second).
  for (size_t i = 0; i < ranges.size(); ++i) {
    auto& r = ranges[i];
    if (pktNum >= r.first && pktNum <= r.second) {
      return {false, false}; // duplicate
    }
    if (static_cast<uint64_t>(pktNum) == static_cast<uint64_t>(r.second) + 1) {
      r.second = pktNum;
      r.dirtyAtPkt = curOutPktNum;
      // Merge with previous (higher) range if now adjacent.
      if (i > 0 && static_cast<uint64_t>(pktNum) + 1 == ranges[i - 1].first) {
        ranges[i - 1].first = r.first;
        ranges[i - 1].dirtyAtPkt = curOutPktNum;
        ranges.erase(ranges.begin() + static_cast<std::ptrdiff_t>(i));
      }
      return {true, true};
    }
    if (r.first > 0 && pktNum == r.first - 1) {
      r.first = pktNum;
      r.dirtyAtPkt = curOutPktNum;
      // Merge with next (lower) range if now adjacent.
      if (i + 1 < ranges.size() &&
          static_cast<uint64_t>(ranges[i + 1].second) + 1 == pktNum) {
        r.first = ranges[i + 1].first;
        ranges.erase(ranges.begin() + static_cast<std::ptrdiff_t>(i + 1));
      }
      return {true, true};
    }
    if (pktNum > r.second) {
      ranges.insert(ranges.begin() + static_cast<std::ptrdiff_t>(i),
                    Range{pktNum, pktNum, curOutPktNum});
      if (ranges.size() > MAX_TRACKED_RANGES) {
        ranges.resize(MAX_TRACKED_RANGES);
      }
      return {true, true};
    }
  }

  // Below all tracked ranges.
  if (ranges.size() < MAX_TRACKED_RANGES) {
    ranges.push_back(Range{pktNum, pktNum, curOutPktNum});
    return {true, true};
  }
  return {false, false};
}

void Rudp::RxAckTracker::pruneAckedBy(uint32_t ackedOutPktNum,
                                      uint32_t ackMinEncoded,
                                      uint32_t ackLargest) {
  // Always keep ranges[0] (the highest/active range). Sweep lower ranges from
  // lowest to highest and erase only ranges that were completely covered by
  // the wire ACK bounds [ackMinEncoded, ackLargest] and unmodified since
  // `ackedOutPktNum` was serialized.
  for (size_t i = ranges.size(); i-- > 1;) {
    const auto& r = ranges[i];
    if (r.dirtyAtPkt <= ackedOutPktNum && r.first >= ackMinEncoded &&
        r.second <= ackLargest) {
      if (i + 1 == ranges.size()) {
        const uint32_t nextFloor =
          (r.second < std::numeric_limits<uint32_t>::max())
            ? (r.second + 1)
            : r.second;
        if (nextFloor > prunedFloor) {
          prunedFloor = nextFloor;
        }
      }
      ranges.erase(ranges.begin() + static_cast<std::ptrdiff_t>(i));
    }
  }
}

// ===========================================================================
// Per-channel static token bucket ceiling (optional)
// ===========================================================================

void Rudp::initChannelBucket(ChannelState& cs, uint32_t peerRate,
                             uint32_t peerBurst) {
  const uint32_t localRate = config_.perChannelBytesPerSecond;
  const uint32_t localBurst = config_.perChannelBurstBytes;

  const uint32_t effRate = std::min(localRate, peerRate);
  const uint32_t effBurst = std::min(localBurst, peerBurst);

  const bool unlimited = (effRate == RudpConfig::PER_CHANNEL_UNLIMITED) ||
                         (effBurst == RudpConfig::PER_CHANNEL_UNLIMITED);

  cs.bucketEnabled = !unlimited;
  cs.bucketRateBps = effRate;
  cs.bucketCapacity = effBurst;
  cs.bucketTokensScaled =
    unlimited ? 0 : static_cast<int64_t>(effBurst) * static_cast<int64_t>(TOKEN_SCALE);
  cs.bucketLastRefillUs = currentTimeUs_;

  LOGTRACE << "init bucket" << VAR(localRate) << VAR(peerRate) << VAR(effRate)
           << VAR(localBurst) << VAR(peerBurst) << VAR(effBurst)
           << VAR(cs.bucketEnabled);
}

void Rudp::refillChannelBucket(ChannelState& cs) {
  if (!cs.bucketEnabled)
    return;

  const uint64_t now_us = currentTimeUs_;
  const int64_t cap_scaled =
    static_cast<int64_t>(cs.bucketCapacity) * static_cast<int64_t>(TOKEN_SCALE);

  if (now_us > cs.bucketLastRefillUs && cs.bucketRateBps > 0 &&
      cs.bucketTokensScaled < cap_scaled) {
    const uint64_t dt = now_us - cs.bucketLastRefillUs;
    const uint64_t rate = cs.bucketRateBps;
    const uint64_t deficit =
      static_cast<uint64_t>(cap_scaled - cs.bucketTokensScaled);
    const uint64_t maxUsefulDt = (deficit + rate - 1) / rate;
    if (dt >= maxUsefulDt) {
      cs.bucketTokensScaled = cap_scaled;
    } else {
      cs.bucketTokensScaled += static_cast<int64_t>(rate * dt);
      if (cs.bucketTokensScaled > cap_scaled) {
        cs.bucketTokensScaled = cap_scaled;
      }
    }
  }
  cs.bucketLastRefillUs = now_us;
}

void Rudp::chargeChannelBucket(ChannelState& cs, size_t bytes) {
  if (!cs.bucketEnabled)
    return;

  cs.bucketTokensScaled -=
    static_cast<int64_t>(bytes) * static_cast<int64_t>(TOKEN_SCALE);
}

// ===========================================================================
// Construction / destruction
// ===========================================================================

Rudp::Rudp(Listener* listener, RudpConfig config, Minx* minx)
    : config_(config),
      listener_(listener),
      minx_(minx),
      rng_(config.rngSeed != 0 ? Csprng(config.rngSeed, 0) : Csprng()) {
  assert(listener_ != nullptr && "Rudp: listener must not be null");
  baseTickIntervalUs_ = static_cast<uint64_t>(config_.baseTickInterval.count());
  // baseTickInterval == 0 is the reactive / zero-delay mode (immediate ACKs);
  // otherwise use standard 25 ms delayed ACK (capped by baseTickInterval).
  maxAckDelayUs_ = (baseTickIntervalUs_ == 0)
                     ? 0
                     : std::min<uint64_t>(DEFAULT_MAX_ACK_DELAY_US,
                                          baseTickIntervalUs_);
  channelInactivityUs_ =
    static_cast<uint64_t>(config_.channelInactivityTimeout.count());
  handshakeRetryUs_ =
    static_cast<uint64_t>(config_.handshakeRetryInterval.count());
  LOGTRACE << "Rudp v1" << VAR(HEXU64(KEY_V1_HANDSHAKE))
           << VAR(HEXU64(KEY_V1_CHANNEL)) << VAR(baseTickIntervalUs_);
}

Rudp::~Rudp() {
  LOGTRACE << "~Rudp";
  // Clear rudp_ on any remaining handlers so surviving shared_ptr holders
  // cannot dereference a dangling Rudp*, without firing user callbacks
  // during destruction (callers may have already destroyed callback state).
  for (auto& [_, peerState] : peers_) {
    for (auto& [__, cs] : peerState.channels) {
      if (cs.handler) {
        cs.handler->rudp_ = nullptr;
      }
    }
  }
  peers_.clear();
}

// ===========================================================================
// Inspection helpers
// ===========================================================================

size_t Rudp::channelCount(const SockAddr& peer) const {
  auto it = peers_.find(peer);
  return it == peers_.end() ? 0 : it->second.channels.size();
}

bool Rudp::isEstablished(const SockAddr& peer, uint32_t channel_id) const {
  const auto* cs = findChannel(peer, channel_id);
  return cs && cs->handshakeState == HandshakeState::ESTABLISHED;
}

uint64_t Rudp::sessionToken(const SockAddr& peer, uint32_t channel_id) const {
  const auto* cs = findChannel(peer, channel_id);
  return cs ? cs->sessionToken : 0;
}

std::optional<Rudp::ChannelMetrics>
Rudp::metricsFor(const SockAddr& peer, uint32_t channel_id) const {
  const auto* cs = findChannel(peer, channel_id);
  if (!cs)
    return std::nullopt;
  return cs->metrics;
}

std::optional<Rudp::TransportStats>
Rudp::transportStatsFor(const SockAddr& peer, uint32_t channel_id) const {
  const auto* cs = findChannel(peer, channel_id);
  if (!cs)
    return std::nullopt;
  TransportStats st;
  st.cwndBytes = cs->cwnd;
  st.ssthreshBytes = cs->ssthresh;
  st.bytesInFlight = cs->bytesInFlight;
  st.srttUs = cs->srttUs;
  st.minRttUs = cs->minRttUs;
  st.rttvarUs = cs->rttvarUs;
  st.peerMaxDataBytes = cs->peerMaxDataBytes;
  st.txDataBytes = cs->txDataBytes;
  st.packetsSent = cs->packetsSent;
  st.packetsLost = cs->packetsLost;
  st.packetsRetransmitted = cs->packetsRetransmitted;
  st.ptoCount = cs->totalPtoCount;
  return st;
}

// ===========================================================================
// Channel lifecycle / handlers / abuse / metrics
// ===========================================================================

void Rudp::eraseChannelSilent(const SockAddr& peer, uint32_t channel_id) {
  auto pit = peers_.find(peer);
  if (pit == peers_.end())
    return;
  pit->second.channels.erase(channel_id);
  if (pit->second.channels.empty()) {
    peers_.erase(pit);
  }
}

void Rudp::wireHandler(const SockAddr& peer, uint32_t channel_id,
                       ChannelState& cs,
                       std::shared_ptr<ChannelHandler> handler) {
  handler->rudp_ = this;
  handler->peer_ = peer;
  handler->cid_ = channel_id;
  cs.handler = std::move(handler);
  cs.handlerEstablished = false;
  {
    DepthGuard g(dispatchDepth_);
    cs.handler->onOpened();
  }
}

bool Rudp::registerChannel(const SockAddr& peer, uint32_t channel_id,
                           std::shared_ptr<ChannelHandler> handler) {
  if (findChannel(peer, channel_id) != nullptr) {
    LOGDEBUG << "registerChannel: already registered" << SVAR(peer)
             << VAR(channel_id);
    return false;
  }
  ChannelState* cs = getOrCreateChannel(peer, channel_id);
  if (!cs) {
    return false;
  }
  wireHandler(peer, channel_id, *cs, std::move(handler));
  if (cs->handshakeState == HandshakeState::CLOSED) {
    if (dispatchDepth_ == 0) {
      eraseAndNotifyChannel(peer, channel_id, cs->closeReason);
    }
    return true;
  }
  cs->weInitiated = true;
  if (auto reused = findPendingNonceLocal(peer, channel_id)) {
    cs->nonceLocal = *reused;
  } else {
    cs->nonceLocal = rng_.next();
  }
  cs->handshakeState = HandshakeState::OPEN_SENT;
  cs->handshakeRetries = 0;
  cs->lastHandshakeAttemptUs = currentTimeUs_;
  cs->hasFirstHandshakeSent = false;
  cs->firstHandshakeClockValid = false;
  foldChannelDeadline(*cs);
  return true;
}

std::shared_ptr<Rudp::ChannelHandler>
Rudp::channelHandler(const SockAddr& peer, uint32_t channel_id) const {
  const auto* cs = findChannel(peer, channel_id);
  return cs ? cs->handler : nullptr;
}

void Rudp::reportAbuse(const SockAddr& peer, uint32_t channel_id,
                       AbuseSignal signal) {
  LOGDEBUG << "abuse signal" << SVAR(peer) << VAR(channel_id) << VAR(signal);
  if (minx_) {
    if (isStrongAbuseSignal(signal)) {
      minx_->banAddress(peer.address());
    } else {
      (void)minx_->checkSpam(peer.address(), /*alsoUpdate=*/true);
    }
  }
  {
    DepthGuard g(dispatchDepth_);
    listener_->onAbuse(peer, channel_id, signal);
  }
}

size_t Rudp::channelBufferBytes(const ChannelState& cs) const {
  return cs.reorderBytes + cs.pendingUnreliable.size() + cs.sendBufBytes +
         cs.preEstablishedBytes + cs.rxAppBufferedBytes;
}

void Rudp::updateMemoryIntegral(ChannelState& cs) {
  if (currentTimeUs_ <= cs.metricsLastUpdateUs) {
    cs.metricsLastUpdateUs = currentTimeUs_;
    return;
  }
  const uint64_t dt = currentTimeUs_ - cs.metricsLastUpdateUs;
  const uint64_t buf = static_cast<uint64_t>(channelBufferBytes(cs));
  cs.metricsLastUpdateUs = currentTimeUs_;
  if (buf == 0) {
    return;
  }
  const uint64_t dt_s = dt / USEC_PER_SEC;
  const uint64_t dt_us_rem = dt % USEC_PER_SEC;
  cs.metrics.memoryByteSeconds += buf * dt_s;
  cs.metricsMemRemainderUs += buf * dt_us_rem;
  if (cs.metricsMemRemainderUs >= USEC_PER_SEC) {
    cs.metrics.memoryByteSeconds += cs.metricsMemRemainderUs / USEC_PER_SEC;
    cs.metricsMemRemainderUs %= USEC_PER_SEC;
  }
}

Rudp::ClosedChannel Rudp::detachChannel(const SockAddr& peer,
                                        uint32_t channel_id, ChannelState& cs,
                                        CloseReason reason) {
  updateMemoryIntegral(cs);
  ClosedChannel closed;
  closed.peer = peer;
  closed.channelId = channel_id;
  closed.metrics = cs.metrics;
  closed.handler = std::move(cs.handler);
  closed.reason = reason;
  cs.handler.reset();
  cs.handlerEstablished = false;
  return closed;
}

void Rudp::notifyClosed(ClosedChannel&& closed) {
  if (closedObserver_) {
    DepthGuard g(dispatchDepth_);
    closedObserver_(closed.peer, closed.channelId, closed.metrics);
  }
  if (closed.handler) {
    {
      DepthGuard g(dispatchDepth_);
      closed.handler->onClosed(closed.reason);
    }
    closed.handler->rudp_ = nullptr;
  }
}

void Rudp::eraseAndNotifyChannel(const SockAddr& peer, uint32_t channel_id,
                                 CloseReason reason) {
  auto pit = peers_.find(peer);
  if (pit == peers_.end())
    return;
  auto cit = pit->second.channels.find(channel_id);
  if (cit == pit->second.channels.end())
    return;
  auto closed = detachChannel(peer, channel_id, cit->second, reason);
  pit->second.channels.erase(cit);
  if (pit->second.channels.empty()) {
    peers_.erase(pit);
  }
  notifyClosed(std::move(closed));
}

std::ostream& operator<<(std::ostream& os, Rudp::CloseReason r) {
  switch (r) {
  case Rudp::CloseReason::APPLICATION:      return os << "APPLICATION";
  case Rudp::CloseReason::IDLE:             return os << "IDLE";
  case Rudp::CloseReason::HANDSHAKE_FAILED: return os << "HANDSHAKE_FAILED";
  case Rudp::CloseReason::REORDER_BREACH:   return os << "REORDER_BREACH";
  case Rudp::CloseReason::PEER_CLOSED:      return os << "PEER_CLOSED";
  case Rudp::CloseReason::PEER_RESTART:     return os << "PEER_RESTART";
  case Rudp::CloseReason::SEQNO_EXHAUSTED:  return os << "SEQNO_EXHAUSTED";
  case Rudp::CloseReason::ABORTED:          return os << "ABORTED";
  }
  return os << "?(" << static_cast<int>(r) << ")";
}

std::ostream& operator<<(std::ostream& os, Rudp::AbuseSignal s) {
  switch (s) {
  case Rudp::AbuseSignal::FORGED_SESSION_TOKEN_CHANNEL:
    return os << "FORGED_SESSION_TOKEN_CHANNEL";
  case Rudp::AbuseSignal::FORGED_SESSION_TOKEN_HS_CLOSE:
    return os << "FORGED_SESSION_TOKEN_HS_CLOSE";
  case Rudp::AbuseSignal::REORDER_CAP_BREACH:
    return os << "REORDER_CAP_BREACH";
  case Rudp::AbuseSignal::CRC_FAILURE:
    return os << "CRC_FAILURE";
  case Rudp::AbuseSignal::STRAY_HS_CLOSE:
    return os << "STRAY_HS_CLOSE";
  case Rudp::AbuseSignal::STRAY_CHANNEL_PACKET:
    return os << "STRAY_CHANNEL_PACKET";
  case Rudp::AbuseSignal::TRUNCATED_PACKET:
    return os << "TRUNCATED_PACKET";
  }
  return os << "?(" << static_cast<int>(s) << ")";
}

// ===========================================================================
// Local state management — close / gc / persistence / receive-window feedback
// ===========================================================================

void Rudp::closeChannel(const SockAddr& peer, uint32_t channel_id,
                        CloseReason reason,
                        std::chrono::microseconds timeout) {
  auto pit = peers_.find(peer);
  if (pit == peers_.end())
    return;
  auto& peerState = pit->second;
  auto cit = peerState.channels.find(channel_id);
  if (cit == peerState.channels.end())
    return;
  ChannelState& cs = cit->second;
  if (cs.handshakeState == HandshakeState::CLOSED)
    return;

  if (timeout.count() > 0 &&
      cs.handshakeState == HandshakeState::ESTABLISHED && !cs.closeOnDrain) {
    cs.closeOnDrain = true;
    cs.closeOnDrainReason = reason;
    cs.closeOnDrainTimeoutUs = static_cast<uint64_t>(timeout.count());
    cs.closeOnDrainDeadlineUs = currentTimeUs_ + cs.closeOnDrainTimeoutUs;
    LOGTRACE << "closeChannel deferred (drain then close)" << SVAR(peer)
             << VAR(channel_id) << VAR(reason) << VAR(timeout.count());
    foldChannelDeadline(cs);
    return;
  }

  LOGTRACE << "closeChannel" << SVAR(peer) << VAR(channel_id) << VAR(reason);
  const bool wasEstablished = (cs.handshakeState == HandshakeState::ESTABLISHED);
  cs.handshakeState = HandshakeState::CLOSED;
  cs.closeReason = reason;
  if (wasEstablished) {
    emitHandshakeClose(peer, channel_id, cs);
  }

  if (dispatchDepth_ > 0) {
    return;
  }

  reapClosedChannelIfNeeded(peer, channel_id);
}

size_t Rudp::gc(std::chrono::microseconds idleThreshold) {
  const uint64_t thresholdUs = static_cast<uint64_t>(idleThreshold.count());
  size_t evicted = 0;
  const bool reentrant = dispatchDepth_ > 0;
  std::vector<ClosedChannel> toNotify;

  for (auto pit = peers_.begin(); pit != peers_.end();) {
    auto& peerState = pit->second;

    for (auto cit = peerState.channels.begin();
         cit != peerState.channels.end();) {
      ChannelState& cs = cit->second;
      const uint64_t age = (currentTimeUs_ > cs.lastActivityUs)
                             ? (currentTimeUs_ - cs.lastActivityUs)
                             : 0;
      if (!cs.persistent && age >= thresholdUs &&
          cs.handshakeState != HandshakeState::CLOSED) {
        LOGTRACE << "gc evict" << SVAR(pit->first) << VAR(cit->first)
                 << VAR(age);
        if (reentrant) {
          cs.handshakeState = HandshakeState::CLOSED;
          cs.closeReason = CloseReason::IDLE;
          ++evicted;
          ++cit;
        } else {
          toNotify.push_back(
            detachChannel(pit->first, cit->first, cs, CloseReason::IDLE));
          cit = peerState.channels.erase(cit);
          ++evicted;
        }
      } else {
        ++cit;
      }
    }

    if (peerState.channels.empty()) {
      pit = peers_.erase(pit);
    } else {
      ++pit;
    }
  }

  for (auto& closed : toNotify) {
    notifyClosed(std::move(closed));
  }
  return evicted;
}

void Rudp::setChannelPersistent(const SockAddr& peer, uint32_t channel_id,
                                bool persistent) {
  ChannelState* cs = findChannel(peer, channel_id);
  if (!cs)
    return;
  cs->persistent = persistent;
}

void Rudp::setChannelKeepAlive(const SockAddr& peer, uint32_t channel_id,
                               std::chrono::microseconds interval) {
  if (ChannelState* cs = findChannel(peer, channel_id))
    cs->keepAliveUs = static_cast<uint64_t>(interval.count());
}

void Rudp::updateReceiveBuffer(const SockAddr& peer, uint32_t channel_id,
                               size_t appBufferedBytes,
                               size_t windowCapacityBytes) {
  ChannelState* cs = findChannel(peer, channel_id);
  if (!cs || cs->handshakeState == HandshakeState::CLOSED)
    return;

  cs->rxAppBufferedBytes = appBufferedBytes;
  if (windowCapacityBytes > 0) {
    cs->rxWindowCapacityBytes =
      std::min(std::max<size_t>(windowCapacityBytes, MAX_MESSAGE_SIZE),
               config_.maxReorderBytesPerChannel);
  } else {
    cs->rxWindowCapacityBytes = config_.maxReorderBytesPerChannel;
  }

  if (cs->handshakeState == HandshakeState::ESTABLISHED) {
    maybeEmitWindowUpdate(peer, channel_id, *cs);
    if (dispatchDepth_ == 0 && cs->handshakeState == HandshakeState::CLOSED) {
      reapClosedChannelIfNeeded(peer, channel_id);
    }
  }
}

// ===========================================================================
// Channel lookup / creation / reset
// ===========================================================================

Rudp::ChannelState* Rudp::findChannel(const SockAddr& peer,
                                      uint32_t channel_id) {
  auto pit = peers_.find(peer);
  if (pit == peers_.end())
    return nullptr;
  auto cit = pit->second.channels.find(channel_id);
  return cit == pit->second.channels.end() ? nullptr : &cit->second;
}

const Rudp::ChannelState* Rudp::findChannel(const SockAddr& peer,
                                            uint32_t channel_id) const {
  auto pit = peers_.find(peer);
  if (pit == peers_.end())
    return nullptr;
  auto cit = pit->second.channels.find(channel_id);
  return cit == pit->second.channels.end() ? nullptr : &cit->second;
}

Rudp::ChannelState* Rudp::getOrCreateChannel(const SockAddr& peer,
                                             uint32_t channel_id) {
  auto pit = peers_.find(peer);
  if (pit != peers_.end()) {
    auto cit = pit->second.channels.find(channel_id);
    if (cit != pit->second.channels.end()) {
      return &cit->second;
    }
    if (pit->second.channels.size() >= config_.maxChannelsPerPeer) {
      LOGDEBUG << "channel cap reached for peer" << SVAR(peer)
               << VAR(pit->second.channels.size());
      return nullptr;
    }
    auto& cs = pit->second.channels[channel_id];
    resetChannel(cs);
    return &cs;
  }
  if (config_.maxChannelsPerPeer == 0) {
    LOGDEBUG << "channel cap reached for peer" << SVAR(peer);
    return nullptr;
  }
  auto& cs = peers_[peer].channels[channel_id];
  resetChannel(cs);
  return &cs;
}

void Rudp::resetChannel(ChannelState& cs) {
  cs = ChannelState{};
  cs.lastActivityUs = currentTimeUs_;
  cs.metricsLastUpdateUs = currentTimeUs_;
  cs.rxWindowCapacityBytes = config_.maxReorderBytesPerChannel;
  cs.peerMaxDataBytes = config_.maxReorderBytesPerChannel;
  cs.peerMaxMsgId = static_cast<uint32_t>(
    std::min<size_t>(config_.maxReorderMessagesPerChannel,
                     std::numeric_limits<uint32_t>::max()));
  cs.srttUs = INITIAL_RTT_US;
  cs.rttvarUs = INITIAL_RTT_US / 2;
  cs.cwnd = INITIAL_CWND;
  cs.ssthresh = std::numeric_limits<uint64_t>::max();
}

uint64_t Rudp::deriveSessionToken(uint64_t na, uint64_t nb) { return na ^ nb; }

// ===========================================================================
// Flow control, RTT, RFC 9002 recovery, CUBIC + PRR, EDT pacing
// ===========================================================================

uint64_t Rudp::computeLocalMaxDataBytes(const ChannelState& cs) const {
  const uint64_t consumed = (cs.rxBytesDelivered >= cs.rxAppBufferedBytes)
                              ? (cs.rxBytesDelivered - cs.rxAppBufferedBytes)
                              : 0;
  const uint64_t cap = static_cast<uint64_t>(cs.rxWindowCapacityBytes);
  const uint64_t candidate = consumed + cap;
  // Monotonic non-decreasing (QUIC MAX_DATA invariant).
  return std::max(cs.lastAdvertisedMaxDataBytes, candidate);
}

uint32_t Rudp::computeLocalMaxMsgId(const ChannelState& cs) const {
  const uint64_t cap = static_cast<uint64_t>(
    std::min<size_t>(config_.maxReorderMessagesPerChannel,
                     std::numeric_limits<uint16_t>::max()));
  const uint64_t candidate = static_cast<uint64_t>(cs.solidAck) + cap;
  const uint32_t clamped = static_cast<uint32_t>(
    std::min<uint64_t>(candidate, std::numeric_limits<uint32_t>::max()));
  return std::max(cs.lastAdvertisedMaxMsgId, clamped);
}

void Rudp::maybeEmitWindowUpdate(const SockAddr& peer, uint32_t channel_id,
                                 ChannelState& cs) {
  const uint64_t newMax = computeLocalMaxDataBytes(cs);
  if (newMax <= cs.lastAdvertisedMaxDataBytes)
    return;

  const uint64_t gain = newMax - cs.lastAdvertisedMaxDataBytes;
  const uint64_t cap = static_cast<uint64_t>(cs.rxWindowCapacityBytes);
  // Trigger a proactive window update when free space grew meaningfully
  // (>= 25% of capacity or >= 16 MSS), or when the old advertised window was
  // nearly closed relative to rxBytesDelivered.
  const uint64_t prevAvail =
    (cs.lastAdvertisedMaxDataBytes > cs.rxBytesDelivered)
      ? (cs.lastAdvertisedMaxDataBytes - cs.rxBytesDelivered)
      : 0;
  const uint64_t threshold = std::min<uint64_t>(cap / 4, 16 * MAX_MESSAGE_SIZE);
  const bool wasConstrained = (prevAvail < 2 * MAX_MESSAGE_SIZE);

  if (wasConstrained || gain >= std::max<uint64_t>(threshold, MAX_MESSAGE_SIZE)) {
    cs.windowUpdatePending = true;
    cs.ackPending = true;
    cs.ackDeadlineUs = currentTimeUs_;
    if (dispatchDepth_ == 0) {
      emitOnePacket(peer, channel_id, cs, /*ackOnly=*/true, /*isProbe=*/false);
    }
    foldChannelDeadline(cs);
  }
}

uint64_t Rudp::computeLossDelayUs(const ChannelState& cs) const {
  const uint64_t maxRtt = std::max(cs.latestRttUs, cs.srttUs);
  // 9/8 * max(latest_rtt, smoothed_rtt), floored at kGranularity (1 ms).
  const uint64_t delay = (maxRtt * 9 + 7) / 8;
  return std::max(delay, TIMER_GRANULARITY_US);
}

uint64_t Rudp::computePtoDurationUs(const ChannelState& cs) const {
  const uint64_t pto =
    cs.srttUs + std::max(4 * cs.rttvarUs, TIMER_GRANULARITY_US) +
    cs.peerMaxAckDelayUs;
  return std::min(pto, MAX_PTO_US);
}

uint64_t Rudp::channelLossOrPtoDeadlineUs(const ChannelState& cs) const {
  if (cs.handshakeState != HandshakeState::ESTABLISHED)
    return NO_DEADLINE;
  if (cs.lossTimeUs != 0)
    return cs.lossTimeUs;
  if (cs.ackElicitingInFlight == 0)
    return NO_DEADLINE;
  const uint32_t shift = std::min<uint32_t>(cs.ptoCount, 6);
  const uint64_t pto = std::min(computePtoDurationUs(cs) << shift, MAX_PTO_US);
  return cs.lastAckElicitingSentUs + pto;
}

bool Rudp::isFlowControlBlocked(const ChannelState& cs) const {
  auto it = cs.sendBuf.lower_bound(cs.nextUnsentSeq);
  if (it == cs.sendBuf.end())
    return false;
  return (it->second.endByteOffset > cs.peerMaxDataBytes) ||
         (it->first > cs.peerMaxMsgId);
}

void Rudp::updateZwpTimer(ChannelState& cs) {
  if (cs.handshakeState != HandshakeState::ESTABLISHED) {
    cs.zwpDeadlineUs = 0;
    cs.zwpCount = 0;
    return;
  }
  // Only arm ZWP when we have unsent data blocked by peer rwnd, nothing to
  // retransmit, and nothing ack-eliciting currently in flight (otherwise
  // in-flight ACKs / PTO will bring back fresh window updates).
  const bool blocked = isFlowControlBlocked(cs);
  if (cs.retransmitQueue.empty() && cs.ackElicitingInFlight == 0 && blocked) {
    if (cs.zwpDeadlineUs == 0) {
      const uint64_t base =
        std::clamp(cs.hasRttSample ? std::max(2 * cs.srttUs, ZWP_MIN_US)
                                   : ZWP_MIN_US,
                   ZWP_MIN_US, ZWP_MAX_US);
      const uint32_t shift = std::min<uint32_t>(cs.zwpCount, 5);
      const uint64_t delay = std::min(base << shift, ZWP_MAX_US);
      cs.zwpDeadlineUs = currentTimeUs_ + delay;
    }
  } else {
    cs.zwpDeadlineUs = 0;
    if (!blocked) {
      cs.zwpCount = 0;
    }
  }
}

uint64_t Rudp::channelNextDeadlineUs(const ChannelState& cs) const {
  uint64_t d = NO_DEADLINE;
  switch (cs.handshakeState) {
  case HandshakeState::IDLE:
    break;
  case HandshakeState::OPEN_SENT:
    if (!cs.hasFirstHandshakeSent) {
      d = std::min(d, currentTimeUs_);
    } else {
      d = std::min(d, cs.lastHandshakeAttemptUs + handshakeRetryUs_);
    }
    break;
  case HandshakeState::ACCEPT_SENT:
    break;
  case HandshakeState::CLOSED:
    d = std::min(d, currentTimeUs_);
    break;
  case HandshakeState::ESTABLISHED: {
    uint64_t bucketReadyUs = 0;
    if (cs.bucketEnabled && cs.bucketTokensScaled <= 0 &&
        cs.bucketRateBps > 0) {
      // Wait until accumulated debt is repaid and balance becomes strictly > 0.
      const uint64_t need = static_cast<uint64_t>(1 - cs.bucketTokensScaled);
      const uint64_t waitUs =
        (need + cs.bucketRateBps - 1) / cs.bucketRateBps;
      bucketReadyUs = cs.bucketLastRefillUs + waitUs;
    }

    uint64_t lossPto = channelLossOrPtoDeadlineUs(cs);
    if (lossPto != NO_DEADLINE && cs.lossTimeUs == 0 &&
        bucketReadyUs > lossPto) {
      lossPto = bucketReadyUs;
    }
    d = std::min(d, lossPto);
    if (cs.ackPending) {
      d = std::min(d, cs.ackDeadlineUs);
    }
    if (cs.confirmPending) {
      d = std::min(d, currentTimeUs_);
    }
    if (cs.zwpDeadlineUs != 0) {
      d = std::min(d, std::max(cs.zwpDeadlineUs, bucketReadyUs));
    }
    if (cs.closeOnDrain) {
      if (cs.sendBuf.empty() && cs.pendingUnreliable.empty()) {
        d = std::min(d, currentTimeUs_);
      } else {
        d = std::min(d, cs.closeOnDrainDeadlineUs);
      }
    }
    // If we have sendable data waiting solely on pacing or bucket refill,
    // pull the deadline to the exact ready timestamp.
    const bool hasDataToSend =
      !cs.retransmitQueue.empty() ||
      (!cs.pendingUnreliable.empty()) ||
      ([&]() {
        auto it = cs.sendBuf.lower_bound(cs.nextUnsentSeq);
        return it != cs.sendBuf.end() &&
               it->second.endByteOffset <= cs.peerMaxDataBytes &&
               it->first <= cs.peerMaxMsgId;
      })();
    if (hasDataToSend) {
      const bool cwndAllows =
        (cs.bytesInFlight < cs.cwnd) ||
        (cs.inRecovery && cs.prrSndBudget > 0) ||
        (cs.bytesInFlight == 0);
      if (cwndAllows) {
        uint64_t sendReady = currentTimeUs_;
        if (cs.nextPacingTimeUs > sendReady) {
          sendReady = cs.nextPacingTimeUs;
        }
        if (bucketReadyUs > sendReady) {
          sendReady = bucketReadyUs;
        }
        d = std::min(d, sendReady);
      }
    }
    break;
  }
  }
  return d;
}

void Rudp::updateRtt(ChannelState& cs, uint64_t latestRttUs,
                     uint64_t ackDelayUs) {
  cs.latestRttUs = latestRttUs;
  if (!cs.hasRttSample) {
    cs.minRttUs = latestRttUs;
    cs.srttUs = latestRttUs;
    cs.rttvarUs = latestRttUs / 2;
    cs.hasRttSample = true;
    return;
  }
  if (latestRttUs < cs.minRttUs) {
    cs.minRttUs = latestRttUs;
  }
  const uint64_t clampedDelay = std::min(ackDelayUs, cs.peerMaxAckDelayUs);
  uint64_t adjustedRtt = latestRttUs;
  if (latestRttUs >= cs.minRttUs + clampedDelay) {
    adjustedRtt = latestRttUs - clampedDelay;
  }
  const uint64_t diff = (cs.srttUs > adjustedRtt) ? (cs.srttUs - adjustedRtt)
                                                  : (adjustedRtt - cs.srttUs);
  cs.rttvarUs = (3 * cs.rttvarUs + diff) / 4;
  cs.srttUs = (7 * cs.srttUs + adjustedRtt) / 8;

  // RFC 9406 HyStart++ sustained queueing-delay exit during Slow Start.
  // Require HYSTART_MIN_RTT_SAMPLES (8) consecutive ACKs with queueing delay
  // >= clamp(minRtt/8, 4ms, 16ms) so single-packet jitter never false-triggers
  // while genuine bottleneck queue buildup is caught mid-round before tail-drop.
  if (!cs.inRecovery && cs.cwnd < cs.ssthresh && adjustedRtt > 0 &&
      cs.minRttUs > 0 && cs.cwnd >= HYSTART_MIN_CWND) {
    const uint64_t thresh = std::clamp(
      cs.minRttUs / 8, HYSTART_MIN_RTT_THRESH_US, HYSTART_MAX_RTT_THRESH_US);
    if (adjustedRtt >= cs.minRttUs + thresh) {
      ++cs.hystartElevatedSamples;
      if (!cs.hystartInCss &&
          cs.hystartElevatedSamples >= HYSTART_MIN_RTT_SAMPLES) {
        if (adjustedRtt >= cs.minRttUs + 2 * thresh) {
          // Deep queue already forming: hand off directly to CUBIC CA.
          cs.ssthresh = cs.cwnd;
          cs.cubicWMax = static_cast<double>(cs.cwnd);
          cs.cubicWLastMax = cs.cubicWMax;
          cs.cubicEpochStartUs = 0;
          cs.hystartElevatedSamples = 0;
          LOGTRACE << "HyStart++ direct SS exit -> CA" << VAR(cs.cwnd)
                   << VAR(cs.minRttUs) << VAR(adjustedRtt);
        } else {
          cs.hystartInCss = true;
          cs.hystartCssBaselineMinRtt = adjustedRtt;
          cs.hystartCssRounds = 0;
          cs.hystartWindowEnd = (cs.nextPktNum > 1) ? (cs.nextPktNum - 1) : 0;
          LOGTRACE << "HyStart++ entered CSS" << VAR(cs.cwnd)
                   << VAR(cs.minRttUs) << VAR(adjustedRtt);
        }
      }
    } else {
      cs.hystartElevatedSamples = 0;
      if (cs.hystartInCss && adjustedRtt < cs.hystartCssBaselineMinRtt) {
        // Queue drained back down: transient delay, resume Slow Start.
        cs.hystartInCss = false;
        cs.hystartCssRounds = 0;
      }
    }
  }
}

void Rudp::onCongestionEvent(ChannelState& cs, uint32_t largestLostPkt,
                             uint64_t newlyLostBytes,
                             bool persistentCongestion) {
  if (!persistentCongestion && cs.inRecovery &&
      largestLostPkt <= cs.recoveryEndPktNum) {
    return;
  }

  cs.inRecovery = true;
  cs.recoveryEndPktNum = (cs.nextPktNum > 1) ? (cs.nextPktNum - 1) : 0;
  cs.cubicEpochStartUs = 0;
  cs.cwndCarry = 0.0;
  cs.hystartInCss = false;
  cs.hystartCssRounds = 0;
  cs.hystartElevatedSamples = 0;

  // RFC 9438 §4.7 Fast Convergence.
  const double curCwnd = static_cast<double>(cs.cwnd);
  if (curCwnd < cs.cubicWLastMax) {
    cs.cubicWLastMax = curCwnd;
    cs.cubicWMax = curCwnd * CUBIC_FAST_CONVERGENCE_FACTOR;
  } else {
    cs.cubicWLastMax = curCwnd;
    cs.cubicWMax = curCwnd;
  }

  cs.ssthresh = std::max<uint64_t>(
    MIN_CWND, static_cast<uint64_t>(curCwnd * CUBIC_BETA));
  cs.cwnd = cs.ssthresh;

  // RFC 6937 PRR initialization: allow 1 immediate fast-retransmit packet on
  // loss detection, then pace out proportional to ssthresh / prrRecoverFs.
  cs.prrDelivered = 0;
  cs.prrOut = 0;
  cs.prrRecoverFs = std::max<uint64_t>(cs.bytesInFlight + newlyLostBytes, MSS);
  cs.prrSndBudget = MSS;

  if (persistentCongestion) {
    cs.cwnd = MIN_CWND;
    cs.inRecovery = false;
    cs.cubicEpochStartUs = 0;
    cs.prrSndBudget = 0;
  }

  LOGTRACE << "congestion event" << VAR(largestLostPkt) << VAR(cs.cwnd)
           << VAR(cs.ssthresh) << VAR(persistentCongestion);
}

void Rudp::onPacketAckedCc(ChannelState& cs, uint32_t pktNum,
                           uint32_t ackedBytes, bool appLimited) {
  if (ackedBytes == 0)
    return;

  if (cs.inRecovery) {
    if (pktNum > cs.recoveryEndPktNum) {
      cs.inRecovery = false;
      cs.prrSndBudget = 0;
    } else {
      return; // Do not grow cwnd during recovery.
    }
  }

  if (appLimited) {
    // RFC 9438 §5.8: idle/app-limited periods must not advance CUBIC's epoch
    // time `t` past K.
    cs.cubicEpochStartUs = 0;
    return;
  }

  // Slow Start (cwnd < ssthresh), with RFC 9406 HyStart++ CSS growth cap.
  if (cs.cwnd < cs.ssthresh) {
    const uint64_t inc =
      cs.hystartInCss
        ? std::max<uint64_t>(1, ackedBytes / HYSTART_CSS_GROWTH_DIVISOR)
        : static_cast<uint64_t>(ackedBytes);
    cs.cwnd = std::min<uint64_t>(MAX_CWND, cs.cwnd + inc);
    return;
  }

  // Congestion Avoidance: TCP CUBIC (RFC 9438 §4.2–4.5).
  if (cs.cubicEpochStartUs == 0) {
    cs.cubicEpochStartUs = currentTimeUs_;
    cs.cubicWEst = static_cast<double>(cs.cwnd);
    if (static_cast<double>(cs.cwnd) < cs.cubicWMax) {
      const double diffBytes = cs.cubicWMax - static_cast<double>(cs.cwnd);
      cs.cubicK = std::cbrt(diffBytes / (CUBIC_C * static_cast<double>(MSS)));
    } else {
      cs.cubicK = 0.0;
      cs.cubicWMax = static_cast<double>(cs.cwnd);
    }
  }

  const double t =
    (currentTimeUs_ > cs.cubicEpochStartUs)
      ? static_cast<double>(currentTimeUs_ - cs.cubicEpochStartUs) / 1e6
      : 0.0;
  const uint64_t rttForCubic =
    (cs.minRttUs > 0) ? cs.minRttUs : std::max(cs.srttUs, TIMER_GRANULARITY_US);
  const double rttSec = static_cast<double>(rttForCubic) / 1e6;

  // W_cubic(t + RTT) in bytes.
  const double dtK = (t + rttSec) - cs.cubicK;
  const double wCubicNext =
    static_cast<double>(MSS) * (CUBIC_C * dtK * dtK * dtK) + cs.cubicWMax;

  // TCP-friendly region W_est (RFC 9438 §4.3).
  cs.cubicWEst +=
    CUBIC_ALPHA_AIMD * static_cast<double>(ackedBytes) *
    (static_cast<double>(MSS) / static_cast<double>(std::max<uint64_t>(cs.cwnd, MSS)));

  const double target = std::max(wCubicNext, cs.cubicWEst);
  const double curCwnd = static_cast<double>(cs.cwnd);
  if (target > curCwnd) {
    double delta = (target - curCwnd) *
                   (static_cast<double>(ackedBytes) / curCwnd);
    // RFC 9438 §4.5 safety cap: never grow faster than 1.5x per RTT in CA.
    const double maxDelta = static_cast<double>(ackedBytes) * 0.5;
    if (delta > maxDelta)
      delta = maxDelta;
    cs.cwndCarry += delta;
    if (cs.cwndCarry >= 1.0) {
      const auto whole = static_cast<uint64_t>(cs.cwndCarry);
      cs.cwndCarry -= static_cast<double>(whole);
      cs.cwnd = std::min<uint64_t>(MAX_CWND, cs.cwnd + whole);
    }
  }
}

bool Rudp::detectLostPackets(ChannelState& cs) {
  if (!cs.hasLargestAcked || cs.sentPackets.empty()) {
    cs.lossTimeUs = 0;
    return false;
  }

  const uint64_t lossDelay = computeLossDelayUs(cs);
  uint64_t earliestLossTime = NO_DEADLINE;
  bool anyInFlightLost = false;
  uint32_t largestLostPkt = 0;
  uint64_t firstLostTimeUs = NO_DEADLINE;
  uint64_t lastLostTimeUs = 0;
  uint64_t totalNewlyLostBytes = 0;

  for (auto it = cs.sentPackets.begin(); it != cs.sentPackets.end();) {
    const uint32_t pktNum = it->first;
    if (pktNum > cs.largestAckedPkt)
      break;

    const SentPacket& pkt = it->second;
    const bool pktThreshLost =
      (cs.largestAckedPkt >= pktNum) &&
      (cs.largestAckedPkt - pktNum >= PACKET_THRESHOLD);
    const bool timeThreshLost = (currentTimeUs_ >= pkt.sentTimeUs + lossDelay);

    if (pktThreshLost || timeThreshLost) {
      if (pkt.inFlight) {
        anyInFlightLost = true;
        largestLostPkt = std::max(largestLostPkt, pktNum);
        firstLostTimeUs = std::min(firstLostTimeUs, pkt.sentTimeUs);
        lastLostTimeUs = std::max(lastLostTimeUs, pkt.sentTimeUs);
        totalNewlyLostBytes += pkt.wireBytes;
        cs.bytesInFlight = (cs.bytesInFlight > pkt.wireBytes)
                             ? (cs.bytesInFlight - pkt.wireBytes)
                             : 0;
      }
      if (pkt.ackEliciting && cs.ackElicitingInFlight > 0) {
        --cs.ackElicitingInFlight;
      }
      ++cs.packetsLost;

      for (uint32_t mid : pkt.msgIds) {
        auto sit = cs.sendBuf.find(mid);
        if (sit != cs.sendBuf.end()) {
          if (sit->second.inFlightCount > 0) {
            --sit->second.inFlightCount;
          }
          if (sit->second.inFlightCount == 0) {
            sit->second.state = MsgState::LOST;
            cs.retransmitQueue.insert(mid);
          }
        }
      }
      it = cs.sentPackets.erase(it);
    } else {
      earliestLossTime = std::min(earliestLossTime, pkt.sentTimeUs + lossDelay);
      ++it;
    }
  }

  cs.lossTimeUs = (earliestLossTime == NO_DEADLINE) ? 0 : earliestLossTime;

  if (anyInFlightLost) {
    bool persistent = false;
    if (cs.hasRttSample && lastLostTimeUs > firstLostTimeUs) {
      const uint64_t persistDur =
        3 * (cs.srttUs + std::max(4 * cs.rttvarUs, TIMER_GRANULARITY_US) +
             cs.peerMaxAckDelayUs);
      if (lastLostTimeUs - firstLostTimeUs >= persistDur) {
        persistent = true;
      }
    }
    onCongestionEvent(cs, largestLostPkt, totalNewlyLostBytes, persistent);
    return true;
  }
  return false;
}

void Rudp::onLossOrPtoTimer(const SockAddr& peer, uint32_t channel_id,
                            ChannelState& cs) {
  if (cs.handshakeState != HandshakeState::ESTABLISHED)
    return;

  if (cs.lossTimeUs != 0 && currentTimeUs_ >= cs.lossTimeUs) {
    detectLostPackets(cs);
    return;
  }

  const uint64_t deadline = channelLossOrPtoDeadlineUs(cs);
  if (deadline != NO_DEADLINE && currentTimeUs_ >= deadline) {
    // Respect operator token bucket if configured and still exhausted.
    refillChannelBucket(cs);
    if (cs.bucketEnabled && cs.bucketTokensScaled <= 0) {
      return;
    }
    ++cs.ptoCount;
    ++cs.totalPtoCount;
    LOGTRACE << "PTO fired" << VAR(channel_id) << VAR(cs.ptoCount)
             << VAR(cs.bytesInFlight);
    // Emit a single probe packet (bypasses cwnd & pacer per RFC 9002 §6.2.4).
    emitOnePacket(peer, channel_id, cs, /*ackOnly=*/false, /*isProbe=*/true);
  }
}

void Rudp::chargePacer(ChannelState& cs, size_t wireBytes) {
  // No artificial pacing delay in synthetic zero-RTT tests (srttUs == 0 after
  // RTT measurement) or before the first RTT sample (allow IW10 burst).
  if (!cs.hasRttSample || cs.srttUs == 0) {
    cs.nextPacingTimeUs = currentTimeUs_;
    return;
  }
  // Pacing gain: 2.0 in full Slow Start so cwnd can double smoothly,
  // 1.25 in Conservative Slow Start (CSS) and Congestion Avoidance.
  const bool inFullSlowStart =
    (!cs.inRecovery && cs.cwnd < cs.ssthresh && !cs.hystartInCss);
  const uint64_t gainNum = inFullSlowStart ? 200 : 125; // / 100
  const uint64_t effectiveRtt = std::max(cs.srttUs, TIMER_GRANULARITY_US);

  // intervalUs = wireBytes * effectiveRtt * 100 / (cwnd * gainNum)
  const double intervalD =
    (static_cast<double>(wireBytes) * static_cast<double>(effectiveRtt) *
     100.0) /
    (static_cast<double>(std::max<uint64_t>(cs.cwnd, MSS)) *
     static_cast<double>(gainNum));
  const uint64_t intervalUs =
    std::max<uint64_t>(1ULL, static_cast<uint64_t>(intervalD));

  // Allow micro-bursts of up to min(10 packets, 1/4 RTT) to amortize timer jitter.
  const uint64_t burstUs =
    std::max<uint64_t>(TIMER_GRANULARITY_US,
                       std::min<uint64_t>(10 * intervalUs, effectiveRtt / 4));
  const uint64_t earliest =
    (currentTimeUs_ > burstUs) ? (currentTimeUs_ - burstUs) : 0;
  cs.nextPacingTimeUs = std::max(cs.nextPacingTimeUs, earliest) + intervalUs;
}

// ===========================================================================
// Application interface — push
// ===========================================================================

bool Rudp::push(const SockAddr& peer, uint32_t channel_id, const Bytes& msg,
                bool reliable) {
  if (msg.size() > MAX_MESSAGE_SIZE) {
    LOGDEBUG << "push reject: oversize" << VAR(msg.size())
             << VAR(MAX_MESSAGE_SIZE);
    return false;
  }
  ChannelState* cs = findChannel(peer, channel_id);
  if (!cs || cs->handshakeState == HandshakeState::CLOSED) {
    LOGDEBUG << "push reject: channel not registered or closed" << SVAR(peer)
             << VAR(channel_id);
    return false;
  }

  cs->lastActivityUs = currentTimeUs_;

  if (!reliable) {
    cs->pendingUnreliable.assign(msg.begin(), msg.end());
    foldChannelDeadline(*cs);
    return true;
  }

  if (cs->handshakeState != HandshakeState::ESTABLISHED) {
    if (cs->preEstablishedQueue.size() >=
        config_.maxReorderMessagesPerChannel) {
      LOGDEBUG << "push reject: preEstablished queue full"
               << VAR(cs->preEstablishedQueue.size());
      return false;
    }
    cs->preEstablishedBytes += msg.size();
    cs->preEstablishedQueue.push_back(msg);
    if (cs->handshakeState == HandshakeState::IDLE) {
      cs->weInitiated = true;
      cs->nonceLocal = rng_.next();
      cs->handshakeState = HandshakeState::OPEN_SENT;
      cs->handshakeRetries = 0;
      cs->lastHandshakeAttemptUs = currentTimeUs_;
      cs->hasFirstHandshakeSent = false;
    }
    foldChannelDeadline(*cs);
    return true;
  }

  if (cs->nextSeq >= SEQNO_CLOSE_THRESHOLD) {
    LOGDEBUG << "push reject: seqno near limit" << SVAR(peer)
             << VAR(channel_id);
    closeChannel(peer, channel_id, CloseReason::SEQNO_EXHAUSTED);
    return false;
  }

  if (cs->sendBuf.size() >= config_.maxReorderMessagesPerChannel) {
    LOGDEBUG << "push reject: send buffer full" << VAR(cs->sendBuf.size());
    return false;
  }
  if (cs->sendBuf.empty()) {
    cs->ackWaitSinceUs = currentTimeUs_;
  }
  const uint32_t id = cs->nextSeq++;
  cs->nextDataByteOffset += msg.size();
  OutboundMessage om;
  om.payload.assign(msg.begin(), msg.end());
  om.endByteOffset = cs->nextDataByteOffset;
  om.state = MsgState::UNSENT;
  om.inFlightCount = 0;
  cs->sendBufBytes += msg.size();
  cs->sendBuf.emplace(id, std::move(om));
  updateZwpTimer(*cs);
  foldChannelDeadline(*cs);
  return true;
}

// ===========================================================================
// Application interface — flush & tick & scheduling
// ===========================================================================

void Rudp::initClockIfNeeded(uint64_t now_us) {
  if (!clockInitialized_) {
    clockInitialized_ = true;
    heartbeatDeadlineUs_ = now_us + baseTickIntervalUs_;
    nextDeadlineUs_ = heartbeatDeadlineUs_;
    // Rebase channels registered before the first tick()/onPacket() so a
    // real monotonic clock epoch does not trigger immediate IDLE eviction,
    // spurious handshake retries, or bogus memory-integral spikes.
    for (auto& [_, peerState] : peers_) {
      for (auto& [__, cs] : peerState.channels) {
        cs.lastActivityUs = now_us;
        cs.metricsLastUpdateUs = now_us;
        cs.lastHandshakeAttemptUs = now_us;
        cs.firstHandshakeSentUs = now_us;
        cs.ackWaitSinceUs = now_us;
        cs.bucketLastRefillUs = now_us;
      }
    }
  }
}

void Rudp::foldChannelDeadline(const ChannelState& cs) {
  if (!clockInitialized_)
    return;
  const uint64_t d = channelNextDeadlineUs(cs);
  if (d < nextDeadlineUs_) {
    nextDeadlineUs_ = d;
  }
}

void Rudp::recomputeNextDeadline(uint64_t now_us) {
  initClockIfNeeded(now_us);
  if (baseTickIntervalUs_ == 0) {
    nextDeadlineUs_ = now_us;
    return;
  }
  if (now_us >= heartbeatDeadlineUs_) {
    heartbeatDeadlineUs_ = now_us + baseTickIntervalUs_;
  }
  uint64_t d = heartbeatDeadlineUs_;
  if (!closesAgain_.empty())
    d = std::min(d, closesAgain_.begin()->first);
  for (const auto& [_, peerState] : peers_) {
    for (const auto& [__, cs] : peerState.channels) {
      d = std::min(d, channelNextDeadlineUs(cs));
    }
  }
  nextDeadlineUs_ = d;
}

void Rudp::reapClosedChannelIfNeeded(const SockAddr& peer,
                                     uint32_t channel_id) {
  if (dispatchDepth_ > 0)
    return;
  auto pit = peers_.find(peer);
  if (pit == peers_.end())
    return;
  auto cit = pit->second.channels.find(channel_id);
  if (cit == pit->second.channels.end())
    return;
  if (cit->second.handshakeState != HandshakeState::CLOSED)
    return;
  const CloseReason reason = cit->second.closeReason;
  auto closed = detachChannel(peer, channel_id, cit->second, reason);
  pit->second.channels.erase(cit);
  if (pit->second.channels.empty()) {
    peers_.erase(pit);
  }
  notifyClosed(std::move(closed));
}

bool Rudp::checkChannelDrainClose(const SockAddr& peer, uint32_t channel_id,
                                  ChannelState& cs, uint64_t now_us) {
  if (!cs.closeOnDrain || cs.handshakeState == HandshakeState::CLOSED)
    return false;
  const bool drained = cs.sendBuf.empty() && cs.pendingUnreliable.empty();
  const bool timedOut = (now_us >= cs.closeOnDrainDeadlineUs);
  if (!drained && !timedOut)
    return false;

  const bool wasEstablished = (cs.handshakeState == HandshakeState::ESTABLISHED);
  cs.handshakeState = HandshakeState::CLOSED;
  cs.closeReason = cs.closeOnDrainReason;
  if (wasEstablished) {
    emitHandshakeClose(peer, channel_id, cs);
  }
  LOGTRACE << "closeOnDrain fired" << SVAR(peer) << VAR(channel_id)
           << VAR(drained) << VAR(timedOut);
  return true;
}

void Rudp::flush() {
  if (dispatchDepth_ > 0)
    return;
  std::vector<std::pair<SockAddr, uint32_t>> keys;
  for (const auto& [peerAddr, peerState] : peers_) {
    for (const auto& [channel_id, _] : peerState.channels) {
      keys.emplace_back(peerAddr, channel_id);
    }
  }
  for (const auto& [peerAddr, channel_id] : keys) {
    ChannelState* cs = findChannel(peerAddr, channel_id);
    if (!cs)
      continue;
    if (cs->handshakeState == HandshakeState::OPEN_SENT) {
      startHandshake(peerAddr, channel_id, *cs);
    } else if (cs->handshakeState == HandshakeState::ESTABLISHED) {
      driveChannelSend(peerAddr, channel_id, *cs, MAX_PACKETS_PER_EMIT,
                       /*ignorePacing=*/true);
    }
    reapClosedChannelIfNeeded(peerAddr, channel_id);
  }
  if (clockInitialized_) {
    recomputeNextDeadline(currentTimeUs_);
  }
}

void Rudp::sendIfQuiet(const SockAddr& peer, uint32_t channel_id) {
  if (!config_.clock || dispatchDepth_ > 0)
    return;
  ChannelState* cs = findChannel(peer, channel_id);
  if (!cs || cs->ackElicitingInFlight > 0)
    return;
  currentTimeUs_ = config_.clock();
  initClockIfNeeded(currentTimeUs_);
  updateMemoryIntegral(*cs);
  if (cs->handshakeState == HandshakeState::OPEN_SENT) {
    startHandshake(peer, channel_id, *cs);
  } else if (cs->handshakeState == HandshakeState::ESTABLISHED) {
    driveChannelSend(peer, channel_id, *cs, MAX_PACKETS_PER_EMIT);
  }
  foldChannelDeadline(*cs);
}

void Rudp::startHandshake(const SockAddr& peer, uint32_t channel_id,
                          ChannelState& cs) {
  if (cs.hasFirstHandshakeSent)
    return;
  cs.hasFirstHandshakeSent = true;
  cs.firstHandshakeSentUs = currentTimeUs_;
  cs.firstHandshakeClockValid = clockInitialized_;
  cs.lastHandshakeAttemptUs = currentTimeUs_;
  emitHandshake(peer, channel_id, cs, HS_OPEN);
}

// Each deadline of channelNextDeadlineUs() needs a case here.
bool Rudp::hasWork(const ChannelState& cs, uint64_t now_us) const {
  if (cs.handshakeState != HandshakeState::ESTABLISHED || !cs.sendBuf.empty() ||
      !cs.pendingUnreliable.empty() || cs.ackElicitingInFlight > 0 ||
      cs.lossTimeUs != 0 || cs.zwpDeadlineUs != 0 || cs.ackPending ||
      cs.windowUpdatePending || cs.confirmPending || cs.closeOnDrain)
    return true;
  const uint64_t quiet =
    (now_us > cs.lastActivityUs) ? (now_us - cs.lastActivityUs) : 0;
  return (!cs.persistent && quiet >= channelInactivityUs_) ||
         (cs.keepAliveUs != 0 && quiet >= cs.keepAliveUs);
}

void Rudp::runHousekeepingAndTimers(uint64_t now_us) {
  if (dispatchDepth_ > 0)
    return;

  maybeFlipPendingOpens();

  // A peer drops a copy for a channel that ended.
  while (!closesAgain_.empty() && closesAgain_.begin()->first <= now_us) {
    const CloseAgain c = closesAgain_.begin()->second;
    closesAgain_.erase(closesAgain_.begin());
    emitHandshakeCloseRaw(c.peer, c.channelId, c.sessionToken, nullptr, c.kind);
  }

  // 0) Advance memory integrals up to now_us and snapshot keys so callbacks
  //    (onSend / onClosed) can safely register or close channels without
  //    invalidating map iterators. Most channels are quiet most of the time.
  std::vector<std::pair<SockAddr, uint32_t>> keys;
  for (auto& [peerAddr, peerState] : peers_) {
    for (auto& [channel_id, cs] : peerState.channels) {
      updateMemoryIntegral(cs);
      if (hasWork(cs, now_us))
        keys.emplace_back(peerAddr, channel_id);
    }
  }

  // 1) GC / handshake retry / drain-close sweep.
  for (const auto& [peerAddr, channel_id] : keys) {
    ChannelState* cs = findChannel(peerAddr, channel_id);
    if (!cs)
      continue;
    bool drop = false;
    CloseReason dropReason = cs->closeReason;

    // Idle GC (persistent channels opt out).
    if (!cs->persistent && now_us > cs->lastActivityUs &&
        (now_us - cs->lastActivityUs) >= channelInactivityUs_) {
      LOGTRACE << "GC idle channel" << SVAR(peerAddr) << VAR(channel_id);
      drop = true;
      dropReason = CloseReason::IDLE;
    }

    // Unacked data or unacked ack-eliciting probes (e.g. idle Leg 3 confirm)
    // with a silent peer.
    if (!drop && !cs->persistent && !cs->closeOnDrain &&
        (!cs->sendBuf.empty() || cs->ackElicitingInFlight > 0) &&
        now_us > cs->ackWaitSinceUs &&
        (now_us - cs->ackWaitSinceUs) >= channelInactivityUs_) {
      LOGTRACE << "GC silent peer" << SVAR(peerAddr) << VAR(channel_id);
      drop = true;
      dropReason = CloseReason::IDLE;
    }

    // Handshake retries.
    if (!drop && cs->handshakeState == HandshakeState::OPEN_SENT &&
        cs->hasFirstHandshakeSent) {
      const uint64_t since = (now_us > cs->lastHandshakeAttemptUs)
                               ? (now_us - cs->lastHandshakeAttemptUs)
                               : 0;
      if (since >= handshakeRetryUs_) {
        if (cs->handshakeRetries >= config_.handshakeMaxRetries) {
          LOGDEBUG << "handshake exhausted" << SVAR(peerAddr)
                   << VAR(channel_id);
          cs->handshakeState = HandshakeState::CLOSED;
          cs->closeReason = CloseReason::HANDSHAKE_FAILED;
          drop = true;
          dropReason = CloseReason::HANDSHAKE_FAILED;
        } else {
          ++cs->handshakeRetries;
          cs->lastHandshakeAttemptUs = now_us;
          emitHandshake(peerAddr, channel_id, *cs, HS_OPEN);
        }
      }
    }

    // Deferred graceful close check.
    if (!drop && checkChannelDrainClose(peerAddr, channel_id, *cs, now_us)) {
      drop = true;
      dropReason = cs->closeReason;
    }

    if (cs->handshakeState == HandshakeState::CLOSED) {
      drop = true;
      dropReason = cs->closeReason;
    }

    if (drop) {
      // The peer can have a longer idle time, so the side that opened the
      // channel tells it. The accepting side does not, because an opener reads
      // HS_CLOSE as the clean end of the data.
      if (dropReason == CloseReason::IDLE && cs->weInitiated &&
          cs->handshakeState == HandshakeState::ESTABLISHED)
        emitHandshakeClose(peerAddr, channel_id, *cs);
      eraseAndNotifyChannel(peerAddr, channel_id, dropReason);
    }
  }

  // 2) Drive outbound packets, loss/PTO timers, delayed ACKs, and ZWP probes.
  //    Refresh keys in case onClosed() registered a replacement channel.
  keys.clear();
  for (const auto& [peerAddr, peerState] : peers_) {
    for (const auto& [channel_id, cs] : peerState.channels) {
      if (hasWork(cs, now_us))
        keys.emplace_back(peerAddr, channel_id);
    }
  }
  tickWork_ = keys.size();
  for (const auto& [peerAddr, channel_id] : keys) {
    ChannelState* cs = findChannel(peerAddr, channel_id);
    if (!cs)
      continue;
    switch (cs->handshakeState) {
    case HandshakeState::OPEN_SENT:
      startHandshake(peerAddr, channel_id, *cs);
      break;

    case HandshakeState::ESTABLISHED: {
      // Check RFC 9002 loss / PTO timer.
      onLossOrPtoTimer(peerAddr, channel_id, *cs);
      if (cs->handshakeState != HandshakeState::ESTABLISHED)
        break;

      // Check Zero-Window Probe timer when flow-control blocked.
      updateZwpTimer(*cs);
      if (cs->zwpDeadlineUs != 0 && now_us >= cs->zwpDeadlineUs) {
        refillChannelBucket(*cs);
        if (!cs->bucketEnabled || cs->bucketTokensScaled > 0) {
          ++cs->zwpCount;
          cs->zwpDeadlineUs = 0;
          emitOnePacket(peerAddr, channel_id, *cs, /*ackOnly=*/false,
                        /*isProbe=*/true);
          if (cs->handshakeState != HandshakeState::ESTABLISHED)
            break;
          updateZwpTimer(*cs);
        }
      }

      // Keepalive of a quiet channel. A probe is no activity of our own, so
      // only the ACK of the peer moves the idle time.
      if (cs->keepAliveUs != 0 && cs->ackElicitingInFlight == 0 &&
          cs->sendBuf.empty() && now_us >= cs->lastActivityUs + cs->keepAliveUs) {
        emitOnePacket(peerAddr, channel_id, *cs, /*ackOnly=*/true,
                      /*isProbe=*/true);
        if (cs->handshakeState != HandshakeState::ESTABLISHED)
          break;
      }

      // Emit ready data (and piggybacked ACKs) or due delayed ACK.
      driveChannelSend(peerAddr, channel_id, *cs, MAX_PACKETS_PER_EMIT);
      break;
    }

    case HandshakeState::IDLE:
    case HandshakeState::ACCEPT_SENT:
    case HandshakeState::CLOSED:
      break;
    }

    reapClosedChannelIfNeeded(peerAddr, channel_id);
  }

  recomputeNextDeadline(now_us);
}

void Rudp::tick(uint64_t now_us) {
  currentTimeUs_ = now_us;
  initClockIfNeeded(now_us);
  runHousekeepingAndTimers(now_us);
}

// ===========================================================================
// Application interface — onPacket (inbound dispatch)
// ===========================================================================

void Rudp::onPacket(const SockAddr& peer, uint64_t key, const Bytes& payload,
                    uint64_t now_us) {
  currentTimeUs_ = now_us;
  initClockIfNeeded(now_us);

  const uint16_t meta = MinxStdExtensions::metaOf(key);
  const uint8_t version = static_cast<uint8_t>((meta >> 8) & 0xFF);
  const uint8_t subproto = static_cast<uint8_t>(meta & 0xFF);

  if (version != VERSION_V1) {
    LOGDEBUG << "drop: wrong RUDP version" << VAR(version);
    return;
  }
  if (MinxStdExtensions::idOf(key) != EXTENSION_ID) {
    LOGDEBUG << "drop: wrong RUDP family id";
    return;
  }

  // Pre-CRC bandwidth attribution to the addressed channel.
  const size_t wireBytes = payload.size() + MinxStdExtensions::KEY_SIZE;
  bool inboundCharged = false;
  uint32_t probedChannelId = 0;
  bool haveProbedChannelId = false;
  if (payload.size() >= sizeof(uint32_t)) {
    ConstBuffer probe(payload);
    probedChannelId = probe.get<uint32_t>();
    haveProbedChannelId = true;
    if (ChannelState* preCs = findChannel(peer, probedChannelId)) {
      preCs->metrics.bytesReceived += wireBytes;
      inboundCharged = true;
    }
  }

  auto bodyOpt = verifyCrc32cTrailer(key, payload);
  if (!bodyOpt.has_value()) {
    reportAbuse(peer, haveProbedChannelId ? probedChannelId : 0,
                AbuseSignal::CRC_FAILURE);
    return;
  }

  switch (subproto) {
  case SUBPROTO_HANDSHAKE:
    handleHandshakePacket(peer, *bodyOpt, wireBytes, inboundCharged);
    break;
  case SUBPROTO_CHANNEL:
    handleChannelPacket(peer, *bodyOpt, wireBytes, inboundCharged);
    break;
  default:
    LOGDEBUG << "drop: unknown RUDP sub-proto" << VAR(subproto);
    break;
  }

  // Event-driven post-packet work scoped ONLY to the addressed channel (O(1)
  // in total peer count): check drain-close, reap CLOSED, ACK-clocked send,
  // and update nextDeadlineUs_.
  if (haveProbedChannelId && dispatchDepth_ == 0) {
    if (ChannelState* cs = findChannel(peer, probedChannelId)) {
      updateMemoryIntegral(*cs);
      if (checkChannelDrainClose(peer, probedChannelId, *cs, now_us) ||
          cs->handshakeState == HandshakeState::CLOSED) {
        reapClosedChannelIfNeeded(peer, probedChannelId);
      } else if (cs->handshakeState == HandshakeState::ESTABLISHED) {
        driveChannelSend(peer, probedChannelId, *cs, MAX_PACKETS_PER_EMIT);
        if (checkChannelDrainClose(peer, probedChannelId, *cs, now_us) ||
            cs->handshakeState == HandshakeState::CLOSED) {
          reapClosedChannelIfNeeded(peer, probedChannelId);
        } else {
          foldChannelDeadline(*cs);
        }
      } else {
        foldChannelDeadline(*cs);
      }
    }
  }
}

// ===========================================================================
// Bounded 3-way PendingOpen double-bucket cache (2 x 1024 = 2048 max)
// ===========================================================================

void Rudp::maybeFlipPendingOpens() {
  if (pendingOpensCur_.empty() && pendingOpensPrev_.empty()) {
    pendingOpenFlipUs_ = currentTimeUs_;
    return;
  }
  if (currentTimeUs_ <= pendingOpenFlipUs_) {
    return;
  }
  const uint64_t elapsed = currentTimeUs_ - pendingOpenFlipUs_;
  if (elapsed >= 2 * PENDING_OPEN_TTL_US) {
    pendingOpensCur_.clear();
    pendingOpensPrev_.clear();
    pendingBlocks_.clear();
    pendingOpenFlipUs_ = currentTimeUs_;
  } else if (elapsed >= PENDING_OPEN_TTL_US) {
    pendingOpensPrev_ = std::move(pendingOpensCur_);
    pendingOpensCur_.clear();
    pendingBlocks_.clear();
    pendingOpenFlipUs_ = currentTimeUs_;
  }
}

std::optional<uint64_t> Rudp::findPendingNonceLocal(
    const SockAddr& peer, uint32_t channel_id,
    std::optional<uint64_t> excludeNonce) {
  maybeFlipPendingOpens();
  auto scan = [&](const std::map<PendingOpenKey, PendingOpen>& bucket)
      -> std::optional<uint64_t> {
    for (auto it = bucket.lower_bound(PendingOpenKey{peer, channel_id, 0});
         it != bucket.end() && it->first.peer == peer &&
         it->first.channelId == channel_id;
         ++it) {
      if (!excludeNonce.has_value() || it->second.nonceLocal != *excludeNonce) {
        return it->second.nonceLocal;
      }
    }
    return std::nullopt;
  };
  if (auto found = scan(pendingOpensCur_)) {
    return found;
  }
  return scan(pendingOpensPrev_);
}

void Rudp::erasePendingOpensFor(const SockAddr& peer, uint32_t channel_id,
                                uint64_t nonceLocal) {
  auto sweep = [&](std::map<PendingOpenKey, PendingOpen>& bucket, bool current) {
    for (auto it = bucket.lower_bound(PendingOpenKey{peer, channel_id, 0});
         it != bucket.end() && it->first.peer == peer &&
         it->first.channelId == channel_id;) {
      if (it->second.nonceLocal == nonceLocal) {
        it = bucket.erase(it);
        if (current)
          releasePendingBlock(peer);
      } else {
        ++it;
      }
    }
  };
  sweep(pendingOpensCur_, true);
  sweep(pendingOpensPrev_, false);
}

void Rudp::putPendingOpen(const SockAddr& peer, uint32_t channel_id,
                          uint64_t sessionToken, const PendingOpen& po) {
  maybeFlipPendingOpens();
  if (pendingOpensCur_.size() >= PENDING_OPEN_BUCKET_CAP) {
    pendingOpensPrev_ = std::move(pendingOpensCur_);
    pendingOpensCur_.clear();
    pendingBlocks_.clear();
    pendingOpenFlipUs_ = currentTimeUs_;
  }
  if (pendingOpensCur_
        .insert_or_assign(PendingOpenKey{peer, channel_id, sessionToken}, po)
        .second)
    ++pendingBlocks_[getAddressPrefix(peer.address())];
}

bool Rudp::pendingBlockFull(const SockAddr& peer) const {
  if (isLoopback(peer.address()))
    return false;
  auto it = pendingBlocks_.find(getAddressPrefix(peer.address()));
  return it != pendingBlocks_.end() && it->second >= PENDING_OPEN_BLOCK_CAP;
}

void Rudp::releasePendingBlock(const SockAddr& peer) {
  auto it = pendingBlocks_.find(getAddressPrefix(peer.address()));
  if (it != pendingBlocks_.end() && --it->second == 0)
    pendingBlocks_.erase(it);
}

std::optional<Rudp::PendingOpen>
Rudp::takePendingOpen(const SockAddr& peer, uint32_t channel_id,
                      uint64_t sessionToken) {
  maybeFlipPendingOpens();
  const PendingOpenKey key{peer, channel_id, sessionToken};
  if (auto it = pendingOpensCur_.find(key); it != pendingOpensCur_.end()) {
    PendingOpen po = it->second;
    pendingOpensCur_.erase(it);
    releasePendingBlock(peer);
    return po;
  }
  if (auto it = pendingOpensPrev_.find(key); it != pendingOpensPrev_.end()) {
    PendingOpen po = it->second;
    pendingOpensPrev_.erase(it);
    return po;
  }
  return std::nullopt;
}

Rudp::ChannelState* Rudp::acceptPendingOpen(
    const SockAddr& peer, uint32_t channel_id, uint64_t sessionToken,
    const PendingOpen& po, size_t wireBytes, bool inboundCharged,
    ChannelState* existing) {
  if (existing) {
    const uint64_t subtract =
      (po.chargedToExisting ? po.openWireBytes : 0) +
      (inboundCharged ? wireBytes : 0);
    existing->metrics.bytesReceived =
      (existing->metrics.bytesReceived >= subtract)
        ? (existing->metrics.bytesReceived - subtract)
        : 0;
    eraseAndNotifyChannel(peer, channel_id, CloseReason::PEER_RESTART);
    if (findChannel(peer, channel_id) != nullptr)
      return nullptr;
  } else {
    // Enforce maxChannelsPerPeer before calling onAccept() so we never
    // construct an app handler for an over-cap channel.
    auto pit = peers_.find(peer);
    if (pit != peers_.end() &&
        pit->second.channels.size() >= config_.maxChannelsPerPeer) {
      LOGDEBUG << "maxChannelsPerPeer reached on Leg 3" << SVAR(peer)
               << VAR(channel_id);
      emitHandshakeCloseRaw(peer, channel_id, sessionToken);
      return nullptr;
    }
  }

  std::shared_ptr<ChannelHandler> handler;
  {
    DepthGuard g(dispatchDepth_);
    handler = listener_->onAccept(peer, channel_id);
  }
  if (!handler || findChannel(peer, channel_id) != nullptr) {
    if (!handler) {
      LOGTRACE << "accept rejected" << VAR(channel_id);
      emitHandshakeCloseRaw(peer, channel_id, sessionToken);
    }
    return nullptr;
  }

  ChannelState* cs = getOrCreateChannel(peer, channel_id);
  if (!cs) {
    emitHandshakeCloseRaw(peer, channel_id, sessionToken);
    return nullptr;
  }
  cs->lastActivityUs = currentTimeUs_;
  cs->weInitiated = false;
  cs->nonceRemote = po.nonceRemote;
  cs->nonceLocal = po.nonceLocal;
  cs->sessionToken = sessionToken;
  cs->handshakeState = HandshakeState::ACCEPT_SENT;
  cs->lastHandshakeAttemptUs = currentTimeUs_;
  initChannelBucket(*cs, po.peerRate, po.peerBurst);
  cs->peerMaxDataBytes =
    (po.peerInitMaxData > 0)
      ? static_cast<uint64_t>(po.peerInitMaxData)
      : static_cast<uint64_t>(config_.maxReorderBytesPerChannel);
  cs->peerMaxMsgId =
    (po.peerInitRwndMsgs > 0)
      ? static_cast<uint32_t>(po.peerInitRwndMsgs)
      : static_cast<uint32_t>(config_.maxReorderMessagesPerChannel);
  cs->peerMaxAckDelayUs =
    static_cast<uint64_t>(po.peerMaxAckDelayUnits) * ACK_DELAY_UNIT_US;
  cs->metrics.bytesReceived = po.openWireBytes + wireBytes;
  cs->metrics.bytesSent = po.acceptWireBytes;
  // Seed lastAdvertisedMaxDataBytes with the credit Leg 2 HS_ACCEPT actually
  // sent on the wire so monotonic MAX_DATA enforcement never retracts it.
  cs->lastAdvertisedMaxDataBytes = static_cast<uint64_t>(
    std::min<size_t>(config_.maxReorderBytesPerChannel, MAX_PACKET_SIZE));
  wireHandler(peer, channel_id, *cs, std::move(handler));
  if (cs->handshakeState == HandshakeState::CLOSED)
    return nullptr;
  promoteToEstablished(peer, channel_id, *cs);
  if (cs->handshakeState != HandshakeState::ESTABLISHED)
    return nullptr;
  return cs;
}

// ===========================================================================
// Inbound HANDSHAKE
// ===========================================================================

void Rudp::handleHandshakePacket(const SockAddr& peer,
                                 std::span<const uint8_t> body,
                                 size_t wireBytes, bool inboundCharged) {
  if (body.size() < HANDSHAKE_HEADER_SIZE) {
    LOGDEBUG << "drop: handshake packet too short for header"
             << VAR(body.size());
    reportAbuse(peer, /*channel_id=*/0, AbuseSignal::TRUNCATED_PACKET);
    return;
  }
  ConstBuffer buf(body);
  const uint32_t channel_id = buf.get<uint32_t>();
  const uint8_t kind = buf.get<uint8_t>();

  if (kind == HS_CLOSE || kind == HS_RESET) {
    if (body.size() < HANDSHAKE_CLOSE_BODY_SIZE) {
      LOGDEBUG << "drop: HS_CLOSE packet too short" << VAR(body.size());
      reportAbuse(peer, channel_id, AbuseSignal::TRUNCATED_PACKET);
      return;
    }
    const uint64_t session_token = buf.get<uint64_t>();
    ChannelState* cs = findChannel(peer, channel_id);
    if (!cs) {
      if (takePendingOpen(peer, channel_id, session_token)) {
        return; // initiator closed before sending Leg 3 CHANNEL packet
      }
      LOGTRACE << "drop: HS_CLOSE for unknown channel" << VAR(channel_id);
      reportAbuse(peer, channel_id, AbuseSignal::STRAY_HS_CLOSE);
      return;
    }
    if (cs->handshakeState != HandshakeState::ESTABLISHED) {
      if (takePendingOpen(peer, channel_id, session_token)) {
        return; // peer closed a pending simultaneous open before Leg 3
      }
      LOGTRACE << "drop: HS_CLOSE in non-ESTABLISHED state" << VAR(channel_id)
               << VAR(static_cast<int>(cs->handshakeState));
      reportAbuse(peer, channel_id, AbuseSignal::STRAY_HS_CLOSE);
      return;
    }
    if (cs->sessionToken != session_token) {
      if (takePendingOpen(peer, channel_id, session_token)) {
        return; // restarting peer closed before sending Leg 3 CHANNEL packet
      }
      LOGTRACE << "drop: HS_CLOSE with mismatched session_token"
               << VAR(channel_id);
      reportAbuse(peer, channel_id,
                  AbuseSignal::FORGED_SESSION_TOKEN_HS_CLOSE);
      return;
    }
    // A reset is no clean end: the peer lost the channel, and maybe data.
    const CloseReason reason =
      (kind == HS_RESET) ? CloseReason::PEER_RESTART : CloseReason::PEER_CLOSED;
    LOGTRACE << "received HS_CLOSE, tearing down channel" << VAR(channel_id)
             << VAR(reason);
    if (dispatchDepth_ > 0) {
      cs->handshakeState = HandshakeState::CLOSED;
      cs->closeReason = reason;
      return;
    }
    eraseAndNotifyChannel(peer, channel_id, reason);
    return;
  }

  if (kind != HS_OPEN && kind != HS_ACCEPT) {
    LOGDEBUG << "drop: unknown handshake kind" << VAR(kind);
    return;
  }

  const size_t minBody =
    (kind == HS_ACCEPT) ? HANDSHAKE_ACCEPT_BODY_SIZE : HANDSHAKE_OPEN_BODY_SIZE;
  if (body.size() < minBody) {
    LOGDEBUG << "drop: handshake packet too short" << VAR(body.size());
    reportAbuse(peer, channel_id, AbuseSignal::TRUNCATED_PACKET);
    return;
  }
  const uint64_t nonce = buf.get<uint64_t>();
  const uint32_t peerRate = buf.get<uint32_t>();
  const uint32_t peerBurst = buf.get<uint32_t>();
  const uint32_t peerInitMaxData = buf.get<uint32_t>();
  const uint16_t peerInitRwndMsgs = buf.get<uint16_t>();
  const uint16_t peerMaxAckDelayUnits = buf.get<uint16_t>();
  if (peerRate == 0 || peerBurst == 0) {
    LOGDEBUG << "drop: zero peer rate or burst" << VAR(peerRate)
             << VAR(peerBurst);
    return;
  }

  auto applyPeerFlowInit = [&](ChannelState& cs, uint32_t initMaxData,
                               uint16_t initRwndMsgs, uint16_t maxAckUnits) {
    cs.peerMaxDataBytes =
      (initMaxData > 0)
        ? static_cast<uint64_t>(initMaxData)
        : static_cast<uint64_t>(config_.maxReorderBytesPerChannel);
    cs.peerMaxMsgId =
      (initRwndMsgs > 0)
        ? static_cast<uint32_t>(initRwndMsgs)
        : static_cast<uint32_t>(config_.maxReorderMessagesPerChannel);
    cs.peerMaxAckDelayUs =
      static_cast<uint64_t>(maxAckUnits) * ACK_DELAY_UNIT_US;
  };

  if (kind == HS_OPEN) {
    ChannelState* cs = findChannel(peer, channel_id);
    if (cs) {
      if (cs->handshakeState == HandshakeState::CLOSED) {
        if (inboundCharged && cs->metrics.bytesReceived >= wireBytes)
          cs->metrics.bytesReceived -= wireBytes;
        if (dispatchDepth_ > 0)
          return;
        eraseAndNotifyChannel(peer, channel_id, cs->closeReason);
        cs = nullptr;
        inboundCharged = false;
      } else if (cs->handshakeState == HandshakeState::OPEN_SENT) {
        // Simultaneous open: answer with HS_ACCEPT bound to both nonces without
        // mutating channel state or leaving OPEN_SENT, and record a PendingOpen
        // sharing cs->nonceLocal so even if the peer's HS_ACCEPT is lost, the
        // peer's Leg 3 CHANNEL packet promotes our existing OPEN_SENT channel
        // directly. A spoofed HS_OPEN cannot forge Leg 3 (attacker is off-path
        // and never learns cs->nonceLocal) and never alters flow parameters.
        PendingOpen po;
        po.nonceRemote = nonce;
        po.nonceLocal = cs->nonceLocal;
        const uint64_t tok = deriveSessionToken(po.nonceRemote, po.nonceLocal);
        po.peerRate = peerRate;
        po.peerBurst = peerBurst;
        po.peerInitMaxData = peerInitMaxData;
        po.peerInitRwndMsgs = peerInitRwndMsgs;
        po.peerMaxAckDelayUnits = peerMaxAckDelayUnits;
        // Bytes already charged directly to cs by onPacket / emitHandshakePacket.
        po.openWireBytes = 0;
        po.acceptWireBytes = 0;
        po.chargedToExisting = false;
        putPendingOpen(peer, channel_id, tok, po);
        emitHandshakePacket(peer, channel_id, cs, HS_ACCEPT, cs->nonceLocal,
                            tok, /*chargeMetrics=*/true);
        return;
      } else if (cs->handshakeState == HandshakeState::ESTABLISHED &&
                 cs->nonceRemote == nonce) {
        cs->lastActivityUs = currentTimeUs_;
        emitHandshake(peer, channel_id, *cs, HS_ACCEPT);
        return;
      }
      // Otherwise: fresh-nonce OPEN on an active channel (potential
      // PEER_RESTART). Fall through to the bounded 3-way PendingOpen table
      // without disturbing the live session.
    }

    // Unified 3-way handshake Leg 1 -> Leg 2 (both brand-new opens and
    // fresh-nonce peer restarts): stash a lightweight PendingOpen entry in the
    // flipping double-bucket cache and reply HS_ACCEPT. Reuse any live
    // PendingOpen's local nonce for (peer, channel_id) (distinct from any
    // active channel's nonceLocal) so simultaneous opens and staggered
    // registerChannel() calls converge on one local nonce with no split-brain.
    PendingOpen po;
    po.nonceRemote = nonce;
    const std::optional<uint64_t> excludeNonce =
      cs ? std::optional<uint64_t>(cs->nonceLocal) : std::nullopt;
    auto reused = findPendingNonceLocal(peer, channel_id, excludeNonce);
    if (reused &&
        (!cs || deriveSessionToken(nonce, *reused) != cs->sessionToken)) {
      po.nonceLocal = *reused;
    } else {
      do {
        po.nonceLocal = rng_.next();
      } while ((excludeNonce.has_value() && po.nonceLocal == *excludeNonce) ||
               (cs && deriveSessionToken(nonce, po.nonceLocal) == cs->sessionToken));
    }
    const uint64_t token = deriveSessionToken(po.nonceRemote, po.nonceLocal);
    // A repeated open keeps its place and gets its answer. A new one of a full
    // block gets none.
    const PendingOpenKey key{peer, channel_id, token};
    if (!pendingOpensCur_.count(key) && !pendingOpensPrev_.count(key) &&
        pendingBlockFull(peer)) {
      LOGDEBUG << "drop: too many pending opens of one address block"
               << SVAR(peer);
      return;
    }
    po.peerRate = peerRate;
    po.peerBurst = peerBurst;
    po.peerInitMaxData = peerInitMaxData;
    po.peerInitRwndMsgs = peerInitRwndMsgs;
    po.peerMaxAckDelayUnits = peerMaxAckDelayUnits;
    po.openWireBytes = wireBytes;
    po.chargedToExisting = (cs != nullptr && inboundCharged);
    po.acceptWireBytes = emitHandshakePacket(
      peer, channel_id, /*cs=*/nullptr, HS_ACCEPT, po.nonceLocal, token,
      /*chargeMetrics=*/false);
    putPendingOpen(peer, channel_id, token, po);
    return;
  }

  // kind == HS_ACCEPT
  const uint64_t rxToken = buf.get<uint64_t>();
  ChannelState* cs = findChannel(peer, channel_id);
  if (!cs || cs->handshakeState != HandshakeState::OPEN_SENT) {
    LOGDEBUG << "drop: ACCEPT in unexpected state" << VAR(channel_id);
    return;
  }
  const uint64_t expectedToken = deriveSessionToken(cs->nonceLocal, nonce);
  if (rxToken != expectedToken) {
    LOGDEBUG << "drop: ACCEPT session_token mismatch" << VAR(channel_id);
    return;
  }
  cs->lastActivityUs = currentTimeUs_;
  // Unambiguous initial RTT sample when no OPEN retry occurred and the
  // initial OPEN was sent after the clock was initialized.
  if (cs->hasFirstHandshakeSent && cs->firstHandshakeClockValid &&
      cs->handshakeRetries == 0 && currentTimeUs_ >= cs->firstHandshakeSentUs) {
    updateRtt(*cs, currentTimeUs_ - cs->firstHandshakeSentUs,
              /*ackDelayUs=*/0);
  }
  cs->nonceRemote = nonce;
  cs->sessionToken = expectedToken;
  initChannelBucket(*cs, peerRate, peerBurst);
  applyPeerFlowInit(*cs, peerInitMaxData, peerInitRwndMsgs,
                    peerMaxAckDelayUnits);
  promoteToEstablished(peer, channel_id, *cs);
  // Ensure Leg 3 (an ack-eliciting CHANNEL packet carrying session_token,
  // piggybacked on queued data if any, else a minimal confirm probe) is
  // emitted so the responder promotes from PendingOpen to ESTABLISHED and PTO
  // recovers if Leg 3 is lost on an idle open.
  if (cs->handshakeState == HandshakeState::ESTABLISHED) {
    cs->confirmPending = true;
  }
}

void Rudp::promoteToEstablished(const SockAddr& peer, uint32_t channel_id,
                                ChannelState& cs) {
  if (cs.handshakeState == HandshakeState::CLOSED)
    return;
  cs.handshakeState = HandshakeState::ESTABLISHED;
  erasePendingOpensFor(peer, channel_id, cs.nonceLocal);
  cs.metrics.openedAtUs = currentTimeUs_;
  cs.metricsLastUpdateUs = currentTimeUs_;

  const bool hadPending = !cs.preEstablishedQueue.empty();
  for (auto& msg : cs.preEstablishedQueue) {
    if (cs.sendBuf.size() >= config_.maxReorderMessagesPerChannel)
      break;
    const uint32_t id = cs.nextSeq++;
    cs.nextDataByteOffset += msg.size();
    OutboundMessage om;
    om.endByteOffset = cs.nextDataByteOffset;
    om.payload.assign(msg.begin(), msg.end());
    om.state = MsgState::UNSENT;
    om.inFlightCount = 0;
    cs.sendBufBytes += om.payload.size();
    cs.sendBuf.emplace(id, std::move(om));
  }
  cs.preEstablishedQueue.clear();
  cs.preEstablishedBytes = 0;
  cs.ackWaitSinceUs = currentTimeUs_;

  cs.handlerEstablished = true;
  if (cs.handler) {
    DepthGuard g(dispatchDepth_);
    cs.handler->onEstablished();
  }
  if (cs.handshakeState != HandshakeState::ESTABLISHED)
    return;

  if (hadPending && cs.handler) {
    DepthGuard g(dispatchDepth_);
    cs.handler->onWritable();
  }
  if (cs.handshakeState != HandshakeState::ESTABLISHED)
    return;

  cs.closeReason = CloseReason::APPLICATION;
  updateZwpTimer(cs);
}

// ===========================================================================
// Inbound CHANNEL (v1)
// ===========================================================================

void Rudp::handleChannelPacket(const SockAddr& peer,
                               std::span<const uint8_t> body, size_t wireBytes,
                               bool inboundCharged) {
  if (body.size() < CHANNEL_FIXED_BODY_HEADER) {
    LOGDEBUG << "drop: channel packet too short" << VAR(body.size());
    reportAbuse(peer, /*channel_id=*/0, AbuseSignal::TRUNCATED_PACKET);
    return;
  }

  ConstBuffer buf(body);
  const uint32_t channel_id = buf.get<uint32_t>();
  const uint64_t session_token = buf.get<uint64_t>();
  const uint32_t pkt_num = buf.get<uint32_t>();
  const uint8_t flags = buf.get<uint8_t>();
  const uint64_t peer_max_data = buf.get<uint64_t>();
  const uint16_t peer_rwnd_msgs = buf.get<uint16_t>();
  const uint32_t solid_ack = buf.get<uint32_t>();
  const uint8_t reliable_count = buf.get<uint8_t>();

  ChannelState* cs = findChannel(peer, channel_id);
  if (!cs) {
    if (dispatchDepth_ == 0) {
      if (auto po = takePendingOpen(peer, channel_id, session_token)) {
        cs = acceptPendingOpen(peer, channel_id, session_token, *po, wireBytes,
                               inboundCharged, /*existing=*/nullptr);
        if (!cs)
          return;
      }
    }
    if (!cs) {
      LOGTRACE << "drop: channel packet for unknown channel" << VAR(channel_id);
      // The sender can have a channel that a restart ended here. Its probe asks
      // if we are there, so only a probe gets an answer.
      if (dispatchDepth_ == 0 && (flags & FLAG_PROBE))
        emitHandshakeCloseRaw(peer, channel_id, session_token, nullptr,
                              HS_RESET);
      reportAbuse(peer, channel_id, AbuseSignal::STRAY_CHANNEL_PACKET);
      return;
    }
  } else if (cs->handshakeState == HandshakeState::OPEN_SENT) {
    // Simultaneous open (staggered or crossing with dropped peer HS_ACCEPT):
    // peer already promoted on our HS_ACCEPT and sent Leg 3 CHANNEL carrying
    // the matching session_token. Promote our registered OPEN_SENT channel
    // directly without firing onAccept() or PEER_RESTART.
    if (dispatchDepth_ > 0)
      return;
    auto po = takePendingOpen(peer, channel_id, session_token);
    if (!po || po->nonceLocal != cs->nonceLocal) {
      LOGTRACE << "drop: channel packet on OPEN_SENT without matching PendingOpen"
               << VAR(channel_id);
      reportAbuse(peer, channel_id, AbuseSignal::STRAY_CHANNEL_PACKET);
      return;
    }
    cs->lastActivityUs = currentTimeUs_;
    cs->nonceRemote = po->nonceRemote;
    cs->sessionToken = session_token;
    initChannelBucket(*cs, po->peerRate, po->peerBurst);
    cs->peerMaxDataBytes =
      (po->peerInitMaxData > 0)
        ? static_cast<uint64_t>(po->peerInitMaxData)
        : static_cast<uint64_t>(config_.maxReorderBytesPerChannel);
    cs->peerMaxMsgId =
      (po->peerInitRwndMsgs > 0)
        ? static_cast<uint32_t>(po->peerInitRwndMsgs)
        : static_cast<uint32_t>(config_.maxReorderMessagesPerChannel);
    cs->peerMaxAckDelayUs =
      static_cast<uint64_t>(po->peerMaxAckDelayUnits) * ACK_DELAY_UNIT_US;
    cs->metrics.bytesReceived += po->openWireBytes;
    cs->metrics.bytesSent += po->acceptWireBytes;
    promoteToEstablished(peer, channel_id, *cs);
    if (cs->handshakeState != HandshakeState::ESTABLISHED)
      return;
  } else if (cs->handshakeState != HandshakeState::ESTABLISHED) {
    LOGTRACE << "drop: channel packet on un-established channel"
             << VAR(static_cast<int>(cs->handshakeState));
    reportAbuse(peer, channel_id, AbuseSignal::STRAY_CHANNEL_PACKET);
    return;
  } else if (cs->sessionToken != session_token) {
    if (dispatchDepth_ > 0)
      return;
    if (auto po = takePendingOpen(peer, channel_id, session_token)) {
      cs = acceptPendingOpen(peer, channel_id, session_token, *po, wireBytes,
                             inboundCharged, /*existing=*/cs);
      if (!cs)
        return;
    } else {
      LOGDEBUG << "drop: session_token mismatch" << VAR(channel_id);
      reportAbuse(peer, channel_id, AbuseSignal::FORGED_SESSION_TOKEN_CHANNEL);
      return;
    }
  }

  // Parse optional ACK block up front (validate length before mutating state).
  uint32_t ackLargest = 0;
  uint64_t ackDelayUs = 0;
  std::pair<uint32_t, uint32_t> ackRanges[MAX_ACK_RANGES];
  uint8_t ackRangeCount = 0;
  const bool hasAck = (flags & FLAG_HAS_ACK) != 0;

  if (hasAck) {
    if (buf.getRemainingBytesCount() < ACK_BASE_SIZE) {
      LOGDEBUG << "drop: truncated ACK header";
      reportAbuse(peer, channel_id, AbuseSignal::TRUNCATED_PACKET);
      return;
    }
    ackLargest = buf.get<uint32_t>();
    const uint16_t delayUnits = buf.get<uint16_t>();
    ackDelayUs = static_cast<uint64_t>(delayUnits) * ACK_DELAY_UNIT_US;
    ackRangeCount = buf.get<uint8_t>();
    if (ackRangeCount == 0 || ackRangeCount > MAX_ACK_RANGES) {
      LOGDEBUG << "drop: invalid ACK range count" << VAR(ackRangeCount);
      reportAbuse(peer, channel_id, AbuseSignal::TRUNCATED_PACKET);
      return;
    }
    const size_t needRemaining =
      2 + static_cast<size_t>(ackRangeCount - 1) * ACK_EXTRA_RANGE_SIZE;
    if (buf.getRemainingBytesCount() < needRemaining) {
      LOGDEBUG << "drop: truncated ACK ranges";
      reportAbuse(peer, channel_id, AbuseSignal::TRUNCATED_PACKET);
      return;
    }
    const uint16_t firstLen = buf.get<uint16_t>();
    uint32_t low = (ackLargest > firstLen) ? (ackLargest - firstLen) : 0;
    ackRanges[0] = {low, ackLargest};
    uint32_t cursor = low;
    uint8_t validRanges = 1;
    bool stopped = false;
    for (uint8_t i = 1; i < ackRangeCount; ++i) {
      const uint16_t gapMinus1 = buf.get<uint16_t>();
      const uint16_t rangeLen = buf.get<uint16_t>();
      if (stopped)
        continue;
      const uint64_t gap = static_cast<uint64_t>(gapMinus1) + 1;
      if (static_cast<uint64_t>(cursor) < gap + 1) {
        // Consume remaining bytes already verified above, stop recording ranges.
        stopped = true;
        continue;
      }
      const uint32_t high = static_cast<uint32_t>(cursor - gap - 1);
      const uint32_t rLow = (high > rangeLen) ? (high - rangeLen) : 0;
      ackRanges[validRanges++] = {rLow, high};
      cursor = rLow;
    }
    ackRangeCount = validRanges;
  }

  cs->lastActivityUs = currentTimeUs_;
  cs->ackWaitSinceUs = currentTimeUs_;

  // Record incoming packet number for our outbound ACK tracker.
  const auto [pktIsNew, pktOutOfOrderOrGap] =
    cs->rxAck.record(pkt_num, currentTimeUs_, cs->nextPktNum);

  // Clamp peer's solid_ack to the highest message id actually transmitted so
  // a forged future solid_ack cannot drop unsent data or skip future pushes.
  const uint32_t maxSentSeq =
    (cs->nextUnsentSeq > 1) ? (cs->nextUnsentSeq - 1) : 0;
  const uint32_t effectiveSolidAck = std::min(solid_ack, maxSentSeq);

  // ---- 1) Update peer flow-control limits (monotonic MAX) ----
  if (peer_max_data > cs->peerMaxDataBytes) {
    cs->peerMaxDataBytes = peer_max_data;
  }
  const uint64_t peerMsgLimit =
    static_cast<uint64_t>(effectiveSolidAck) +
    static_cast<uint64_t>(peer_rwnd_msgs);
  const uint32_t peerMsgClamped = static_cast<uint32_t>(
    std::min<uint64_t>(peerMsgLimit, std::numeric_limits<uint32_t>::max()));
  if (peerMsgClamped > cs->peerMaxMsgId) {
    cs->peerMaxMsgId = peerMsgClamped;
  }

  // ---- 2) Process ACK ranges (RFC 9002) & cumulative solid_ack ----
  bool ackedSomething = false;
  const uint64_t priorInFlight = cs->bytesInFlight;
  const bool hasQueuedData =
    !cs->retransmitQueue.empty() ||
    (cs->sendBuf.lower_bound(cs->nextUnsentSeq) != cs->sendBuf.end());
  const bool appLimited = (priorInFlight < cs->cwnd / 2) && !hasQueuedData;

  const bool ackValid =
    hasAck && ackRangeCount > 0 && ackLargest < cs->nextPktNum;
  if (ackValid && !cs->sentPackets.empty()) {
    bool largestNewlyAcked = false;
    bool largestAckEliciting = false;
    uint64_t largestSentTimeUs = 0;
    uint32_t newlyAckedBytesTotal = 0;
    uint32_t largestNewlyAckedPkt = 0;

    // Collect newly acknowledged packets (to feed CC cleanly in pkt order).
    struct AckedInfo {
      uint32_t pktNum;
      uint32_t wireBytes;
    };
    std::vector<AckedInfo> newlyAcked;

    for (uint8_t i = 0; i < ackRangeCount; ++i) {
      const uint32_t rLow = ackRanges[i].first;
      const uint32_t rHigh = ackRanges[i].second;
      auto it = cs->sentPackets.lower_bound(rLow);
      while (it != cs->sentPackets.end() && it->first <= rHigh) {
        const uint32_t pNum = it->first;
        const SentPacket& sp = it->second;

        if (sp.hasAckForPrune) {
          cs->rxAck.pruneAckedBy(pNum, sp.ackMinEncoded, sp.ackLargest);
        }

        if (pNum == ackLargest) {
          largestNewlyAcked = true;
          largestAckEliciting = sp.ackEliciting;
          largestSentTimeUs = sp.sentTimeUs;
        }
        if (pNum > largestNewlyAckedPkt) {
          largestNewlyAckedPkt = pNum;
        }

        if (sp.inFlight) {
          cs->bytesInFlight = (cs->bytesInFlight > sp.wireBytes)
                                ? (cs->bytesInFlight - sp.wireBytes)
                                : 0;
          newlyAckedBytesTotal += sp.wireBytes;
          newlyAcked.push_back({pNum, sp.wireBytes});
        }
        if (sp.ackEliciting && cs->ackElicitingInFlight > 0) {
          --cs->ackElicitingInFlight;
        }

        // Confirm every reliable message carried by this acknowledged packet.
        for (uint32_t mid : sp.msgIds) {
          auto sit = cs->sendBuf.find(mid);
          if (sit != cs->sendBuf.end()) {
            cs->sendBufBytes = (cs->sendBufBytes >= sit->second.payload.size())
                                 ? (cs->sendBufBytes - sit->second.payload.size())
                                 : 0;
            cs->sendBuf.erase(sit);
            cs->retransmitQueue.erase(mid);
            ackedSomething = true;
          }
        }
        it = cs->sentPackets.erase(it);
      }
    }

    if (!cs->hasLargestAcked || ackLargest > cs->largestAckedPkt) {
      cs->largestAckedPkt = ackLargest;
      cs->hasLargestAcked = true;
    }

    if (!newlyAcked.empty()) {
      cs->ptoCount = 0;
    }

    // Advance HyStart++ CSS round counter when a full flight has been ACKed.
    if (!cs->inRecovery && cs->cwnd < cs->ssthresh && cs->hystartInCss &&
        largestNewlyAckedPkt > cs->hystartWindowEnd) {
      cs->hystartWindowEnd = (cs->nextPktNum > 1) ? (cs->nextPktNum - 1) : 0;
      ++cs->hystartCssRounds;
      if (cs->hystartCssRounds >= HYSTART_CSS_ROUNDS) {
        cs->ssthresh = cs->cwnd;
        cs->hystartInCss = false;
        cs->hystartCssRounds = 0;
        cs->cubicWMax = static_cast<double>(cs->cwnd);
        cs->cubicWLastMax = cs->cubicWMax;
        cs->cubicEpochStartUs = 0;
        LOGTRACE << "HyStart++ exited CSS -> CA" << VAR(cs->cwnd);
      }
    }

    // RTT update per RFC 9002 §5.3.
    if (largestNewlyAcked && largestAckEliciting &&
        currentTimeUs_ >= largestSentTimeUs) {
      updateRtt(*cs, currentTimeUs_ - largestSentTimeUs, ackDelayUs);
    }

    // Detect losses before updating CC/PRR so loss reaction happens promptly.
    detectLostPackets(*cs);

    // Update PRR if still in recovery, or exit recovery / grow cwnd.
    if (newlyAckedBytesTotal > 0) {
      if (cs->inRecovery) {
        if (largestNewlyAckedPkt > cs->recoveryEndPktNum) {
          cs->inRecovery = false;
          cs->prrSndBudget = 0;
        } else {
          cs->prrDelivered += newlyAckedBytesTotal;
          if (cs->bytesInFlight > cs->ssthresh) {
            const uint64_t denom = std::max<uint64_t>(cs->prrRecoverFs, MSS);
            const uint64_t target =
              (cs->prrDelivered * cs->ssthresh + denom - 1) / denom;
            cs->prrSndBudget =
              (target > cs->prrOut) ? (target - cs->prrOut) : 0;
          } else {
            const uint64_t diff =
              (cs->prrDelivered > cs->prrOut)
                ? (cs->prrDelivered - cs->prrOut)
                : 0;
            const uint64_t limit =
              std::max<uint64_t>(diff, newlyAckedBytesTotal) + MSS;
            const uint64_t room = cs->ssthresh - cs->bytesInFlight;
            cs->prrSndBudget = std::min(limit, room);
          }
        }
      }

      if (!cs->inRecovery) {
        // Sort ascending by pktNum before feeding CUBIC.
        std::sort(newlyAcked.begin(), newlyAcked.end(),
                  [](const AckedInfo& a, const AckedInfo& b) {
                    return a.pktNum < b.pktNum;
                  });
        for (const auto& info : newlyAcked) {
          onPacketAckedCc(*cs, info.pktNum, info.wireBytes, appLimited);
        }
      }
    }
  }

  // Cumulative solid_ack backstop (handles messages whose original packet fell
  // outside the wire ACK window).
  for (auto it = cs->sendBuf.begin(); it != cs->sendBuf.end();) {
    if (it->first <= effectiveSolidAck) {
      cs->sendBufBytes = (cs->sendBufBytes >= it->second.payload.size())
                           ? (cs->sendBufBytes - it->second.payload.size())
                           : 0;
      cs->retransmitQueue.erase(it->first);
      it = cs->sendBuf.erase(it);
      ackedSomething = true;
    } else {
      break;
    }
  }

  updateZwpTimer(*cs);

  // The timeout of a graceful close is for a peer that takes nothing. A peer
  // that takes the bytes slowly gets all of them.
  if (ackedSomething && cs->closeOnDrain) {
    cs->closeOnDrainDeadlineUs = currentTimeUs_ + cs->closeOnDrainTimeoutUs;
  }

  if (ackedSomething && cs->handler) {
    DepthGuard g(dispatchDepth_);
    cs->handler->onWritable();
  }
  if (cs->handshakeState != HandshakeState::ESTABLISHED)
    return;

  // ---- 3) Process incoming reliable messages ----
  bool receivedOutOfOrderMsg = false;
  for (uint8_t m = 0; m < reliable_count; ++m) {
    if (buf.getRemainingBytesCount() < RELIABLE_MESSAGE_OVERHEAD) {
      LOGDEBUG << "drop: truncated reliable msg header";
      return;
    }
    const uint32_t msg_id = buf.get<uint32_t>();
    const uint16_t len = buf.get<uint16_t>();
    if (buf.getRemainingBytesCount() < len) {
      LOGDEBUG << "drop: truncated reliable msg body";
      return;
    }
    StoredMessage msgBytes = readSliceBytes(buf, len);

    if (msg_id <= cs->solidAck) {
      continue;
    }
    if (cs->reorderBuf.find(msg_id) != cs->reorderBuf.end()) {
      continue;
    }
    if (msg_id > cs->solidAck + 1) {
      receivedOutOfOrderMsg = true;
    }
    cs->reorderBytes += msgBytes.size();
    cs->reorderBuf.emplace(msg_id, std::move(msgBytes));

    const uint64_t rxDataLimit =
      std::max(cs->lastAdvertisedMaxDataBytes, computeLocalMaxDataBytes(*cs));
    if (cs->reorderBuf.size() > config_.maxReorderMessagesPerChannel ||
        cs->reorderBytes > config_.maxReorderBytesPerChannel ||
        cs->rxBytesDelivered + cs->reorderBytes > rxDataLimit) {
      LOGDEBUG << "reorder / flow-control cap breach — closing channel"
               << VAR(channel_id);
      cs->handshakeState = HandshakeState::CLOSED;
      cs->closeReason = CloseReason::REORDER_BREACH;
      reportAbuse(peer, channel_id, AbuseSignal::REORDER_CAP_BREACH);
      return;
    }
  }

  // ---- 4) Deliver contiguous messages in order ----
  deliverInOrder(peer, channel_id, *cs);
  if (cs->handshakeState != HandshakeState::ESTABLISHED)
    return;

  if (cs->solidAck >= SEQNO_CLOSE_THRESHOLD) {
    cs->handshakeState = HandshakeState::CLOSED;
    cs->closeReason = CloseReason::SEQNO_EXHAUSTED;
    return;
  }

  // ---- 5) Schedule ACK for ack-eliciting packets ----
  const bool ackEliciting = (flags & FLAG_ACK_ELICITING) != 0;
  const bool isProbe = (flags & FLAG_PROBE) != 0;
  if (ackEliciting || isProbe || reliable_count > 0) {
    if (pktIsNew || isProbe) {
      ++cs->ackElicitingSinceLastAck;
    }
    const bool immediateAck =
      isProbe || !cs->hasSentAnything || (maxAckDelayUs_ == 0) ||
      pktOutOfOrderOrGap || receivedOutOfOrderMsg ||
      (cs->ackElicitingSinceLastAck >= 2);
    if (!cs->ackPending) {
      cs->ackPending = true;
      cs->ackDeadlineUs =
        immediateAck ? currentTimeUs_ : (currentTimeUs_ + maxAckDelayUs_);
    } else if (immediateAck) {
      cs->ackDeadlineUs = currentTimeUs_;
    }
  }

  // ---- 6) Process unreliable tail ----
  if (buf.getRemainingBytesCount() > 0) {
    Bytes tail = buf.getRemainingBytes<Bytes>();
    if (cs->handler) {
      DepthGuard g(dispatchDepth_);
      cs->handler->onUnreliableMessage(tail);
    }
  }
}

void Rudp::deliverInOrder(const SockAddr& peer, uint32_t channel_id,
                          ChannelState& cs) {
  while (true) {
    if (cs.handshakeState != HandshakeState::ESTABLISHED)
      break;
    auto it = cs.reorderBuf.begin();
    if (it == cs.reorderBuf.end())
      break;
    if (it->first != cs.solidAck + 1)
      break;

    const uint32_t seq = it->first;
    const Bytes msg(it->second.begin(), it->second.end());
    const size_t msgLen = msg.size();
    cs.reorderBytes -= msgLen;
    cs.solidAck = seq;
    cs.rxBytesDelivered += msgLen;
    cs.reorderBuf.erase(it);
    if (cs.handler) {
      DepthGuard g(dispatchDepth_);
      cs.handler->onReliableMessage(msg);
    }
  }
  (void)peer;
  (void)channel_id;
}

// ===========================================================================
// Outbound emitters
// ===========================================================================

void Rudp::emitHandshake(const SockAddr& peer, uint32_t channel_id,
                         ChannelState& cs, HandshakeKind kind) {
  emitHandshakePacket(peer, channel_id, &cs, kind, cs.nonceLocal,
                      cs.sessionToken, /*chargeMetrics=*/true);
}

size_t Rudp::emitHandshakePacket(const SockAddr& peer, uint32_t channel_id,
                                 ChannelState* cs, HandshakeKind kind,
                                 uint64_t nonceLocal, uint64_t sessionToken,
                                 bool chargeMetrics) {
  Bytes pkt;
  pkt.resize(pkt.max_size());
  Buffer buf(pkt);
  buf.put<uint64_t>(KEY_V1_HANDSHAKE);
  buf.put<uint32_t>(channel_id);
  buf.put<uint8_t>(static_cast<uint8_t>(kind));
  buf.put<uint64_t>(nonceLocal);
  buf.put<uint32_t>(config_.perChannelBytesPerSecond);
  buf.put<uint32_t>(config_.perChannelBurstBytes);

  // Stateless HS_ACCEPT (cs == nullptr, 3-way Leg 2 before onAccept() has
  // created the handler) advertises at most 1 MTU so a client-first peer can
  // send its first full message on Leg 3 without overflowing a handler's
  // smaller custom receive window (e.g. RudpStream::setMaxReceiveBufferBytes).
  // Once Leg 3 promotes the channel, the responder's immediate ACK advertises
  // the handler's real window.
  const uint64_t initMaxData =
    (chargeMetrics && cs)
      ? computeLocalMaxDataBytes(*cs)
      : static_cast<uint64_t>(
          std::min<size_t>(config_.maxReorderBytesPerChannel, MAX_PACKET_SIZE));
  const uint32_t wireMaxData = static_cast<uint32_t>(
    std::min<uint64_t>(initMaxData, std::numeric_limits<uint32_t>::max()));
  const uint16_t wireRwndMsgs = static_cast<uint16_t>(
    std::min<size_t>(config_.maxReorderMessagesPerChannel,
                     std::numeric_limits<uint16_t>::max()));
  const uint16_t wireMaxAckDelayUnits = static_cast<uint16_t>(
    std::min<uint64_t>((maxAckDelayUs_ + ACK_DELAY_UNIT_US - 1) /
                         ACK_DELAY_UNIT_US,
                       std::numeric_limits<uint16_t>::max()));
  buf.put<uint32_t>(wireMaxData);
  buf.put<uint16_t>(wireRwndMsgs);
  buf.put<uint16_t>(wireMaxAckDelayUnits);
  if (kind == HS_ACCEPT) {
    buf.put<uint64_t>(sessionToken);
  }
  if (chargeMetrics && cs) {
    cs->lastAdvertisedMaxDataBytes =
      std::max<uint64_t>(cs->lastAdvertisedMaxDataBytes, wireMaxData);
    cs->lastAdvertisedMaxMsgId =
      std::max<uint32_t>(cs->lastAdvertisedMaxMsgId, wireRwndMsgs);
  }

  pkt.resize(buf.getSize());
  appendCrc32cTrailer(pkt);
  LOGTRACE << "emit handshake" << VAR(channel_id) << VAR(static_cast<int>(kind))
           << VAR(pkt.size());
  if (chargeMetrics && cs) {
    cs->lastActivityUs = currentTimeUs_;
    cs->metrics.bytesSent += pkt.size();
  }
  const size_t sentBytes = pkt.size();
  {
    DepthGuard g(dispatchDepth_);
    listener_->onSend(peer, pkt);
  }
  return sentBytes;
}

void Rudp::emitHandshakeClose(const SockAddr& peer, uint32_t channel_id,
                              ChannelState& cs) {
  const HandshakeKind kind =
    cs.closeReason == CloseReason::ABORTED ? HS_RESET : HS_CLOSE;
  emitHandshakeCloseRaw(peer, channel_id, cs.sessionToken, &cs, kind);
  for (const uint64_t after : CLOSE_AGAIN_US)
    closesAgain_.emplace(currentTimeUs_ + after,
                         CloseAgain{peer, channel_id, cs.sessionToken, kind});
}

void Rudp::emitHandshakeCloseRaw(const SockAddr& peer, uint32_t channel_id,
                                 uint64_t sessionToken, ChannelState* cs,
                                 HandshakeKind kind) {
  Bytes pkt;
  pkt.resize(pkt.max_size());
  Buffer buf(pkt);
  buf.put<uint64_t>(KEY_V1_HANDSHAKE);
  buf.put<uint32_t>(channel_id);
  buf.put<uint8_t>(static_cast<uint8_t>(kind));
  buf.put<uint64_t>(sessionToken);
  pkt.resize(buf.getSize());
  appendCrc32cTrailer(pkt);
  LOGTRACE << "emit HS_CLOSE" << VAR(channel_id)
           << VAR(static_cast<int>(kind)) << VAR(pkt.size());
  if (cs) {
    cs->metrics.bytesSent += pkt.size();
  }
  {
    DepthGuard g(dispatchDepth_);
    listener_->onSend(peer, pkt);
  }
}

bool Rudp::emitOnePacket(const SockAddr& peer, uint32_t channel_id,
                         ChannelState& cs, bool ackOnly, bool isProbe) {
  if (cs.nextPktNum >= SEQNO_CLOSE_THRESHOLD) {
    cs.handshakeState = HandshakeState::CLOSED;
    cs.closeReason = CloseReason::SEQNO_EXHAUSTED;
    return false;
  }

  // Peek the size of the first reliable message we want to send so we know
  // how many ACK ranges can piggyback without crowding out a full-MTU msg.
  size_t firstMsgNeed = 0;
  if (!ackOnly) {
    if (!cs.retransmitQueue.empty()) {
      auto sit = cs.sendBuf.find(*cs.retransmitQueue.begin());
      if (sit != cs.sendBuf.end()) {
        firstMsgNeed = RELIABLE_MESSAGE_OVERHEAD + sit->second.payload.size();
      }
    } else {
      auto it = cs.sendBuf.lower_bound(cs.nextUnsentSeq);
      if (it != cs.sendBuf.end() &&
          it->second.endByteOffset <= cs.peerMaxDataBytes &&
          it->first <= cs.peerMaxMsgId) {
        firstMsgNeed = RELIABLE_MESSAGE_OVERHEAD + it->second.payload.size();
      } else if (isProbe && !cs.sendBuf.empty()) {
        firstMsgNeed =
          RELIABLE_MESSAGE_OVERHEAD + cs.sendBuf.begin()->second.payload.size();
      }
    }
    if (firstMsgNeed == 0 && !cs.pendingUnreliable.empty()) {
      firstMsgNeed = cs.pendingUnreliable.size();
    }
  }

  const size_t totalBodyBudget = MAX_PACKET_SIZE - CHANNEL_HEADER_SIZE - CRC_SIZE; // 1236
  size_t encodableRanges = 0;
  size_t ackRangesToWrite = 0;
  size_t ackBlockSize = 0;
  auto computeAckPlan = [&]() {
    encodableRanges = 0;
    ackRangesToWrite = 0;
    ackBlockSize = 0;
    if (cs.rxAck.empty())
      return;
    const size_t available = std::min(cs.rxAck.ranges.size(), MAX_ACK_RANGES);
    encodableRanges = 1;
    for (size_t i = 1; i < available; ++i) {
      const uint32_t prevHigh = cs.rxAck.ranges[i - 1].second;
      const uint32_t prevLow = cs.rxAck.ranges[i - 1].first;
      if (prevHigh - prevLow > std::numeric_limits<uint16_t>::max())
        break;
      const uint32_t curHigh = cs.rxAck.ranges[i].second;
      if (static_cast<uint64_t>(prevLow) <=
          static_cast<uint64_t>(curHigh) + 1)
        break;
      const uint64_t gap = static_cast<uint64_t>(prevLow) - curHigh - 1;
      if (gap == 0 || gap - 1 > std::numeric_limits<uint16_t>::max())
        break;
      ++encodableRanges;
    }
    // At least 1 ACK range always fits alongside MAX_MESSAGE_SIZE (9 + 6 + 1221 = 1236).
    const size_t maxAckBudget =
      (totalBodyBudget >= firstMsgNeed) ? (totalBodyBudget - firstMsgNeed) : 0;
    if (maxAckBudget >= ACK_BASE_SIZE) {
      const size_t extraFit =
        (maxAckBudget - ACK_BASE_SIZE) / ACK_EXTRA_RANGE_SIZE;
      ackRangesToWrite = std::min(encodableRanges, 1 + extraFit);
    }
    if (ackRangesToWrite > 0) {
      ackBlockSize =
        ACK_BASE_SIZE + (ackRangesToWrite - 1) * ACK_EXTRA_RANGE_SIZE;
    }
  };
  computeAckPlan();

  // If we have multiple SACK ranges AND an ACK is actively due AND we had to
  // truncate ranges to fit a huge message, emit a dedicated tiny ACK-only
  // packet first so the peer gets complete SACK visibility without delay!
  if (!ackOnly && cs.ackPending && encodableRanges > ackRangesToWrite &&
      encodableRanges > 1) {
    emitOnePacket(peer, channel_id, cs, /*ackOnly=*/true, /*isProbe=*/false);
    if (cs.handshakeState != HandshakeState::ESTABLISHED)
      return false;
    // Re-check nextPktNum after recursive ACK-only emit.
    if (cs.nextPktNum >= SEQNO_CLOSE_THRESHOLD) {
      cs.handshakeState = HandshakeState::CLOSED;
      cs.closeReason = CloseReason::SEQNO_EXHAUSTED;
      return false;
    }
    computeAckPlan();
  }

  size_t payloadBudget = totalBodyBudget - ackBlockSize;

  // Select reliable messages to pack into this packet.
  struct PickedMsg {
    uint32_t id;
    OutboundMessage* om;
    bool isRetransmit;
  };
  std::vector<PickedMsg> picked;
  bool anyRetransmit = false;

  if (!ackOnly) {
    // 1) Lost messages first (oldest holes first, never blocked by rwnd).
    while (!cs.retransmitQueue.empty() &&
           picked.size() < MAX_RELIABLE_PER_PACKET) {
      const uint32_t mid = *cs.retransmitQueue.begin();
      auto sit = cs.sendBuf.find(mid);
      if (sit == cs.sendBuf.end()) {
        cs.retransmitQueue.erase(cs.retransmitQueue.begin());
        continue;
      }
      const size_t needed =
        RELIABLE_MESSAGE_OVERHEAD + sit->second.payload.size();
      if (needed > payloadBudget)
        break;
      payloadBudget -= needed;
      cs.retransmitQueue.erase(cs.retransmitQueue.begin());
      picked.push_back({mid, &sit->second, true});
      anyRetransmit = true;
    }

    // 2) Fresh unsent messages (subject to peer flow control).
    auto it = cs.sendBuf.lower_bound(cs.nextUnsentSeq);
    while (it != cs.sendBuf.end() && picked.size() < MAX_RELIABLE_PER_PACKET) {
      if (it->second.endByteOffset > cs.peerMaxDataBytes ||
          it->first > cs.peerMaxMsgId) {
        break;
      }
      const size_t needed =
        RELIABLE_MESSAGE_OVERHEAD + it->second.payload.size();
      if (needed > payloadBudget)
        break;
      payloadBudget -= needed;
      picked.push_back({it->first, &it->second, false});
      cs.nextUnsentSeq = it->first + 1;
      if (it->second.endByteOffset > cs.txDataBytes) {
        cs.txDataBytes = it->second.endByteOffset;
      }
      ++it;
    }

    // 3) PTO probe fallback: if nothing was lost or unsent within window,
    //    re-send the oldest unacked message(s) from sendBuf to heal tail loss!
    if (isProbe && picked.empty() && !cs.sendBuf.empty()) {
      for (auto pit = cs.sendBuf.begin();
           pit != cs.sendBuf.end() && picked.size() < MAX_RELIABLE_PER_PACKET;
           ++pit) {
        if (pit->second.state == MsgState::UNSENT)
          break; // Don't bypass flow control on unsent messages.
        const size_t needed =
          RELIABLE_MESSAGE_OVERHEAD + pit->second.payload.size();
        if (needed > payloadBudget)
          break;
        payloadBudget -= needed;
        picked.push_back({pit->first, &pit->second, true});
        anyRetransmit = true;
      }
    }
  }

  // Optional unreliable tail (not on pure ACK-only packets).
  bool includeUnreliable = false;
  if (!ackOnly && !cs.pendingUnreliable.empty()) {
    if (cs.pendingUnreliable.size() <= payloadBudget) {
      includeUnreliable = true;
    } else if (picked.empty()) {
      LOGTRACE << "unreliable dropped: no budget"
               << VAR(cs.pendingUnreliable.size()) << VAR(payloadBudget);
      cs.pendingUnreliable.clear();
    }
  }

  const bool ackEliciting = !picked.empty() || isProbe;
  const bool inFlight = !picked.empty() || isProbe;
  uint8_t flags = 0;
  if (ackRangesToWrite > 0)
    flags |= FLAG_HAS_ACK;
  if (ackEliciting)
    flags |= FLAG_ACK_ELICITING;
  if (isProbe)
    flags |= FLAG_PROBE;

  const uint32_t pktNum = cs.nextPktNum++;
  const uint64_t advMaxData = computeLocalMaxDataBytes(cs);
  const uint32_t advMaxMsgId = computeLocalMaxMsgId(cs);
  const uint16_t advRwndMsgs = static_cast<uint16_t>(
    std::min<uint64_t>(
      (advMaxMsgId >= cs.solidAck) ? (advMaxMsgId - cs.solidAck) : 0,
      std::numeric_limits<uint16_t>::max()));

  cs.lastAdvertisedMaxDataBytes = advMaxData;
  cs.lastAdvertisedMaxMsgId = advMaxMsgId;

  // Serialize packet.
  Bytes pkt;
  pkt.resize(pkt.max_size());
  Buffer buf(pkt);
  buf.put<uint64_t>(KEY_V1_CHANNEL);
  buf.put<uint32_t>(channel_id);
  buf.put<uint64_t>(cs.sessionToken);
  buf.put<uint32_t>(pktNum);
  buf.put<uint8_t>(flags);
  buf.put<uint64_t>(advMaxData);
  buf.put<uint16_t>(advRwndMsgs);
  buf.put<uint32_t>(cs.solidAck);
  buf.put<uint8_t>(static_cast<uint8_t>(picked.size()));

  uint32_t ackMinEncoded = 0;
  if (ackRangesToWrite > 0) {
    const uint32_t h0 = cs.rxAck.ranges[0].second;
    const uint32_t l0 = cs.rxAck.ranges[0].first;
    const uint64_t rawDelayUs =
      (currentTimeUs_ > cs.rxAck.largestPktTimeUs)
        ? (currentTimeUs_ - cs.rxAck.largestPktTimeUs)
        : 0;
    const uint16_t delayUnits = static_cast<uint16_t>(
      std::min<uint64_t>(rawDelayUs / ACK_DELAY_UNIT_US,
                         std::numeric_limits<uint16_t>::max()));
    const uint16_t firstLen = static_cast<uint16_t>(
      std::min<uint32_t>(h0 - l0, std::numeric_limits<uint16_t>::max()));
    ackMinEncoded = h0 - firstLen;
    buf.put<uint32_t>(h0);
    buf.put<uint16_t>(delayUnits);
    buf.put<uint8_t>(static_cast<uint8_t>(ackRangesToWrite));
    buf.put<uint16_t>(firstLen);
    for (size_t i = 1; i < ackRangesToWrite; ++i) {
      const uint32_t prevLow = cs.rxAck.ranges[i - 1].first;
      const uint32_t curHigh = cs.rxAck.ranges[i].second;
      const uint32_t curLow = cs.rxAck.ranges[i].first;
      const uint16_t gapMinus1 =
        static_cast<uint16_t>(prevLow - curHigh - 2);
      const uint16_t rLen = static_cast<uint16_t>(
        std::min<uint32_t>(curHigh - curLow,
                           std::numeric_limits<uint16_t>::max()));
      ackMinEncoded = curHigh - rLen;
      buf.put<uint16_t>(gapMinus1);
      buf.put<uint16_t>(rLen);
    }
  }

  std::vector<uint32_t> carriedIds;
  carriedIds.reserve(picked.size());
  for (auto& pm : picked) {
    buf.put<uint32_t>(pm.id);
    buf.put<uint16_t>(static_cast<uint16_t>(pm.om->payload.size()));
    buf.put(std::span<const char>{pm.om->payload.data(), pm.om->payload.size()});
    pm.om->state = MsgState::IN_FLIGHT;
    ++pm.om->inFlightCount;
    carriedIds.push_back(pm.id);
  }

  if (includeUnreliable) {
    buf.put(std::span<const char>{cs.pendingUnreliable.data(),
                                  cs.pendingUnreliable.size()});
    cs.pendingUnreliable.clear();
  }

  pkt.resize(buf.getSize());
  appendCrc32cTrailer(pkt);
  const uint32_t wireSize = static_cast<uint32_t>(pkt.size());

  // Record in-flight / ack-eliciting packet for RFC 9002 recovery.
  if (ackEliciting || inFlight) {
    SentPacket sp;
    sp.sentTimeUs = currentTimeUs_;
    sp.wireBytes = wireSize;
    sp.ackEliciting = ackEliciting;
    sp.inFlight = inFlight;
    if (ackRangesToWrite > 0) {
      sp.hasAckForPrune = true;
      sp.ackLargest = cs.rxAck.ranges[0].second;
      sp.ackMinEncoded = ackMinEncoded;
    }
    sp.msgIds = std::move(carriedIds);
    cs.sentPackets.emplace(pktNum, std::move(sp));
    if (inFlight) {
      cs.bytesInFlight += wireSize;
      if (cs.inRecovery && !isProbe) {
        cs.prrOut += wireSize;
        cs.prrSndBudget =
          (cs.prrSndBudget > wireSize) ? (cs.prrSndBudget - wireSize) : 0;
      }
    }
    if (ackEliciting) {
      if (cs.ackElicitingInFlight == 0 && cs.sendBuf.empty()) {
        cs.ackWaitSinceUs = currentTimeUs_;
      }
      ++cs.ackElicitingInFlight;
      cs.lastAckElicitingSentUs = currentTimeUs_;
    }
  }

  if (anyRetransmit) {
    ++cs.packetsRetransmitted;
  }
  ++cs.packetsSent;

  if (ackEliciting) {
    cs.confirmPending = false;
  }

  // Clear ACK pending state once we've actually carried an ACK (or window update).
  if (ackRangesToWrite > 0 || cs.windowUpdatePending) {
    cs.ackPending = false;
    cs.windowUpdatePending = false;
    cs.ackElicitingSinceLastAck = 0;
    cs.ackDeadlineUs = 0;
  }

  cs.hasSentAnything = true;
  if (!isProbe && !anyRetransmit) {
    cs.lastActivityUs = currentTimeUs_;
  }
  cs.metrics.bytesSent += wireSize;

  // Charge token bucket and pacer on non-ACK-only packets before invoking
  // onSend so re-entrant callbacks observe up-to-date pacing/bucket state.
  if (!ackOnly) {
    chargeChannelBucket(cs, wireSize);
    if (!isProbe) {
      chargePacer(cs, wireSize);
    }
  }
  updateZwpTimer(cs);

  LOGTRACE << "emit channel v1" << VAR(channel_id) << VAR(pktNum)
           << VAR(picked.size()) << VAR(wireSize) << VAR(isProbe);
  {
    DepthGuard g(dispatchDepth_);
    listener_->onSend(peer, pkt);
  }
  return true;
}

size_t Rudp::driveChannelSend(const SockAddr& peer, uint32_t channel_id,
                              ChannelState& cs, size_t maxPackets,
                              bool ignorePacing) {
  if (cs.handshakeState != HandshakeState::ESTABLISHED || maxPackets == 0)
    return 0;

  size_t emitted = 0;

  auto hasReliableWork = [&]() -> bool {
    if (!cs.retransmitQueue.empty())
      return true;
    auto it = cs.sendBuf.lower_bound(cs.nextUnsentSeq);
    if (it != cs.sendBuf.end() &&
        it->second.endByteOffset <= cs.peerMaxDataBytes &&
        it->first <= cs.peerMaxMsgId) {
      return true;
    }
    return false;
  };

  while (emitted < maxPackets) {
    if (cs.handshakeState != HandshakeState::ESTABLISHED)
      break;

    const bool reliableReady = hasReliableWork();
    const bool unreliableReady = !cs.pendingUnreliable.empty();
    if (!reliableReady && !unreliableReady)
      break;

    // 1) Optional operator token bucket ceiling.
    refillChannelBucket(cs);
    if (cs.bucketEnabled && cs.bucketTokensScaled <= 0) {
      LOGTRACE << "bucket exhausted" << VAR(channel_id) << VAR(emitted);
      break;
    }

    // 2) Congestion window + PRR gate (for reliable traffic; pure unreliable
    //    datagrams only require cwnd headroom or empty flight).
    const bool cwndAllows =
      (cs.bytesInFlight < cs.cwnd) ||
      (cs.inRecovery && cs.prrSndBudget > 0) ||
      (cs.bytesInFlight == 0);
    if (!cwndAllows)
      break;

    // 3) Microsecond EDT pacer gate.
    if (!ignorePacing && cs.hasRttSample && cs.srttUs > 0 &&
        currentTimeUs_ < cs.nextPacingTimeUs) {
      break;
    }

    if (!emitOnePacket(peer, channel_id, cs, /*ackOnly=*/false,
                       /*isProbe=*/false)) {
      break;
    }
    ++emitted;
  }

  // If no ack-eliciting packet has confirmed the 3-way handshake yet, emit an
  // ack-eliciting probe (ackOnly=true bypasses token bucket/pacer; isProbe=true
  // arms PTO so idle opens recover if Leg 3 is dropped).
  if (cs.handshakeState == HandshakeState::ESTABLISHED && cs.confirmPending) {
    if (emitOnePacket(peer, channel_id, cs, /*ackOnly=*/true,
                      /*isProbe=*/true)) {
      ++emitted;
    }
  } else if (cs.handshakeState == HandshakeState::ESTABLISHED &&
             ((cs.ackPending && currentTimeUs_ >= cs.ackDeadlineUs) ||
              cs.windowUpdatePending)) {
    if (emitOnePacket(peer, channel_id, cs, /*ackOnly=*/true,
                      /*isProbe=*/false)) {
      ++emitted;
    }
  }

  updateZwpTimer(cs);
  return emitted;
}

} // namespace minx
