#ifndef _MINX_RUDP_H_
#define _MINX_RUDP_H_

/**
 * ==========================================================================
 * NOTE: RUDP is an experimental protocol.
 * ==========================================================================
 *
 * RUDP (v1) — Reliable UDP transport for MINX, layered as a MINX_EXTENSION
 * suite, with TCP-grade congestion control, loss detection, pacing, and
 * end-to-end flow control.
 *
 * - Rides on MINX_EXTENSION via MinxStdExtensions, identified by a
 *   single 6-byte family id (0xFAB1CEC14742) plus 2 meta bytes that
 *   encode (version, sub-protocol).
 * - Two sub-protocols inside the suite:
 *     0x00 = HANDSHAKE  (OPEN / ACCEPT / CLOSE)
 *     0x01 = CHANNEL    (reliable + unreliable data flow)
 * - Channel = (peer_addr, uint32 channel_id). Both sides agree on the
 *   channel_id out-of-band and start talking.
 * - QUIC RFC 9002–style monotonic packet numbers (decoupled from reliable
 *   msg_id) with range-based ACKs, unambiguous RTT estimation (min_rtt /
 *   srtt / rttvar), packet-threshold + time-threshold loss detection,
 *   Probe Timeout (PTO), and persistent congestion detection.
 * - TCP CUBIC (RFC 9438) congestion control with Proportional Rate
 *   Reduction (RFC 6937) and Earliest-Departure-Time microsecond pacing.
 *   Optional per-channel static token bucket acts as an operator ceiling.
 * - Monotonic cumulative byte + message flow control (QUIC MAX_DATA style)
 *   covering both the reorder buffer and upper-layer stream buffers (with
 *   zero-window probing and proactive window updates).
 * - One-round-trip handshake exchanges nonces; session_token is derived
 *   from both. Off-path injection is defended by the same "response goes
 *   to the claimed IP" trick MINX tickets use.
 * - Passive state machine: no threads, no timers, no io_context.
 *   The application drives time via tick(now_us) and packets via
 *   push() / flush() / onPacket(). All events fire synchronously on the
 *   calling thread through Rudp::Listener and Rudp::ChannelHandler.
 */

#include <minx/csprng.h>
#include <minx/stdext.h>
#include <minx/types.h>

#include <boost/asio/ip/udp.hpp>

#include <cassert>
#include <chrono>
#include <cstdint>
#include <functional>
#include <iosfwd>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <unordered_map>
#include <utility>
#include <vector>

namespace minx {

// Forward declaration. RUDP holds a non-owning Minx* (may be null
// for tests / standalone use) for spam / abuse feedback. We don't
// include <minx/minx.h> here to keep this header light; the full
// definition is only needed at the call sites in rudp.cpp.
class Minx;

// ---------------------------------------------------------------------------
// RudpConfig — operational tuning, all defaulted, all configurable per-instance
// ---------------------------------------------------------------------------

struct RudpConfig {
  /// Sentinel value for the per-channel bucket params below meaning
  /// "unlimited on this side." When both sides keep the default, the
  /// effective bucket is unlimited and static rate capping is disabled
  /// (congestion control + pacing still govern the send rate).
  static constexpr uint32_t PER_CHANNEL_UNLIMITED = 0xFFFFFFFFu;

  /// Optional per-channel static token bucket ceiling. Both sides advertise
  /// their LOCAL config in the OPEN/ACCEPT handshake; the channel's effective
  /// bucket is min(local, peer) per parameter. perChannelBytesPerSecond is
  /// the refill rate R; perChannelBurstBytes is the capacity C. Acts as an
  /// upper bound on top of CUBIC congestion control.
  uint32_t perChannelBytesPerSecond = PER_CHANNEL_UNLIMITED;
  uint32_t perChannelBurstBytes = PER_CHANNEL_UNLIMITED;

  /// Per-peer channel cap. Default 1 keeps a freshly-accepted peer
  /// bounded at roughly one reorder buffer's worth of RAM.
  size_t maxChannelsPerPeer = 1;

  /// Per-channel reorder buffer caps (and default flow-control window).
  /// Either bound trips first. Keep maxReorderBytesPerChannel >=
  /// maxReorderMessagesPerChannel * MAX_MESSAGE_SIZE for maximum throughput.
  /// Honest v1 peers respect the advertised receive window; only a peer
  /// violating the window trips REORDER_BREACH (a ban).
  size_t maxReorderMessagesPerChannel = 1024;
  size_t maxReorderBytesPerChannel = 2 * 1024 * 1024; // 2 MB

  /// Channel idle GC: drop stale tuples with no traffic for this long.
  std::chrono::microseconds channelInactivityTimeout = std::chrono::seconds(60);

  /// Handshake retry policy.
  std::chrono::microseconds handshakeRetryInterval =
    std::chrono::milliseconds(200);
  size_t handshakeMaxRetries = 3;

  /// Optional fixed RNG seed for deterministic tests. Zero means seed
  /// from the OS CSPRNG.
  uint64_t rngSeed = 0;

  /// Idle housekeeping heartbeat ceiling (and reactive-mode flag when 0).
  /// Active channels pull nextDeadlineUs() forward to the exact microsecond
  /// needed for pacing, delayed ACKs, loss/PTO timers, and handshake retries.
  /// Setting this to 0 disables delayed ACKs (immediate ACK on every packet)
  /// and runs housekeeping on every call (used by synchronous unit tests).
  std::chrono::microseconds baseTickInterval = std::chrono::milliseconds(100);

  /// The clock that the application gives to tick() and onPacket(). With it, a
  /// RudpStream write on a channel with nothing in flight leaves at once. Without
  /// it, each write waits for the next tick().
  std::function<uint64_t()> clock;
};

// ---------------------------------------------------------------------------
// Rudp — the suite, as a passive state machine driven by the application
// ---------------------------------------------------------------------------

class Rudp {
public:
  // -----------------------------------------------------------------------
  // Identity on the MinxStdExtensions wire
  // -----------------------------------------------------------------------

  static constexpr uint64_t EXTENSION_ID = 0xFAB1CEC14742ULL;
  static constexpr uint8_t VERSION_V0 = 0x00; // legacy
  static constexpr uint8_t VERSION_V1 = 0x01;
  static constexpr uint8_t VERSION = VERSION_V1;
  static constexpr uint8_t SUBPROTO_HANDSHAKE = 0x00;
  static constexpr uint8_t SUBPROTO_CHANNEL = 0x01;

  static constexpr uint64_t KEY_V1_HANDSHAKE = MinxStdExtensions::makeKey(
    static_cast<uint16_t>((VERSION_V1 << 8) | SUBPROTO_HANDSHAKE),
    EXTENSION_ID);
  static constexpr uint64_t KEY_V1_CHANNEL = MinxStdExtensions::makeKey(
    static_cast<uint16_t>((VERSION_V1 << 8) | SUBPROTO_CHANNEL), EXTENSION_ID);

  /// Convenience alias: register either KEY_V1_* (or legacy KEY_V0) with
  /// MinxStdExtensions; all mask to the same family id (RUDP).
  static constexpr uint64_t KEY_V1 = KEY_V1_CHANNEL;

  // Legacy v0 constants preserved for drop-in source compatibility with
  // callers passing Rudp::KEY_V0 to MinxStdExtensions::registerExtension.
  static constexpr uint64_t KEY_V0_HANDSHAKE = MinxStdExtensions::makeKey(
    static_cast<uint16_t>((VERSION_V0 << 8) | SUBPROTO_HANDSHAKE),
    EXTENSION_ID);
  static constexpr uint64_t KEY_V0_CHANNEL = MinxStdExtensions::makeKey(
    static_cast<uint16_t>((VERSION_V0 << 8) | SUBPROTO_CHANNEL), EXTENSION_ID);
  static constexpr uint64_t KEY_V0 = KEY_V0_CHANNEL;

  static constexpr const char* NAME = "MINX-RUDP";

  // -----------------------------------------------------------------------
  // Wire size constants (v1)
  // -----------------------------------------------------------------------

  /// MINX EXTENSION DATA budget RUDP gets to fill (= MAX_DATA_SIZE).
  static constexpr size_t MAX_PACKET_SIZE = 1280;

  /// Every RUDP datagram carries a CRC32C trailer covering the
  /// routing key + body.
  static constexpr size_t CRC_SIZE = 4;

  /// Fixed header overhead of a v1 CHANNEL packet, including the 8-byte
  /// stdext routing key:
  ///   8 (key) + 4 (channel_id) + 8 (session_token) + 4 (pkt_num) +
  ///   1 (flags) + 8 (max_data_bytes) + 2 (rwnd_msgs) + 4 (solid_ack) +
  ///   1 (reliable_count) = 40.
  static constexpr size_t CHANNEL_HEADER_SIZE = 40;

  /// Size of a 1-range ACK block when FLAG_HAS_ACK is set:
  ///   4 (largest_acked) + 2 (ack_delay_16us) + 1 (range_count) +
  ///   2 (first_range_len) = 9.
  static constexpr size_t ACK_BASE_SIZE = 9;

  /// Each additional ACK range beyond the first: 2 (gap_minus_1) + 2 (len).
  static constexpr size_t ACK_EXTRA_RANGE_SIZE = 4;

  /// Maximum ACK ranges carried in a single v1 CHANNEL packet.
  static constexpr size_t MAX_ACK_RANGES = 16;

  /// Per-message overhead inside a CHANNEL packet (msg_id u32 + len u16).
  static constexpr size_t RELIABLE_MESSAGE_OVERHEAD = 6;

  /// Payload room guaranteed alongside a 1-range piggybacked ACK.
  static constexpr size_t MAX_PAYLOAD_PER_PACKET =
    MAX_PACKET_SIZE - CHANNEL_HEADER_SIZE - ACK_BASE_SIZE - CRC_SIZE; // 1227
  static constexpr size_t MAX_MESSAGE_SIZE =
    MAX_PAYLOAD_PER_PACKET - RELIABLE_MESSAGE_OVERHEAD; // 1221
  static constexpr size_t MAX_RELIABLE_PER_PACKET = 255;

  /// Wire flags byte in v1 CHANNEL packets.
  static constexpr uint8_t FLAG_HAS_ACK = 0x01;
  static constexpr uint8_t FLAG_ACK_ELICITING = 0x02;
  static constexpr uint8_t FLAG_PROBE = 0x04;

  // -----------------------------------------------------------------------
  // Handshake packet kinds (low byte after channel_id in HANDSHAKE packets)
  // -----------------------------------------------------------------------

  enum HandshakeKind : uint8_t {
    HS_OPEN = 0x00,
    HS_ACCEPT = 0x01,
    HS_CLOSE = 0x02, // teardown hint, sent three times and never acked
    HS_RESET = 0x03, // as HS_CLOSE, but no clean end: ABORTED, or the answer to a
                     // probe for a channel that is not there
  };

  // -----------------------------------------------------------------------
  // Per-channel measurement (for upper-layer billing / accounting)
  // -----------------------------------------------------------------------

  struct ChannelMetrics {
    uint64_t bytesSent = 0;
    uint64_t bytesReceived = 0;
    uint64_t memoryByteSeconds = 0;
    uint64_t openedAtUs = 0;
  };

  // -----------------------------------------------------------------------
  // Per-channel transport diagnostics (read-only snapshot)
  // -----------------------------------------------------------------------

  struct TransportStats {
    uint64_t cwndBytes = 0;
    uint64_t ssthreshBytes = 0;
    uint64_t bytesInFlight = 0;
    uint64_t srttUs = 0;
    uint64_t minRttUs = 0;
    uint64_t rttvarUs = 0;
    uint64_t peerMaxDataBytes = 0;
    uint64_t txDataBytes = 0;
    uint64_t packetsSent = 0;
    uint64_t packetsLost = 0;
    uint64_t packetsRetransmitted = 0;
    uint64_t ptoCount = 0;
  };

  // -----------------------------------------------------------------------
  // CloseReason — the union of every reason a channel might end its life
  // -----------------------------------------------------------------------

  enum class CloseReason : uint8_t {
    APPLICATION = 0,      // app-initiated close (default for closeChannel)
    IDLE = 1,             // idle GC fired
    HANDSHAKE_FAILED = 2, // sent OPEN, never got ACCEPT
    REORDER_BREACH = 3,   // reorder buffer cap breached (resource attack)
    PEER_CLOSED = 4,      // peer sent HS_CLOSE
    PEER_RESTART = 5,     // peer lost or aborted its end (a new open, or HS_RESET)
    SEQNO_EXHAUSTED = 6,  // msg_id or pkt_num near 32-bit limit; reopen
    ABORTED = 7,          // app-initiated, and the peer learns that it is no clean end
  };

  // -----------------------------------------------------------------------
  // AbuseSignal — wire-level peer behavior detected by RUDP
  // -----------------------------------------------------------------------

  enum class AbuseSignal : uint8_t {
    // Soft: individual occurrences are plausibly off-path spoofing, wire
    // corruption, races against our own GC or peer restart, stale retransmits,
    // or MTU issues. Never hard-ban a claimed source IP on an unauthenticated
    // packet.
    FORGED_SESSION_TOKEN_CHANNEL = 0,
    FORGED_SESSION_TOKEN_HS_CLOSE = 1,
    // Strong: single occurrence proves an authenticated peer (holding the
    // valid session token) violated a hard protocol limit.
    REORDER_CAP_BREACH = 2,
    CRC_FAILURE = 3,
    STRAY_HS_CLOSE = 4,
    STRAY_CHANNEL_PACKET = 5,
    TRUNCATED_PACKET = 6,
  };

  static constexpr bool isStrongAbuseSignal(AbuseSignal s) {
    switch (s) {
    case AbuseSignal::REORDER_CAP_BREACH:
      return true;
    case AbuseSignal::FORGED_SESSION_TOKEN_CHANNEL:
    case AbuseSignal::FORGED_SESSION_TOKEN_HS_CLOSE:
    case AbuseSignal::CRC_FAILURE:
    case AbuseSignal::STRAY_HS_CLOSE:
    case AbuseSignal::STRAY_CHANNEL_PACKET:
    case AbuseSignal::TRUNCATED_PACKET:
      return false;
    }
    return false;
  }

  // -----------------------------------------------------------------------
  // ChannelHandler — per-channel lifecycle, lives in app code
  // -----------------------------------------------------------------------

  struct ChannelHandler {
    virtual ~ChannelHandler() = default;

    virtual void onOpened() {}
    virtual void onEstablished() {}
    virtual void onReliableMessage(const Bytes& /*msg*/) {}
    virtual void onUnreliableMessage(const Bytes& /*msg*/) {}
    virtual void onWritable() {}
    virtual void onClosed(CloseReason /*reason*/) {}

  protected:
    Rudp* rudp() const noexcept { return rudp_; }
    const SockAddr& peer() const noexcept { return peer_; }
    uint32_t channelId() const noexcept { return cid_; }

  private:
    friend class Rudp;
    Rudp* rudp_ = nullptr;
    SockAddr peer_;
    uint32_t cid_ = 0;
  };

  // -----------------------------------------------------------------------
  // Listener — non-channel events + the channel-handler factory
  // -----------------------------------------------------------------------

  struct Listener {
    virtual ~Listener() = default;

    virtual void onSend(const SockAddr& peer, const Bytes& bytes) = 0;

    virtual std::shared_ptr<ChannelHandler> onAccept(
      const SockAddr& /*peer*/, uint32_t /*channel_id*/) {
      return nullptr;
    }

    virtual void onAbuse(const SockAddr& /*peer*/, uint32_t /*channel_id*/,
                         AbuseSignal /*signal*/) {}
  };

  // -----------------------------------------------------------------------
  // Lifecycle
  // -----------------------------------------------------------------------

  Rudp(Listener* listener, RudpConfig config = {}, Minx* minx = nullptr);
  ~Rudp();

  Rudp(const Rudp&) = delete;
  Rudp& operator=(const Rudp&) = delete;
  Rudp(Rudp&&) = delete;
  Rudp& operator=(Rudp&&) = delete;

  // -----------------------------------------------------------------------
  // Application input verbs
  // -----------------------------------------------------------------------

  bool registerChannel(const SockAddr& peer, uint32_t channel_id,
                       std::shared_ptr<ChannelHandler> handler);

  std::shared_ptr<ChannelHandler> channelHandler(
    const SockAddr& peer, uint32_t channel_id) const;

  bool push(const SockAddr& peer, uint32_t channel_id, const Bytes& msg,
            bool reliable);

  void flush();

  /// Send what waits in this channel, if nothing of it is in flight. If something
  /// is, its ACK or the next tick() sends the rest, so many small writes still share
  /// packets. Does nothing without RudpConfig::clock.
  void sendIfQuiet(const SockAddr& peer, uint32_t channel_id);

  void tick(uint64_t now_us);

  void onPacket(const SockAddr& peer, uint64_t key, const Bytes& payload,
                uint64_t now_us);

  uint64_t nextDeadlineUs() const noexcept { return nextDeadlineUs_; }

  void closeChannel(const SockAddr& peer, uint32_t channel_id,
                    CloseReason reason = CloseReason::APPLICATION,
                    std::chrono::microseconds timeout =
                      std::chrono::microseconds(0));

  size_t gc(std::chrono::microseconds idleThreshold);

  void setChannelPersistent(const SockAddr& peer, uint32_t channel_id,
                            bool persistent = true);

  /// Send a probe when the channel had no traffic for `interval` (0 = off, the
  /// default). The ACK is traffic for both sides, so a quiet channel does not
  /// idle out. A peer that does not answer still ends the channel at the
  /// inactivity time.
  void setChannelKeepAlive(const SockAddr& peer, uint32_t channel_id,
                           std::chrono::microseconds interval);

  /// Optional receive-side flow-control feedback from an upper-layer
  /// buffering handler (such as RudpStream). Tells RUDP how many unread
  /// reliable bytes the handler is currently holding and its buffer
  /// capacity (0 = inherit config_.maxReorderBytesPerChannel). When free
  /// window opens meaningfully after being constrained, RUDP proactively
  /// emits a window-update ACK so the peer resumes immediately.
  void updateReceiveBuffer(const SockAddr& peer, uint32_t channel_id,
                           size_t appBufferedBytes,
                           size_t windowCapacityBytes = 0);

  // -----------------------------------------------------------------------
  // Read-only inspection
  // -----------------------------------------------------------------------

  std::optional<ChannelMetrics> metricsFor(const SockAddr& peer,
                                           uint32_t channel_id) const;

  std::optional<TransportStats> transportStatsFor(const SockAddr& peer,
                                                  uint32_t channel_id) const;

  using ClosedObserver = std::function<void(const SockAddr& peer,
                                            uint32_t channel_id,
                                            const ChannelMetrics& final)>;
  void setClosedObserver(ClosedObserver fn) { closedObserver_ = std::move(fn); }

  // -----------------------------------------------------------------------
  // Debug / test inspection (not part of the production API contract)
  // -----------------------------------------------------------------------

  size_t peerCount() const { return peers_.size(); }
  size_t channelCount(const SockAddr& peer) const;
  size_t pendingOpenCount() const {
    return pendingOpensCur_.size() + pendingOpensPrev_.size();
  }
  bool isEstablished(const SockAddr& peer, uint32_t channel_id) const;
  uint64_t sessionToken(const SockAddr& peer, uint32_t channel_id) const;
  /// How many channels the last tick() had work for.
  size_t _testTickWork() const { return tickWork_; }

private:
  // -----------------------------------------------------------------------
  // Internal state model — never touched outside this class
  // -----------------------------------------------------------------------

  enum class HandshakeState : uint8_t {
    IDLE,
    OPEN_SENT,
    ACCEPT_SENT,
    ESTABLISHED,
    CLOSED,
  };

  enum class MsgState : uint8_t {
    UNSENT,
    IN_FLIGHT,
    LOST,
  };

  // The content of a message that waits in sendBuf or reorderBuf. Bytes has its
  // full 1280 bytes inside, so a small message must not wait in one.
  using StoredMessage = std::vector<char>;

  struct OutboundMessage {
    StoredMessage payload;
    uint64_t endByteOffset = 0; // cumulative reliable payload byte offset
    MsgState state = MsgState::UNSENT;
    uint16_t inFlightCount = 0;
  };

  struct SentPacket {
    uint64_t sentTimeUs = 0;
    uint32_t wireBytes = 0;
    bool ackEliciting = false;
    bool inFlight = false;
    bool hasAckForPrune = false;
    uint32_t ackLargest = 0;
    uint32_t ackMinEncoded = 0;
    std::vector<uint32_t> msgIds;
  };

  // Disjoint closed intervals [low, high] of received pkt_nums, sorted
  // descending by high. O(1) fast path for in-order packets.
  struct RxAckTracker {
    static constexpr size_t MAX_TRACKED_RANGES = 64;
    struct Range {
      uint32_t first = 0;
      uint32_t second = 0;
      uint32_t dirtyAtPkt = 0; // outbound nextPktNum when range last grew/merged
    };
    std::vector<Range> ranges;
    uint32_t largestPkt = 0;
    uint64_t largestPktTimeUs = 0;
    uint32_t prunedFloor = 0; // pktNums < prunedFloor already ACKed-of-ACKed

    bool empty() const noexcept { return ranges.empty(); }
    bool hasGap() const noexcept { return ranges.size() > 1; }
    // Returns {isNewPacket, isOutOfOrderOrGap}.
    std::pair<bool, bool> record(uint32_t pktNum, uint64_t nowUs,
                                 uint32_t curOutPktNum);
    // Prune lower ACK ranges whose packets were actually encoded in outbound
    // packet `ackedOutPktNum` (wire bounds [ackMinEncoded, ackLargest]) and
    // unchanged since that packet was sent (RFC 9000 §13.2.4).
    void pruneAckedBy(uint32_t ackedOutPktNum, uint32_t ackMinEncoded,
                      uint32_t ackLargest);
  };

  struct ChannelState {
    // Handshake
    HandshakeState handshakeState = HandshakeState::IDLE;
    uint64_t nonceLocal = 0;
    uint64_t nonceRemote = 0;
    uint64_t sessionToken = 0;
    uint64_t lastHandshakeAttemptUs = 0;
    uint64_t firstHandshakeSentUs = 0;
    bool hasFirstHandshakeSent = false;
    bool firstHandshakeClockValid = false;
    size_t handshakeRetries = 0;
    bool weInitiated = false;

    // Outbound reliable & unreliable
    uint32_t nextSeq = 1;
    uint32_t nextUnsentSeq = 1;
    uint64_t nextDataByteOffset = 0; // cumulative bytes assigned to sendBuf
    uint64_t txDataBytes = 0;        // highest endByteOffset transmitted so far
    std::map<uint32_t, OutboundMessage> sendBuf;
    size_t sendBufBytes = 0;
    std::set<uint32_t> retransmitQueue; // LOST msg_ids in ascending order
    Bytes pendingUnreliable;
    std::vector<Bytes> preEstablishedQueue;
    size_t preEstablishedBytes = 0;

    // Outbound packet numbering & RFC 9002 recovery
    uint32_t nextPktNum = 1;
    uint32_t largestAckedPkt = 0;
    bool hasLargestAcked = false;
    std::map<uint32_t, SentPacket> sentPackets;
    uint64_t bytesInFlight = 0;
    size_t ackElicitingInFlight = 0;
    uint64_t lastAckElicitingSentUs = 0;
    uint64_t lossTimeUs = 0; // time-threshold loss deadline (0 = none)
    uint32_t ptoCount = 0;
    uint64_t totalPtoCount = 0;
    uint64_t packetsSent = 0;
    uint64_t packetsLost = 0;
    uint64_t packetsRetransmitted = 0;

    // RTT estimator (RFC 9002 §5)
    bool hasRttSample = false;
    uint64_t minRttUs = 0;
    uint64_t srttUs = 100'000;   // 100 ms initial RTT
    uint64_t rttvarUs = 50'000;  // 50 ms initial RTTVAR
    uint64_t latestRttUs = 0;
    uint64_t peerMaxAckDelayUs = 25'000; // negotiated in HS_OPEN/HS_ACCEPT

    // Congestion control: TCP CUBIC (RFC 9438) + PRR (RFC 6937)
    uint64_t cwnd = 10 * MAX_PACKET_SIZE; // IW10 = 12,800 bytes
    uint64_t ssthresh = std::numeric_limits<uint64_t>::max();
    bool inRecovery = false;
    uint32_t recoveryEndPktNum = 0;
    double cwndCarry = 0.0;
    double cubicWMax = 0.0;
    double cubicWLastMax = 0.0;
    double cubicK = 0.0;
    double cubicWEst = 0.0;
    uint64_t cubicEpochStartUs = 0;
    // HyStart++ (RFC 9406) slow-start delay-based exit
    uint32_t hystartWindowEnd = 0;
    uint32_t hystartElevatedSamples = 0;
    bool hystartInCss = false;
    uint64_t hystartCssBaselineMinRtt = std::numeric_limits<uint64_t>::max();
    uint32_t hystartCssRounds = 0;
    // PRR (RFC 6937) state during recovery
    uint64_t prrDelivered = 0;
    uint64_t prrOut = 0;
    uint64_t prrRecoverFs = 0;
    uint64_t prrSndBudget = 0; // extra allowance on loss/ACK in recovery

    // EDT Pacer
    uint64_t nextPacingTimeUs = 0;

    // Flow control (sender's view of peer's cumulative limits)
    uint64_t peerMaxDataBytes = 2 * 1024 * 1024;
    uint32_t peerMaxMsgId = 1024;
    uint64_t zwpDeadlineUs = 0;
    uint32_t zwpCount = 0;

    // Inbound ordering & receiver flow control
    uint32_t solidAck = 0;
    std::map<uint32_t, StoredMessage> reorderBuf;
    size_t reorderBytes = 0;
    uint64_t rxBytesDelivered = 0;
    uint64_t rxAppBufferedBytes = 0;
    size_t rxWindowCapacityBytes = 2 * 1024 * 1024;
    uint64_t lastAdvertisedMaxDataBytes = 0;
    uint32_t lastAdvertisedMaxMsgId = 0;

    // Inbound ACK tracker & delayed-ACK state
    RxAckTracker rxAck;
    bool ackPending = false;
    bool windowUpdatePending = false;
    bool confirmPending = false; // initiator awaiting Leg 3 ack-eliciting confirm
    uint32_t ackElicitingSinceLastAck = 0;
    uint64_t ackDeadlineUs = 0;
    bool hasSentAnything = false;

    // Per-channel static token bucket ceiling (frozen at handshake completion).
    // Signed scaled balance (bytes * 1e6): positive allows sending; a packet
    // may drive it negative (debt) and the bucket stays blocked until refilled
    // strictly above zero.
    bool bucketEnabled = false;
    uint32_t bucketRateBps = 0;
    uint32_t bucketCapacity = 0;
    int64_t bucketTokensScaled = 0;
    uint64_t bucketLastRefillUs = 0;

    // Bookkeeping
    uint64_t lastActivityUs = 0;
    uint64_t ackWaitSinceUs = 0;
    bool persistent = false;
    uint64_t keepAliveUs = 0; // 0 = off

    // Metrics
    ChannelMetrics metrics;
    uint64_t metricsLastUpdateUs = 0;
    uint64_t metricsMemRemainderUs = 0; // [0, 1_000_000)

    // Handler
    std::shared_ptr<ChannelHandler> handler;
    bool handlerEstablished = false;
    CloseReason closeReason = CloseReason::APPLICATION;

    // Graceful "drain then close" state
    bool closeOnDrain = false;
    CloseReason closeOnDrainReason = CloseReason::APPLICATION;
    uint64_t closeOnDrainDeadlineUs = 0;
    uint64_t closeOnDrainTimeoutUs = 0; // the deadline after each ack
  };

  struct PeerState {
    std::unordered_map<uint32_t, ChannelState> channels;
  };

  // Bounded flipping double-bucket (2 x 1024 = 2048 max) half-open handshake
  // table. Absorbs unauthenticated HS_OPEN packets (both brand-new opens and
  // fresh-nonce peer restarts) without touching peers_, allocating
  // ChannelState, calling onAccept(), or reflecting data until Leg 3 (a
  // CHANNEL packet carrying sessionToken) proves return-routability.
  static constexpr size_t PENDING_OPEN_BUCKET_CAP = 1024;
  // The most places of one address block (a /24 or a /56) in the current
  // bucket, so one sender cannot push out the opens of everybody else.
  static constexpr size_t PENDING_OPEN_BLOCK_CAP = 128;
  static constexpr uint64_t PENDING_OPEN_TTL_US = 5'000'000ULL;

  struct PendingOpenKey {
    SockAddr peer;
    uint32_t channelId = 0;
    uint64_t sessionToken = 0;
    bool operator<(const PendingOpenKey& o) const {
      if (peer != o.peer)
        return peer < o.peer;
      if (channelId != o.channelId)
        return channelId < o.channelId;
      return sessionToken < o.sessionToken;
    }
  };

  struct PendingOpen {
    uint64_t nonceRemote = 0;
    uint64_t nonceLocal = 0;
    uint32_t peerRate = 0;
    uint32_t peerBurst = 0;
    uint32_t peerInitMaxData = 0;
    uint16_t peerInitRwndMsgs = 0;
    uint16_t peerMaxAckDelayUnits = 0;
    size_t openWireBytes = 0;
    size_t acceptWireBytes = 0;
    bool chargedToExisting = false;
  };

  // An HS_CLOSE that goes out again. Nothing acks an HS_CLOSE, and a peer that
  // misses it keeps its side of the channel until the idle time.
  struct CloseAgain {
    SockAddr peer;
    uint32_t channelId = 0;
    uint64_t sessionToken = 0;
    HandshakeKind kind = HS_CLOSE;
  };

  // -----------------------------------------------------------------------
  // Internal helpers (defined in rudp.cpp)
  // -----------------------------------------------------------------------

  ChannelState* getOrCreateChannel(const SockAddr& peer, uint32_t channel_id);
  ChannelState* findChannel(const SockAddr& peer, uint32_t channel_id);
  const ChannelState* findChannel(const SockAddr& peer,
                                  uint32_t channel_id) const;

  void handleHandshakePacket(const SockAddr& peer,
                             std::span<const uint8_t> body, size_t wireBytes,
                             bool inboundCharged);
  void handleChannelPacket(const SockAddr& peer, std::span<const uint8_t> body,
                           size_t wireBytes, bool inboundCharged);

  void startHandshake(const SockAddr& peer, uint32_t channel_id,
                      ChannelState& cs);
  void emitHandshake(const SockAddr& peer, uint32_t channel_id,
                     ChannelState& cs, HandshakeKind kind);
  size_t emitHandshakePacket(const SockAddr& peer, uint32_t channel_id,
                             ChannelState* cs, HandshakeKind kind,
                             uint64_t nonceLocal, uint64_t sessionToken,
                             bool chargeMetrics);
  void emitHandshakeClose(const SockAddr& peer, uint32_t channel_id,
                          ChannelState& cs);
  void emitHandshakeCloseRaw(const SockAddr& peer, uint32_t channel_id,
                             uint64_t sessionToken,
                             ChannelState* cs = nullptr,
                             HandshakeKind kind = HS_CLOSE);

  // Bounded 3-way PendingOpen double-bucket helpers
  void maybeFlipPendingOpens();
  std::optional<uint64_t> findPendingNonceLocal(
    const SockAddr& peer, uint32_t channel_id,
    std::optional<uint64_t> excludeNonce = std::nullopt);
  void erasePendingOpensFor(const SockAddr& peer, uint32_t channel_id,
                            uint64_t nonceLocal);
  void putPendingOpen(const SockAddr& peer, uint32_t channel_id,
                      uint64_t sessionToken, const PendingOpen& po);
  bool pendingBlockFull(const SockAddr& peer) const;
  void releasePendingBlock(const SockAddr& peer);
  std::optional<PendingOpen> takePendingOpen(const SockAddr& peer,
                                             uint32_t channel_id,
                                             uint64_t sessionToken);
  ChannelState* acceptPendingOpen(const SockAddr& peer, uint32_t channel_id,
                                  uint64_t sessionToken, const PendingOpen& po,
                                  size_t wireBytes, bool inboundCharged,
                                  ChannelState* existing);
  size_t driveChannelSend(const SockAddr& peer, uint32_t channel_id,
                          ChannelState& cs, size_t maxPackets,
                          bool ignorePacing = false);
  bool emitOnePacket(const SockAddr& peer, uint32_t channel_id,
                     ChannelState& cs, bool ackOnly, bool isProbe);

  // Recovery / RTT / CUBIC / flow control helpers
  uint64_t computeLocalMaxDataBytes(const ChannelState& cs) const;
  uint32_t computeLocalMaxMsgId(const ChannelState& cs) const;
  uint64_t computeLossDelayUs(const ChannelState& cs) const;
  uint64_t computePtoDurationUs(const ChannelState& cs) const;
  uint64_t channelLossOrPtoDeadlineUs(const ChannelState& cs) const;
  uint64_t channelNextDeadlineUs(const ChannelState& cs) const;
  void updateRtt(ChannelState& cs, uint64_t latestRttUs, uint64_t ackDelayUs);
  void onCongestionEvent(ChannelState& cs, uint32_t largestLostPkt,
                         uint64_t newlyLostBytes, bool persistentCongestion);
  void onPacketAckedCc(ChannelState& cs, uint32_t pktNum, uint32_t ackedBytes,
                       bool appLimited);
  bool detectLostPackets(ChannelState& cs);
  void onLossOrPtoTimer(const SockAddr& peer, uint32_t channel_id,
                        ChannelState& cs);
  void chargePacer(ChannelState& cs, size_t wireBytes);
  bool isFlowControlBlocked(const ChannelState& cs) const;
  void updateZwpTimer(ChannelState& cs);
  void maybeEmitWindowUpdate(const SockAddr& peer, uint32_t channel_id,
                             ChannelState& cs);

  // Per-channel lifecycle & delivery
  void promoteToEstablished(const SockAddr& peer, uint32_t channel_id,
                            ChannelState& cs);
  void deliverInOrder(const SockAddr& peer, uint32_t channel_id,
                      ChannelState& cs);

  static uint64_t deriveSessionToken(uint64_t na, uint64_t nb);

  void eraseChannelSilent(const SockAddr& peer, uint32_t channel_id);
  void resetChannel(ChannelState& cs);
  void wireHandler(const SockAddr& peer, uint32_t channel_id,
                   ChannelState& cs,
                   std::shared_ptr<ChannelHandler> handler);

  size_t channelBufferBytes(const ChannelState& cs) const;
  void updateMemoryIntegral(ChannelState& cs);
  struct ClosedChannel {
    SockAddr peer;
    uint32_t channelId = 0;
    ChannelMetrics metrics;
    std::shared_ptr<ChannelHandler> handler;
    CloseReason reason = CloseReason::APPLICATION;
  };
  ClosedChannel detachChannel(const SockAddr& peer, uint32_t channel_id,
                              ChannelState& cs, CloseReason reason);
  void notifyClosed(ClosedChannel&& closed);
  void eraseAndNotifyChannel(const SockAddr& peer, uint32_t channel_id,
                             CloseReason reason);
  void reportAbuse(const SockAddr& peer, uint32_t channel_id,
                   AbuseSignal signal);

  // Per-channel token bucket
  void initChannelBucket(ChannelState& cs, uint32_t peerRate,
                         uint32_t peerBurst);
  void refillChannelBucket(ChannelState& cs);
  void chargeChannelBucket(ChannelState& cs, size_t bytes);

  // Scheduling & housekeeping
  void initClockIfNeeded(uint64_t now_us);
  void recomputeNextDeadline(uint64_t now_us);
  void foldChannelDeadline(const ChannelState& cs);
  void reapClosedChannelIfNeeded(const SockAddr& peer, uint32_t channel_id);
  bool checkChannelDrainClose(const SockAddr& peer, uint32_t channel_id,
                              ChannelState& cs, uint64_t now_us);
  // False for a quiet channel: nothing to send, to confirm or to wait for, and not
  // yet at its idle or keepalive time.
  bool hasWork(const ChannelState& cs, uint64_t now_us) const;
  void runHousekeepingAndTimers(uint64_t now_us);

  // -----------------------------------------------------------------------
  // Members
  // -----------------------------------------------------------------------

  uint64_t nextDeadlineUs_ = 0;
  uint64_t heartbeatDeadlineUs_ = 0;
  uint64_t baseTickIntervalUs_ = 0;
  uint64_t maxAckDelayUs_ = 25'000;
  bool clockInitialized_ = false;
  uint64_t channelInactivityUs_ = 0;
  uint64_t handshakeRetryUs_ = 0;

  RudpConfig config_;
  std::map<SockAddr, PeerState> peers_;
  std::map<PendingOpenKey, PendingOpen> pendingOpensCur_;
  std::map<PendingOpenKey, PendingOpen> pendingOpensPrev_;
  // How many entries of pendingOpensCur_ each address block has.
  std::map<IPAddr, size_t> pendingBlocks_;
  uint64_t pendingOpenFlipUs_ = 0;
  std::multimap<uint64_t, CloseAgain> closesAgain_; // by the time when due
  Listener* listener_; // mandatory, asserted non-null at construction
  Minx* minx_;         // optional, may be null
  Csprng rng_;
  uint64_t currentTimeUs_ = 0;

  unsigned dispatchDepth_ = 0;
  size_t tickWork_ = 0;

  ClosedObserver closedObserver_;
};

std::ostream& operator<<(std::ostream& os, Rudp::CloseReason r);
std::ostream& operator<<(std::ostream& os, Rudp::AbuseSignal s);

} // namespace minx

#endif
