// =============================================================================
//  test_rudp.cpp — comprehensive test suite for the RUDP suite (v0).
//
//  Pattern: two `Rudp` instances ("alice" and "bob") wired together by a
//  `FakeWire` that captures each instance's outbound packets and feeds them
//  to the other side's onPacket() on demand. No real socket, no real time.
//  Time is advanced manually by incrementing a `now_us` variable and
//  passing it to tick().
//
//  This makes every scenario (loss, reordering, retransmits, handshake
//  retries, GC, caps) a synchronous unit test with no sleeps and no
//  flakiness.
// =============================================================================

#include <boost/test/unit_test.hpp>

#include <minx/buffer.h>
#include <minx/rudp/rudp.h>
#include <minx/stdext.h>
#include <minx/types.h>

#include <boost/endian/conversion.hpp>

#include <crc32c/crc32c.h>
#include <array>

#include <chrono>
#include <cstring>
#include <deque>
#include <functional>
#include <vector>

using minx::Bytes;
using minx::MinxStdExtensions;
using minx::Rudp;
using minx::SockAddr;

// ---------------------------------------------------------------------------
// Test plumbing
// ---------------------------------------------------------------------------

namespace {

// One captured outbound packet: who sent it, who it's going to, and the
// raw bytes (which start with the 8-byte stdext routing key — same as
// what would go on the wire to MinxStdExtensions on the other side).
struct CapturedPacket {
  SockAddr from;
  SockAddr to;
  Bytes bytes;
};

class TestListener; // fwd

// TestChannelHandler — Rudp::ChannelHandler subclass that captures the
// per-channel lifecycle into easily-inspectable members. Carries a
// back-pointer to its TestListener so the listener can fire
// listener-level hooks (with the (peer, cid) tag) for tests that
// don't want to fish out the handler first.
class TestChannelHandler : public Rudp::ChannelHandler {
public:
  // Set by TestListener at handler-creation time.
  TestListener* listener = nullptr;
  std::pair<SockAddr, uint32_t> key{}; // (peer, cid) — duplicated from
                                       // base accessors so listener-
                                       // level hooks can dispatch
                                       // before onOpened has populated
                                       // the base's peer_/cid_ (it
                                       // hasn't yet at construction).

  bool opened = false;
  bool established = false;
  bool closed = false;
  std::optional<Rudp::CloseReason> closedReason;
  std::vector<Bytes> reliableMessages;
  std::vector<Bytes> unreliableMessages;
  std::size_t writableCount = 0;

  // Per-handler hooks. Tests that want behavior on a specific
  // (peer, cid) install these on the matching handler.
  std::function<void()> openedHook;
  std::function<void()> establishedHook;
  std::function<void()> writableHook;
  std::function<void(Rudp::CloseReason)> closedHook;

  void onOpened() override;
  void onEstablished() override;
  void onReliableMessage(const Bytes& m) override;
  void onUnreliableMessage(const Bytes& m) override;
  void onWritable() override;
  void onClosed(Rudp::CloseReason r) override;
};

// TestListener — Rudp::Listener subclass with default-construct-and-
// stash semantics for inbound channels. onAccept creates a fresh
// TestChannelHandler and remembers it in `handlers` keyed by
// (peer, cid). Tests inspect with `handler(p, c)`.
//
// For outbound (we initiate), tests use `registerChannel(rudp, p, c)`
// which constructs a handler, calls rudp.registerChannel, and stashes
// the handler in the same map.
class TestListener : public Rudp::Listener {
public:
  // FakeWire installs this to route outbound packets into its queue.
  std::function<void(const SockAddr&, const Bytes&)> sink;

  // (peer, cid) → handler map. Holds shared_ptr to keep the handler
  // alive even after Rudp drops its ref (e.g. so tests can inspect
  // a channel's final state post-close). Replaced on peer-restart;
  // for events that survive map mutations, see the flat logs below.
  std::map<std::pair<SockAddr, uint32_t>,
           std::shared_ptr<TestChannelHandler>> handlers;

  // Flat event logs across all handlers ever owned by this listener,
  // in event order. Survive handler replacement (peer-restart). Used
  // by tests that just want "did N events happen" without caring
  // which channel.
  struct DeliveredMessage {
    SockAddr peer;
    uint32_t channelId;
    Bytes data;
    bool reliable;
  };
  std::vector<DeliveredMessage> received;
  std::vector<std::pair<SockAddr, uint32_t>> opens;        // onOpened
  std::vector<std::pair<SockAddr, uint32_t>> establishes;  // onEstablished
  std::vector<std::pair<SockAddr, uint32_t>> writables;
  struct ClosedEvent {
    SockAddr peer;
    uint32_t cid;
    Rudp::CloseReason reason;
  };
  std::vector<ClosedEvent> closes;

  // Captured non-channel events.
  std::vector<std::pair<SockAddr, uint32_t>> acceptCalls;
  struct AbuseEvent {
    SockAddr peer;
    uint32_t cid;
    Rudp::AbuseSignal signal;
  };
  std::vector<AbuseEvent> abuses;

  // Optional pre-decision predicate. If set and returns false,
  // onAccept rejects (returns nullptr to Rudp). If unset, default
  // is to accept and construct a handler.
  std::function<bool(const SockAddr&, uint32_t)> acceptPredicate;

  // Optional handler factory. If set, called by onAccept to make
  // the handler instead of the default `std::make_shared<TestChannelHandler>()`.
  // Useful when a test wants to install hooks before onOpened fires.
  std::function<std::shared_ptr<TestChannelHandler>(const SockAddr&,
                                                    uint32_t)>
    handlerFactory;

  // Listener-level hooks. These fire from the matching event method
  // on every TestChannelHandler this listener owns, with the (peer,
  // cid) tag for filtering. Installed AFTER channel registration still
  // applies to existing channels (handlers fire via the back-pointer
  // every time, not at construction time).
  std::function<void(const SockAddr&, uint32_t)> openedHook;
  std::function<void(const SockAddr&, uint32_t)> establishedHook;
  std::function<void(const SockAddr&, uint32_t)> writableHook;
  std::function<void(const SockAddr&, uint32_t, Rudp::CloseReason)> closedHook;

  // Listener overrides.
  void onSend(const SockAddr& peer, const Bytes& bytes) override {
    if (sink) sink(peer, bytes);
  }
  std::shared_ptr<Rudp::ChannelHandler> onAccept(
    const SockAddr& peer, uint32_t cid) override {
    acceptCalls.emplace_back(peer, cid);
    if (acceptPredicate && !acceptPredicate(peer, cid)) {
      return nullptr;
    }
    auto h = handlerFactory ? handlerFactory(peer, cid)
                            : std::make_shared<TestChannelHandler>();
    h->listener = this;
    h->key = {peer, cid};
    handlers[{peer, cid}] = h;
    return h;
  }
  void onAbuse(const SockAddr& peer, uint32_t cid,
               Rudp::AbuseSignal sig) override {
    abuses.push_back({peer, cid, sig});
  }

  // ---- Test helpers ----

  /// Outbound registration helper: construct a TestChannelHandler,
  /// register it on the channel via rudp.registerChannel, and stash it
  /// in handlers[]. Returns the handler (or nullptr if registration
  /// failed, e.g. cap exhausted).
  std::shared_ptr<TestChannelHandler> registerChannel(Rudp& r, const SockAddr& peer,
                                            uint32_t cid) {
    auto h = std::make_shared<TestChannelHandler>();
    h->listener = this;
    h->key = {peer, cid};
    if (!r.registerChannel(peer, cid, h)) return nullptr;
    handlers[{peer, cid}] = h;
    return h;
  }

  /// Look up a handler by (peer, cid). Returns nullptr if not found.
  std::shared_ptr<TestChannelHandler> handler(const SockAddr& peer,
                                              uint32_t cid) const {
    auto it = handlers.find({peer, cid});
    return (it != handlers.end()) ? it->second : nullptr;
  }

  /// Test-side push helper: idempotently register the channel (with a
  /// default TestChannelHandler) on first call, then forward to
  /// rudp.push. Consults Rudp's authoritative view of channel
  /// existence (not our local map) so a previously-closed channel
  /// gets a fresh registration rather than reusing a dead handler.
  bool push(Rudp& r, const SockAddr& peer, uint32_t cid,
            const Bytes& msg, bool reliable) {
    if (!r.channelHandler(peer, cid)) {
      if (!registerChannel(r, peer, cid)) return false;
    }
    return r.push(peer, cid, msg, reliable);
  }

  /// Reset all captured messages (flat log + per-handler).
  void clearMessages() {
    received.clear();
    for (auto& [_, h] : handlers) {
      h->reliableMessages.clear();
      h->unreliableMessages.clear();
    }
  }

  /// Convenience aggregators kept for tests that read count-only.
  std::size_t establishedCount() const { return establishes.size(); }
  std::size_t closedCount() const { return closes.size(); }
};

// Out-of-line TestChannelHandler definitions: dispatch listener-level
// hooks AND populate the listener's flat event logs via the back-
// pointer. Both interfaces are kept in sync; tests use whichever fits.
inline void TestChannelHandler::onOpened() {
  opened = true;
  if (listener) {
    listener->opens.emplace_back(key.first, key.second);
  }
  if (openedHook) openedHook();
  if (listener && listener->openedHook) {
    listener->openedHook(key.first, key.second);
  }
}

inline void TestChannelHandler::onEstablished() {
  established = true;
  if (listener) {
    listener->establishes.emplace_back(key.first, key.second);
  }
  if (establishedHook) establishedHook();
  if (listener && listener->establishedHook) {
    listener->establishedHook(key.first, key.second);
  }
}

inline void TestChannelHandler::onReliableMessage(const Bytes& m) {
  reliableMessages.push_back(m);
  if (listener) {
    listener->received.push_back({key.first, key.second, m, /*reliable=*/true});
  }
}

inline void TestChannelHandler::onUnreliableMessage(const Bytes& m) {
  unreliableMessages.push_back(m);
  if (listener) {
    listener->received.push_back({key.first, key.second, m, /*reliable=*/false});
  }
}

inline void TestChannelHandler::onWritable() {
  ++writableCount;
  if (listener) {
    listener->writables.emplace_back(key.first, key.second);
  }
  if (writableHook) writableHook();
  if (listener && listener->writableHook) {
    listener->writableHook(key.first, key.second);
  }
}

inline void TestChannelHandler::onClosed(Rudp::CloseReason r) {
  closed = true;
  closedReason = r;
  if (listener) {
    listener->closes.push_back({key.first, key.second, r});
  }
  if (closedHook) closedHook(r);
  if (listener && listener->closedHook) {
    listener->closedHook(key.first, key.second, r);
  }
}

// FakeWire — synchronous in-memory transport between two Rudp instances.
// Owns no Rudp; the test constructs the Rudp pair externally with their
// own TestListener instances and hands references to the wire.
struct FakeWire {
  Rudp& alice;
  Rudp& bob;
  TestListener& aliceL;
  TestListener& bobL;
  SockAddr aliceAddr;
  SockAddr bobAddr;
  std::deque<CapturedPacket> queue;
  size_t dropNextAtoB = 0;
  size_t dropNextBtoA = 0;
  size_t dropEveryNthAtoB = 0;
  size_t dropEveryNthBtoA = 0;
  size_t aToBSeq = 0;
  size_t bToASeq = 0;

  FakeWire(Rudp& a, TestListener& al, Rudp& b, TestListener& bl, SockAddr aa,
           SockAddr ba)
      : alice(a), bob(b), aliceL(al), bobL(bl), aliceAddr(aa), bobAddr(ba) {
    aliceL.sink = [this](const SockAddr& peer, const Bytes& bytes) {
      queue.push_back({aliceAddr, peer, bytes});
    };
    bobL.sink = [this](const SockAddr& peer, const Bytes& bytes) {
      queue.push_back({bobAddr, peer, bytes});
    };
  }

  // Drain everything currently captured AND anything that gets
  // re-enqueued during delivery. The loop runs until the queue is
  // empty, so a single call performs an entire round-trip exchange:
  // alice's OPEN -> bob.onPacket -> bob emits ACCEPT (re-enqueued) ->
  // alice.onPacket -> handshake complete. Tests should reason about
  // deliverAll() as "drain to convergence," not "deliver one packet."
  //
  // Honors per-direction drop counters: dropNextAtoB causes the next
  // N packets going alice->bob to be silently discarded, and similarly
  // for dropNextBtoA.
  void deliverAll(uint64_t now_us = 0) {
    while (!queue.empty()) {
      auto pkt = queue.front();
      queue.pop_front();

      const bool aToB = (pkt.from == aliceAddr);
      // One-shot drop counter (e.g. dropNextAtoB = 1 to drop the next
      // a→b packet exactly once).
      if (aToB && dropNextAtoB > 0) {
        --dropNextAtoB;
        continue;
      }
      if (!aToB && dropNextBtoA > 0) {
        --dropNextBtoA;
        continue;
      }
      // Sustained drop pattern (e.g. dropEveryNthAtoB = 3 to drop every
      // 3rd a→b packet). The seq counter increments for every packet
      // considered in that direction so the pattern is consistent
      // across deliverAll calls.
      if (aToB) {
        ++aToBSeq;
        if (dropEveryNthAtoB > 0 && (aToBSeq % dropEveryNthAtoB) == 0) {
          continue;
        }
      } else {
        ++bToASeq;
        if (dropEveryNthBtoA > 0 && (bToASeq % dropEveryNthBtoA) == 0) {
          continue;
        }
      }

      // Parse the routing key off the front (same thing MinxStdExtensions
      // does on a real wire).
      if (pkt.bytes.size() < MinxStdExtensions::KEY_SIZE)
        continue;
      uint64_t be;
      std::memcpy(&be, pkt.bytes.data(), MinxStdExtensions::KEY_SIZE);
      const uint64_t key = boost::endian::big_to_native(be);

      Bytes payload(pkt.bytes.begin() + MinxStdExtensions::KEY_SIZE,
                    pkt.bytes.end());

      if (aToB) {
        bob.onPacket(pkt.from, key, payload, now_us);
      } else {
        alice.onPacket(pkt.from, key, payload, now_us);
      }
    }
  }

  // Drain N packets only, leaving the rest queued.
  void deliverN(size_t n, uint64_t now_us = 0) {
    while (n-- > 0 && !queue.empty()) {
      auto pkt = queue.front();
      queue.pop_front();

      const bool aToB = (pkt.from == aliceAddr);
      if (aToB && dropNextAtoB > 0) {
        --dropNextAtoB;
        continue;
      }
      if (!aToB && dropNextBtoA > 0) {
        --dropNextBtoA;
        continue;
      }

      if (pkt.bytes.size() < MinxStdExtensions::KEY_SIZE)
        continue;
      uint64_t be;
      std::memcpy(&be, pkt.bytes.data(), MinxStdExtensions::KEY_SIZE);
      const uint64_t key = boost::endian::big_to_native(be);
      Bytes payload(pkt.bytes.begin() + MinxStdExtensions::KEY_SIZE,
                    pkt.bytes.end());

      if (aToB) {
        bob.onPacket(pkt.from, key, payload, now_us);
      } else {
        alice.onPacket(pkt.from, key, payload, now_us);
      }
    }
  }

  // Discard everything currently queued without delivering.
  void clearQueue() { queue.clear(); }

  size_t pending() const { return queue.size(); }
};

// Convenience: build a Bytes from a string literal.
static Bytes B(const char* s) { return Bytes(s, s + std::strlen(s)); }

// Convenience: build a Bytes filled with a single byte value, given length.
static Bytes Bn(uint8_t b, size_t n) {
  Bytes out;
  out.resize(n);
  std::memset(out.data(), static_cast<int>(b), n);
  return out;
}

// Two arbitrary loopback endpoints used as fake addresses. The actual
// IP is irrelevant — the test bridge identifies sender/receiver by
// equality, not by routing.
static SockAddr makeAddr(uint16_t port) {
  return SockAddr(boost::asio::ip::make_address("127.0.0.1"), port);
}

// CRC trailer helper, used by forged-packet tests. RUDP expects every
// on-wire packet to carry a CRC32C trailer covering [routing_key_BE]
// [body]. Forged bodies fed directly to onPacket() need the same
// trailer or they're dropped at the CRC check.
//
// Both the key serialization and the trailer go through minx::Buffer
// to guarantee the same BE encoding the wire-side appendCrc32cTrailer
// (in src/rudp.cpp) uses — no hand-rolled byte shuffling.
static void appendCrcTrailer(uint64_t key, minx::Bytes& body) {
  minx::Bytes keyScratch;
  keyScratch.resize(8);
  minx::Buffer kb(keyScratch);
  kb.put<uint64_t>(key);
  uint32_t acc = ::crc32c_value(
    reinterpret_cast<const uint8_t*>(keyScratch.data()), 8);
  if (!body.empty())
    acc = ::crc32c_extend(
      acc, reinterpret_cast<const uint8_t*>(body.data()), body.size());
  const size_t oldSize = body.size();
  body.resize(oldSize + 4);
  minx::Buffer tail(body);
  tail.setWritePos(oldSize);
  tail.put<uint32_t>(acc);
}

} // namespace

BOOST_AUTO_TEST_SUITE(RudpSuite)

// ---------------------------------------------------------------------------
// 1. Identity constants compose correctly via MinxStdExtensions
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpIdentityConstants) {
  using SE = MinxStdExtensions;
  // Both sub-proto routing keys mask to the same family id.
  static_assert(SE::idOf(Rudp::KEY_V1_HANDSHAKE) == Rudp::EXTENSION_ID);
  static_assert(SE::idOf(Rudp::KEY_V1_CHANNEL) == Rudp::EXTENSION_ID);
  // The high byte of the meta is the version.
  static_assert((SE::metaOf(Rudp::KEY_V1_HANDSHAKE) >> 8) == Rudp::VERSION_V1);
  static_assert((SE::metaOf(Rudp::KEY_V1_CHANNEL) >> 8) == Rudp::VERSION_V1);
  // The low byte of the meta is the sub-proto selector.
  static_assert((SE::metaOf(Rudp::KEY_V1_HANDSHAKE) & 0xFF) ==
                Rudp::SUBPROTO_HANDSHAKE);
  static_assert((SE::metaOf(Rudp::KEY_V1_CHANNEL) & 0xFF) ==
                Rudp::SUBPROTO_CHANNEL);
  // KEY_V1 is an alias for KEY_V1_CHANNEL; legacy KEY_V0 maps to the same family.
  static_assert(Rudp::KEY_V1 == Rudp::KEY_V1_CHANNEL);
  static_assert(SE::idOf(Rudp::KEY_V0) == Rudp::EXTENSION_ID);
  static_assert(Rudp::VERSION == Rudp::VERSION_V1);
  // Family id is the user-chosen sigil.
  static_assert(Rudp::EXTENSION_ID == 0xFAB1CEC14742ULL);

  BOOST_TEST(Rudp::NAME != nullptr);
  BOOST_TEST(std::strlen(Rudp::NAME) > 0u);
}

// ---------------------------------------------------------------------------
// 2. Construction / destruction; smoke
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpConstructDestroy) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x12345678; // deterministic
  TestListener listener;
  Rudp r(&listener, cfg);
  BOOST_TEST(r.peerCount() == 0u);
}

// ---------------------------------------------------------------------------
// 3. Handshake happy path: alice OPENs, bob ACCEPTs, both ESTABLISHED
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpHandshakeHappyPath) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xA11CE;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xB0B;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9000), bA = makeAddr(9001);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;

  // Adopt + push: app constructs a handler, registers it on (peer,
  // cid), then queues a message. The push triggers OPEN_SENT and
  // holds the message until the handshake completes.
  auto aliceH = aliceL.registerChannel(alice, bA, /*channel=*/42);
  BOOST_REQUIRE(aliceH);
  BOOST_TEST(aliceH->opened); // onOpened fires on registration
  BOOST_TEST(aliceL.push(alice, bA,/*channel=*/42, B("hello"), /*reliable=*/true));
  BOOST_REQUIRE_EQUAL(alice.peerCount(), 1u);
  BOOST_REQUIRE_EQUAL(alice.channelCount(bA), 1u);
  BOOST_REQUIRE(!alice.isEstablished(bA, 42));

  // First tick: alice flushes and emits OPEN. With reactive flow, that
  // single tick + the following deliverAll() cascade through the full
  // handshake AND the "hello" data delivery in one pass:
  //   1. tick → alice emits OPEN
  //   2. deliverAll → bob receives OPEN, bob.onPacket fires a pulse,
  //      bob emits ACCEPT (enqueued)
  //   3. deliverAll continues → alice receives ACCEPT, promotes to
  //      ESTABLISHED (drains "hello" into sendBuf), fires a pulse,
  //      emits the "hello" CHANNEL packet
  //   4. deliverAll continues → bob receives "hello", delivers via
  //      receiveFn, fires a pulse, emits ack-only
  //   5. deliverAll continues → alice receives the ack, drops "hello"
  //      from sendBuf, the next pulse has nothing to say, exit
  alice.tick(now);
  BOOST_TEST(wire.pending() == 1u);

  wire.deliverAll(now);
  BOOST_TEST(bob.isEstablished(aA, 42));
  BOOST_TEST(alice.isEstablished(bA, 42));

  // Both sides agree on the session token.
  BOOST_TEST(alice.sessionToken(bA, 42) != 0u);
  BOOST_TEST(alice.sessionToken(bA, 42) == bob.sessionToken(aA, 42));

  // Bob's onAccept auto-created a handler; check it received the
  // message reliably.
  auto bobH = bobL.handler(aA, 42);
  BOOST_REQUIRE(bobH);
  BOOST_TEST(bobH->established);
  BOOST_REQUIRE(bobH->reliableMessages.size() >= 1u);
  BOOST_TEST(std::string(bobH->reliableMessages[0].begin(),
                         bobH->reliableMessages[0].end()) == "hello");
}

// ---------------------------------------------------------------------------
// 4. Handshake retry: drop the OPEN, advance time, verify retry fires
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpHandshakeRetry) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x111;
  cfg.handshakeRetryInterval = std::chrono::milliseconds(50);
  cfg.handshakeMaxRetries = 3;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x222;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9100), bA = makeAddr(9101);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  aliceL.push(alice, bA,1, B("ping"), true);
  alice.tick(now);
  BOOST_TEST(wire.pending() == 1u);

  // Drop the OPEN.
  wire.dropNextAtoB = 1;
  wire.deliverAll();
  BOOST_TEST(wire.pending() == 0u);
  BOOST_TEST(!bob.isEstablished(aA, 1));

  // Advance time past the retry interval; retry should fire on next tick.
  now += 60'000; // 60ms > 50ms retry
  alice.tick(now);
  BOOST_TEST(wire.pending() == 1u);

  // Let the retry through. deliverAll drains everything, so this one
  // call exchanges the retried OPEN -> bob -> ACCEPT -> alice cycle in
  // a single pass.
  wire.deliverAll();
  BOOST_TEST(alice.isEstablished(bA, 1));
  BOOST_TEST(bob.isEstablished(aA, 1));
  BOOST_TEST(wire.pending() == 0u);
}

// ---------------------------------------------------------------------------
// 5. Handshake exhaustion: drop everything, verify channel goes away
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpHandshakeExhaustion) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x333;
  cfg.handshakeRetryInterval = std::chrono::milliseconds(50);
  cfg.handshakeMaxRetries = 3;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x444;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9200), bA = makeAddr(9201);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  aliceL.push(alice, bA,1, B("nope"), true);

  // Drop all the way through. We need: first OPEN + 3 retries = 4 sends.
  wire.dropNextAtoB = 1000; // drop everything

  alice.tick(now); // first OPEN
  for (int i = 0; i < 5; ++i) {
    now += 60'000;
    alice.tick(now);
    wire.deliverAll();
  }

  // After exhaustion, the channel should be gone.
  BOOST_TEST(alice.channelCount(bA) == 0u);
}

// ---------------------------------------------------------------------------
// 6. Single reliable message end-to-end
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpSingleReliableMessage) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAAA;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBBB;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9300), bA = makeAddr(9301);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  aliceL.push(alice, bA,7, B("payload-zero"), true);
  alice.tick(now);
  wire.deliverAll(); // OPEN -> bob
  wire.deliverAll(); // ACCEPT -> alice
  alice.tick(now);   // alice flushes the queued message
  wire.deliverAll(); // CHANNEL -> bob

  BOOST_REQUIRE_EQUAL(bobL.received.size(), 1u);
  BOOST_TEST(bobL.received[0].channelId == 7u);
  BOOST_TEST(bobL.received[0].reliable == true);
  BOOST_TEST(std::string(bobL.received[0].data.begin(),
                         bobL.received[0].data.end()) == "payload-zero");
}

// ---------------------------------------------------------------------------
// 7. Cumulative ack advances correctly under in-order delivery
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpCumulativeAck) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xCCC;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xDDD;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9400), bA = makeAddr(9401);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  for (int i = 0; i < 5; ++i) {
    aliceL.push(alice, bA,1, Bn(static_cast<uint8_t>('A' + i), 10), true);
  }
  alice.tick(now);
  wire.deliverAll(); // OPEN -> bob
  wire.deliverAll(); // ACCEPT -> alice
  alice.tick(now);
  wire.deliverAll(); // CHANNEL packet with 5 messages -> bob
  // Bob should now have received all 5 in order.
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 5u);
  for (int i = 0; i < 5; ++i) {
    BOOST_TEST(bobL.received[i].data.size() == 10u);
    BOOST_TEST(static_cast<uint8_t>(bobL.received[i].data[0]) ==
               static_cast<uint8_t>('A' + i));
  }

  // Bob's flush will emit an ack-only CHANNEL packet acknowledging up
  // to msg 5. Alice processes that, drops everything from her sendBuf.
  bob.tick(now);
  wire.deliverAll();

  // Alice has nothing left to send and shouldn't emit further packets
  // when she ticks again.
  alice.tick(now);
  // The only thing she might emit is an ack-only response to bob's
  // ack — which happens once if her own ack state changed. Drain.
  wire.deliverAll();
  // After draining, no more pending traffic.
  alice.tick(now);
  bob.tick(now);
  alice.tick(now);
  bob.tick(now);
  // Steady state — should converge to zero pending.
  BOOST_TEST(wire.pending() == 0u);
}

// ---------------------------------------------------------------------------
// 8. Out-of-order delivery via reorder buffer + porosity
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpOutOfOrderViaReorderBuffer) {
  // Strategy: push many messages on alice, drop the first packet
  // (which contains the earliest msg_ids), advance time so alice
  // retransmits, and verify bob ends up with everything in order.
  // This exercises the reorder buffer and porosity bitmap implicitly
  // via the retransmit path.

  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xEEE;
  cfg.handshakeRetryInterval = std::chrono::milliseconds(50);
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xFFF;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9500), bA = makeAddr(9501);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;

  // Establish channel first (no message loss).
  aliceL.push(alice, bA,1, B("init"), true);
  alice.tick(now);
  wire.deliverAll();
  wire.deliverAll();
  // Drain the initial "init" payload to clear it out of the picture.
  alice.tick(now);
  wire.deliverAll();
  bob.tick(now);
  wire.deliverAll();
  alice.tick(now);
  wire.deliverAll();
  bobL.clearMessages();

  // Now push 4 messages and verify they all arrive even after we
  // drop alice's first attempt. Each push happens BEFORE the next
  // flush so they ride in the same packet.
  aliceL.push(alice, bA,1, B("one"), true);
  aliceL.push(alice, bA,1, B("two"), true);
  aliceL.push(alice, bA,1, B("three"), true);
  aliceL.push(alice, bA,1, B("four"), true);

  // Drop the first packet alice emits.
  wire.dropNextAtoB = 1;
  alice.tick(now);
  wire.deliverAll();

  BOOST_TEST(bobL.received.size() == 0u); // everything dropped

  // Advance time and let alice retransmit. With our every-flush retransmit
  // model, even one more flush should re-send everything in sendBuf.
  now += 100'000;
  alice.tick(now);
  wire.deliverAll();
  // bob now has all four, in order.
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 4u);
  BOOST_TEST(std::string(bobL.received[0].data.begin(),
                         bobL.received[0].data.end()) == "one");
  BOOST_TEST(std::string(bobL.received[1].data.begin(),
                         bobL.received[1].data.end()) == "two");
  BOOST_TEST(std::string(bobL.received[2].data.begin(),
                         bobL.received[2].data.end()) == "three");
  BOOST_TEST(std::string(bobL.received[3].data.begin(),
                         bobL.received[3].data.end()) == "four");
}

// ---------------------------------------------------------------------------
// 9. Unreliable tail: send + receive
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpUnreliableTail) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x1A1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x2B2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9600), bA = makeAddr(9601);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  // Establish channel via a reliable push, drain everything.
  aliceL.push(alice, bA,9, B("init"), true);
  alice.tick(now);
  wire.deliverAll();
  wire.deliverAll();
  alice.tick(now);
  wire.deliverAll();
  bob.tick(now);
  wire.deliverAll();
  alice.tick(now);
  wire.deliverAll();
  bobL.clearMessages();

  // Push an unreliable blob. Should get delivered as the unreliable tail
  // of the next CHANNEL packet alice sends.
  aliceL.push(alice, bA,9, B("game-state-snapshot"), false);
  alice.tick(now);
  wire.deliverAll();

  // Find the unreliable delivery in bob's recv list.
  bool foundUnreliable = false;
  for (auto& r : bobL.received) {
    if (!r.reliable) {
      foundUnreliable = true;
      BOOST_TEST(r.channelId == 9u);
      BOOST_TEST(std::string(r.data.begin(), r.data.end()) ==
                 "game-state-snapshot");
    }
  }
  BOOST_TEST(foundUnreliable);
}

// ---------------------------------------------------------------------------
// 10. Per-peer channel cap rejects the overflow
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpChannelCap) {
  minx::RudpConfig cfg;
  cfg.maxChannelsPerPeer = 3;
  cfg.rngSeed = 0x999;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x888;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9700), bA = makeAddr(9701);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Allocate channels 1, 2, 3 — should all succeed.
  BOOST_TEST(aliceL.push(alice, bA,1, B("a"), true));
  BOOST_TEST(aliceL.push(alice, bA,2, B("b"), true));
  BOOST_TEST(aliceL.push(alice, bA,3, B("c"), true));
  // Channel 4 should be rejected.
  BOOST_TEST(!aliceL.push(alice, bA,4, B("d"), true));
  BOOST_TEST(alice.channelCount(bA) == 3u);
}

// ---------------------------------------------------------------------------
// 11. Oversize message rejected
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpOversizeRejected) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x77;
  TestListener listener;
  Rudp r(&listener, cfg);
  SockAddr peer = makeAddr(9800);
  Bytes huge = Bn(0xAB, Rudp::MAX_MESSAGE_SIZE + 1);
  BOOST_TEST(!listener.push(r, peer, 1, huge, true));
  Bytes max_ok = Bn(0xAB, Rudp::MAX_MESSAGE_SIZE);
  BOOST_TEST(listener.push(r, peer, 1, max_ok, true));
}

// ---------------------------------------------------------------------------
// 12. Channel inactivity GC removes idle channels
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpChannelInactivityGC) {
  minx::RudpConfig cfg;
  cfg.channelInactivityTimeout = std::chrono::milliseconds(100);
  cfg.rngSeed = 0xDEC0;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xDED0;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9900), bA = makeAddr(9901);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  aliceL.push(alice, bA,1, B("hi"), true);
  alice.tick(now);
  wire.deliverAll();
  wire.deliverAll();
  alice.tick(now);
  wire.deliverAll();

  BOOST_TEST(alice.isEstablished(bA, 1));
  BOOST_TEST(bob.isEstablished(aA, 1));

  // Advance time well past the inactivity timeout.
  now += 200'000;
  alice.tick(now);
  bob.tick(now);

  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_TEST(bob.channelCount(aA) == 0u);
}

// A peer that lost the channel (a restart) answers the probe for it. The sender
// ends its side at once, and not as a clean close.
BOOST_AUTO_TEST_CASE(TestRudpAPeerThatLostTheChannelResetsIt) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.rngSeed = 0x5E7A1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x5E7A2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9960), bA = makeAddr(9961);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  auto h = aliceL.registerChannel(alice, bA, 1);
  aliceL.push(alice, bA, 1, B("hi"), true);
  auto run = [&](uint64_t us) {
    for (const uint64_t end = now + us; now < end; now += 10'000) {
      alice.tick(now);
      bob.tick(now);
      wire.deliverAll(now);
    }
  };
  run(100'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));
  BOOST_REQUIRE(bob.isEstablished(aA, 1));

  // gc() makes bob forget the channel with no word, as a restart does.
  BOOST_REQUIRE_EQUAL(bob.gc(std::chrono::microseconds(1)), 1u);
  BOOST_REQUIRE(alice.push(bA, 1, B("still there?"), true));
  run(2'000'000);
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_REQUIRE(h->closedReason.has_value());
  BOOST_TEST(static_cast<int>(*h->closedReason) ==
             static_cast<int>(Rudp::CloseReason::PEER_RESTART));
}

// Only the token of the channel resets it. A packet for an unknown channel that is
// no probe gets no answer, so the data on its way at a close makes no traffic.
BOOST_AUTO_TEST_CASE(TestRudpAResetNeedsTheTokenAndAProbe) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.rngSeed = 0x5E7A3;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x5E7A4;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9962), bA = makeAddr(9963);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  auto h = aliceL.registerChannel(alice, bA, 1);
  aliceL.push(alice, bA, 1, B("hi"), true);
  for (; now < 100'000; now += 10'000) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll(now);
  }
  BOOST_REQUIRE(alice.isEstablished(bA, 1));

  const auto reset = [&](uint64_t token) {
    Bytes pkt;
    pkt.resize(pkt.max_size());
    minx::Buffer buf(pkt);
    buf.put<uint32_t>(1);
    buf.put<uint8_t>(static_cast<uint8_t>(Rudp::HS_RESET));
    buf.put<uint64_t>(token);
    pkt.resize(buf.getSize());
    appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, pkt);
    alice.onPacket(bA, Rudp::KEY_V1_HANDSHAKE, pkt, now);
  };
  reset(alice.sessionToken(bA, 1) ^ 1);
  BOOST_TEST(alice.isEstablished(bA, 1));

  // Data, and no probe, for a channel that bob does not have.
  BOOST_REQUIRE_EQUAL(bob.gc(std::chrono::microseconds(1)), 1u);
  wire.clearQueue();
  BOOST_REQUIRE(alice.push(bA, 1, B("late"), true));
  alice.flush();
  wire.deliverAll(now);
  BOOST_TEST(alice.isEstablished(bA, 1));
  BOOST_TEST(!h->closedReason.has_value());

  reset(alice.sessionToken(bA, 1));
  BOOST_TEST(alice.channelCount(bA) == 0u);
}

// A keepalive holds a quiet channel on both sides. A peer that is gone ends it at the
// inactivity time.
BOOST_AUTO_TEST_CASE(TestRudpKeepAliveHoldsAQuietChannel) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.channelInactivityTimeout = std::chrono::seconds(1);
  cfg.rngSeed = 0xA11E1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xA11E2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9950), bA = makeAddr(9951);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  aliceL.push(alice, bA, 1, B("hi"), true);
  auto run = [&](uint64_t us, bool bobLives) {
    for (const uint64_t end = now + us; now < end; now += 10'000) {
      alice.tick(now);
      if (bobLives) {
        bob.tick(now);
        wire.deliverAll(now);
      } else {
        wire.clearQueue();
      }
    }
  };
  run(100'000, true);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));
  BOOST_REQUIRE(bob.isEstablished(aA, 1));

  alice.setChannelKeepAlive(bA, 1, std::chrono::milliseconds(300));
  const uint64_t before = alice.metricsFor(bA, 1)->bytesSent;
  run(5'000'000, true);
  BOOST_TEST(alice.isEstablished(bA, 1));
  BOOST_TEST(bob.isEstablished(aA, 1));
  // One probe for each 300 ms, and each ACK moves the time of the next one.
  BOOST_TEST(alice.metricsFor(bA, 1)->bytesSent - before <= 17 * 100u);

  run(2'000'000, false);
  BOOST_TEST(alice.channelCount(bA) == 0u);
}

// ---------------------------------------------------------------------------
// 12a2. setChannelPersistent exempts a channel from idle GC.
//
// alice marks her side persistent and leaves bob's side normal as a
// control. After advancing well past channelInactivityTimeout, alice's
// channel survives (no keepalive, no traffic) while bob's idle side is
// GC'd as usual.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpPersistentChannelSurvivesIdleGC) {
  minx::RudpConfig cfg;
  cfg.channelInactivityTimeout = std::chrono::milliseconds(100);
  cfg.rngSeed = 0xBEEF;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBEF0;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9930), bA = makeAddr(9931);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  aliceL.push(alice, bA, 1, B("hi"), true);
  alice.tick(now);
  wire.deliverAll();
  wire.deliverAll();
  alice.tick(now);
  wire.deliverAll();

  BOOST_REQUIRE(alice.isEstablished(bA, 1));
  BOOST_REQUIRE(bob.isEstablished(aA, 1));

  // Mark alice's side persistent; bob's side stays normal (the control).
  alice.setChannelPersistent(bA, 1);

  // Advance well past the inactivity timeout.
  now += 200'000;
  alice.tick(now);
  bob.tick(now);

  BOOST_TEST(alice.channelCount(bA) == 1u);  // persistent: survives
  BOOST_TEST(bob.channelCount(aA) == 0u);    // normal: GC'd

  // Clearing the flag restores normal idle GC on the next sweep.
  alice.setChannelPersistent(bA, 1, false);
  now += 200'000;
  alice.tick(now);
  BOOST_TEST(alice.channelCount(bA) == 0u);
}

// The side that opened a channel tells the peer when it drops it for silence.
// A peer with a longer idle time does not keep a dead channel then.
BOOST_AUTO_TEST_CASE(TestRudpIdleOpenerTellsThePeer) {
  minx::RudpConfig cfg;
  cfg.channelInactivityTimeout = std::chrono::milliseconds(100);
  cfg.rngSeed = 0x1D1E1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.channelInactivityTimeout = std::chrono::seconds(10);
  cfg.rngSeed = 0x1D1E2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9940), bA = makeAddr(9941);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  aliceL.push(alice, bA, 1, B("hi"), true);
  alice.tick(now);
  wire.deliverAll();
  wire.deliverAll();
  alice.tick(now);
  wire.deliverAll();
  BOOST_REQUIRE(alice.isEstablished(bA, 1));
  BOOST_REQUIRE(bob.isEstablished(aA, 1));
  auto bobH = bobL.handler(aA, 1);
  BOOST_REQUIRE(bobH);

  now += 200'000;
  alice.tick(now);
  BOOST_TEST(alice.channelCount(bA) == 0u);
  wire.deliverAll(now);
  BOOST_TEST(bob.channelCount(aA) == 0u);
  BOOST_REQUIRE(bobH->closedReason.has_value());
  BOOST_TEST(static_cast<int>(*bobH->closedReason) ==
             static_cast<int>(Rudp::CloseReason::PEER_CLOSED));
}

// ---------------------------------------------------------------------------
// 12b. close() — local teardown verb, drops channel state immediately.
//
// Verifies that close() is purely local: alice drops her channel, any
// further traffic she pushes goes nowhere (channel must be re-opened),
// and bob's side of the channel is untouched until bob decides what to
// do with it. No wire teardown, no announce — the peer discovers the
// channel is gone via silence or session-token mismatch on the next
// stray packet.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpCloseDropsChannel) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xC105E;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xC106E;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9910), bA = makeAddr(9911);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  aliceL.push(alice, bA,7, B("hello"), true);
  alice.tick(now);
  wire.deliverAll(now);

  BOOST_REQUIRE(alice.isEstablished(bA, 7));
  BOOST_REQUIRE(bob.isEstablished(aA, 7));
  BOOST_REQUIRE_EQUAL(alice.channelCount(bA), 1u);
  BOOST_REQUIRE_EQUAL(bob.channelCount(aA), 1u);

  // close() on a non-existent channel is a no-op — no packet emitted.
  BOOST_REQUIRE_EQUAL(wire.pending(), 0u);
  alice.closeChannel(bA, 999);
  BOOST_TEST(alice.channelCount(bA) == 1u);
  BOOST_TEST(wire.pending() == 0u);

  // Close the real channel. State is gone from alice immediately,
  // AND the peer entry is pruned because it had no other channels.
  alice.closeChannel(bA, 7);
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_TEST(alice.peerCount() == 0u);
  BOOST_TEST(!alice.isEstablished(bA, 7));

  // Bob is still established — the HS_CLOSE packet is queued but not
  // yet delivered. Until deliverAll() runs it, bob's side is intact.
  BOOST_TEST(bob.isEstablished(aA, 7) == true);
  BOOST_TEST(bob.channelCount(aA) == 1u);
  BOOST_TEST(wire.pending() == 1u);

  // Deliver the HS_CLOSE. Bob tears down synchronously.
  wire.deliverAll(now);
  BOOST_TEST(!bob.isEstablished(aA, 7));
  BOOST_TEST(bob.channelCount(aA) == 0u);
  BOOST_TEST(bob.peerCount() == 0u);

  // Repeated close is also a no-op — no packet emitted.
  alice.closeChannel(bA, 7);
  BOOST_TEST(alice.peerCount() == 0u);
  BOOST_TEST(wire.pending() == 0u);
}

// ---------------------------------------------------------------------------
// 12b'. HS_CLOSE wire behavior: close() on ESTABLISHED emits exactly one
// HS_CLOSE, peer's onChannelDestroyed fires on receive, subsequent stray
// CHANNEL packets addressed to the torn-down channel are dropped as
// unknown.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpCloseEmitsHsCloseToPeer) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xC105A;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xC105B;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9930), bA = makeAddr(9931);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  aliceL.push(alice, bA,3, B("hi"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 3));
  BOOST_REQUIRE(bob.isEstablished(aA, 3));

  // Install destroyed hooks on both sides to observe the teardown.
  size_t aliceDestroyed = 0, bobDestroyed = 0;
  aliceL.closedHook = [&](const SockAddr& p, uint32_t c, Rudp::CloseReason) {
    if (p == bA && c == 3) ++aliceDestroyed;
  };
  bobL.closedHook = [&](const SockAddr& p, uint32_t c, Rudp::CloseReason) {
    if (p == aA && c == 3) ++bobDestroyed;
  };

  // alice.closeChannel() fires alice's destroyed synchronously and queues one
  // HS_CLOSE on the wire. bob hasn't been notified yet.
  alice.closeChannel(bA, 3);
  BOOST_TEST(aliceDestroyed == 1u);
  BOOST_TEST(bobDestroyed == 0u);
  BOOST_TEST(wire.pending() == 1u);

  // Deliver the HS_CLOSE: bob fires destroyed and state is gone.
  wire.deliverAll(now);
  BOOST_TEST(bobDestroyed == 1u);
  BOOST_TEST(!bob.isEstablished(aA, 3));
  BOOST_TEST(bob.channelCount(aA) == 0u);

  // No more packets in flight, no retry.
  BOOST_TEST(wire.pending() == 0u);

  // A stray push from bob to the now-gone channel starts a fresh
  // handshake (channel_id 3 is reusable — nothing remembers it).
  bobL.push(bob, aA,3, B("still there?"), true);
  bob.tick(now);
  BOOST_TEST(wire.pending() >= 1u);
  wire.clearQueue();
}

// The first HS_CLOSE gets lost. A copy ends the side of the peer, as a clean
// close. A copy for a channel that ended does nothing.
BOOST_AUTO_TEST_CASE(TestRudpALostCloseIsSentAgain) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.rngSeed = 0xC105E3;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xC105E4;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9970), bA = makeAddr(9971);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  auto h = aliceL.registerChannel(alice, bA, 1);
  BOOST_REQUIRE(h);
  aliceL.push(alice, bA, 1, B("hi"), true);
  auto run = [&](uint64_t us) {
    for (const uint64_t end = now + us; now < end; now += 10'000) {
      alice.tick(now);
      bob.tick(now);
      wire.deliverAll(now);
    }
  };
  run(100'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));

  bob.closeChannel(aA, 1);
  BOOST_REQUIRE_EQUAL(wire.pending(), 1u);
  wire.clearQueue();                       // the first HS_CLOSE is lost
  run(200'000);
  BOOST_TEST(alice.isEstablished(bA, 1));
  run(100'000);
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_REQUIRE(h->closedReason.has_value());
  BOOST_TEST(static_cast<int>(*h->closedReason) ==
             static_cast<int>(Rudp::CloseReason::PEER_CLOSED));

  run(3'000'000);                          // the last copy finds no channel
  BOOST_TEST(aliceL.closedCount() == 1u);
}

// ---------------------------------------------------------------------------
// 12b''. close() on a non-ESTABLISHED channel emits no HS_CLOSE.
// Non-ESTABLISHED states have no mutually-known session_token, so the
// peer couldn't authenticate a close even if we sent one.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpCloseOnNonEstablishedEmitsNothing) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xC106A;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xC106B;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9940), bA = makeAddr(9941);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Push creates a channel in IDLE and queues an OPEN on first tick.
  aliceL.push(alice, bA,5, B("hi"), true);
  alice.tick(1000);
  BOOST_REQUIRE_EQUAL(wire.pending(), 1u); // the OPEN
  wire.clearQueue();
  BOOST_REQUIRE(!alice.isEstablished(bA, 5));

  // Close while in OPEN_SENT. No HS_CLOSE emitted.
  alice.closeChannel(bA, 5);
  BOOST_TEST(wire.pending() == 0u);
  BOOST_TEST(alice.channelCount(bA) == 0u);
}

// ---------------------------------------------------------------------------
// 12b'''. An HS_CLOSE with a mismatched session_token is dropped
// silently. This is the off-path spoofing defense: without the 64-bit
// session_token, an attacker observing or forging source addresses
// cannot tear down an ESTABLISHED channel.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpHsCloseWrongTokenIsDropped) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xC107A;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xC107B;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9950), bA = makeAddr(9951);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  aliceL.push(alice, bA,11, B("x"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 11));

  // Hand-craft a forged HS_CLOSE with a wrong session_token and feed
  // it to bob directly as if it had arrived over the wire.
  const uint64_t real_token = bob.sessionToken(aA, 11);
  const uint64_t wrong_token = real_token ^ 0xDEADBEEFCAFEBABEULL;

  Bytes fake;
  fake.resize(4 + 1 + 8);
  minx::Buffer fbuf(fake);
  fbuf.put<uint32_t>(11);
  fbuf.put<uint8_t>(static_cast<uint8_t>(Rudp::HS_CLOSE));
  fbuf.put<uint64_t>(wrong_token);
  fake.resize(fbuf.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, fake);

  size_t bobDestroyed = 0;
  bobL.closedHook = [&](const SockAddr& p, uint32_t c, Rudp::CloseReason) {
    if (p == aA && c == 11) ++bobDestroyed;
  };

  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, fake, now);

  // The forged close was dropped; bob is still established.
  BOOST_TEST(bob.isEstablished(aA, 11));
  BOOST_TEST(bobDestroyed == 0u);

  // The legitimate close still works.
  alice.closeChannel(bA, 11);
  wire.deliverAll(now);
  BOOST_TEST(!bob.isEstablished(aA, 11));
  BOOST_TEST(bobDestroyed == 1u);
}

// ---------------------------------------------------------------------------
// 12b''''. An HS_CLOSE for a channel that doesn't exist does NOT
// auto-create the channel. This prevents a spoofer from exhausting
// channel slots by flooding HS_CLOSE packets for fabricated channel_ids.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpHsCloseForUnknownChannelDropped) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xC108A;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9960);

  // Forge an HS_CLOSE for a channel bob has never heard of.
  Bytes fake;
  fake.resize(4 + 1 + 8);
  minx::Buffer fbuf(fake);
  fbuf.put<uint32_t>(42);
  fbuf.put<uint8_t>(static_cast<uint8_t>(Rudp::HS_CLOSE));
  fbuf.put<uint64_t>(0x1234567890ABCDEFULL);
  fake.resize(fbuf.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, fake);

  BOOST_REQUIRE_EQUAL(bob.peerCount(), 0u);
  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, fake, 1000);

  // No channel was created.
  BOOST_TEST(bob.peerCount() == 0u);
  BOOST_TEST(bob.channelCount(aA) == 0u);
}

// ---------------------------------------------------------------------------
// 12c. gc(idleThreshold) — manual idle eviction knob.
//
// Creates three channels on alice at staggered activity times, then
// calls gc() with progressively tighter thresholds and verifies that
// the expected number of channels survive at each step. Exercises:
//   - gc() as a size_t return (count of evictions)
//   - gc() walking all peers/channels
//   - empty peer pruning
//   - the backstop timeout from config is unrelated to gc's threshold
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpGcIdleThreshold) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.channelInactivityTimeout = std::chrono::seconds(3600); // backstop off
  cfg.maxChannelsPerPeer = 3; // this test exercises multi-channel eviction
  cfg.rngSeed = 0x6C6C;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x6C6D;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9920), bA = makeAddr(9921);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Channel 1 — established at t = 1000.
  uint64_t now = 1000;
  aliceL.push(alice, bA,1, B("one"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));

  // Channel 2 — established at t = 3000.
  now = 3000;
  aliceL.push(alice, bA,2, B("two"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 2));

  // Channel 3 — established at t = 5000.
  now = 5000;
  aliceL.push(alice, bA,3, B("three"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 3));

  BOOST_REQUIRE_EQUAL(alice.channelCount(bA), 3u);

  // Jump time forward so all channels have some age, then advance
  // alice's internal time via a tick().
  now = 10000;
  alice.tick(now);

  // At t=10000, channel ages are:
  //   1: ~9000us (last activity at 1000)
  //   2: ~7000us (last activity at 3000)
  //   3: ~5000us (last activity at 5000)
  // Channels 1 and 2 get ack-refreshed through the tick/deliverAll
  // cascade above only when there was actual traffic, so use the
  // exact pattern-under-test: gc() with a threshold.

  // Loose threshold: nothing evicted.
  BOOST_TEST(alice.gc(std::chrono::microseconds(100'000)) == 0u);
  BOOST_TEST(alice.channelCount(bA) == 3u);

  // Threshold 6000us — evicts channels 1 and 2, keeps channel 3.
  BOOST_TEST(alice.gc(std::chrono::microseconds(6000)) == 2u);
  BOOST_TEST(alice.channelCount(bA) == 1u);
  BOOST_TEST(alice.isEstablished(bA, 3));

  // Tighter — evicts channel 3 as well. Empty peer is pruned.
  BOOST_TEST(alice.gc(std::chrono::microseconds(1)) == 1u);
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_TEST(alice.peerCount() == 0u);

  // Subsequent gc on an empty instance is a zero-op.
  BOOST_TEST(alice.gc(std::chrono::microseconds(0)) == 0u);
}

// ---------------------------------------------------------------------------
// 12d. onSendBufDrained fires on ack-erase, NOT on pure-receive novelty.
//
// Half A: alice pushes a reliable message, bob acks. Verify alice's
//         drain callback fired exactly once (ack shrank sendBuf).
// Half B: alice has NOTHING pending. Bob pushes a reliable message.
//         Alice receives it (novelty = new reorder entry, not ack).
//         Verify alice's drain callback did NOT fire on that side.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpDrainFiresOnAckOnly) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xD1A1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xD1A2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9930), bA = makeAddr(9931);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  size_t aliceDrains = 0;
  size_t bobDrains = 0;

  // Drain hooks track per-(peer, cid) writable events. The TestListener
  // is installed at construction, so there's no race here.
  aliceL.writableHook = [&](const SockAddr& p, uint32_t c) {
    if (p == bA && c == 1) ++aliceDrains;
  };
  bobL.writableHook = [&](const SockAddr& p, uint32_t c) {
    if (p == aA && c == 1) ++bobDrains;
  };

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,1, B("hello"), true));

  alice.tick(now);
  wire.deliverAll(now);

  // Half A: alice sent, bob acked → alice's drain should have fired
  // at least once. Bob received a message (novelty from reorder) so
  // his drain must NOT have fired.
  BOOST_TEST(alice.isEstablished(bA, 1));
  BOOST_TEST(bob.isEstablished(aA, 1));
  BOOST_TEST(aliceDrains >= 1u);
  BOOST_TEST(bobDrains == 0u);

  // Reset counters for the isolated receive-only test.
  aliceDrains = 0;
  bobDrains = 0;

  // Half B: alice is idle (no pending writes in sendBuf). Bob sends
  // a reliable message. Alice receives it; this IS novel (new
  // reorder entry) but it is NOT an ack-drain. Alice's drain must
  // stay at zero.
  now = 2000;
  BOOST_REQUIRE(bobL.push(bob, aA,1, B("world"), true));
  bob.tick(now);
  wire.deliverAll(now);

  BOOST_TEST(aliceDrains == 0u);
  // Bob's drain MAY fire (alice's ack of bob's message shrank bob's
  // sendBuf) — that's correct behavior.
  BOOST_TEST(bobDrains >= 1u);
}

// ---------------------------------------------------------------------------
// 12e. onChannelDestroyed fires from every destruction path.
//
// Three sub-scenarios in this test:
//   a) close()
//   b) gc(idleThreshold)
//   c) doPulseWork idle-timeout sweep (config.channelInactivityTimeout)
//
// The fourth path, reorder-cap breach, lives in its own test case
// below because it needs the forging helpers that are defined later
// in the file.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpDestroyedFiresFromAllPaths) {
  // The new model fires onClosed only for channels that became visible
  // to the listener — i.e. channels created by push() or admitted by
  // onAccept(true). We seed each sub-test with push() so the channel
  // is visible before the destruction path under test fires.

  // (a) closeChannel()
  {
    minx::RudpConfig cfg;
    cfg.baseTickInterval = std::chrono::microseconds::zero();
    cfg.rngSeed = 0xDE51;
    TestListener listener;
    Rudp r(&listener, cfg);
    SockAddr p = makeAddr(40000);
    auto h = listener.registerChannel(r, p, 1);
    BOOST_REQUIRE(h);
    BOOST_TEST(listener.closedCount() == 0u);
    r.closeChannel(p, 1);
    BOOST_TEST(listener.closedCount() == 1u);
    BOOST_TEST(h->closed);
    BOOST_TEST(static_cast<int>(h->closedReason.value()) ==
               static_cast<int>(Rudp::CloseReason::APPLICATION));
    // Second close is a no-op.
    r.closeChannel(p, 1);
    BOOST_TEST(listener.closedCount() == 1u);
  }

  // (b) gc()
  {
    minx::RudpConfig cfg;
    cfg.baseTickInterval = std::chrono::microseconds::zero();
    cfg.rngSeed = 0xDE52a;
    TestListener aliceL;
    Rudp alice(&aliceL, cfg);
    cfg.rngSeed = 0xDE52b;
    TestListener bobL;
    Rudp bob(&bobL, cfg);

    SockAddr aA = makeAddr(40001), bA = makeAddr(40010);
    FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

    uint64_t now = 1000;
    auto aliceH = aliceL.registerChannel(alice, bA, 1);
    aliceL.push(alice, bA,1, B("seed"), true);
    alice.tick(now);
    wire.deliverAll(now);
    BOOST_REQUIRE(alice.isEstablished(bA, 1));

    // Established channel: lastActivity stops bumping after the
    // ack settles. Advance time and call gc with a tight threshold.
    now += 10'000;
    alice.tick(now);
    BOOST_TEST(alice.gc(std::chrono::microseconds(1)) == 1u);
    BOOST_REQUIRE_EQUAL(aliceL.closedCount(), 1u);
    BOOST_TEST(static_cast<int>(aliceH->closedReason.value()) ==
               static_cast<int>(Rudp::CloseReason::IDLE));
  }

  // (c) doPulseWork idle-timeout sweep
  {
    minx::RudpConfig cfg;
    cfg.channelInactivityTimeout = std::chrono::milliseconds(10);
    cfg.rngSeed = 0xDE53;
    TestListener aliceL;
    Rudp alice(&aliceL, cfg);
    cfg.rngSeed = 0xDE54;
    TestListener bobL;
    Rudp bob(&bobL, cfg);

    SockAddr aA = makeAddr(40002), bA = makeAddr(40003);
    FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

    uint64_t now = 1000;
    auto aliceH = aliceL.registerChannel(alice, bA, 1);
    aliceL.push(alice, bA,1, B("hi"), true);
    alice.tick(now);
    wire.deliverAll(now);
    BOOST_REQUIRE(alice.isEstablished(bA, 1));
    BOOST_TEST(aliceL.closedCount() == 0u);

    // Jump time past the idle timeout AND past the next pulse
    // deadline so that tick() runs doPulseWork (which is what
    // actually sweeps idle channels). Default baseTickInterval is
    // 100 ms, so advance at least that far.
    now += 150'000;
    alice.tick(now);
    BOOST_REQUIRE_EQUAL(aliceL.closedCount(), 1u);
    BOOST_TEST(static_cast<int>(aliceH->closedReason.value()) ==
               static_cast<int>(Rudp::CloseReason::IDLE));
  }
}

// ---------------------------------------------------------------------------
// 12f. preEstablishedQueue cap: push() returns false on overflow.
//
// Constrain maxReorderMessagesPerChannel small so we can fill the
// pre-handshake queue quickly. Alice pushes N+1 reliable messages
// before the handshake completes; the N+1th returns false. Then the
// handshake completes, and we verify bob received exactly N messages
// — i.e., no silent data loss.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpPreEstablishedQueueCap) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.maxReorderMessagesPerChannel = 3;
  cfg.rngSeed = 0xCA91;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xCA92;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40100), bA = makeAddr(40101);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Push 3 reliable messages BEFORE ticking alice (so the handshake
  // hasn't started yet — first push moves us to OPEN_SENT but the
  // handshake doesn't complete until deliverAll runs). All three
  // land in the pre-established queue.
  BOOST_TEST(aliceL.push(alice, bA,1, B("m0"), true) == true);
  BOOST_TEST(aliceL.push(alice, bA,1, B("m1"), true) == true);
  BOOST_TEST(aliceL.push(alice, bA,1, B("m2"), true) == true);

  // The 4th push must be rejected — queue is at cap.
  BOOST_TEST(aliceL.push(alice, bA,1, B("m3"), true) == false);

  // Now complete the handshake and deliver. Only the 3 accepted
  // messages should reach bob; the rejected one is NOT silently
  // dropped inside RUDP because we refused it at push time.
  uint64_t now = 1000;
  alice.tick(now);
  wire.deliverAll(now);

  BOOST_TEST(bobL.received.size() == 3u);
  if (bobL.received.size() == 3u) {
    BOOST_TEST(bobL.received[0].data == B("m0"));
    BOOST_TEST(bobL.received[1].data == B("m1"));
    BOOST_TEST(bobL.received[2].data == B("m2"));
  }
}

// ---------------------------------------------------------------------------
// 12g. Opened callback fires on basic happy-path handshake for both sides.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpOpenedFiresOnHappyPath) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x0FED0A;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x0FED0B;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40200), bA = makeAddr(40201);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Listener captures opens automatically; no extra hook needed.
  BOOST_TEST(aliceL.establishedCount() == 0u);
  BOOST_TEST(bobL.establishedCount() == 0u);

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,5, B("hi"), true));
  alice.tick(now);
  wire.deliverAll(now);

  BOOST_REQUIRE(alice.isEstablished(bA, 5));
  BOOST_REQUIRE(bob.isEstablished(aA, 5));

  // Exactly one handler per side has established for (bA,5) / (aA,5).
  BOOST_REQUIRE_EQUAL(aliceL.establishedCount(), 1u);
  BOOST_REQUIRE_EQUAL(bobL.establishedCount(), 1u);
  BOOST_REQUIRE(aliceL.handler(bA, 5));
  BOOST_TEST(aliceL.handler(bA, 5)->established);
  BOOST_REQUIRE(bobL.handler(aA, 5));
  BOOST_TEST(bobL.handler(aA, 5)->established);
}

// ---------------------------------------------------------------------------
// 12h. Accept predicate returning false silently drops the inbound OPEN.
//
// Alice pushes, bob rejects via predicate. Bob should see NO Opened fire.
// Bob's channel count stays at 0 (erased immediately). Alice keeps retrying
// for handshakeMaxRetries times and eventually her own channel goes away
// via handshake exhaustion.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpAcceptRejectsSilently) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.handshakeRetryInterval = std::chrono::microseconds(1);
  cfg.handshakeMaxRetries = 1;
  cfg.rngSeed = 0xADAD1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xADAD2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40210), bA = makeAddr(40211);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  bobL.acceptPredicate = [](const SockAddr&, uint32_t) { return false; };
  // Tests inspect bobL.acceptCalls.size() / opens.size() / closes.size().

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,7, B("reject me"), true));
  alice.tick(now);
  wire.deliverAll(now);

  // Bob saw the OPEN, ran the predicate (=>false), erased the channel.
  BOOST_TEST(bobL.acceptCalls.size() >= 1u); // could be >1 due to alice retries
  BOOST_TEST(bobL.establishedCount() == 0u);
  BOOST_TEST(bob.channelCount(aA) == 0u);
  BOOST_TEST(bob.peerCount() == 0u);
  // Closed invariant: a channel rejected by onAccept never became
  // visible to the listener and so produces NO onClosed event.
  BOOST_TEST(bobL.closedCount() == 0u);
}

// ---------------------------------------------------------------------------
// 12i. Accept predicate returning true allows the handshake. Verifies the
// predicate fires exactly once AND that Opened fires afterward.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpAcceptAllowsAndOpens) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xACC01;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xACC02;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40220), bA = makeAddr(40221);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Order of events we want to verify:
  //   1. Bob's Accept predicate fires once with (aA, 9).
  //   2. Bob's Opened fires once with (aA, 9), AFTER accept.
  // We record each event with a sequence number and assert ordering.
  std::vector<std::string> events;
  bobL.acceptPredicate = [&](const SockAddr&, uint32_t cid) {
    events.push_back("accept:" + std::to_string(cid));
    return true;
  };
  bobL.openedHook = [&](const SockAddr&, uint32_t cid) {
    events.push_back("opened:" + std::to_string(cid));
  };

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,9, B("pls"), true));
  alice.tick(now);
  wire.deliverAll(now);

  BOOST_REQUIRE(bob.isEstablished(aA, 9));
  BOOST_REQUIRE_EQUAL(events.size(), 2u);
  BOOST_TEST(events[0] == "accept:9");
  BOOST_TEST(events[1] == "opened:9");
}

// ---------------------------------------------------------------------------
// 12j. Peer restart fires the full triad in order:
//     Destroyed(old session) → Accept(new session) → Opened(new session).
//
// We use a forged OPEN packet to simulate "peer restarted with a new
// nonce," because the natural FakeWire path would need two Rudp
// instances with shared channel_id but different session tokens,
// which is awkward to set up. forgeHandshakeBody builds the exact
// wire bytes that handleHandshakePacket reads. Note that this test
// lives here with the other API tests even though it uses forging —
// it's a tiny one-off forger that doesn't need the channel-packet
// helpers defined later in the file.
// ---------------------------------------------------------------------------

// Helper: extract session_token from the most recently queued HS_ACCEPT packet
// and deliver a minimal confirm CHANNEL packet to `receiver`, returning the
// confirm packet's full wire size (including stdext key and CRC).
static size_t confirmRestartFromQueuedAccept(FakeWire& wire, Rudp& receiver,
                                             const SockAddr& senderAddr,
                                             uint32_t cid, uint64_t now) {
  BOOST_REQUIRE(!wire.queue.empty());
  const Bytes& acceptRaw = wire.queue.back().bytes;
  // HS_ACCEPT wire = key(8) + cid(4) + kind(1) + nonce(8) + rate(4) + burst(4)
  //                + init_max_data(4) + init_rwnd_msgs(2) + max_ack_delay(2)
  //                + session_token(8) + crc(4)
  BOOST_REQUIRE_GE(acceptRaw.size(), 8u + 37u + 4u);
  minx::ConstBuffer ab(acceptRaw);
  ab.setReadPos(8u + 4u + 1u + 8u + 4u + 4u + 4u + 2u + 2u);
  const uint64_t token = ab.get<uint64_t>();
  wire.queue.pop_back();

  minx::Bytes chBody;
  chBody.resize(chBody.max_size());
  minx::Buffer cb(chBody);
  cb.put<uint32_t>(cid);
  cb.put<uint64_t>(token);
  cb.put<uint32_t>(1u);                   // pkt_num
  cb.put<uint8_t>(0u);                    // flags (no ACK, non-ack-eliciting)
  cb.put<uint64_t>(2ULL * 1024 * 1024);   // max_data_bytes
  cb.put<uint16_t>(1024u);                // rwnd_msgs
  cb.put<uint32_t>(0u);                   // solid_ack
  cb.put<uint8_t>(0u);                    // reliable_count
  chBody.resize(cb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_CHANNEL, chBody);
  receiver.onPacket(senderAddr, Rudp::KEY_V1_CHANNEL, chBody, now);
  return chBody.size() + MinxStdExtensions::KEY_SIZE;
}

BOOST_AUTO_TEST_CASE(TestRudpPeerRestartFiresFullTriad) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xBABE1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBABE2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40230), bA = makeAddr(40231);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Establish a channel naturally first.
  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,3, B("first"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 3));

  // Register bob's hooks AFTER the first handshake so we only see
  // events from the restart onward.
  std::vector<std::string> events;
  bobL.acceptPredicate = [&](const SockAddr&, uint32_t cid) {
    events.push_back("accept:" + std::to_string(cid));
    return true;
  };
  bobL.openedHook = [&](const SockAddr&, uint32_t cid) {
    events.push_back("opened:" + std::to_string(cid));
  };
  bobL.closedHook = [&](const SockAddr& p, uint32_t c, Rudp::CloseReason) {
    if (p == aA && c == 3) events.push_back("destroyed");
  };

  // Forge an HS_OPEN packet from alice with a DIFFERENT nonce than
  // the one bob currently holds — simulates "alice process restarted
  // and opened fresh with a new nonce." The wire format is the one
  // emitHandshake writes: [channel_id u32 BE][kind u8][nonce u64 BE]
  // [advertised_rate u32 BE][advertised_burst u32 BE].
  minx::Bytes body;
  body.resize(body.max_size());
  minx::Buffer fb(body);
  fb.put<uint32_t>(3);                     // channel_id
  fb.put<uint8_t>(Rudp::HS_OPEN);          // kind
  fb.put<uint64_t>(0xF00DF00DF00DF00DULL); // fresh nonce (different)
  fb.put<uint32_t>(0xFFFFFFFFu);           // advertised rate (unlimited)
  fb.put<uint32_t>(0xFFFFFFFFu);           // advertised burst (unlimited)
  fb.put<uint32_t>(2 * 1024 * 1024);       // initial_max_data
  fb.put<uint16_t>(1024);                  // initial_rwnd_msgs
  fb.put<uint16_t>(0);                     // max_ack_delay_units
  body.resize(fb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);

  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, body, now);
  // Unconfirmed HS_OPEN alone must not tear down the live channel yet.
  BOOST_REQUIRE(events.empty());
  confirmRestartFromQueuedAccept(wire, bob, aA, 3, now);

  // Expected order: destroyed (old session) → accept (new) → opened (new).
  BOOST_REQUIRE_EQUAL(events.size(), 3u);
  BOOST_TEST(events[0] == "destroyed");
  BOOST_TEST(events[1] == "accept:3");
  BOOST_TEST(events[2] == "opened:3");
  BOOST_TEST(bob.isEstablished(aA, 3));
}

// ===========================================================================
// Forging helpers for the reorder-buffer / porosity stress tests.
//
// Background: my flush logic always packs sendBuf in msg_id order starting
// from the lowest unacked, so a normal alice -> FakeWire -> bob round trip
// cannot produce out-of-order delivery — the reorder buffer is
// structurally unreachable via the natural sender path. To exercise the
// receive-side reorder buffer + porosity logic, the tests below build
// CHANNEL packets manually with chosen msg_id ranges and inject them
// directly into bob.onPacket(), bypassing the FakeWire entirely.
//
// This is the right shape for testing receiver behavior in isolation:
// we're verifying what bob does when it sees specific wire patterns,
// not how alice and bob converge under fair conditions.
// ===========================================================================

namespace {

// Build a fixed-size payload that encodes its own index in the first 4
// bytes (big-endian) followed by 12 bytes of filler. 16 bytes per msg.
static minx::Bytes makeIndexedPayload(uint32_t i) {
  minx::Bytes out;
  out.resize(16);
  out[0] = static_cast<char>((i >> 24) & 0xFF);
  out[1] = static_cast<char>((i >> 16) & 0xFF);
  out[2] = static_cast<char>((i >> 8) & 0xFF);
  out[3] = static_cast<char>((i) & 0xFF);
  for (int j = 4; j < 16; ++j)
    out[j] = static_cast<char>('A' + (i % 26));
  return out;
}

static uint32_t extractPayloadIndex(const minx::Bytes& b) {
  // ConstBuffer reads in BE the same way Buffer writes in BE.
  minx::ConstBuffer rb(b);
  return rb.get<uint32_t>();
}

// Forge a CHANNEL packet body (the bytes onPacket receives — i.e. AFTER
// the 8-byte stdext routing key has been stripped). Wire layout matches
// the wire-side emitChannel in src/rudp.cpp exactly. All BE work goes
// through minx::Buffer.
static minx::Bytes forgeChannelBody(
  uint32_t channel_id, uint64_t session_token, uint32_t solid_ack,
  uint32_t pkt_num,
  const std::vector<std::pair<uint32_t, minx::Bytes>>& reliable_msgs) {
  minx::Bytes out;
  out.resize(out.max_size());
  minx::Buffer buf(out);
  buf.put<uint32_t>(channel_id);
  buf.put<uint64_t>(session_token);
  buf.put<uint32_t>(pkt_num);
  buf.put<uint8_t>(reliable_msgs.empty() ? 0 : Rudp::FLAG_ACK_ELICITING);
  buf.put<uint64_t>(2 * 1024 * 1024); // peer_max_data
  buf.put<uint16_t>(1024);            // peer_rwnd_msgs
  buf.put<uint32_t>(solid_ack);
  buf.put<uint8_t>(static_cast<uint8_t>(reliable_msgs.size()));
  for (auto& [id, body] : reliable_msgs) {
    buf.put<uint32_t>(id);
    buf.put<uint16_t>(static_cast<uint16_t>(body.size()));
    buf.put(std::span<const char>{body.data(), body.size()});
  }
  out.resize(buf.getSize());
  appendCrcTrailer(minx::Rudp::KEY_V1_CHANNEL, out);
  return out;
}

} // namespace

// ---------------------------------------------------------------------------
// 13. STRESS: bulk reliable delivery — 1000 messages, lossless, ordering
//     verified end-to-end.
//
// Exercises:
//   - sendBuf accumulation and erase under sustained ack pressure
//   - emitChannel's packing loop (multiple messages per CHANNEL packet)
//   - MAX_RELIABLE_PER_PACKET ceiling (255) when many messages fit
//   - solidAck advancement across many cumulative-ack rounds
//   - the convergence loop: alice sends a packet of N msgs, bob acks,
//     alice drops them from sendBuf, alice sends the next batch
//
// Failure modes this would catch:
//   - off-by-one in cumulative ack drop (msgs stuck in sendBuf forever)
//   - duplicate delivery on bob's side (idempotent dedup broken)
//   - packing loop emitting fewer messages per packet than it should
//     (test runs much slower than expected, or hits the safety bound)
//   - flush emitting only one message per call (ditto)
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpStressBulkReliableDelivery) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xBEEF;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xCAFE;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(11000), bA = makeAddr(11001);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  const size_t N = 1000;

  // Each message is a 16-byte payload encoding its sequence index in
  // the first 4 bytes via makeIndexedPayload (defined in the namespace
  // above for sharing with the wide-gap stress test).

  // Push all N messages onto alice. Channel state is created on the
  // first push and the handshake is queued for the next flush.
  for (size_t i = 0; i < N; ++i) {
    BOOST_REQUIRE(aliceL.push(alice, bA,/*channel=*/42,
                             makeIndexedPayload(static_cast<uint32_t>(i)),
                             /*reliable=*/true));
  }

  // Drive the protocol until convergence: bob has received all N
  // messages AND alice's sendBuf is fully drained.
  uint64_t now = 0;
  const int MAX_STEPS = 1000; // generous upper bound; expected ~30
  int steps = 0;
  while (steps < MAX_STEPS && bobL.received.size() < N) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
    ++steps;
  }

  // Convergence reached.
  BOOST_TEST_MESSAGE("bulk reliable converged in " << steps << " steps");
  BOOST_REQUIRE_EQUAL(bobL.received.size(), N);

  // Verify strict in-order delivery: index in each received payload
  // must equal its position in the receive list.
  for (size_t i = 0; i < N; ++i) {
    BOOST_REQUIRE_EQUAL(bobL.received[i].channelId, 42u);
    BOOST_REQUIRE(bobL.received[i].reliable);
    BOOST_REQUIRE_EQUAL(bobL.received[i].data.size(), 16u);
    const uint32_t got = extractPayloadIndex(bobL.received[i].data);
    BOOST_REQUIRE_EQUAL(got, static_cast<uint32_t>(i));
  }

  // Drive a few more steps so alice can process bob's final ack and
  // empty her sendBuf. Then verify the channel is fully quiescent: no
  // pending packets in either direction.
  for (int i = 0; i < 5; ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
  }
  BOOST_TEST(wire.pending() == 0u);
}

// ---------------------------------------------------------------------------
// 14. STRESS: wide-gap reorder buffer — exercise the receive-side reorder
//     buffer + porosity logic by forging a CHANNEL packet whose msg_ids
//     sit far above the receiver's solidAck. The gap is intentionally
//     much wider than the 32-bit porosity window so we hit the
//     "outside the porosity window" code path.
//
// Scenario:
//   1. Establish a real handshake via a normal "init" message (msg 1).
//      After this, bob's solidAck = 1, alice/bob ESTABLISHED.
//   2. Forge a CHANNEL packet containing msgs 50..100 (51 messages,
//      gap of 48 missing msg_ids 2..49) and inject it directly into
//      bob.onPacket(). All 51 messages land in bob's reorder buffer.
//      Nothing is delivered yet because msg 2 is still missing.
//      Verify bobRecv hasn't grown.
//   3. Forge a second CHANNEL packet containing msgs 2..49 (48 msgs)
//      and inject it. Bob receives them, inserts them into the reorder
//      buffer, then deliverInOrder cascades through the entire range
//      and delivers msgs 2..100 in one pass. Verify bobRecv has
//      exactly 99 messages in strict order.
//
// Failure modes this catches:
//   - reorder buffer not actually buffering out-of-order messages
//     (msgs would be silently dropped instead of staying for cascade)
//   - deliverInOrder loop terminates early instead of cascading
//     across the entire newly-bridged range (msgs after the first
//     few would be stuck)
//   - reorder buffer key collision or insertion bugs at scale
//   - solidAck advancement going wrong when many messages drain at
//     once (off-by-one or skipped indices)
//   - reorderBytes accounting mismatch (would surface if we crossed
//     the byte cap, though this test stays well under it)
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpStressWideGapReorderBuffer) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xCAFE;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBEEFEE;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(11100), bA = makeAddr(11101);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  const uint32_t channel = 42;

  // Step 1: real handshake via a normal init message. After convergence,
  // bob's solidAck = 1 (init was msg 1) and we know the session_token.
  BOOST_REQUIRE(aliceL.push(alice, bA,channel, B("init"), true));
  for (int i = 0; i < 10 && !alice.isEstablished(bA, channel); ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
  }
  BOOST_REQUIRE(alice.isEstablished(bA, channel));
  BOOST_REQUIRE(bob.isEstablished(aA, channel));

  // Drain the init delivery on bob's side and clear the recv log.
  for (int i = 0; i < 5; ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
  }
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 1u);
  bobL.clearMessages();

  const uint64_t token = bob.sessionToken(aA, channel);
  BOOST_REQUIRE(token != 0);

  // Step 2: forge msgs 50..100 (the high range) and inject into bob.
  // The gap from solidAck=1 to msg 50 is 48 msg_ids wide — well past
  // the 32-bit porosity window of 32 — so this exercises the
  // "outside the porosity window" path of the reorder buffer.
  std::vector<std::pair<uint32_t, minx::Bytes>> highMsgs;
  for (uint32_t id = 50; id <= 100; ++id) {
    highMsgs.emplace_back(id, makeIndexedPayload(id));
  }
  auto highPacket = forgeChannelBody(channel, token, /*solid_ack=*/0,
                                     /*pkt_num=*/100, highMsgs);
  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, highPacket, now);

  // Nothing should have been delivered: bob's solidAck is still 1, and
  // msg 2 is the next one needed. All 51 forged msgs are sitting in
  // the reorder buffer waiting for the gap to close.
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 0u);

  // Step 3: forge msgs 2..49 (the missing low range) and inject. Bob's
  // handleChannelPacket buffers all 48 of them, then calls deliverInOrder
  // exactly once at the end of the packet. deliverInOrder cascades
  // through the entire reorder buffer (now containing msgs 2..100)
  // and delivers all 99 in strict order in a single sweep.
  std::vector<std::pair<uint32_t, minx::Bytes>> lowMsgs;
  for (uint32_t id = 2; id <= 49; ++id) {
    lowMsgs.emplace_back(id, makeIndexedPayload(id));
  }
  auto lowPacket = forgeChannelBody(channel, token, /*solid_ack=*/0,
                                    /*pkt_num=*/101, lowMsgs);
  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, lowPacket, now);

  // Verify all 99 messages (2..100) were delivered in strict order.
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 99u);
  for (size_t i = 0; i < 99; ++i) {
    const uint32_t expected = static_cast<uint32_t>(i + 2);
    BOOST_REQUIRE_EQUAL(bobL.received[i].channelId, channel);
    BOOST_REQUIRE(bobL.received[i].reliable);
    BOOST_REQUIRE_EQUAL(bobL.received[i].data.size(), 16u);
    const uint32_t got = extractPayloadIndex(bobL.received[i].data);
    BOOST_REQUIRE_EQUAL(got, expected);
  }

  BOOST_TEST_MESSAGE("wide-gap cascade delivered 99 msgs in one sweep");
}

// ---------------------------------------------------------------------------
// 15. STRESS: reorder buffer message-count cap. Forge a packet with more
//     out-of-order messages than the per-channel reorder buffer can hold.
//     The receiver must close the channel cleanly and let it be GC'd on
//     the next tick.
//
// Failure modes this catches:
//   - cap comparison off-by-one (`>` vs `>=`) letting one extra msg in
//     before the kill
//   - reorderBytes accounting drift if the kill path forgets to clean up
//   - GC failing to evict CLOSED channels (channelCount stays non-zero)
//   - delivery callback fires after the kill (would surface as bobRecv
//     growing past the pre-stress baseline)
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpStressReorderBufferMessageCap) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xDEAD;
  // Very small cap so we trip it with a forged packet of just 6 messages.
  cfg.maxReorderMessagesPerChannel = 5;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBEEF1;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(11200), bA = makeAddr(11201);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  const uint32_t channel = 99;

  // Establish the channel via a normal init message.
  BOOST_REQUIRE(aliceL.push(alice, bA,channel, B("init"), true));
  for (int i = 0; i < 10 && !alice.isEstablished(bA, channel); ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
  }
  BOOST_REQUIRE(alice.isEstablished(bA, channel));
  BOOST_REQUIRE(bob.isEstablished(aA, channel));

  // Drain the init delivery and reset the recv log.
  for (int i = 0; i < 5; ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
  }
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 1u);
  bobL.clearMessages();

  const uint64_t token = bob.sessionToken(aA, channel);
  BOOST_REQUIRE(token != 0);

  // Forge a packet with 6 out-of-order messages (all msg_ids well above
  // bob's solidAck=1). The cap is 5, so the 6th insert pushes the
  // reorder buffer past the limit and trips the kill path.
  //
  // Important: each forged msg uses makeIndexedPayload (16 bytes), so
  // total bytes = 6 * 16 = 96, far below the byte cap. We're testing
  // the message-count branch in isolation.
  std::vector<std::pair<uint32_t, minx::Bytes>> msgs;
  for (uint32_t id = 100; id < 106; ++id) { // 6 msgs
    msgs.emplace_back(id, makeIndexedPayload(id));
  }
  auto packet = forgeChannelBody(channel, token, /*solid_ack=*/0,
                                 /*pkt_num=*/100, msgs);
  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, packet, now);

  // The cap tripped during the inbound packet processing, marking the
  // channel CLOSED. With the reactive pulse model, onPacket runs the
  // GC pass inline as part of its post-processing pulse — so the
  // CLOSED channel is evicted from peers_ before onPacket returns.
  // No transient-state observation window: by the time we check, the
  // channel is gone.
  BOOST_TEST(!bob.isEstablished(aA, channel));
  BOOST_TEST(bob.channelCount(aA) == 0u);
  BOOST_TEST(bob.peerCount() == 0u);
  // No messages should have been delivered: the cap tripped before
  // deliverInOrder ran, AND the gap from solidAck=1 → msg 100 means
  // nothing would have been deliverable anyway.
  BOOST_TEST(bobL.received.size() == 0u);
}

// ---------------------------------------------------------------------------
// 15b. onChannelDestroyed fires from the reorder-cap breach path.
//
// Same shape as TestRudpStressReorderBufferMessageCap but with a
// destroyed callback registered before the forged burst. Verifies
// that the reorder-cap breach path — which sets state to CLOSED in
// handleChannelPacket, then relies on doPulseWork's eager-drop loop
// to erase — fires the destroyed callback before the erase.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpDestroyedFiresOnReorderCapBreach) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.maxReorderMessagesPerChannel = 5;
  cfg.rngSeed = 0xDE56;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xDE57;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(11250), bA = makeAddr(11251);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  const uint32_t channel = 77;

  // Establish the channel via a normal init message.
  BOOST_REQUIRE(aliceL.push(alice, bA,channel, B("init"), true));
  for (int i = 0; i < 10 && !alice.isEstablished(bA, channel); ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
  }
  BOOST_REQUIRE(bob.isEstablished(aA, channel));

  // Register destroyed hook AFTER handshake so we only count the
  // breach event.
  size_t destroyed = 0;
  bobL.closedHook = [&](const SockAddr& p, uint32_t c, Rudp::CloseReason) {
    if (p == aA && c == channel) ++destroyed;
  };

  // Forge a 6-msg packet that overruns the 5-entry cap.
  const uint64_t token = bob.sessionToken(aA, channel);
  std::vector<std::pair<uint32_t, minx::Bytes>> msgs;
  for (uint32_t id = 100; id < 106; ++id) {
    msgs.emplace_back(id, makeIndexedPayload(id));
  }
  auto packet = forgeChannelBody(channel, token, /*solid_ack=*/0,
                                 /*pkt_num=*/100, msgs);
  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, packet, now);

  // Breach path: handleChannelPacket set state=CLOSED, returned, the
  // inline-pulse machinery inside onPacket ran doPulseWork which
  // eager-dropped the CLOSED channel, firing our destroyed callback
  // exactly once along the way.
  BOOST_TEST(destroyed == 1u);
  BOOST_TEST(bob.channelCount(aA) == 0u);
}

// ---------------------------------------------------------------------------
// 16. STRESS: reorder buffer byte cap. Same shape as #15 but trips the
//     byte branch instead of the message-count branch. Uses larger
//     messages so we hit `reorderBytes > maxReorderBytesPerChannel`
//     before the message count cap.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpStressReorderBufferByteCap) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xFADE;
  // High message cap so the byte cap is what trips first.
  cfg.maxReorderMessagesPerChannel = 1000;
  // Byte cap is 600 — two 500-byte messages will exceed it.
  cfg.maxReorderBytesPerChannel = 600;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xFADE2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(11300), bA = makeAddr(11301);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  const uint32_t channel = 7;

  // Establish via init.
  BOOST_REQUIRE(aliceL.push(alice, bA,channel, B("init"), true));
  for (int i = 0; i < 10 && !alice.isEstablished(bA, channel); ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
  }
  BOOST_REQUIRE(alice.isEstablished(bA, channel));
  BOOST_REQUIRE(bob.isEstablished(aA, channel));
  for (int i = 0; i < 5; ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
  }
  bobL.clearMessages();

  const uint64_t token = bob.sessionToken(aA, channel);
  BOOST_REQUIRE(token != 0);

  // Forge a packet with 2 out-of-order messages, each 500 bytes. Total
  // 1000 bytes of reorderBytes — the byte cap is 600, so the second
  // insert crosses the line and trips the kill.
  //
  // Packet size sanity: 21 (header) + 2 * (6 + 500) = 1033 bytes. Fits
  // comfortably in MINX's 1280-byte EXTENSION DATA budget.
  std::vector<std::pair<uint32_t, minx::Bytes>> msgs;
  for (uint32_t id = 50; id < 52; ++id) {
    minx::Bytes body;
    body.resize(500);
    for (int j = 0; j < 500; ++j) {
      body[j] = static_cast<char>((id + j) & 0xFF);
    }
    msgs.emplace_back(id, body);
  }
  auto packet = forgeChannelBody(channel, token, /*solid_ack=*/0,
                                 /*pkt_num=*/100, msgs);
  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, packet, now);

  // Channel killed by the byte cap branch.
  BOOST_TEST(!bob.isEstablished(aA, channel));
  BOOST_TEST(bobL.received.size() == 0u);

  // GC sweeps it on the next tick.
  bob.tick(now);
  BOOST_TEST(bob.channelCount(aA) == 0u);
  BOOST_TEST(bob.peerCount() == 0u);
}

// ---------------------------------------------------------------------------
// 17. STRESS: bulk reliable delivery WITH PACKET LOSS — 1000 messages
//     pushed end-to-end while the wire drops every 3rd a→b packet
//     (~33% sustained loss in the data direction). Verifies that the
//     natural retransmit path under realistic loss converges to
//     in-order delivery of every message with no duplicates.
//
// What this exercises that the lossless bulk test (#13) did not:
//   - emitChannel re-sending the same sendBuf prefix on each retry
//     (instead of advancing) until acks confirm receipt
//   - The receiver's "msg_id <= solidAck" duplicate-drop branch firing
//     on retransmits that DID successfully arrive previously
//   - Convergence under continuous packet loss — the test must complete
//     in O(no-loss steps × (1 + loss_rate)) ish, not blow up
//   - Deterministic loss patterns producing reproducible step counts
//     (the seeded RNG + fixed drop pattern means this number is the
//     same on every run, so a future regression that increases the
//     count will surface immediately)
//
// Failure modes this catches:
//   - retransmit logic that advances sendBuf prematurely (msgs go
//     missing forever)
//   - duplicate dedup on the receiver firing on the wrong condition
//     (msgs delivered twice, count exceeds N)
//   - cumulative ack going backward after a dropped ack-only packet
//   - sustained loss leading to runaway state growth (we'd see step
//     count explode past the safety bound)
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpStressBulkWithLoss) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xC0DE;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xF00D;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(11400), bA = makeAddr(11401);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Drop every 3rd a→b packet (data direction). Acks (b→a) flow freely.
  // This isolates the test to the retransmit path on the data side.
  wire.dropEveryNthAtoB = 3;

  const size_t N = 1000;
  for (size_t i = 0; i < N; ++i) {
    BOOST_REQUIRE(aliceL.push(alice, bA,/*channel=*/42,
                             makeIndexedPayload(static_cast<uint32_t>(i)),
                             /*reliable=*/true));
  }

  uint64_t now = 0;
  const int MAX_STEPS = 1000; // generous; expected on the order of 50-80
  int steps = 0;
  while (steps < MAX_STEPS && bobL.received.size() < N) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
    ++steps;
  }

  BOOST_TEST_MESSAGE("bulk + 33% a→b loss converged in " << steps << " steps");
  BOOST_REQUIRE_EQUAL(bobL.received.size(), N);

  // Strict in-order delivery: the index encoded in each payload must
  // equal the position in the receive list.
  for (size_t i = 0; i < N; ++i) {
    BOOST_REQUIRE_EQUAL(bobL.received[i].channelId, 42u);
    BOOST_REQUIRE(bobL.received[i].reliable);
    BOOST_REQUIRE_EQUAL(bobL.received[i].data.size(), 16u);
    const uint32_t got = extractPayloadIndex(bobL.received[i].data);
    BOOST_REQUIRE_EQUAL(got, static_cast<uint32_t>(i));
  }

  // Drive a few more steps so alice's sendBuf can drain to empty after
  // bob's final ack arrives. Then verify the wire is quiescent.
  for (int i = 0; i < 10; ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
  }
  BOOST_TEST(wire.pending() == 0u);
}

// ===========================================================================
// Per-channel token bucket
// ===========================================================================

// Negotiation: effective bucket is min(local, peer) per parameter.
// alice advertises a SMALL burst, bob advertises a LARGE burst; alice
// also has a very low rate so the bucket can't refill meaningfully
// during the test. The observable consequence on bob's send side is
// that bob can only emit ~min(alice.burst, bob.burst) = alice.burst
// bytes before the bucket latches.
BOOST_AUTO_TEST_CASE(TestRudpBucketNegotiationSmallerWins) {
  minx::RudpConfig aliceCfg;
  aliceCfg.baseTickInterval = std::chrono::microseconds::zero();
  aliceCfg.rngSeed = 0xB0C1;
  aliceCfg.perChannelBytesPerSecond = 1;      // effectively no refill
  aliceCfg.perChannelBurstBytes = 4000;       // the small side
  TestListener aliceL;
  Rudp alice(&aliceL, aliceCfg);

  minx::RudpConfig bobCfg;
  bobCfg.baseTickInterval = std::chrono::microseconds::zero();
  bobCfg.rngSeed = 0xB0C2;
  bobCfg.perChannelBytesPerSecond = 1'000'000; // generous local config
  bobCfg.perChannelBurstBytes = 1'000'000;     // the large side
  TestListener bobL;
  Rudp bob(&bobL, bobCfg);

  SockAddr aA = makeAddr(10000), bA = makeAddr(10001);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Establish a channel. The handshake OPEN/ACCEPT carries each side's
  // advertised params; both sides freeze their effective bucket at
  // handshake completion.
  uint64_t now = 1000;
  aliceL.push(alice, bA,1, B("warmup"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));
  BOOST_REQUIRE(bob.isEstablished(aA, 1));

  // Now hammer bob's outbound: push many full-size reliable messages.
  // bob's effective bucket is min(1MB, 4000) = 4000 bytes. Each packet
  // carries a channel header (~29 bytes) plus the reliable message
  // payload (≤1245). So the bucket should allow at most ~4 packets'
  // worth of bytes before latching.
  Bytes big = Bn('x', Rudp::MAX_MESSAGE_SIZE);
  for (int i = 0; i < 50; ++i) {
    bobL.push(bob, aA,1, big, true);
  }
  wire.clearQueue();

  // Tick bob at FIXED `now` (no dt between calls). At dt=0 the bucket
  // refill is a no-op, so once the bucket exhausts after the first
  // burst, emission stops for good. This is the clean way to measure
  // the "burst capacity before any refill" ceiling.
  size_t emittedBytes = 0;
  for (int i = 0; i < 20; ++i) {
    bob.tick(now);
    while (!wire.queue.empty()) {
      emittedBytes += wire.queue.front().bytes.size();
      wire.queue.pop_front();
    }
  }

  // Emitted bytes should be bounded by the effective burst PLUS at most
  // one packet of overshoot (the one-packet overshoot design).
  const size_t ceiling =
    aliceCfg.perChannelBurstBytes + Rudp::MAX_PACKET_SIZE;
  BOOST_TEST(emittedBytes <= ceiling);
  BOOST_TEST(emittedBytes > 0u);
}

// Exhaustion + refill: after the bucket latches, bob stops emitting.
// Advancing time enough to refill unlatches and lets more bytes flow.
BOOST_AUTO_TEST_CASE(TestRudpBucketExhaustionAndRefill) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xB0C3;
  cfg.perChannelBytesPerSecond = 10'000; // 10 KB/sec refill
  cfg.perChannelBurstBytes = 2000;       // 2 KB initial burst
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xB0C4;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(10010), bA = makeAddr(10011);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  aliceL.push(alice, bA,1, B("warmup"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));

  // Push a lot of data into alice's sendBuf.
  Bytes big = Bn('A', Rudp::MAX_MESSAGE_SIZE);
  for (int i = 0; i < 30; ++i) {
    aliceL.push(alice, bA,1, big, true);
  }

  // Phase 1: fixed `now` so the bucket can't refill. Once the initial
  // capacity is drained and the charge latches, emission stops.
  wire.clearQueue();
  size_t phase1Bytes = 0;
  for (int i = 0; i < 20; ++i) {
    alice.tick(now);
    while (!wire.queue.empty()) {
      phase1Bytes += wire.queue.front().bytes.size();
      wire.queue.pop_front();
    }
  }
  const size_t ceiling1 = cfg.perChannelBurstBytes + Rudp::MAX_PACKET_SIZE;
  BOOST_TEST(phase1Bytes <= ceiling1);
  BOOST_TEST(phase1Bytes > 0u);

  // Remember how much was emitted before the bucket latched.
  const size_t beforeRefill = phase1Bytes;

  // Phase 2: advance time by 500ms. At 10 KB/s that's ~5 KB of tokens,
  // more than enough to top off the 2 KB capacity and allow another
  // burst's worth of emission.
  now += 500'000;
  size_t phase2Bytes = 0;
  for (int i = 0; i < 20; ++i) {
    alice.tick(now);
    while (!wire.queue.empty()) {
      phase2Bytes += wire.queue.front().bytes.size();
      wire.queue.pop_front();
    }
  }
  // After refill, alice can emit more. The total over both phases
  // should exceed the initial burst (strict proof that refill cleared
  // the latch).
  BOOST_TEST(phase2Bytes > 0u);
  BOOST_TEST(beforeRefill + phase2Bytes > cfg.perChannelBurstBytes);
}

// Both sides advertise PER_CHANNEL_UNLIMITED for both parameters (i.e.
// default config on both). initChannelBucket's short-circuit at
// rudp.cpp:140 disables pacing entirely when EITHER effective parameter
// is still UNLIMITED after the min(local, peer) reduction — so with both
// sides at UNLIMITED the bucket is disabled and any amount of data
// flows without latching.
BOOST_AUTO_TEST_CASE(TestRudpBucketBothUnlimitedPacingDisabled) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xB0C7;
  // defaults: perChannelBytesPerSecond == perChannelBurstBytes ==
  // PER_CHANNEL_UNLIMITED
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xB0C8;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(10030), bA = makeAddr(10031);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  aliceL.push(alice, bA,1, B("warmup"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));

  // Push 50 full-size messages and drive normal ACK-clocked delivery at 1 us
  // steps so a finite rate-limited bucket couldn't refill, while congestion
  // control opens freely on ACKs.
  const uint64_t sentBefore = alice.metricsFor(bA, 1)->bytesSent;
  Bytes big = Bn('X', Rudp::MAX_MESSAGE_SIZE);
  for (int i = 0; i < 50; ++i) {
    aliceL.push(alice, bA,1, big, true);
  }
  wire.clearQueue();
  for (int i = 0; i < 80; ++i) {
    alice.tick(now);
    wire.deliverAll(now);
    now += 1;
  }
  const uint64_t emitted = alice.metricsFor(bA, 1)->bytesSent - sentBefore;
  // With the static token bucket disabled, all 50 messages flow smoothly
  // without latching (a small finite bucket would have halted after ~burst).
  BOOST_TEST(emitted > static_cast<size_t>(20 * Rudp::MAX_MESSAGE_SIZE));
  BOOST_TEST(bobL.received.size() >= 50u);
}

// ===========================================================================
// Simultaneous open — both sides push first, HS_OPENs cross on the wire
// ===========================================================================

// Both sides push() before any handshake traffic crosses. Both emit
// HS_OPEN. When the peer's OPEN arrives while we're in OPEN_SENT, the
// code (rudp.cpp:849) treats it as simultaneous-open, reuses our
// already-generated nonce as N_b, and promotes to ESTABLISHED. Both
// sides end up with the same session_token (deriveSessionToken is
// commutative under XOR, see rudp.cpp:426).
BOOST_AUTO_TEST_CASE(TestRudpSimultaneousOpenBothSidesPush) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x51A1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x51A2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(10100), bA = makeAddr(10101);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Both sides push before the other's OPEN arrives. tick() on each
  // emits HS_OPEN; they race through the queue.
  aliceL.push(alice, bA,77, B("from-alice"), true);
  bobL.push(bob, aA,77, B("from-bob"), true);
  alice.tick(1000);
  bob.tick(1000);
  // Wire now has two queued HS_OPENs — one from each side.
  BOOST_REQUIRE_EQUAL(wire.pending(), 2u);

  // Deliver. Each side's OPEN triggers the simultaneous-open path on
  // the other, which emits an ACCEPT. Then the ACCEPTs are ignored
  // (because state is already ESTABLISHED by the simultaneous-open
  // path), but re-acking is harmless.
  wire.deliverAll(1000);

  BOOST_TEST(alice.isEstablished(bA, 77));
  BOOST_TEST(bob.isEstablished(aA, 77));
  // The session_token is derived from both nonces and is symmetric
  // (XOR), so both sides agree.
  BOOST_TEST(alice.sessionToken(bA, 77) == bob.sessionToken(aA, 77));
  BOOST_TEST(alice.sessionToken(bA, 77) != 0u);

  // Drive a few more ticks + delivers so each side's pushed message
  // drains and gets delivered to the peer's ReceiveFn.
  for (int i = 0; i < 10; ++i) {
    alice.tick(1000 + i);
    bob.tick(1000 + i);
    wire.deliverAll(1000 + i);
  }
  BOOST_TEST(!aliceL.received.empty());
  BOOST_TEST(!bobL.received.empty());
}

// ===========================================================================
// Pulse machinery: deadline advancement, catchup
// ===========================================================================

// With a non-zero baseTickInterval, nextDeadlineUs advances from 0 to
// (now + interval) on the first external call that initializes the
// pulse. Subsequent tick()s before the deadline don't fire pulses
// and don't move the deadline.
BOOST_AUTO_TEST_CASE(TestRudpPulseDeadlineAdvances) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(100); // 100_000 us
  cfg.rngSeed = 0xBEAD;
  TestListener listener;
  Rudp r(&listener, cfg);

  // Before any call, deadline is the init sentinel (0).
  BOOST_TEST(r.nextDeadlineUs() == 0u);

  // First tick arms the deadline = now + interval.
  r.tick(1'000'000);
  BOOST_TEST(r.nextDeadlineUs() == 1'000'000u + 100'000u);

  // tick() well before the deadline does NOT move it.
  r.tick(1'050'000);
  BOOST_TEST(r.nextDeadlineUs() == 1'000'000u + 100'000u);

  // tick() AT the deadline fires a pulse and resets to now + interval.
  r.tick(1'100'000);
  BOOST_TEST(r.nextDeadlineUs() == 1'100'000u + 100'000u);
}

// tick() that's overdue by N intervals fires catchup pulses — each
// pulse gets its own per-channel packet-emission budget, so a long-
// slept caller can emit multiple packets on a single tick(). Bounded
// by an internal cap (MAX_PULSES_PER_CALL = 100).
//
// The key observable: a single tick() after a long idle period emits
// MORE than one packet on a channel with many full-size messages
// queued, because each caught-up pulse adds one packet to the per-
// channel budget.
BOOST_AUTO_TEST_CASE(TestRudpPulseCatchupOnOverdue) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10); // 10ms interval
  cfg.rngSeed = 0xBEA3;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBEA4;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(10210), bA = makeAddr(10211);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Establish the channel and drain the warmup traffic by running a
  // few tick/deliver cycles with time advancing well past the 10ms
  // interval. After this loop alice.sendBuf and the wire are both
  // empty and both sides have up-to-date deadlines.
  uint64_t now = 1'000'000;
  aliceL.push(alice, bA,1, B("warmup"), true);
  for (int i = 0; i < 10; ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll(now);
    now += 20'000; // 2 intervals per loop
  }
  BOOST_REQUIRE(alice.isEstablished(bA, 1));
  wire.clearQueue();

  // Push 10 full-size reliable messages. At MAX_MESSAGE_SIZE each,
  // only one fits per packet — so N packets emitted ≈ N pulses fired.
  Bytes big = Bn('C', Rudp::MAX_MESSAGE_SIZE);
  for (int i = 0; i < 10; ++i) {
    aliceL.push(alice, bA,1, big, true);
  }

  // Jump time forward by 100ms = 10 intervals past alice's current
  // deadline (already set to ~now + 10ms from the last tick()). A
  // single tick() here must fire multiple catchup pulses and emit
  // multiple packets — strictly more than the "one packet per pulse"
  // that a non-overdue tick would produce.
  now += 100'000;
  alice.tick(now);
  const size_t overdueTickPackets = wire.pending();
  BOOST_TEST(overdueTickPackets >= 2u); // proves catchup > one pulse
  BOOST_TEST(overdueTickPackets <= 100u); // capped at MAX_PULSES_PER_CALL
}

// ===========================================================================
// Edge cases: symmetric close, close vs peer-restart race, sendBuf full
// ===========================================================================

// Both sides call close() simultaneously. Each emits an HS_CLOSE; the
// HS_CLOSEs cross on the wire. Each side's inbound HS_CLOSE arrives
// for a channel the receiving side has already erased, so it's
// dropped at findChannel (no crash, no double-destroyed fire).
BOOST_AUTO_TEST_CASE(TestRudpSymmetricCloseIsIdempotent) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xEDC1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xEDC2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(10300), bA = makeAddr(10301);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  aliceL.push(alice, bA,2, B("x"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 2));
  BOOST_REQUIRE(bob.isEstablished(aA, 2));

  size_t aliceDestroyed = 0, bobDestroyed = 0;
  aliceL.closedHook = [&](const SockAddr& p, uint32_t c, Rudp::CloseReason) {
    if (p == bA && c == 2) ++aliceDestroyed;
  };
  bobL.closedHook = [&](const SockAddr& p, uint32_t c, Rudp::CloseReason) {
    if (p == aA && c == 2) ++bobDestroyed;
  };

  // Both close BEFORE delivering either HS_CLOSE — each HS_CLOSE is
  // queued on the wire with the other side still live.
  alice.closeChannel(bA, 2);
  bob.closeChannel(aA, 2);
  BOOST_TEST(aliceDestroyed == 1u);
  BOOST_TEST(bobDestroyed == 1u);
  BOOST_TEST(wire.pending() == 2u);

  // Deliver both crossed HS_CLOSEs. Each targets a channel the
  // receiver has already erased — they're dropped at findChannel.
  // No callbacks fire again; the counters stay at 1.
  wire.deliverAll(now);
  BOOST_TEST(aliceDestroyed == 1u);
  BOOST_TEST(bobDestroyed == 1u);
  BOOST_TEST(alice.peerCount() == 0u);
  BOOST_TEST(bob.peerCount() == 0u);
}

// Peer-restart race: alice has an ESTABLISHED channel, then bob forgets
// state and sends a fresh HS_OPEN with a new nonce. Before alice
// processes bob's OPEN, a stale HS_CLOSE (with the OLD session_token)
// would arrive from the network — it must NOT tear down the
// newly-restarted channel.
//
// We simulate: bob restarts (re-construct), sends fresh OPEN; alice
// processes it (fires destroyed for old session, accepts new session);
// then a stale HS_CLOSE bearing the OLD token arrives — must be dropped
// on the session_token mismatch check.
BOOST_AUTO_TEST_CASE(TestRudpStaleHsCloseAfterPeerRestartIsDropped) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xEDC3;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xEDC4;
  TestListener bobL;
  std::unique_ptr<Rudp> bob(new Rudp(&bobL, cfg));

  SockAddr aA = makeAddr(10310), bA = makeAddr(10311);
  FakeWire wire(alice, aliceL, *bob, bobL, aA, bA);

  uint64_t now = 1000;
  aliceL.push(alice, bA,3, B("hi"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 3));
  const uint64_t oldToken = alice.sessionToken(bA, 3);
  BOOST_REQUIRE(oldToken != 0u);

  // Simulate peer restart: drop the old bob and construct a fresh one
  // with different RNG (so new nonce, new token). Rewire.
  bob.reset();
  cfg.rngSeed = 0xEDC5;
  TestListener bobL2;
  bob.reset(new Rudp(&bobL2, cfg));
  FakeWire wire2(alice, aliceL, *bob, bobL2, aA, bA);

  // Fresh bob pushes → emits a new HS_OPEN with a new nonce.
  bobL2.push(*bob, aA, 3, B("reborn"), true);
  bob->tick(now);
  wire2.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 3));
  const uint64_t newToken = alice.sessionToken(bA, 3);
  BOOST_REQUIRE(newToken != 0u);
  BOOST_TEST(oldToken != newToken);

  // Inject a stale HS_CLOSE carrying the OLD token directly to alice
  // (as if it had been delayed in the network and arrives now).
  Bytes stale;
  stale.resize(4 + 1 + 8);
  minx::Buffer sbuf(stale);
  sbuf.put<uint32_t>(3);
  sbuf.put<uint8_t>(static_cast<uint8_t>(Rudp::HS_CLOSE));
  sbuf.put<uint64_t>(oldToken);
  stale.resize(sbuf.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, stale);

  size_t aliceDestroyed = 0;
  aliceL.closedHook = [&](const SockAddr& p, uint32_t c, Rudp::CloseReason) {
    if (p == bA && c == 3) ++aliceDestroyed;
  };

  alice.onPacket(bA, Rudp::KEY_V1_HANDSHAKE, stale, now);

  // Stale HS_CLOSE bounced on token mismatch. New channel still live.
  BOOST_TEST(alice.isEstablished(bA, 3));
  BOOST_TEST(aliceDestroyed == 0u);
  BOOST_TEST(alice.sessionToken(bA, 3) == newToken);
}

// push() returns false when sendBuf hits its cap on an ESTABLISHED
// channel (not the preEstablishedQueue path). The channel is already
// up; the ack window hasn't drained yet; a burst that outpaces the
// acks must fail push() rather than overflow sendBuf.
BOOST_AUTO_TEST_CASE(TestRudpPushFailsWhenSendBufFullOnEstablished) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.maxReorderMessagesPerChannel = 3; // tiny cap to force the condition
  cfg.rngSeed = 0xEDC6;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xEDC7;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(10320), bA = makeAddr(10321);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Establish the channel with a trivial warm-up that gets acked.
  uint64_t now = 1000;
  aliceL.push(alice, bA,1, B("warmup"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));
  // Drive until the warm-up is fully acked and sendBuf is empty.
  for (int i = 0; i < 5; ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll(now);
  }

  // Intercept the wire so alice's outbound packets can't be acked:
  // we just drop everything. alice's sendBuf grows without draining.
  wire.clearQueue();
  wire.dropEveryNthAtoB = 1; // drop every alice→bob packet

  // First 3 pushes fill sendBuf up to the cap of 3.
  BOOST_TEST(aliceL.push(alice, bA,1, B("m0"), true) == true);
  BOOST_TEST(aliceL.push(alice, bA,1, B("m1"), true) == true);
  BOOST_TEST(aliceL.push(alice, bA,1, B("m2"), true) == true);
  // Fourth push is rejected — sendBuf is full on an ESTABLISHED
  // channel. Not a preEstablishedQueue path: the channel is live.
  BOOST_TEST(aliceL.push(alice, bA,1, B("m3"), true) == false);
}

// ---------------------------------------------------------------------------
// Per-channel ChannelMetrics: bytesSent / bytesReceived / openedAtUs / null
// ---------------------------------------------------------------------------
//
// metricsFor() returns null for unknown (peer, channel_id). After a
// handshake, both peers' metrics show non-zero bytesSent and bytesReceived
// for handshake bytes, and openedAtUs equals the now_us at promote time.
// After a reliable round-trip, byte counters grow further.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpMetricsBytesAndOpenedAt) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xBE71;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBE72;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40500), bA = makeAddr(40501);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Unknown channel before any push: nullopt.
  BOOST_TEST(!alice.metricsFor(bA, 4).has_value());
  BOOST_TEST(!bob.metricsFor(aA, 4).has_value());

  uint64_t now = 1234567;
  BOOST_REQUIRE(aliceL.push(alice, bA,4, B("hello-bob"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 4));
  BOOST_REQUIRE(bob.isEstablished(aA, 4));

  auto am = alice.metricsFor(bA, 4);
  auto bm = bob.metricsFor(aA, 4);
  BOOST_REQUIRE(am.has_value());
  BOOST_REQUIRE(bm.has_value());

  // openedAtUs is exactly the now_us we drove the handshake under.
  BOOST_TEST(am->openedAtUs == now);
  BOOST_TEST(bm->openedAtUs == now);

  // Both sides put bytes on the wire (alice: OPEN + first CHANNEL packet;
  // bob: ACCEPT + first CHANNEL packet w/ ack).
  BOOST_TEST(am->bytesSent > 0u);
  BOOST_TEST(am->bytesReceived > 0u);
  BOOST_TEST(bm->bytesSent > 0u);
  BOOST_TEST(bm->bytesReceived > 0u);

  // Symmetry: alice's "sent" equals what bob counted as "received" plus
  // any in-flight packets — but in the steady state after deliverAll,
  // every emitted packet has been delivered to the other side. So:
  // alice.bytesSent == bob.bytesReceived (and vice versa).
  BOOST_TEST(am->bytesSent == bm->bytesReceived);
  BOOST_TEST(bm->bytesSent == am->bytesReceived);

  // Now push a second message and verify counters grow monotonically.
  const uint64_t sentBefore = am->bytesSent;
  BOOST_REQUIRE(aliceL.push(alice, bA,4, B("again"), true));
  alice.tick(now);
  wire.deliverAll(now);
  auto am2 = alice.metricsFor(bA, 4);
  BOOST_REQUIRE(am2.has_value());
  BOOST_TEST(am2->bytesSent > sentBefore);
}

// ---------------------------------------------------------------------------
// memoryByteSeconds grows when buffers are non-empty across pulses.
// We construct a tightly controlled scenario:
//   1. Establish a channel and drain to empty buffers.
//   2. Stop wire delivery so any push() into sendBuf stays there.
//   3. Push exactly one MSG_BYTES-byte message at t = T0 (sendBuf
//      now holds MSG_BYTES bytes).
//   4. Advance time to T0 + DURATION_S seconds via tick().
//   5. Expected delta = MSG_BYTES * DURATION_S byte-seconds, exactly.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpMetricsMemoryIntegral) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xBE73;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBE74;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40510), bA = makeAddr(40511);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1'000'000;
  BOOST_REQUIRE(aliceL.push(alice, bA,9, B("x"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 9));

  // Drain to empty buffers, then advance the integral clock to
  // currentTimeUs_ via a tick(). After this, alice's channel has
  // empty sendBuf / reorder / preEstablished / pendingUnreliable.
  alice.tick(now);
  auto am0 = alice.metricsFor(bA, 9);
  BOOST_REQUIRE(am0.has_value());
  const uint64_t baseline = am0->memoryByteSeconds;

  // Stop delivery: any push() from here goes into sendBuf and stays.
  wire.dropEveryNthAtoB = 1;

  // Push exactly MSG_BYTES bytes at time `now`, then advance time
  // by exactly DURATION_S seconds. The integral over that window
  // should equal MSG_BYTES * DURATION_S.
  static constexpr size_t MSG_BYTES = 100;
  static constexpr uint64_t DURATION_S = 5;

  BOOST_REQUIRE(aliceL.push(alice, bA,9, Bn('Q', MSG_BYTES), true));
  // Force an immediate pulse so sendBuf actually contains the
  // message before our timing window starts.
  alice.tick(now);
  wire.clearQueue();
  const uint64_t startTime = now;

  now = startTime + DURATION_S * 1'000'000ULL;
  alice.tick(now);
  wire.clearQueue();

  auto am1 = alice.metricsFor(bA, 9);
  BOOST_REQUIRE(am1.has_value());
  const uint64_t delta = am1->memoryByteSeconds - baseline;
  // Exact match: 100 bytes * 5 s = 500 byte-seconds.
  BOOST_TEST(delta == MSG_BYTES * DURATION_S);
}

// ---------------------------------------------------------------------------
// ChannelLifecycleHook fires opened=true on ESTABLISHED and opened=false
// on subsequent destroy. Pairing invariant: rejected accept produces
// neither event.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpLifecycleHookOpenAndClose) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xBE75;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBE76;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40520), bA = makeAddr(40521);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  auto aliceH = aliceL.registerChannel(alice, bA, 11);
  BOOST_REQUIRE(aliceL.push(alice, bA,11, B("hi"), true));
  alice.tick(now);
  wire.deliverAll(now);

  BOOST_REQUIRE_EQUAL(aliceL.establishedCount(), 1u);
  BOOST_REQUIRE_EQUAL(bobL.establishedCount(), 1u);
  BOOST_TEST(aliceH->established);
  auto bobH = bobL.handler(aA, 11);
  BOOST_REQUIRE(bobH);
  BOOST_TEST(bobH->established);

  // Close from alice. onClosed should fire on alice immediately
  // (reason APPLICATION) and on bob once HS_CLOSE has been delivered
  // (reason PEER_CLOSED).
  alice.closeChannel(bA, 11);
  BOOST_REQUIRE_EQUAL(aliceL.closedCount(), 1u);
  BOOST_TEST(aliceH->closed);
  BOOST_TEST(static_cast<int>(aliceH->closedReason.value()) ==
             static_cast<int>(Rudp::CloseReason::APPLICATION));
  wire.deliverAll(now);
  BOOST_REQUIRE_EQUAL(bobL.closedCount(), 1u);
  BOOST_TEST(static_cast<int>(bobH->closedReason.value()) ==
             static_cast<int>(Rudp::CloseReason::PEER_CLOSED));
}

BOOST_AUTO_TEST_CASE(TestRudpLifecycleHookRejectedAcceptFiresNothing) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.handshakeRetryInterval = std::chrono::microseconds(1);
  cfg.handshakeMaxRetries = 1;
  cfg.rngSeed = 0xBE77;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBE78;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40530), bA = makeAddr(40531);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  bobL.acceptPredicate = [](const SockAddr&, uint32_t) { return false; };

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,13, B("nope"), true));
  alice.tick(now);
  wire.deliverAll(now);

  // Bob's accept rejected on Leg 3 — no opens / closes on bob's side, and Bob
  // replied HS_CLOSE(session_token) so Alice closes cleanly in 1 RTT with
  // PEER_CLOSED instead of hanging until inactivity timeout.
  BOOST_TEST(bobL.acceptCalls.size() == 1u);
  BOOST_TEST(bobL.establishedCount() == 0u);
  BOOST_TEST(bobL.closedCount() == 0u);
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_REQUIRE_EQUAL(aliceL.closedCount(), 1u);
  auto aliceHRejected = aliceL.handler(bA, 13);
  BOOST_REQUIRE(aliceHRejected);
  BOOST_TEST(static_cast<int>(aliceHRejected->closedReason.value()) ==
             static_cast<int>(Rudp::CloseReason::PEER_CLOSED));

  // Separately verify HANDSHAKE_FAILED when HS_OPEN gets no HS_ACCEPT at all
  // (e.g. unreachable peer): Alice never fires onEstablished and closes via
  // handshake retry exhaustion.
  BOOST_REQUIRE(aliceL.push(alice, bA, 14, B("blackhole"), true));
  for (int i = 0; i < 5; ++i) {
    now += 100;
    alice.tick(now);
    wire.clearQueue();
  }
  BOOST_TEST(alice.channelCount(bA) == 0u);
  auto aliceHFailed = aliceL.handler(bA, 14);
  BOOST_REQUIRE(aliceHFailed);
  BOOST_TEST(!aliceHFailed->established);
  BOOST_TEST(static_cast<int>(aliceHFailed->closedReason.value()) ==
             static_cast<int>(Rudp::CloseReason::HANDSHAKE_FAILED));
}

// ---------------------------------------------------------------------------
// closeChannel() on one side emits HS_CLOSE; the other side's
// listener sees the close as PEER_CLOSED. The closing side's
// listener sees the reason it passed in (APPLICATION here, since
// RUDP only enumerates reasons it can itself produce — application-
// level "why" stays in the application's own bookkeeping).
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpCloseChannelSymmetricCloseReasons) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xBE79;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBE7A;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40540), bA = makeAddr(40541);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,17, B("hi"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 17));

  // Bob closes the channel. The wire carries an HS_CLOSE that tears
  // down alice's side too.
  auto bobH = bobL.handler(aA, 17);
  BOOST_REQUIRE(bobH);
  bob.closeChannel(aA, 17, minx::Rudp::CloseReason::APPLICATION);
  BOOST_TEST(bob.channelCount(aA) == 0u);
  BOOST_REQUIRE_EQUAL(bobL.closedCount(), 1u);
  BOOST_TEST(static_cast<int>(bobH->closedReason.value()) ==
             static_cast<int>(Rudp::CloseReason::APPLICATION));

  wire.deliverAll(now);
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_REQUIRE_EQUAL(aliceL.closedCount(), 1u);
  auto aliceH = aliceL.handler(bA, 17);
  BOOST_REQUIRE(aliceH);
  // Alice's listener sees PEER_CLOSED — the HS_CLOSE packet is just
  // a teardown hint; bob's reason stays in bob's bookkeeping.
  BOOST_TEST(static_cast<int>(aliceH->closedReason.value()) ==
             static_cast<int>(Rudp::CloseReason::PEER_CLOSED));
}

// ---------------------------------------------------------------------------
// gc(threshold) fires the lifecycle hook with CloseReason::IDLE.
// Establish a channel, advance wall-clock past the threshold, call
// gc(threshold), and verify opened=false fired with the IDLE reason.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpLifecycleHookGcFiresIdle) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xBE7F;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBE80;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40555), bA = makeAddr(40556);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,51, B("hi"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 51));
  BOOST_REQUIRE_EQUAL(bobL.establishedCount(), 1u);

  // Advance bob's notion of time well past any imaginable threshold,
  // then call gc() with a tight threshold so the channel is evicted.
  now += 10'000'000; // +10 s
  bob.tick(now);
  const size_t evicted = bob.gc(std::chrono::seconds(1));
  BOOST_TEST(evicted == 1u);

  BOOST_REQUIRE_EQUAL(bobL.closedCount(), 1u);
  auto bobH = bobL.handler(aA, 51);
  BOOST_REQUIRE(bobH);
  BOOST_TEST(static_cast<int>(bobH->closedReason.value()) ==
             static_cast<int>(Rudp::CloseReason::IDLE));
}

// ---------------------------------------------------------------------------
// Peer restart fires lifecycle hook as (true → false → true): the old
// session's destroy event, then the new session's open event.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpLifecycleHookPeerRestart) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xBE7B;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBE7C;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40550), bA = makeAddr(40551);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,19, B("v1"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 19));
  BOOST_REQUIRE_EQUAL(bobL.establishedCount(), 1u);

  // Forge an HS_OPEN with a different nonce, simulating peer restart.
  minx::Bytes body;
  body.resize(body.max_size());
  minx::Buffer fb(body);
  fb.put<uint32_t>(19);
  fb.put<uint8_t>(Rudp::HS_OPEN);
  fb.put<uint64_t>(0xDEADBEEFDEADBEEFULL);
  fb.put<uint32_t>(0xFFFFFFFFu);
  fb.put<uint32_t>(0xFFFFFFFFu);
  fb.put<uint32_t>(2 * 1024 * 1024);
  fb.put<uint16_t>(1024);
  fb.put<uint16_t>(0);
  body.resize(fb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);
  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, body, now);
  confirmRestartFromQueuedAccept(wire, bob, aA, 19, now);

  // Old session: closed with PEER_RESTART. New session: opened.
  BOOST_REQUIRE_EQUAL(bobL.closedCount(), 1u);
  BOOST_TEST(static_cast<int>(bobL.closes[0].reason) ==
             static_cast<int>(Rudp::CloseReason::PEER_RESTART));
  BOOST_REQUIRE_EQUAL(bobL.establishedCount(), 2u);
}

// ---------------------------------------------------------------------------
// On a peer restart, the bytes of the new OPEN count once, for the new
// session. The closed observer gets the old session's final metrics without
// them.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpPeerRestartCountsTheOpenOnce) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xBE8B;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBE8C;
  TestListener bobL;
  Rudp bob(&bobL, cfg);
  SockAddr aA = makeAddr(40560), bA = makeAddr(40561);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  std::vector<Rudp::ChannelMetrics> finals;
  bob.setClosedObserver([&](const SockAddr&, uint32_t, const Rudp::ChannelMetrics& m) {
    finals.push_back(m);
  });

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA, 19, B("v1"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 19));
  const uint64_t before = bob.metricsFor(aA, 19)->bytesReceived;

  minx::Bytes body;
  body.resize(body.max_size());
  minx::Buffer fb(body);
  fb.put<uint32_t>(19);
  fb.put<uint8_t>(Rudp::HS_OPEN);
  fb.put<uint64_t>(0xDEADBEEFDEADBEEFULL);
  fb.put<uint32_t>(0xFFFFFFFFu);
  fb.put<uint32_t>(0xFFFFFFFFu);
  fb.put<uint32_t>(2 * 1024 * 1024);
  fb.put<uint16_t>(1024);
  fb.put<uint16_t>(0);
  body.resize(fb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);
  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, body, now);
  const size_t confirmWire =
    confirmRestartFromQueuedAccept(wire, bob, aA, 19, now);

  BOOST_REQUIRE_EQUAL(finals.size(), 1u);
  BOOST_TEST(finals[0].bytesReceived == before);
  BOOST_TEST(bob.metricsFor(aA, 19)->bytesReceived ==
             body.size() + MinxStdExtensions::KEY_SIZE + confirmWire);
}

// ---------------------------------------------------------------------------
// A channel that its handler closed in a callback stays CLOSED until the next
// pulse. A new OPEN for it in that time counts once too, for the new session.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpOpenOnAClosedChannelCountsOnce) {
  struct ClosingHandler : TestChannelHandler {
    void onReliableMessage(const Bytes& m) override {
      TestChannelHandler::onReliableMessage(m);
      rudp()->closeChannel(peer(), channelId());
    }
  };
  // A non-zero pulse interval, so a packet between two of bob's pulses runs
  // no pulse, and nothing reaps a channel that the packet closed.
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.rngSeed = 0xC1A1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xC1A2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);
  bobL.handlerFactory = [](const SockAddr&, uint32_t) {
    return std::make_shared<ClosingHandler>();
  };
  SockAddr aA = makeAddr(40570), bA = makeAddr(40571);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  std::vector<Rudp::ChannelMetrics> finals;
  bob.setClosedObserver([&](const SockAddr&, uint32_t, const Rudp::ChannelMetrics& m) {
    finals.push_back(m);
  });

  uint64_t now = 0;
  aliceL.push(alice, bA, 21, B("hi"), false);   // opens the channel; not reliable
  for (int i = 0; i < 10; ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll(now);
    now += 10'000;
  }
  BOOST_REQUIRE(bob.isEstablished(aA, 21));
  // Bob's last pulse ran 10 ms ago and the next one is due now: deliver the
  // closing message halfway between them.
  const uint64_t mid = now - 5'000;
  BOOST_REQUIRE(alice.push(bA, 21, B("bye"), true));
  alice.flush();
  wire.deliverAll(mid);
  // Bob's handler closed the channel inside the delivery; in v1, onPacket
  // reaps CLOSED channels as soon as dispatch unwinds (no zombie window).
  BOOST_REQUIRE_EQUAL(finals.size(), 1u);
  BOOST_REQUIRE_EQUAL(bob.channelCount(aA), 0u);
  const uint64_t before = finals[0].bytesReceived;
  BOOST_REQUIRE(before > 0u);

  minx::Bytes body;
  body.resize(body.max_size());
  minx::Buffer fb(body);
  fb.put<uint32_t>(21);
  fb.put<uint8_t>(Rudp::HS_OPEN);
  fb.put<uint64_t>(0xFEEDFACEFEEDFACEULL);
  fb.put<uint32_t>(0xFFFFFFFFu);
  fb.put<uint32_t>(0xFFFFFFFFu);
  fb.put<uint32_t>(2 * 1024 * 1024);
  fb.put<uint16_t>(1024);
  fb.put<uint16_t>(0);
  body.resize(fb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);
  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, body, mid);
  // Under 3-way handshake, bare HS_OPEN stays in PendingOpen until Leg 3.
  BOOST_TEST(!bob.metricsFor(aA, 21).has_value());
  const size_t confirmWire =
    confirmRestartFromQueuedAccept(wire, bob, aA, 21, mid);

  BOOST_REQUIRE_EQUAL(finals.size(), 1u);
  BOOST_TEST(finals[0].bytesReceived == before);
  BOOST_TEST(bob.metricsFor(aA, 21)->bytesReceived ==
             body.size() + MinxStdExtensions::KEY_SIZE + confirmWire);
}

// ---------------------------------------------------------------------------
// Peer-restart resets per-session metrics: the new session starts with
// zeroed bytesSent/bytesReceived, a fresh openedAtUs, and a re-anchored
// memoryByteSeconds clock.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpMetricsResetOnPeerRestart) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xBE7D;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xBE7E;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40560), bA = makeAddr(40561);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 5000;
  BOOST_REQUIRE(aliceL.push(alice, bA,21, B("first session"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 21));

  // Bob sees non-zero counters for the first session.
  auto m1 = bob.metricsFor(aA, 21);
  BOOST_REQUIRE(m1.has_value());
  BOOST_TEST(m1->bytesReceived > 0u);
  BOOST_TEST(m1->bytesSent > 0u);
  BOOST_TEST(m1->openedAtUs == 5000u);

  // Forge a peer-restart OPEN at a later wall-clock.
  now = 9000;
  minx::Bytes body;
  body.resize(body.max_size());
  minx::Buffer fb(body);
  fb.put<uint32_t>(21);
  fb.put<uint8_t>(Rudp::HS_OPEN);
  fb.put<uint64_t>(0xCAFEBABECAFEBABEULL);
  fb.put<uint32_t>(0xFFFFFFFFu);
  fb.put<uint32_t>(0xFFFFFFFFu);
  fb.put<uint32_t>(2 * 1024 * 1024);
  fb.put<uint16_t>(1024);
  fb.put<uint16_t>(0);
  body.resize(fb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);
  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, body, now);
  const size_t confirmWire =
    confirmRestartFromQueuedAccept(wire, bob, aA, 21, now);

  auto m2 = bob.metricsFor(aA, 21);
  BOOST_REQUIRE(m2.has_value());
  // New session: openedAtUs reflects the restart time, not the original.
  BOOST_TEST(m2->openedAtUs == 9000u);
  // HS_OPEN body (v1) = channel_id u32 + kind u8 + nonce u64 +
  // advertised_rate u32 + advertised_burst u32 + init_max_data u32 +
  // init_rwnd_msgs u16 + max_ack_delay_units u16 = 29 bytes; plus 8-byte key
  // and 4-byte CRC32C.
  static constexpr size_t HS_OPEN_BODY_SIZE = 4 + 1 + 8 + 4 + 4 + 4 + 2 + 2;
  static constexpr size_t HS_OPEN_WIRE_SIZE =
    HS_OPEN_BODY_SIZE + MinxStdExtensions::KEY_SIZE + Rudp::CRC_SIZE;
  BOOST_TEST(m2->bytesReceived == HS_OPEN_WIRE_SIZE + confirmWire);
  // bytesSent was reset and then bumped by the ACCEPT bob just emitted.
  BOOST_TEST(m2->bytesSent > 0u);
  BOOST_TEST(m2->bytesSent < m1->bytesSent);
}

// ---------------------------------------------------------------------------
// CRC-corrupted packets still bill the addressed channel. Closes the
// attack vector where an adversary deliberately corrupts inbound
// packets to consume bandwidth + parsing CPU without being charged.
//
// We forge a CHANNEL packet against an existing established channel
// with a valid channel_id at body[0..3] but a deliberately broken
// CRC trailer. Bob's view of the channel must still see bytesReceived
// grow by the wire size — even though the packet is dropped at CRC
// verification before any further parsing.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpMetricsCorruptPacketStillBilled) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xC0DEC0;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xC0DEC1;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40570), bA = makeAddr(40571);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,23, B("setup"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 23));

  auto m0 = bob.metricsFor(aA, 23);
  BOOST_REQUIRE(m0.has_value());
  const uint64_t baselineRcv = m0->bytesReceived;

  // Forge a CHANNEL-shaped body whose channel_id resolves to bob's
  // existing channel 23, but whose CRC trailer is deliberately
  // garbage. The session_token slot is left at zero — that's also
  // wrong, but the CRC check fires first and short-circuits the
  // session_token comparison.
  minx::Bytes body;
  body.resize(body.max_size());
  minx::Buffer fb(body);
  fb.put<uint32_t>(23);                  // channel_id (valid)
  fb.put<uint64_t>(0xDEADDEADDEADDEADULL); // session_token (wrong)
  fb.put<uint32_t>(1);                   // pkt_num
  fb.put<uint8_t>(0);                    // flags
  fb.put<uint64_t>(2 * 1024 * 1024);     // max_data
  fb.put<uint16_t>(1024);                // rwnd_msgs
  fb.put<uint32_t>(0);                   // solid_ack
  fb.put<uint8_t>(0);                    // reliable_count
  fb.put<uint32_t>(0xBADBAD00u);         // bogus "CRC" trailer
  body.resize(fb.getSize());

  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, body, now);

  auto m1 = bob.metricsFor(aA, 23);
  BOOST_REQUIRE(m1.has_value());
  // The corrupt packet was dropped at CRC verify, but bytesReceived
  // grew by the full wire size (body + 8-byte routing key).
  const uint64_t expected = body.size() + MinxStdExtensions::KEY_SIZE;
  BOOST_TEST(m1->bytesReceived == baselineRcv + expected);
}

// ---------------------------------------------------------------------------
// Wrong-session-token packets to an existing channel are billed even
// though they are dropped before any further processing. Same attack
// vector concern as the corrupt-CRC case, but with a valid CRC and a
// forged session_token.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpMetricsWrongTokenStillBilled) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xC0DEC2;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xC0DEC3;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40580), bA = makeAddr(40581);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,25, B("setup"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 25));

  auto m0 = bob.metricsFor(aA, 25);
  BOOST_REQUIRE(m0.has_value());
  const uint64_t baselineRcv = m0->bytesReceived;

  // Forge a CHANNEL packet with valid CRC but wrong session_token.
  minx::Bytes body = forgeChannelBody(25, 0x1234567812345678ULL, 0, 1, {});
  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, body, now);

  auto m1 = bob.metricsFor(aA, 25);
  BOOST_REQUIRE(m1.has_value());
  const uint64_t expected = body.size() + MinxStdExtensions::KEY_SIZE;
  BOOST_TEST(m1->bytesReceived == baselineRcv + expected);
}

// ---------------------------------------------------------------------------
// Abuse signals — observability path with null Minx.
//
// Each of the three strong signals fires the AbuseSignalCallback when
// detected. We pass a null Minx (the default), so no real banAddress
// happens; the callback is the only side-effect we observe. This is
// the intended test pattern: tests don't mock Minx, they just leave
// it null and verify the signal via the callback.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpAbuseSignalForgedSessionTokenChannel) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAB001;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xAB002;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40600), bA = makeAddr(40601);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // bobL.abuses is automatically populated by TestListener.

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,31, B("setup"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 31));
  BOOST_TEST(bobL.abuses.size() == 0u);

  // Forge a CHANNEL packet with valid CRC but wrong session_token —
  // looks like off-path injection on a known channel.
  minx::Bytes body = forgeChannelBody(31, 0x1111111111111111ULL, 0, 1, {});
  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, body, now);

  BOOST_REQUIRE_EQUAL(bobL.abuses.size(), 1u);
  BOOST_TEST(bobL.abuses[0].peer == aA);
  BOOST_TEST(bobL.abuses[0].cid == 31u);
  BOOST_TEST(static_cast<int>(bobL.abuses[0].signal) ==
             static_cast<int>(Rudp::AbuseSignal::FORGED_SESSION_TOKEN_CHANNEL));
  // Forged token on an unauthenticated UDP packet must be soft (never IP-ban
  // a possibly spoofed source address).
  BOOST_TEST(Rudp::isStrongAbuseSignal(bobL.abuses[0].signal) == false);
}

BOOST_AUTO_TEST_CASE(TestRudpAbuseSignalForgedHsClose) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAB003;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xAB004;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40610), bA = makeAddr(40611);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // bobL.abuses is automatically populated by TestListener.

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,33, B("setup"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 33));
  BOOST_TEST(bobL.abuses.size() == 0u);

  // Forge an HS_CLOSE with valid CRC but wrong session_token.
  minx::Bytes body;
  body.resize(body.max_size());
  minx::Buffer fb(body);
  fb.put<uint32_t>(33);                        // channel_id
  fb.put<uint8_t>(Rudp::HS_CLOSE);             // kind
  fb.put<uint64_t>(0x2222222222222222ULL);     // wrong session_token
  body.resize(fb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);
  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, body, now);

  // Channel must still be alive — forged close was rejected.
  BOOST_TEST(bob.isEstablished(aA, 33));

  BOOST_REQUIRE_EQUAL(bobL.abuses.size(), 1u);
  BOOST_TEST(bobL.abuses[0].peer == aA);
  BOOST_TEST(bobL.abuses[0].cid == 33u);
  BOOST_TEST(static_cast<int>(bobL.abuses[0].signal) ==
             static_cast<int>(Rudp::AbuseSignal::FORGED_SESSION_TOKEN_HS_CLOSE));
  BOOST_TEST(Rudp::isStrongAbuseSignal(bobL.abuses[0].signal) == false);
}

BOOST_AUTO_TEST_CASE(TestRudpAbuseSignalReorderCapBreach) {
  // Tighten the reorder cap to a small number so the test can trip it
  // with a handful of forged messages instead of thousands.
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.maxReorderMessagesPerChannel = 4;
  cfg.rngSeed = 0xAB005;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xAB006;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40620), bA = makeAddr(40621);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // bobL.abuses is automatically populated by TestListener.

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,35, B("setup"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 35));
  const uint64_t aliceToBobToken = bob.sessionToken(aA, 35);

  // Forge CHANNEL packets carrying wide-gap reliable msg_ids so the
  // reorder buffer can never deliver in-order — they all sit in the
  // reorder map. msg_id 1 is needed first to release them; we send
  // ids 100..104 instead. After 5 such packets we exceed cap=4.
  for (uint32_t mid = 100; mid <= 105; ++mid) {
    minx::Bytes body = forgeChannelBody(
      35, aliceToBobToken, /*solid_ack=*/0, /*pkt_num=*/mid,
      {{mid, B("xy")}});
    bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, body, now);
    if (!bobL.abuses.empty()) break;
  }

  BOOST_REQUIRE_EQUAL(bobL.abuses.size(), 1u);
  BOOST_TEST(bobL.abuses[0].peer == aA);
  BOOST_TEST(bobL.abuses[0].cid == 35u);
  BOOST_TEST(static_cast<int>(bobL.abuses[0].signal) ==
             static_cast<int>(Rudp::AbuseSignal::REORDER_CAP_BREACH));
  // Reaching reorder requires passing the 64-bit session token -> strong.
  BOOST_TEST(Rudp::isStrongAbuseSignal(bobL.abuses[0].signal) == true);
}

// ---------------------------------------------------------------------------
// Smoke test: a clean handshake + reliable round-trip produces no
// abuse signals. Guards against false positives on the happy path.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Soft abuse signals (CRC failure, stray, truncated). One-off
// occurrences are noise; sustained ones become abuse via MINX's
// spam filter. We test only that the signal fires — the filter's
// own threshold logic is tested in MINX's spam_filter tests.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpAbuseSignalCrcFailure) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAB101;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40700);
  // bobL.abuses is automatically populated by TestListener.

  // CHANNEL-shaped body with a deliberately wrong CRC trailer.
  minx::Bytes body;
  body.resize(body.max_size());
  minx::Buffer fb(body);
  fb.put<uint32_t>(99);                  // channel_id
  fb.put<uint64_t>(0);                   // session_token
  fb.put<uint32_t>(0);
  fb.put<uint32_t>(0);
  fb.put<uint8_t>(0);
  fb.put<uint32_t>(0xBADBAD00u);         // bogus "CRC" trailer
  body.resize(fb.getSize());

  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, body, /*now_us=*/1000);

  BOOST_REQUIRE_EQUAL(bobL.abuses.size(), 1u);
  BOOST_TEST(bobL.abuses[0].peer == aA);
  BOOST_TEST(static_cast<int>(bobL.abuses[0].signal) ==
             static_cast<int>(Rudp::AbuseSignal::CRC_FAILURE));
  // Severity classifier: this is a soft signal.
  BOOST_TEST(Rudp::isStrongAbuseSignal(bobL.abuses[0].signal) == false);
}

BOOST_AUTO_TEST_CASE(TestRudpAbuseSignalStrayHsClose) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAB102;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40710);
  // bobL.abuses is automatically populated by TestListener.

  // HS_CLOSE for a channel that doesn't exist on bob's side.
  minx::Bytes body;
  body.resize(body.max_size());
  minx::Buffer fb(body);
  fb.put<uint32_t>(77);
  fb.put<uint8_t>(Rudp::HS_CLOSE);
  fb.put<uint64_t>(0xDEAD);
  body.resize(fb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);
  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, body, /*now_us=*/1000);

  BOOST_REQUIRE_EQUAL(bobL.abuses.size(), 1u);
  BOOST_TEST(static_cast<int>(bobL.abuses[0].signal) ==
             static_cast<int>(Rudp::AbuseSignal::STRAY_HS_CLOSE));
  BOOST_TEST(Rudp::isStrongAbuseSignal(bobL.abuses[0].signal) == false);
}

BOOST_AUTO_TEST_CASE(TestRudpAbuseSignalStrayChannelPacket) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAB103;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40720);
  // bobL.abuses is automatically populated by TestListener.

  // CHANNEL packet for a channel that doesn't exist on bob's side.
  minx::Bytes body = forgeChannelBody(88, 0, 0, 1, {});
  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, body, /*now_us=*/1000);

  BOOST_REQUIRE_EQUAL(bobL.abuses.size(), 1u);
  BOOST_TEST(static_cast<int>(bobL.abuses[0].signal) ==
             static_cast<int>(Rudp::AbuseSignal::STRAY_CHANNEL_PACKET));
  BOOST_TEST(Rudp::isStrongAbuseSignal(bobL.abuses[0].signal) == false);
}

BOOST_AUTO_TEST_CASE(TestRudpAbuseSignalTruncatedPacket) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAB104;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40730);
  // bobL.abuses is automatically populated by TestListener.

  // CHANNEL-shaped body that is shorter than CHANNEL_FIXED_HEADER (21
  // bytes) — but still long enough to pass the CRC32C trailer check.
  // Body of 8 bytes (4 garbage + 4 CRC) is the shortest packet that
  // gets a valid CRC.
  minx::Bytes body;
  body.resize(body.max_size());
  minx::Buffer fb(body);
  fb.put<uint32_t>(0xABCD0123u); // 4 bytes of "channel_id"-ish padding
  body.resize(fb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_CHANNEL, body);

  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, body, /*now_us=*/1000);

  BOOST_REQUIRE_EQUAL(bobL.abuses.size(), 1u);
  BOOST_TEST(static_cast<int>(bobL.abuses[0].signal) ==
             static_cast<int>(Rudp::AbuseSignal::TRUNCATED_PACKET));
  BOOST_TEST(Rudp::isStrongAbuseSignal(bobL.abuses[0].signal) == false);
}

// Sustained CRC failures from one peer fire the soft signal each
// time. The point of this test is to verify the firing rate, not the
// spam-filter threshold logic itself (which lives in MINX). With
// minx_ null, the only effect is repeated callback invocations.
BOOST_AUTO_TEST_CASE(TestRudpAbuseSignalCrcFailureSustained) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAB105;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40740);

  for (int i = 0; i < 50; ++i) {
    minx::Bytes body;
    body.resize(body.max_size());
    minx::Buffer fb(body);
    fb.put<uint32_t>(static_cast<uint32_t>(i));
    fb.put<uint64_t>(0);
    fb.put<uint32_t>(0);
    fb.put<uint32_t>(0);
    fb.put<uint8_t>(0);
    fb.put<uint32_t>(0xDEADBEEFu); // wrong CRC every time
    body.resize(fb.getSize());
    bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, body, /*now_us=*/1000);
  }

  size_t crcFails = 0;
  for (auto& a : bobL.abuses) {
    if (a.signal == Rudp::AbuseSignal::CRC_FAILURE) ++crcFails;
  }
  BOOST_TEST(crcFails == 50u);
}

BOOST_AUTO_TEST_CASE(TestRudpAbuseSignalNoFalsePositives) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAB007;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xAB008;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(40630), bA = makeAddr(40631);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA,41, B("hello"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 41));
  BOOST_REQUIRE(alice.isEstablished(bA, 41));

  BOOST_REQUIRE(bobL.push(bob, aA,41, B("world"), true));
  bob.tick(now);
  wire.deliverAll(now);

  alice.closeChannel(bA, 41);
  wire.deliverAll(now);

  BOOST_TEST(aliceL.abuses.size() == 0u);
  BOOST_TEST(bobL.abuses.size() == 0u);
}

// ---------------------------------------------------------------------------
// closeChannel(timeout > 0) — graceful "drain then close".
//
// Five scenarios cover the full SO_LINGER-shaped surface:
//
//   A. fully-drained channel: close fires HS_CLOSE on next pulse.
//   B. unACK'd bytes: close defers; pulse fires HS_CLOSE the moment
//      the last entry leaves sendBuf (peer ACKs).
//   C. timeout fallback: peer never ACKs; deadline elapses; HS_CLOSE
//      goes out anyway and the channel is destroyed (RST behavior).
//   D. non-ESTABLISHED channel: timeout > 0 has no meaning; falls
//      through to immediate teardown.
//   E. second close call escalates to RST: closeChannel(timeout=0)
//      after closeChannel(timeout>0) wins, channel goes away now.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(TestRudpCloseChannelOnDrainImmediateWhenEmpty) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xD7A1A;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xD7B1B;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9940), bA = makeAddr(9941);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Establish + push a single message + drain everything (sendBuf
  // empty by the time we close).
  uint64_t now = 1000;
  aliceL.push(alice, bA, 1, B("hi"), true);
  alice.tick(now);
  wire.deliverAll(now);
  // Drive a second round so bob's ACK comes back to alice.
  alice.tick(now);
  bob.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));
  BOOST_REQUIRE(bob.isEstablished(aA, 1));

  // Drained graceful close: timeout > 0 on a drained channel.
  alice.closeChannel(bA, 1, Rudp::CloseReason::APPLICATION,
                     std::chrono::seconds(1));
  // Channel is NOT destroyed synchronously: the pulse runs the drain
  // check.
  BOOST_TEST(alice.channelCount(bA) == 1u);
  BOOST_TEST(wire.pending() == 0u);

  // Pulse: drain check sees empty sendBuf, fires HS_CLOSE, destroys.
  alice.tick(now);
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_TEST(!alice.isEstablished(bA, 1));
  BOOST_TEST(wire.pending() == 1u);

  // Deliver HS_CLOSE → bob's side tears down.
  wire.deliverAll(now);
  BOOST_TEST(!bob.isEstablished(aA, 1));
  BOOST_TEST(bob.channelCount(aA) == 0u);
}

BOOST_AUTO_TEST_CASE(TestRudpCloseChannelOnDrainWaitsForPendingBytes) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xD7A2A;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xD7B2B;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9942), bA = makeAddr(9943);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Establish channel without leaving anything in alice's sendBuf.
  uint64_t now = 1000;
  aliceL.push(alice, bA, 1, B("setup"), true);
  alice.tick(now);
  wire.deliverAll(now);
  alice.tick(now);
  bob.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));
  BOOST_REQUIRE(bob.isEstablished(aA, 1));

  // Now push a fresh message but don't deliver it yet — sendBuf has
  // an unACK'd entry on alice's side.
  aliceL.push(alice, bA, 1, B("late"), true);
  alice.tick(now);

  // Graceful close while sendBuf is non-empty.
  alice.closeChannel(bA, 1, Rudp::CloseReason::APPLICATION,
                     std::chrono::seconds(1));
  BOOST_TEST(alice.channelCount(bA) == 1u);

  // Pulse alice again: sendBuf still has bytes (the retransmit of
  // "late" is fine — drain check waits for the entry to clear).
  alice.tick(now);
  BOOST_TEST(alice.channelCount(bA) == 1u);

  // Deliver to bob; bob ACKs back; alice processes ACK on the pulse
  // fired inline by onPacket (baseTickInterval=0). The drain check
  // sees the now-empty sendBuf and fires HS_CLOSE.
  wire.deliverAll(now);
  BOOST_REQUIRE(!bobL.received.empty());

  // Drive one more round: alice receives ACK → drain check fires.
  alice.tick(now);
  bob.tick(now);
  wire.deliverAll(now);
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_TEST(!bob.isEstablished(aA, 1));
}

BOOST_AUTO_TEST_CASE(TestRudpCloseChannelOnDrainTimeoutFallback) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xD7A3A;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xD7B3B;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9944), bA = makeAddr(9945);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Establish.
  uint64_t now = 1000;
  aliceL.push(alice, bA, 1, B("setup"), true);
  alice.tick(now);
  wire.deliverAll(now);
  alice.tick(now);
  bob.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));

  // Push something, then drop the wire on the floor (peer
  // disappeared) → sendBuf stays full.
  aliceL.push(alice, bA, 1, B("oblivion"), true);
  alice.tick(now);
  wire.clearQueue(); // simulate "bob is gone"

  // Graceful close with a tight 1ms deadline.
  alice.closeChannel(bA, 1, Rudp::CloseReason::APPLICATION,
                     std::chrono::microseconds(1000));
  BOOST_TEST(alice.channelCount(bA) == 1u);

  // Pulse before deadline: still alive (sendBuf non-empty).
  now += 500;
  alice.tick(now);
  BOOST_TEST(alice.channelCount(bA) == 1u);

  // Pulse after deadline: drain check sees timeout, fires HS_CLOSE,
  // destroys despite pending bytes.
  now += 1500; // total +2000us, well past the 1ms deadline.
  alice.tick(now);
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_TEST(!alice.isEstablished(bA, 1));
  // HS_CLOSE was emitted (RST-style cleanup signal still goes out).
  BOOST_TEST(wire.pending() >= 1u);
}

BOOST_AUTO_TEST_CASE(TestRudpCloseChannelOnDrainNonEstablishedFallsThrough) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xD7A4A;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xD7B4B;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9946), bA = makeAddr(9947);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Register a channel but DON'T complete the handshake — kick off
  // OPEN_SENT and keep it there.
  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 5));
  aliceL.push(alice, bA, 5, B("knock"), true);
  alice.tick(now);
  // Don't deliver → bob never ACCEPTs → alice stays in OPEN_SENT.
  BOOST_REQUIRE(!alice.isEstablished(bA, 5));
  BOOST_REQUIRE_EQUAL(alice.channelCount(bA), 1u);

  // Graceful close on non-ESTABLISHED → falls through to immediate.
  alice.closeChannel(bA, 5, Rudp::CloseReason::APPLICATION,
                     std::chrono::seconds(1));
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_TEST(!alice.isEstablished(bA, 5));
  // No HS_CLOSE on the wire (we weren't ESTABLISHED, no session
  // token to authenticate one), but channel state is gone.
}

BOOST_AUTO_TEST_CASE(TestRudpCloseChannelOnDrainSecondCallEscalates) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xD7A5A;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xD7B5B;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(9948), bA = makeAddr(9949);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  aliceL.push(alice, bA, 1, B("setup"), true);
  alice.tick(now);
  wire.deliverAll(now);
  alice.tick(now);
  bob.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 1));

  // Stash some bytes so sendBuf is non-empty.
  aliceL.push(alice, bA, 1, B("payload"), true);
  alice.tick(now);
  wire.clearQueue();

  // First close: graceful.
  alice.closeChannel(bA, 1, Rudp::CloseReason::APPLICATION,
                     std::chrono::seconds(1));
  BOOST_TEST(alice.channelCount(bA) == 1u);

  // Second close with timeout=0 escalates to RST — channel gone NOW.
  alice.closeChannel(bA, 1, Rudp::CloseReason::APPLICATION,
                     std::chrono::microseconds(0));
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_TEST(!alice.isEstablished(bA, 1));
}

// closeChannel() from inside a delivery callback is documented as
// permitted. It must defer teardown, not free the ChannelState mid-
// dispatch. Regression guard for the use-after-free; run under --asan.

BOOST_AUTO_TEST_CASE(TestRudpReentrantCloseFromReliableMessage) {
  struct ClosingHandler : TestChannelHandler {
    void onReliableMessage(const Bytes& m) override {
      TestChannelHandler::onReliableMessage(m);
      rudp()->closeChannel(peer(), channelId());
    }
  };

  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x1234;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x5678;
  TestListener bobL;
  Rudp bob(&bobL, cfg);
  bobL.handlerFactory = [](const SockAddr&, uint32_t) {
    return std::make_shared<ClosingHandler>();
  };

  SockAddr aA = makeAddr(15000), bA = makeAddr(15001);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  // Two messages in one packet. Delivering the first closes the channel;
  // the second must not be delivered and must not touch freed state.
  aliceL.push(alice, bA, 7, B("aaa"), true);
  aliceL.push(alice, bA, 7, B("bbb"), true);
  alice.tick(now);
  wire.deliverAll();

  BOOST_REQUIRE_GE(bobL.received.size(), 1u);
  BOOST_TEST(std::string(bobL.received[0].data.begin(),
                         bobL.received[0].data.end()) == "aaa");
  BOOST_TEST(bobL.received.size() == 1u); // "bbb" dropped post-close
  BOOST_TEST(bobL.closedCount() == 1u);   // onClosed fired from the sweep
  BOOST_TEST(bob.channelCount(bA) == 0u);
}

BOOST_AUTO_TEST_CASE(TestRudpReentrantCloseFromWritable) {
  // onWritable runs before the rest of handleChannelPacket, so a close
  // there must stop the continuation too.
  struct ClosingOnWritable : TestChannelHandler {
    void onWritable() override {
      TestChannelHandler::onWritable();
      rudp()->closeChannel(peer(), channelId());
    }
  };

  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xABCD;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xDCBA;
  TestListener bobL;
  Rudp bob(&bobL, cfg);
  aliceL.handlerFactory = [](const SockAddr&, uint32_t) {
    return std::make_shared<ClosingOnWritable>();
  };

  SockAddr aA = makeAddr(15100), bA = makeAddr(15101);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  auto h = std::make_shared<ClosingOnWritable>();
  h->listener = &aliceL;
  h->key = {bA, 3};
  BOOST_REQUIRE(alice.registerChannel(bA, 3, h));
  aliceL.handlers[{bA, 3}] = h;

  alice.push(bA, 3, B("hello"), true);
  for (int i = 0; i < 6 && alice.channelCount(bA) > 0; ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll();
    now += 1000;
  }

  BOOST_TEST(h->closed);
  BOOST_TEST(alice.channelCount(bA) == 0u);
}

// An HS_OPEN that reaches a closed, unreaped channel ends that incarnation
// and starts a fresh session.
BOOST_AUTO_TEST_CASE(TestRudpOpenOnClosedChannelStartsFreshSession) {
  struct ClosingHandler : TestChannelHandler {
    void onReliableMessage(const Bytes& m) override {
      TestChannelHandler::onReliableMessage(m);
      rudp()->closeChannel(peer(), channelId());
    }
  };

  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(100);
  cfg.rngSeed = 0xC105ED1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xC105ED2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);
  std::shared_ptr<TestChannelHandler> firstBob;
  bobL.handlerFactory =
    [&](const SockAddr&, uint32_t) -> std::shared_ptr<TestChannelHandler> {
    if (!firstBob) {
      firstBob = std::make_shared<ClosingHandler>();
      return firstBob;
    }
    return std::make_shared<TestChannelHandler>();
  };

  SockAddr aA = makeAddr(15300), bA = makeAddr(15301);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  aliceL.push(alice, bA, 7, B("first"), true);
  alice.tick(now);
  wire.deliverAll(now);
  // In v1, handshake + "first" delivery + bob's ClosingHandler::closeChannel
  // complete immediately without waiting for baseTickInterval.
  BOOST_REQUIRE(firstBob);
  BOOST_REQUIRE_EQUAL(firstBob->reliableMessages.size(), 1u);
  BOOST_REQUIRE(alice.channelCount(bA) == 0u);
  BOOST_REQUIRE(bob.channelCount(aA) == 0u);

  now = 100'000;
  aliceL.registerChannel(alice, bA, 7);
  BOOST_REQUIRE(alice.push(bA, 7, B("second"), true));
  alice.flush();
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 7));
  alice.flush();
  wire.deliverAll(now);

  BOOST_TEST(firstBob->closed);
  BOOST_TEST(bobL.closedCount() == 1u);
  auto secondBob = bobL.handler(aA, 7);
  BOOST_REQUIRE(secondBob);
  BOOST_REQUIRE(secondBob != firstBob);
  BOOST_REQUIRE_EQUAL(secondBob->reliableMessages.size(), 1u);
  BOOST_TEST(std::string(secondBob->reliableMessages[0].begin(),
                         secondBob->reliableMessages[0].end()) == "second");
}

// A peer restart must not carry a pending graceful close into the new session.
BOOST_AUTO_TEST_CASE(TestRudpPeerRestartDropsPendingDrainClose) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xD7A1C1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xD7A1C2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(15310), bA = makeAddr(15311);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  aliceL.push(alice, bA, 9, B("hello"), true);
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(alice.isEstablished(bA, 9));
  BOOST_REQUIRE(bob.isEstablished(aA, 9));

  wire.dropNextBtoA = 100;
  BOOST_REQUIRE(bob.push(aA, 9, B("pending"), true));
  bob.tick(now);
  wire.deliverAll(now);
  bob.closeChannel(aA, 9, Rudp::CloseReason::APPLICATION,
                   std::chrono::seconds(10));
  BOOST_REQUIRE(bob.channelCount(aA) == 1u);

  alice.closeChannel(bA, 9);
  wire.clearQueue();
  wire.dropNextBtoA = 0;
  aliceL.registerChannel(alice, bA, 9);
  alice.tick(now);
  wire.deliverAll(now);

  BOOST_TEST(bob.isEstablished(aA, 9));
  BOOST_TEST(alice.isEstablished(bA, 9));
  auto fresh = bobL.handler(aA, 9);
  BOOST_REQUIRE(fresh);
  BOOST_TEST(!fresh->closed);
}

// Retransmits to a silent peer are not activity: unacked data reaches idle
// GC. Persistent channels and unreliable-only senders stay up.
BOOST_AUTO_TEST_CASE(TestRudpSilentPeerWithUnackedDataIsReaped) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.channelInactivityTimeout = std::chrono::seconds(1);
  cfg.maxChannelsPerPeer = 3;
  cfg.rngSeed = 0x5113E1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x5113E2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  SockAddr aA = makeAddr(15320), bA = makeAddr(15321);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 0;
  for (uint32_t cid : {5u, 6u, 7u}) {
    aliceL.push(alice, bA, cid, B("hello"), true);
  }
  for (int i = 0; i < 10; ++i) {
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll(now);
    now += 10'000;
  }
  for (uint32_t cid : {5u, 6u, 7u}) {
    BOOST_REQUIRE(alice.isEstablished(bA, cid));
  }
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 3u);

  alice.setChannelPersistent(bA, 6);
  BOOST_REQUIRE(alice.push(bA, 5, B("lost"), true));
  BOOST_REQUIRE(alice.push(bA, 6, B("lost"), true));
  const uint64_t silentUntil = now + 3'000'000;
  for (; now < silentUntil; now += 10'000) {
    alice.push(bA, 7, B("datagram"), false);
    alice.tick(now);
    wire.clearQueue();
  }

  auto reaped = aliceL.handler(bA, 5);
  BOOST_REQUIRE(reaped);
  BOOST_TEST(reaped->closed);
  BOOST_TEST(reaped->closedReason.has_value());
  if (reaped->closedReason) {
    BOOST_TEST(static_cast<int>(*reaped->closedReason) ==
               static_cast<int>(Rudp::CloseReason::IDLE));
  }
  BOOST_TEST(alice.isEstablished(bA, 6));
  BOOST_TEST(alice.isEstablished(bA, 7));
}

// The closed observer gets the final metrics of each channel that ends, once,
// on the side that closes it and on the side whose peer closed it. An empty
// observer gets no more calls.
BOOST_AUTO_TEST_CASE(TestRudpClosedObserverGetsFinalMetrics) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.maxChannelsPerPeer = 2;
  cfg.rngSeed = 0xC105E1;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xC105E2;
  TestListener bobL;
  Rudp bob(&bobL, cfg);
  SockAddr aA = makeAddr(15330), bA = makeAddr(15331);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  struct Seen {
    SockAddr peer;
    uint32_t cid;
    Rudp::ChannelMetrics m;
  };
  std::vector<Seen> aliceSeen, bobSeen;
  alice.setClosedObserver([&](const SockAddr& p, uint32_t c, const Rudp::ChannelMetrics& m) {
    aliceSeen.push_back({p, c, m});
  });
  bob.setClosedObserver([&](const SockAddr& p, uint32_t c, const Rudp::ChannelMetrics& m) {
    bobSeen.push_back({p, c, m});
  });

  uint64_t now = 0;
  auto run = [&]() {
    for (int i = 0; i < 10; ++i) {
      alice.tick(now);
      bob.tick(now);
      wire.deliverAll(now);
      now += 10'000;
    }
  };
  aliceL.push(alice, bA, 9, B("hello"), true);
  aliceL.push(alice, bA, 10, B("hello"), true);
  run();
  BOOST_REQUIRE(alice.isEstablished(bA, 9));
  BOOST_REQUIRE(alice.isEstablished(bA, 10));
  const Rudp::ChannelMetrics sent = *alice.metricsFor(bA, 9);
  const Rudp::ChannelMetrics got = *bob.metricsFor(aA, 9);
  BOOST_REQUIRE(sent.bytesSent > 0u);
  BOOST_REQUIRE(got.bytesReceived > 0u);

  alice.closeChannel(bA, 9);
  run();
  BOOST_REQUIRE_EQUAL(aliceSeen.size(), 1u);
  BOOST_TEST(aliceSeen[0].peer == bA);
  BOOST_TEST(aliceSeen[0].cid == 9u);
  BOOST_TEST(aliceSeen[0].m.bytesSent >= sent.bytesSent);
  BOOST_REQUIRE_EQUAL(bobSeen.size(), 1u);
  BOOST_TEST(bobSeen[0].peer == aA);
  BOOST_TEST(bobSeen[0].cid == 9u);
  BOOST_TEST(bobSeen[0].m.bytesReceived >= got.bytesReceived);
  BOOST_TEST(!alice.metricsFor(bA, 9).has_value());

  alice.setClosedObserver(nullptr);
  alice.closeChannel(bA, 10);
  run();
  BOOST_TEST(aliceSeen.size() == 1u);
  BOOST_TEST(bobSeen.size() == 2u);
}

// Regression: unsolicited HS_ACCEPT and unknown handshake kinds must not
// allocate zombie IDLE channels or exhaust maxChannelsPerPeer.
BOOST_AUTO_TEST_CASE(TestRudpUnsolicitedAcceptAndUnknownKindDoNotAllocate) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.maxChannelsPerPeer = 1;
  cfg.rngSeed = 0xAA01;
  TestListener bobL;
  Rudp bob(&bobL, cfg);
  const SockAddr aA = makeAddr(40900);
  uint64_t now = 1000;
  bob.tick(now);

  auto sendRawHs = [&](uint32_t cid, uint8_t kind) {
    minx::Bytes body;
    body.resize(body.max_size());
    minx::Buffer fb(body);
    fb.put<uint32_t>(cid);
    fb.put<uint8_t>(kind);
    fb.put<uint64_t>(0x123456789ABCDEF0ULL);
    fb.put<uint32_t>(0xFFFFFFFFu);
    fb.put<uint32_t>(0xFFFFFFFFu);
    fb.put<uint32_t>(2 * 1024 * 1024);
    fb.put<uint16_t>(1024);
    body.resize(fb.getSize());
    appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);
    bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, body, now);
  };

  sendRawHs(77, Rudp::HS_ACCEPT);
  sendRawHs(88, 99); // unknown kind
  BOOST_TEST(bob.channelCount(aA) == 0u);
  BOOST_TEST(!bob.metricsFor(aA, 77).has_value());
  BOOST_TEST(!bob.metricsFor(aA, 88).has_value());

  // Channel slot must still be free for legitimate registration.
  BOOST_TEST(bobL.registerChannel(bob, aA, 77) != nullptr);
  BOOST_TEST(bob.channelCount(aA) == 1u);
}

// Regression (Proto Fix 1): an off-path spoofed HS_ACCEPT carrying a forged
// session_token must be dropped so it cannot hijack the handshake or cause
// false FORGED_SESSION_TOKEN_CHANNEL bans when the real peer responds.
BOOST_AUTO_TEST_CASE(TestRudpSpoofedHsAcceptIsDroppedAndDoesNotBreakHandshake) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAA10;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xAA11;
  TestListener bobL;
  Rudp bob(&bobL, cfg);
  const SockAddr aA = makeAddr(40910), bA = makeAddr(40911);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  alice.tick(now);
  bob.tick(now);
  BOOST_REQUIRE(aliceL.push(alice, bA, 5, B("secret"), true));
  alice.flush();
  BOOST_REQUIRE(!alice.isEstablished(bA, 5));

  // Off-path attacker spoofs HS_ACCEPT with random nonce & wrong session_token.
  minx::Bytes spoof;
  spoof.resize(spoof.max_size());
  minx::Buffer sb(spoof);
  sb.put<uint32_t>(5);
  sb.put<uint8_t>(Rudp::HS_ACCEPT);
  sb.put<uint64_t>(0xBAD0C0FFEE000001ULL);
  sb.put<uint32_t>(0xFFFFFFFFu);
  sb.put<uint32_t>(0xFFFFFFFFu);
  sb.put<uint32_t>(2 * 1024 * 1024);
  sb.put<uint16_t>(1024);
  sb.put<uint16_t>(0);
  sb.put<uint64_t>(0x1111222233334444ULL); // wrong session_token
  spoof.resize(sb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, spoof);
  alice.onPacket(bA, Rudp::KEY_V1_HANDSHAKE, spoof, now);

  BOOST_TEST(!alice.isEstablished(bA, 5));

  // Now deliver the real HS_OPEN -> HS_ACCEPT -> data exchange.
  wire.deliverAll(now);
  BOOST_TEST(alice.isEstablished(bA, 5));
  BOOST_TEST(bob.isEstablished(aA, 5));
  BOOST_TEST(aliceL.abuses.empty());
  BOOST_TEST(bobL.abuses.empty());
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 1u);
  BOOST_TEST(bobL.received[0].data == B("secret"));
}

// Regression (Proto Fix 1): an off-path spoofed HS_OPEN with a fresh nonce
// must not tear down an established channel without return-routability proof.
BOOST_AUTO_TEST_CASE(TestRudpSpoofedHsOpenDoesNotKillEstablishedChannel) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAA20;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xAA21;
  TestListener bobL;
  Rudp bob(&bobL, cfg);
  const SockAddr aA = makeAddr(40920), bA = makeAddr(40921);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 1000;
  BOOST_REQUIRE(aliceL.push(alice, bA, 6, B("before"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 6));
  const uint64_t origToken = bob.sessionToken(aA, 6);

  // Off-path attacker injects a spoofed fresh-nonce HS_OPEN.
  minx::Bytes spoof;
  spoof.resize(spoof.max_size());
  minx::Buffer sb(spoof);
  sb.put<uint32_t>(6);
  sb.put<uint8_t>(Rudp::HS_OPEN);
  sb.put<uint64_t>(0xDEAD0000BEEF0001ULL);
  sb.put<uint32_t>(0xFFFFFFFFu);
  sb.put<uint32_t>(0xFFFFFFFFu);
  sb.put<uint32_t>(2 * 1024 * 1024);
  sb.put<uint16_t>(1024);
  sb.put<uint16_t>(0);
  spoof.resize(sb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, spoof);
  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, spoof, now);
  // Drop bob's reply HS_ACCEPT (off-path attacker cannot see it).
  wire.queue.clear();

  // Original channel is completely untouched and still delivers messages.
  BOOST_TEST(bob.isEstablished(aA, 6));
  BOOST_TEST(bob.sessionToken(aA, 6) == origToken);
  BOOST_TEST(bobL.closedCount() == 0u);

  BOOST_REQUIRE(alice.push(bA, 6, B("after"), true));
  alice.flush();
  wire.deliverAll(now);
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 2u);
  BOOST_TEST(bobL.received[1].data == B("after"));
}

// Regression (Proto Fix 2): endpoints with mismatched baseTickInterval must
// negotiate peerMaxAckDelayUs in the handshake so a 0-tick sender does not
// clamp a 25ms delayed-ACK peer's ack_delay to 0 or omit it from PTO.
BOOST_AUTO_TEST_CASE(TestRudpNegotiatesPeerMaxAckDelay) {
  minx::RudpConfig aliceCfg;
  aliceCfg.baseTickInterval = std::chrono::microseconds::zero(); // local max_ack_delay = 0
  aliceCfg.rngSeed = 0xAA30;
  TestListener aliceL;
  Rudp alice(&aliceL, aliceCfg);

  minx::RudpConfig bobCfg;
  bobCfg.baseTickInterval = std::chrono::milliseconds(100); // local max_ack_delay = 25ms
  bobCfg.rngSeed = 0xAA31;
  TestListener bobL;
  Rudp bob(&bobL, bobCfg);

  const SockAddr aA = makeAddr(40930), bA = makeAddr(40931);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Handshake over a 10ms RTT path (5ms one-way).
  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);
  BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 8) != nullptr);
  alice.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);
  now += 5'000;
  wire.deliverN(1, now); // HS_OPEN arrives at bob at t=15ms; bob emits HS_ACCEPT
  now += 5'000;
  wire.deliverN(1, now); // HS_ACCEPT arrives at alice at t=20ms (RTT = 10ms)
  now += 5'000;
  wire.deliverAll(now); // Leg 3 confirm arrives at bob -> bob immediately ACKs
  BOOST_REQUIRE(alice.isEstablished(bA, 8));
  BOOST_REQUIRE(bob.isEstablished(aA, 8));

  // Bob's immediate ACK to the Leg 3 confirm already warmed up hasSentAnything,
  // so Alice's next packet exercises Bob's 25ms delayed ACK directly.
  now = 100'000;
  alice.tick(now);
  BOOST_REQUIRE(alice.push(bA, 8, B("ping"), true));
  alice.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);

  // Deliver to bob at t=105ms; bob arms delayed ACK for t=130ms (25ms).
  now = 105'000;
  wire.deliverN(1, now);
  BOOST_REQUIRE(wire.queue.empty()); // bob delayed the ACK

  // At t=129ms (29ms after alice sent), alice's PTO must NOT have fired yet
  // because PTO includes bob's negotiated 25ms max_ack_delay (~50ms total,
  // whereas without negotiation it would only be srtt+4*rttvar = 25ms).
  alice.tick(129'000);
  BOOST_TEST(wire.queue.empty(),
             "Alice must not spuriously PTO while Bob's negotiated 25ms ACK delay is pending");

  // Bob's delayed ACK fires at t=130ms, arrives at alice at t=135ms (total
  // sample 35ms, bob reports ack_delay=25ms -> adjusted RTT = 10ms, NOT 35ms).
  bob.tick(130'000);
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);
  wire.deliverN(1, 135'000);
  const auto st = alice.transportStatsFor(bA, 8);
  BOOST_REQUIRE(st.has_value());
  BOOST_TEST(st->srttUs <= 10'500u,
             "SRTT should subtract Bob's negotiated ack_delay (got "
               << st->srttUs << " us)");
}

// Regression: once a peer acknowledges our ACK-carrying packet, lower SACK
// ranges must be pruned (RFC 9000 §13.2.4), and strictly in-order packets
// after a recovered hole must not permanently force immediate ACKs.
BOOST_AUTO_TEST_CASE(TestRudpSackRangePruningAndInOrderDelayedAck) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(100); // 25ms delayed ACK
  cfg.rngSeed = 0xAA40;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xAA41;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(40940), bA = makeAddr(40941);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);
  BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 9) != nullptr);
  alice.flush();
  wire.deliverAll(now += 5'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 9));
  BOOST_REQUIRE(bob.isEstablished(aA, 9));

  // Warmup so both sides have hasSentAnything == true.
  now = 50'000;
  alice.tick(now);
  BOOST_REQUIRE(alice.push(bA, 9, B("w0"), true));
  alice.flush();
  wire.deliverAll(now += 5'000);
  bob.tick(now + 30'000);
  wire.deliverAll(now += 35'000);

  // Alice sends 5 individual packets; drop packet #2 to create a SACK gap
  // (3 packets after the hole triggers immediate RFC 9002 fast retransmit).
  now = 100'000;
  alice.tick(now);
  for (int i = 1; i <= 5; ++i) {
    const std::string label = "m" + std::to_string(i);
    BOOST_REQUIRE(alice.push(bA, 9, B(label.c_str()), true));
    alice.flush();
  }
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 5u);
  wire.queue.erase(wire.queue.begin() + 1); // drop m2

  // Deliver m1, m3, m4, m5 to bob; bob's rxAck now has 2 ranges.
  now = 105'000;
  wire.deliverN(4, now);
  // Drain any immediate ACK bob emitted on seeing the gap.
  wire.queue.clear();

  // Bob sends a reliable reply carrying the 2-range SACK block.
  bob.tick(now);
  BOOST_REQUIRE(bob.push(aA, 9, B("reply1"), true));
  bob.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);
  const auto& bobReply = wire.queue.front().bytes;
  BOOST_REQUIRE_GE(bobReply.size(), 49u);
  BOOST_REQUIRE((static_cast<uint8_t>(bobReply[24]) & 0x01u) != 0); // FLAG_HAS_ACK
  BOOST_CHECK_EQUAL(static_cast<uint8_t>(bobReply[46]), 2u);        // 2 SACK ranges

  // Deliver bob's reply to alice -> alice retransmits m2 AND ACKs bob's reply!
  now = 110'000;
  wire.deliverN(1, now);
  alice.tick(now + 1'000);
  alice.flush();
  BOOST_REQUIRE(!wire.queue.empty());

  // Deliver alice's retransmit + ACK-of-ACK to bob.
  now = 115'000;
  wire.deliverAll(now);
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 6u); // w0 + m1..m5 all delivered!

  // Flush bob's pending ACK (if any) so bob is idle before the delayed-ACK check.
  bob.tick(150'000);
  wire.deliverAll(155'000);
  BOOST_REQUIRE(wire.queue.empty());

  // Bob sends another reply: its ACK block must now have been pruned to 1 range!
  bob.tick(200'000);
  BOOST_REQUIRE(bob.push(aA, 9, B("reply2"), true));
  bob.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);
  const auto& bobReply2 = wire.queue.front().bytes;
  BOOST_REQUIRE_GE(bobReply2.size(), 49u);
  BOOST_REQUIRE((static_cast<uint8_t>(bobReply2[24]) & 0x01u) != 0);
  BOOST_CHECK_EQUAL(static_cast<uint8_t>(bobReply2[46]), 1u); // pruned to 1 range!
  wire.deliverAll(205'000);

  // Now also verify that even when a receiver has an unpruned gap (unidirectional
  // loss where bob never sends reliable data back), once the hole is filled by a
  // retransmit, a single subsequent in-order packet is NOT immediately ACKed.
  alice.tick(300'000);
  bob.tick(300'000);
  wire.deliverAll(305'000);
  wire.queue.clear();

  alice.tick(400'000);
  BOOST_REQUIRE(alice.push(bA, 9, B("u1"), true));
  alice.flush();
  BOOST_REQUIRE(alice.push(bA, 9, B("u2"), true));
  alice.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 2u);
  wire.queue.erase(wire.queue.begin()); // drop u1, leave u2 -> gap in bob's rxAck
  wire.deliverAll(405'000);             // bob immediately ACKs u2, alice gets SACK
  alice.tick(500'000);                  // alice PTOs/retransmits u1
  alice.flush();
  wire.deliverAll(505'000);             // bob receives u1 -> reorderBuf empties!
  bob.tick(540'000);                    // drain bob's ACK for u1
  wire.deliverAll(545'000);
  BOOST_REQUIRE(wire.queue.empty());

  // Send one single in-order packet: bob still has a pktNum gap from dropped u1,
  // yet must delay this ACK rather than immediate-ACKing forever.
  alice.tick(600'000);
  BOOST_REQUIRE(alice.push(bA, 9, B("u3"), true));
  alice.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);
  wire.deliverN(1, 605'000);
  BOOST_TEST(wire.queue.empty(),
             "Bob must delay ACK on strictly in-order packet after gap healed");
}

// Helper: build a valid RUDP v1 CHANNEL packet carrying an explicit ACK block
// (no reliable messages) and valid CRC32C trailer.
static Bytes buildRawChannelAckPkt(
    uint32_t cid, uint64_t sessionToken, uint32_t pktNum, uint8_t flags,
    uint32_t ackLargest, uint16_t firstLen,
    const std::vector<std::pair<uint16_t, uint16_t>>& extraRanges) {
  Bytes pkt;
  pkt.resize(pkt.max_size());
  minx::Buffer buf(pkt);
  buf.put<uint64_t>(Rudp::KEY_V1_CHANNEL);
  buf.put<uint32_t>(cid);
  buf.put<uint64_t>(sessionToken);
  buf.put<uint32_t>(pktNum);
  buf.put<uint8_t>(flags);
  buf.put<uint64_t>(262144); // max_data
  buf.put<uint16_t>(256);    // rwnd_msgs
  buf.put<uint32_t>(0);      // solid_ack
  buf.put<uint8_t>(0);       // reliable_count
  if (flags & 0x01u) {
    buf.put<uint32_t>(ackLargest);
    buf.put<uint16_t>(0); // delay_units
    buf.put<uint8_t>(static_cast<uint8_t>(1 + extraRanges.size()));
    buf.put<uint16_t>(firstLen);
    for (const auto& [gapMinus1, rLen] : extraRanges) {
      buf.put<uint16_t>(gapMinus1);
      buf.put<uint16_t>(rLen);
    }
  }
  pkt.resize(buf.getSize());
  const uint32_t crc = ::crc32c_value(
    reinterpret_cast<const uint8_t*>(pkt.data()), pkt.size());
  const size_t oldSz = pkt.size();
  pkt.resize(oldSz + Rudp::CRC_SIZE);
  minx::Buffer tail(pkt);
  tail.setWritePos(oldSz);
  tail.put<uint32_t>(crc);
  return pkt;
}

// Regression:
// 1) Decoder must stop parsing further ACK ranges once a gap underflows cursor
//    (instead of `continue`ing and fabricating ranges against a stale cursor).
// 2) Encoder must stop emitting further SACK ranges once a preceding range span
//    exceeds uint16_t max (whose wire length is clamped).
BOOST_AUTO_TEST_CASE(TestRudpSackRangeClampAndDecoderUnderflow) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(100);
  cfg.maxChannelsPerPeer = 2;
  cfg.rngSeed = 0xAA50;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xAA51;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(40950), bA = makeAddr(40951);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);
  BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 11) != nullptr);
  alice.flush();
  wire.deliverAll(now += 5'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 11));
  BOOST_REQUIRE(bob.isEstablished(aA, 11));

  // Extract session_token and initial pkt_num from an Alice CHANNEL packet.
  now = 50'000;
  alice.tick(now);
  for (int i = 1; i <= 5; ++i) {
    const std::string s = "d" + std::to_string(i);
    BOOST_REQUIRE(alice.push(bA, 11, B(s.c_str()), true));
    alice.flush();
  }
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 5u);
  const auto& firstPkt = wire.queue.front().bytes;
  minx::ConstBuffer hdr(firstPkt);
  hdr.setReadPos(12);
  const uint64_t sessionToken = hdr.get<uint64_t>();
  const uint32_t pkt1 = hdr.get<uint32_t>(); // first data packet
  const uint32_t pkt5 = pkt1 + 4;

  // Drop packets 1..4 on the wire so Bob has NOT received d1..d4; deliver only d5.
  wire.queue.erase(wire.queue.begin(), wire.queue.begin() + 4);
  wire.deliverN(1, now += 5'000);
  wire.queue.clear(); // discard Bob's real ACK

  // Part 1 (Decoder underflow): send Alice a 3-range ACK where range 0 = [pkt5, pkt5],
  // range 1 has gap > pkt5 (underflows cursor), and range 2 has gap=1, len=3
  // which previously decoded against stale cursor=pkt5 as [pkt1..pkt3] and falsely
  // acknowledged d1..d3!
  const Bytes badAck = buildRawChannelAckPkt(
    11, sessionToken, /*pktNum=*/10, /*flags=*/0x01u,
    /*ackLargest=*/pkt5, /*firstLen=*/0,
    {{/*gapMinus1=*/1000, /*rLen=*/0}, {/*gapMinus1=*/0, /*rLen=*/3}});
  alice.onPacket(bA, Rudp::KEY_V1_CHANNEL,
                 Bytes(badAck.begin() + 8, badAck.end()), now += 5'000);

  // Advance Alice so PTO / loss recovery retransmits all unacked messages d1..d4.
  for (int step = 0; step < 5; ++step) {
    now += 200'000;
    alice.tick(now);
    wire.deliverAll(now += 5'000);
    bob.tick(now + 30'000);
    wire.deliverAll(now += 35'000);
  }
  // If d1..d3 had been falsely ACKed by range 2, Bob would be missing them forever.
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 5u);
  for (int i = 0; i < 5; ++i) {
    const std::string expected = "d" + std::to_string(i + 1);
    BOOST_TEST(bobL.received[i].data == B(expected.c_str()));
  }

  // Part 2 (Encoder clamp-and-stop): build a second channel where Bob receives
  // pkt 10 (gap at 11..99) followed by contiguous pkts 100..65636 (span = 65536
  // > UINT16_MAX). Bob's emitted ACK must emit ONLY 1 range (stopping at the
  // clamped range instead of emitting a shifted second range).
  BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 12) != nullptr);
  alice.flush();
  wire.deliverAll(now += 5'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 12));
  BOOST_REQUIRE(bob.isEstablished(aA, 12));

  BOOST_REQUIRE(alice.push(bA, 12, B("tok"), true));
  alice.flush();
  BOOST_REQUIRE(!wire.queue.empty());
  minx::ConstBuffer hdr2(wire.queue.front().bytes);
  hdr2.setReadPos(12);
  const uint64_t tok2 = hdr2.get<uint64_t>();
  wire.queue.clear();

  auto feedBobPkt = [&](uint32_t pnum, uint8_t flags) {
    const Bytes raw =
      buildRawChannelAckPkt(12, tok2, pnum, flags, 0, 0, {});
    bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, Bytes(raw.begin() + 8, raw.end()),
                 now);
  };
  feedBobPkt(10, 0x00u); // lower range [10, 10]
  for (uint32_t p = 100; p <= 100 + 65536; ++p) {
    feedBobPkt(p, (p == 100 + 65536) ? 0x06u : 0x00u); // final pkt is PROBE|ACK_ELICITING
  }
  bob.flush();
  BOOST_REQUIRE(!wire.queue.empty());
  const auto& clampAck = wire.queue.back().bytes;
  BOOST_REQUIRE_GE(clampAck.size(), 49u);
  BOOST_REQUIRE((static_cast<uint8_t>(clampAck[24]) & 0x01u) != 0);
  // Must stop at 1 range rather than emitting range [10,10] after clamped range 0.
  BOOST_CHECK_EQUAL(static_cast<uint8_t>(clampAck[46]), 1u);
}

// Regression: a MAX_MESSAGE_SIZE (1221-byte) unreliable datagram must not be
// silently dropped when 3+ SACK ranges are present in rxAck.
BOOST_AUTO_TEST_CASE(TestRudpMaxSizeUnreliableNotDroppedBySackRanges) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(100);
  cfg.rngSeed = 0xAA60;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xAA61;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(40960), bA = makeAddr(40961);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);
  BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 13) != nullptr);
  alice.flush();
  wire.deliverAll(now += 5'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 13));
  BOOST_REQUIRE(bob.isEstablished(aA, 13));

  // Create 4 disjoint SACK ranges on Bob (drop every even packet from 7 sent).
  now = 50'000;
  alice.tick(now);
  for (int i = 0; i < 7; ++i) {
    const std::string s = "r" + std::to_string(i);
    BOOST_REQUIRE(alice.push(bA, 13, B(s.c_str()), true));
    alice.flush();
  }
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 7u);
  // Deliver packets 0, 2, 4, 6 -> 4 SACK ranges (ackBlockSize = 9 + 3*4 = 21 > 15).
  decltype(wire.queue) keep;
  for (size_t i = 0; i < wire.queue.size(); i += 2) {
    keep.push_back(std::move(wire.queue[i]));
  }
  wire.queue = std::move(keep);
  wire.deliverN(4, now += 5'000);
  wire.queue.clear(); // clear Bob's immediate ACKs

  // Now Bob pushes a MAX_MESSAGE_SIZE (1221-byte) unreliable datagram and flushes.
  Bytes maxUnrel(Rudp::MAX_MESSAGE_SIZE, 'U');
  BOOST_REQUIRE(bob.push(aA, 13, maxUnrel, /*reliable=*/false));
  bob.flush();
  BOOST_REQUIRE(!wire.queue.empty());
  wire.deliverAll(now += 5'000);

  BOOST_REQUIRE_EQUAL(aliceL.received.size(), 1u);
  BOOST_TEST(!aliceL.received[0].reliable);
  BOOST_TEST(aliceL.received[0].data == maxUnrel);
}

// Regression:
// 1) Channels registered & pushed before the first tick(now_us) with a real
//    monotonic epoch (e.g. 10,000s) must be rebased instead of immediately
//    evicted as IDLE or accumulating a bogus memory-byte-seconds spike.
// 2) registerChannel() on an already-clocked Rudp must fold the new channel's
//    immediate OPEN deadline into nextDeadlineUs().
BOOST_AUTO_TEST_CASE(TestRudpPreClockChannelRebaseAndRegisterDeadlineFold) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::seconds(5);
  cfg.channelInactivityTimeout = std::chrono::seconds(30);
  cfg.rngSeed = 0xAA70;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xAA71;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(40970), bA = makeAddr(40971);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  // Register and push BEFORE any tick() or onPacket() call.
  auto h1 = aliceL.registerChannel(alice, bA, 14);
  BOOST_REQUIRE(h1 != nullptr);
  BOOST_REQUIRE(alice.push(bA, 14, B("hello-pre-clock"), true));
  alice.flush(); // emits HS_OPEN while clockInitialized_ == false

  // First real steady_clock timestamp is 10,000 seconds!
  uint64_t now = 10'000'000'000ULL;
  alice.tick(now);
  BOOST_REQUIRE_EQUAL(alice.channelCount(bA), 1u);
  BOOST_TEST(!h1->closed);

  // Handshake completes cleanly and delivers the pre-clock queued message,
  // without corrupting memoryByteSeconds or SRTT.
  wire.deliverAll(now += 5'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 14));
  BOOST_REQUIRE(bob.isEstablished(aA, 14));
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 1u);
  BOOST_TEST(bobL.received[0].data == B("hello-pre-clock"));
  const auto m = alice.metricsFor(bA, 14);
  BOOST_REQUIRE(m.has_value());
  BOOST_TEST(m->memoryByteSeconds < 100u);
  const auto st = alice.transportStatsFor(bA, 14);
  BOOST_REQUIRE(st.has_value());
  BOOST_TEST(st->srttUs <= 200'000u);

  // Part 2: registerChannel() after clock is initialized must fold nextDeadlineUs()
  // down from heartbeatDeadlineUs_ (now + 5s) to now so an event loop sends HS_OPEN immediately.
  minx::RudpConfig cfg2;
  cfg2.baseTickInterval = std::chrono::seconds(5);
  cfg2.rngSeed = 0xAA72;
  TestListener carolL;
  Rudp carol(&carolL, cfg2);
  carol.tick(now);
  BOOST_REQUIRE_EQUAL(carol.nextDeadlineUs(), now + 5'000'000ULL);
  BOOST_REQUIRE(carolL.registerChannel(carol, bA, 15) != nullptr);
  BOOST_CHECK_EQUAL(carol.nextDeadlineUs(), now);
}

// Regression: re-entrancy safety & CLOSED channel guards:
// 1) Reopening the same channel inside onClosed() with maxChannelsPerPeer=1
//    succeeds cleanly (channel is erased before onClosed fires).
// 2) onAbuse() calling closeChannel() on REORDER_CAP_BREACH does not UAF or
//    overwrite CloseReason::REORDER_BREACH.
// 3) onSend() calling closeChannel() cleanly defers and reaps the channel.
// 4) push() returns false on a deferred-CLOSED channel and duplicate
//    closeChannel() preserves the original CloseReason.
BOOST_AUTO_TEST_CASE(TestRudpReentrancySafetyAndClosedGuards) {
  // Part 1: Reopen inside onClosed() with maxChannelsPerPeer == 1.
  {
    minx::RudpConfig cfg;
    cfg.maxChannelsPerPeer = 1;
    cfg.baseTickInterval = std::chrono::microseconds::zero();
    cfg.rngSeed = 0xAA80;
    TestListener aliceL;
    Rudp alice(&aliceL, cfg);
    const SockAddr bA = makeAddr(40980);
    alice.tick(1000);

    bool reopenedOk = false;
    auto secondH = std::make_shared<TestChannelHandler>();
    struct ReopenHandler : TestChannelHandler {
      std::function<void()> onClosedHook;
      void onClosed(Rudp::CloseReason r) override {
        TestChannelHandler::onClosed(r);
        if (onClosedHook) onClosedHook();
      }
    };
    auto firstH = std::make_shared<ReopenHandler>();
    firstH->onClosedHook = [&]() {
      reopenedOk = alice.registerChannel(bA, 20, secondH);
    };
    BOOST_REQUIRE(alice.registerChannel(bA, 20, firstH));
    alice.closeChannel(bA, 20, Rudp::CloseReason::APPLICATION);
    BOOST_TEST(firstH->closed);
    BOOST_TEST(reopenedOk);
    BOOST_CHECK_EQUAL(alice.channelCount(bA), 1u);
    BOOST_CHECK(alice.channelHandler(bA, 20) == secondH);
  }

  // Part 2: onAbuse calling closeChannel() on REORDER_CAP_BREACH + no UAF.
  {
    struct AbuseClosingListener : TestListener {
      Rudp* self = nullptr;
      void onAbuse(const SockAddr& peer, uint32_t cid,
                   Rudp::AbuseSignal sig) override {
        TestListener::onAbuse(peer, cid, sig);
        if (self && sig == Rudp::AbuseSignal::REORDER_CAP_BREACH) {
          self->closeChannel(peer, cid, Rudp::CloseReason::APPLICATION);
        }
      }
    };
    minx::RudpConfig cfg;
    cfg.baseTickInterval = std::chrono::microseconds::zero();
    cfg.maxReorderMessagesPerChannel = 3;
    cfg.rngSeed = 0xAA81;
    TestListener aliceL;
    Rudp alice(&aliceL, cfg);
    cfg.rngSeed = 0xAA82;
    AbuseClosingListener bobL;
    Rudp bob(&bobL, cfg);
    bobL.self = &bob;

    const SockAddr aA = makeAddr(40981), bA = makeAddr(40982);
    FakeWire wire(alice, aliceL, bob, bobL, aA, bA);
    uint64_t now = 1000;
    aliceL.push(alice, bA, 21, B("init"), true);
    alice.tick(now);
    wire.deliverAll(now);
    BOOST_REQUIRE(bob.isEstablished(aA, 21));
    auto bobH = bobL.handler(aA, 21);
    const uint64_t tok = bob.sessionToken(aA, 21);

    for (uint32_t mid = 100; mid <= 104; ++mid) {
      Bytes body = forgeChannelBody(21, tok, 0, mid, {{mid, B("xx")}});
      bob.onPacket(aA, Rudp::KEY_V1_CHANNEL, body, now);
      if (bobH->closed) break;
    }
    BOOST_REQUIRE(bobH->closed);
    BOOST_REQUIRE(bobH->closedReason.has_value());
    BOOST_CHECK_EQUAL(static_cast<int>(*bobH->closedReason),
                      static_cast<int>(Rudp::CloseReason::REORDER_BREACH));
    BOOST_CHECK_EQUAL(bob.channelCount(aA), 0u);
  }

  // Part 3: onSend() calling closeChannel() during flush() safely defers & reaps.
  {
    minx::RudpConfig cfg;
    cfg.baseTickInterval = std::chrono::microseconds::zero();
    cfg.rngSeed = 0xAA83;
    TestListener aliceL;
    Rudp alice(&aliceL, cfg);
    const SockAddr bA = makeAddr(40983);
    alice.tick(1000);
    auto h = aliceL.registerChannel(alice, bA, 22);
    BOOST_REQUIRE(h != nullptr);
    aliceL.sink = [&](const SockAddr& peer, const Bytes&) {
      alice.closeChannel(peer, 22, Rudp::CloseReason::APPLICATION);
    };
    alice.flush();
    BOOST_TEST(h->closed);
    BOOST_CHECK_EQUAL(alice.channelCount(bA), 0u);
  }

  // Part 4: push() on deferred-CLOSED channel returns false, and duplicate
  // closeChannel() does not overwrite the original CloseReason.
  {
    struct DeferredCloseChecker : TestChannelHandler {
      bool pushAfterClose = true;
      void onReliableMessage(const Bytes& m) override {
        TestChannelHandler::onReliableMessage(m);
        rudp()->closeChannel(peer(), channelId(), Rudp::CloseReason::IDLE);
        rudp()->closeChannel(peer(), channelId(), Rudp::CloseReason::APPLICATION);
        pushAfterClose = rudp()->push(peer(), channelId(), B("nope"), true);
      }
    };
    minx::RudpConfig cfg;
    cfg.baseTickInterval = std::chrono::microseconds::zero();
    cfg.rngSeed = 0xAA84;
    TestListener aliceL;
    Rudp alice(&aliceL, cfg);
    cfg.rngSeed = 0xAA85;
    TestListener bobL;
    Rudp bob(&bobL, cfg);
    auto checker = std::make_shared<DeferredCloseChecker>();
    bobL.handlerFactory = [&](const SockAddr&, uint32_t) { return checker; };

    const SockAddr aA = makeAddr(40984), bA = makeAddr(40985);
    FakeWire wire(alice, aliceL, bob, bobL, aA, bA);
    uint64_t now = 1000;
    aliceL.push(alice, bA, 23, B("trigger"), true);
    alice.tick(now);
    wire.deliverAll(now);

    BOOST_TEST(!checker->pushAfterClose);
    BOOST_REQUIRE(checker->closed);
    BOOST_REQUIRE(checker->closedReason.has_value());
    BOOST_CHECK_EQUAL(static_cast<int>(*checker->closedReason),
                      static_cast<int>(Rudp::CloseReason::IDLE));
    BOOST_CHECK_EQUAL(bob.channelCount(aA), 0u);
  }
}

// Regression (H5):
// 1) HS_OPEN / HS_ACCEPT advertising peerRate == 0 or peerBurst == 0 must be
//    dropped without allocating a frozen zero-capacity channel.
// 2) When the token bucket is exhausted and a PTO is overdue, nextDeadlineUs()
//    must return > now (clamped to bucket refill time) rather than spinning at <= now.
BOOST_AUTO_TEST_CASE(TestRudpZeroBucketParamsRejectedAndExhaustedPtoDeadlineClamped) {
  // Part 1: reject HS_OPEN with peerRate==0 or peerBurst==0.
  {
    minx::RudpConfig cfg;
    cfg.rngSeed = 0xAA90;
    TestListener bobL;
    Rudp bob(&bobL, cfg);
    const SockAddr aA = makeAddr(40990);
    bob.tick(1000);

    auto makeHsOpen = [](uint32_t cid, uint32_t rate, uint32_t burst) {
      Bytes pkt;
      pkt.resize(pkt.max_size());
      minx::Buffer buf(pkt);
      buf.put<uint64_t>(Rudp::KEY_V1_HANDSHAKE);
      buf.put<uint32_t>(cid);
      buf.put<uint8_t>(static_cast<uint8_t>(Rudp::HS_OPEN));
      buf.put<uint64_t>(0x123456789ABCDEF0ULL); // nonce
      buf.put<uint32_t>(rate);
      buf.put<uint32_t>(burst);
      buf.put<uint32_t>(65536); // initMaxData
      buf.put<uint16_t>(128);   // initRwndMsgs
      buf.put<uint16_t>(1563);  // maxAckDelayUnits
      pkt.resize(buf.getSize());
      const uint32_t crc = ::crc32c_value(
        reinterpret_cast<const uint8_t*>(pkt.data()), pkt.size());
      const size_t oldSz = pkt.size();
      pkt.resize(oldSz + Rudp::CRC_SIZE);
      minx::Buffer tail(pkt);
      tail.setWritePos(oldSz);
      tail.put<uint32_t>(crc);
      return Bytes(pkt.begin() + 8, pkt.end());
    };

    bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, makeHsOpen(30, 0, 4096), 1000);
    bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, makeHsOpen(31, 4096, 0), 1000);
    BOOST_CHECK_EQUAL(bob.channelCount(aA), 0u);
    BOOST_CHECK_EQUAL(bobL.acceptCalls.size(), 0u);
  }

  // Part 2: exhausted token bucket with overdue PTO must not return nextDeadlineUs() <= now.
  {
    minx::RudpConfig cfg;
    cfg.baseTickInterval = std::chrono::seconds(5);
    cfg.perChannelBytesPerSecond = 1; // 1 byte/sec -> 1,000,000 us per byte refill
    cfg.perChannelBurstBytes = 50;    // tiny burst -> first packet exhausts bucket
    cfg.rngSeed = 0xAA91;
    TestListener aliceL;
    Rudp alice(&aliceL, cfg);
    cfg.rngSeed = 0xAA92;
    TestListener bobL;
    Rudp bob(&bobL, cfg);

    const SockAddr aA = makeAddr(40991), bA = makeAddr(40992);
    FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

    uint64_t now = 10'000;
    alice.tick(now);
    bob.tick(now);
    BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 32) != nullptr);
    alice.flush();
    wire.deliverAll(now += 5'000);
    BOOST_REQUIRE(alice.isEstablished(bA, 32));

    // Send a 100-byte reliable message -> exhausts 50-byte bucket; drop it on the wire!
    now = 50'000;
    alice.tick(now);
    BOOST_REQUIRE(alice.push(bA, 32, Bytes(100, 'B'), true));
    alice.flush();
    BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);
    wire.queue.clear(); // drop packet so PTO becomes due at ~250ms while bucket refills at +1s

    // Advance past PTO (400ms after send) but BEFORE bucket refills (1,000ms after send).
    now = 450'000;
    alice.tick(now);
    BOOST_TEST(wire.queue.empty()); // bucket still exhausted -> PTO deferred
    BOOST_TEST(alice.nextDeadlineUs() > now,
               "Exhausted bucket must clamp overdue PTO deadline strictly into the future (got "
                 << alice.nextDeadlineUs() << " <= " << now << ")");
  }
}

// Regression (M3):
// 1) A forged ackLargest >= nextPktNum (e.g. 0xFFFFFFFF) must be ignored rather
//    than poisoning largestAckedPkt and triggering permanent loss recovery.
// 2) A forged future solid_ack must be clamped to max transmitted seq so
//    unsent and subsequently pushed messages are never skipped.
BOOST_AUTO_TEST_CASE(TestRudpForgedAckLargestAndFutureSolidAckAreClamped) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xAAA0;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xAAA1;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41000), bA = makeAddr(41001);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);
  BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 33) != nullptr);
  alice.flush();
  wire.deliverAll(now += 5'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 33));
  BOOST_REQUIRE(bob.isEstablished(aA, 33));

  const uint64_t tok = alice.sessionToken(bA, 33);

  // Alice sends one message (msg_id 1) and leaves it in flight.
  BOOST_REQUIRE(alice.push(bA, 33, B("msg1"), true));
  alice.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);

  // Inject a forged packet with ackLargest = 0xFFFFFFFF and solid_ack = 50000.
  Bytes forged;
  forged.resize(forged.max_size());
  minx::Buffer buf(forged);
  buf.put<uint64_t>(Rudp::KEY_V1_CHANNEL);
  buf.put<uint32_t>(33);
  buf.put<uint64_t>(tok);
  buf.put<uint32_t>(99);        // pktNum
  buf.put<uint8_t>(0x01u);      // FLAG_HAS_ACK
  buf.put<uint64_t>(262144);    // max_data
  buf.put<uint16_t>(256);       // rwnd_msgs
  buf.put<uint32_t>(50'000);    // forged future solid_ack!
  buf.put<uint8_t>(0);          // reliable_count
  buf.put<uint32_t>(0xFFFFFFFFu); // forged ackLargest!
  buf.put<uint16_t>(0);         // delay_units
  buf.put<uint8_t>(1);          // ackRangeCount
  buf.put<uint16_t>(0);         // firstLen
  forged.resize(buf.getSize());
  const uint32_t crc = ::crc32c_value(
    reinterpret_cast<const uint8_t*>(forged.data()), forged.size());
  const size_t oldSz = forged.size();
  forged.resize(oldSz + Rudp::CRC_SIZE);
  minx::Buffer tail(forged);
  tail.setWritePos(oldSz);
  tail.put<uint32_t>(crc);
  alice.onPacket(bA, Rudp::KEY_V1_CHANNEL, Bytes(forged.begin() + 8, forged.end()),
                 now += 1'000);

  // Forged ackLargest must NOT have triggered loss recovery!
  const auto st = alice.transportStatsFor(bA, 33);
  BOOST_REQUIRE(st.has_value());
  BOOST_CHECK_EQUAL(st->packetsLost, 0u);

  // Deliver msg1 to bob, then push msg2 on alice: forged solid_ack=50000 must
  // NOT have jumped nextUnsentSeq past msg2!
  wire.deliverAll(now += 5'000);
  BOOST_REQUIRE(alice.push(bA, 33, B("msg2"), true));
  alice.flush();
  wire.deliverAll(now += 5'000);

  BOOST_REQUIRE_EQUAL(bobL.received.size(), 2u);
  BOOST_TEST(bobL.received[0].data == B("msg1"));
  BOOST_TEST(bobL.received[1].data == B("msg2"));
}

// Regression (M5): updateReceiveBuffer() must clamp windowCapacityBytes to
// config_.maxReorderBytesPerChannel so a caller cannot advertise a window
// wider than the receiver's hard reorder ban cap, and passing 0 must restore
// the configured default capacity.
BOOST_AUTO_TEST_CASE(TestRudpUpdateReceiveBufferClampsToReorderCapAndResetsOnZero) {
  minx::RudpConfig aliceCfg;
  aliceCfg.baseTickInterval = std::chrono::microseconds::zero();
  aliceCfg.rngSeed = 0xAAB0;
  TestListener aliceL;
  Rudp alice(&aliceL, aliceCfg);

  minx::RudpConfig bobCfg;
  bobCfg.baseTickInterval = std::chrono::microseconds::zero();
  bobCfg.maxReorderBytesPerChannel = 4000;
  bobCfg.maxReorderMessagesPerChannel = 64;
  bobCfg.rngSeed = 0xAAB1;
  TestListener bobL;
  Rudp bob(&bobL, bobCfg);

  const SockAddr aA = makeAddr(41010), bA = makeAddr(41011);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);
  BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 34) != nullptr);
  alice.flush();
  wire.deliverAll(now += 5'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 34));
  BOOST_REQUIRE(bob.isEstablished(aA, 34));

  // Request a window 25x larger than bob's maxReorderBytesPerChannel (4000).
  bob.updateReceiveBuffer(aA, 34, /*appBufferedBytes=*/0, /*windowCapacity=*/100'000);
  bob.flush();
  wire.deliverAll(now += 5'000);

  // Alice pushes 10 x 1000-byte messages; drop the very first packet so all
  // subsequent packets land in bob's reorder buffer.
  Bytes chunk(1000, 'X');
  for (int i = 0; i < 10; ++i) {
    BOOST_REQUIRE(alice.push(bA, 34, chunk, true));
  }
  alice.flush();
  BOOST_REQUIRE(!wire.queue.empty());
  wire.queue.erase(wire.queue.begin()); // drop msg 1
  wire.deliverAll(now += 5'000);

  // Bob must NOT have triggered REORDER_CAP_BREACH because advertised rwnd
  // stayed clamped to 4000 bytes!
  BOOST_TEST(bobL.abuses.empty());
  BOOST_TEST(bob.isEstablished(aA, 34));

  // Now shrink bob's window to 1500, then reset back to 0 (default = 4000)
  // after delivering everything cleanly.
  for (int step = 0; step < 5; ++step) {
    now += 250'000;
    alice.tick(now);
    wire.deliverAll(now += 5'000);
    bob.tick(now);
    wire.deliverAll(now += 5'000);
  }
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 10u);

  bob.updateReceiveBuffer(aA, 34, /*appBufferedBytes=*/0, /*windowCapacity=*/1500);
  bob.updateReceiveBuffer(aA, 34, /*appBufferedBytes=*/0, /*windowCapacity=*/0);
  bob.flush();
  wire.deliverAll(now += 5'000);
  const auto st = alice.transportStatsFor(bA, 34);
  BOOST_REQUIRE(st.has_value());
  BOOST_TEST(st->peerMaxDataBytes >= 14'000u); // 10,000 delivered + 4,000 restored cap
}

// Regression (Fable #1): a spoofed HS_OPEN arriving while the initiator is in
// OPEN_SENT must not poison sessionToken/flow params or promote early; once the
// real peer's HS_ACCEPT arrives, both sides establish cleanly with matching
// tokens and zero abuse signals.
BOOST_AUTO_TEST_CASE(TestRudpSpoofedHsOpenDuringOpenSentDoesNotPoisonSession) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0xFA01;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xFA02;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41101), bA = makeAddr(41102);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  BOOST_REQUIRE(aliceL.push(alice, bA, 41, B("real-payload"), true));
  alice.tick(now);
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u); // Alice's HS_OPEN in flight

  // Off-path attacker injects a spoofed HS_OPEN with bogus nonce and tiny rate/window.
  minx::Bytes spoof;
  spoof.resize(spoof.max_size());
  minx::Buffer fb(spoof);
  fb.put<uint32_t>(41);                  // channel_id
  fb.put<uint8_t>(Rudp::HS_OPEN);        // kind
  fb.put<uint64_t>(0xBADCAFE012345678ULL); // attacker nonce
  fb.put<uint32_t>(1);                   // 1 B/s poison rate
  fb.put<uint32_t>(1);                   // 1 B poison burst
  fb.put<uint32_t>(64);                  // tiny poison max_data
  fb.put<uint16_t>(1);                   // tiny poison rwnd_msgs
  fb.put<uint16_t>(0);                   // max_ack_delay_units
  spoof.resize(fb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, spoof);

  alice.onPacket(bA, Rudp::KEY_V1_HANDSHAKE, spoof, now += 1'000);

  // Alice must still be in OPEN_SENT, not prematurely ESTABLISHED.
  BOOST_TEST(!alice.isEstablished(bA, 41));

  // Deliver the queued packets (Alice's real HS_OPEN -> Bob -> real HS_ACCEPT -> Alice).
  // (The HS_ACCEPT Alice echoed to Bob for the spoofed OPEN is harmlessly dropped
  // by Bob because Bob is not in OPEN_SENT.)
  wire.deliverAll(now += 5'000);

  BOOST_REQUIRE(alice.isEstablished(bA, 41));
  BOOST_REQUIRE(bob.isEstablished(aA, 41));
  BOOST_TEST(alice.sessionToken(bA, 41) == bob.sessionToken(aA, 41));
  BOOST_TEST(aliceL.abuses.empty());
  BOOST_TEST(bobL.abuses.empty());

  // Verify real data flows cleanly and attacker's 64-byte window was NOT applied.
  const auto st = alice.transportStatsFor(bA, 41);
  BOOST_REQUIRE(st.has_value());
  BOOST_TEST(st->peerMaxDataBytes > 1000u);
  for (int i = 0; i < 4; ++i) {
    alice.tick(now += 5'000);
    wire.deliverAll(now);
    bob.tick(now += 5'000);
    wire.deliverAll(now);
  }
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 1u);
  BOOST_TEST(bobL.received[0].data == B("real-payload"));
}

// Regression (Fable #4): per-channel token bucket must carry packet debt so
// sustained throughput actually matches perChannelBytesPerSecond instead of
// letting each full packet pass after only 1 byte of refill.
BOOST_AUTO_TEST_CASE(TestRudpTokenBucketEnforcesSustainedRate) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(1);
  cfg.perChannelBytesPerSecond = 10'000; // 10 KB/s
  cfg.perChannelBurstBytes = 2'000;      // 2 KB burst
  cfg.rngSeed = 0xFA04;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0xFA05;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41104), bA = makeAddr(41105);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);
  BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 42) != nullptr);
  alice.flush();
  wire.deliverAll(now += 1'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 42));

  // Queue 100 KB of reliable data (far more than 2s * 10 KB/s = 20 KB).
  const Bytes chunk = Bn('R', Rudp::MAX_MESSAGE_SIZE);
  for (int i = 0; i < 100; ++i) {
    BOOST_REQUIRE(alice.push(bA, 42, chunk, true));
  }

  const auto startMetrics = alice.metricsFor(bA, 42);
  BOOST_REQUIRE(startMetrics.has_value());
  const uint64_t startSent = startMetrics->bytesSent;

  // Run 2.0 seconds of 1 ms ticks with immediate ACK clocking.
  for (int ms = 0; ms < 2000; ++ms) {
    now += 1'000;
    alice.tick(now);
    wire.deliverAll(now);
    bob.tick(now);
    wire.deliverAll(now);
  }

  const auto endMetrics = alice.metricsFor(bA, 42);
  BOOST_REQUIRE(endMetrics.has_value());
  const uint64_t sentOver2s = endMetrics->bytesSent - startSent;

  // Expected budget over 2s: burst (2 KB) + 2s * 10 KB/s = 22 KB, plus at most
  // one in-progress packet crossing zero (+1,280 B). Previously this sent >1 MB!
  BOOST_TEST(sentOver2s >= 18'000u,
             "Sustained transfer under-utilized bucket: " << sentOver2s);
  BOOST_TEST(sentOver2s <= 24'000u,
             "Sustained transfer exceeded token bucket ceiling: " << sentOver2s);
}

// Regression (Fable #3): unified 3-way handshake with 2x1024 flipping
// PendingOpen buckets must not allocate peers_/ChannelState, invoke onAccept(),
// or reflect IW10 data on unauthenticated HS_OPEN floods, must cap memory at
// 2048 entries, expire entries after TTL, and still allow real clients to open.
BOOST_AUTO_TEST_CASE(TestRudpThreeWaySpoofedOpenFloodDoesNotAllocateOrReflect) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.rngSeed = 0x3A01;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x3A02;
  TestListener bobL;
  // Handler that pushes 10 KB immediately in onEstablished (the amplification
  // pattern Fable #3 warned about if onAccept/promote ran on unauthenticated OPEN).
  struct PushOnEstablished : TestChannelHandler {
    void onEstablished() override {
      TestChannelHandler::onEstablished();
      for (int i = 0; i < 8; ++i) {
        rudp()->push(peer(), channelId(), Bn('S', 1000), true);
      }
    }
  };
  bobL.handlerFactory = [](const SockAddr&, uint32_t) {
    return std::make_shared<PushOnEstablished>();
  };
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41201), bA = makeAddr(41202);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  bob.tick(now);

  // Flood Bob with 3,000 spoofed HS_OPENs from distinct source ports.
  for (uint32_t i = 0; i < 3000; ++i) {
    SockAddr spoofPeer = makeAddr(static_cast<uint16_t>(20000 + (i % 40000)));
    minx::Bytes body;
    body.resize(body.max_size());
    minx::Buffer fb(body);
    fb.put<uint32_t>(i + 1);
    fb.put<uint8_t>(Rudp::HS_OPEN);
    fb.put<uint64_t>(0x100000000ULL + i);
    fb.put<uint32_t>(0xFFFFFFFFu);
    fb.put<uint32_t>(0xFFFFFFFFu);
    fb.put<uint32_t>(2 * 1024 * 1024);
    fb.put<uint16_t>(1024);
    fb.put<uint16_t>(0);
    body.resize(fb.getSize());
    appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);
    bob.onPacket(spoofPeer, Rudp::KEY_V1_HANDSHAKE, body, now);
  }

  // Zero peers_, zero onAccept(), hard-bounded PendingOpen (<= 2x1024 = 2048),
  // and ONLY 1:1 HS_ACCEPT replies (zero reflected IW10 CHANNEL packets).
  BOOST_TEST(bob.peerCount() == 0u);
  BOOST_TEST(bobL.acceptCalls.empty());
  BOOST_TEST(bob.pendingOpenCount() <= 2048u);
  BOOST_TEST(bob.pendingOpenCount() > 0u);
  BOOST_TEST(wire.queue.size() == 3000u); // exactly 1 HS_ACCEPT per spoofed OPEN
  wire.clearQueue();

  // A legitimate peer connecting immediately after the flood still succeeds
  // because flipping buckets never reject fresh opens.
  alice.tick(now);
  BOOST_REQUIRE(aliceL.push(alice, bA, 77, B("legit"), true));
  alice.flush();
  wire.deliverAll(now += 5'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 77));
  BOOST_REQUIRE(bob.isEstablished(aA, 77));
  BOOST_TEST(bobL.acceptCalls.size() == 1u);
  BOOST_TEST(bob.peerCount() == 1u);
  // Bob's PushOnEstablished data now flows ONLY after Alice proved return-routability.
  for (int i = 0; i < 6; ++i) {
    alice.tick(now += 10'000);
    wire.deliverAll(now);
    bob.tick(now += 10'000);
    wire.deliverAll(now);
  }
  BOOST_TEST(aliceL.received.size() == 8u);
  BOOST_TEST(bobL.received.size() == 1u);

  // Advance past 2x TTL (10s): all stale spoofed PendingOpen entries expire.
  now += 11'000'000;
  bob.tick(now);
  BOOST_TEST(bob.pendingOpenCount() == 0u);
}

// One sender cannot push the open of another one out of the table. Its address
// block gets at most 128 places of a bucket, so the buckets do not turn.
BOOST_AUTO_TEST_CASE(TestRudpOneBlockDoesNotPushOutOtherOpens) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.rngSeed = 0x3C01;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x3C02;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41221), bA = makeAddr(41222);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);
  BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 89) != nullptr);
  alice.flush();
  wire.deliverN(1, now += 5'000);   // Bob gets the open, and answers
  wire.deliverN(1, now);            // Alice gets the answer, and confirms
  BOOST_REQUIRE(alice.isEstablished(bA, 89));
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);

  // Before the confirmation gets to Bob, one address sends 5,000 opens.
  const SockAddr flooder(boost::asio::ip::make_address("203.0.113.5"), 4000);
  for (uint32_t i = 0; i < 5000; ++i) {
    minx::Bytes body;
    body.resize(body.max_size());
    minx::Buffer fb(body);
    fb.put<uint32_t>(i + 1);
    fb.put<uint8_t>(Rudp::HS_OPEN);
    fb.put<uint64_t>(0x200000000ULL + i);
    fb.put<uint32_t>(0xFFFFFFFFu);
    fb.put<uint32_t>(0xFFFFFFFFu);
    fb.put<uint32_t>(2 * 1024 * 1024);
    fb.put<uint16_t>(1024);
    fb.put<uint16_t>(0);
    body.resize(fb.getSize());
    appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);
    bob.onPacket(flooder, Rudp::KEY_V1_HANDSHAKE, body, now);
  }
  BOOST_TEST(bob.pendingOpenCount() <= 129u);   // 128 of the block, and Alice

  wire.deliverN(1, now += 5'000);   // the confirmation of Alice
  BOOST_TEST(bob.isEstablished(aA, 89));
}

// A tick has no work for a channel that is open and quiet.
BOOST_AUTO_TEST_CASE(TestRudpATickLeavesQuietChannelsAlone) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.maxChannelsPerPeer = 200;
  cfg.rngSeed = 0x3D01;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x3D02;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41231), bA = makeAddr(41232);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);
  for (uint32_t cid = 1; cid <= 200; ++cid)
    BOOST_REQUIRE(aliceL.registerChannel(alice, bA, cid) != nullptr);
  // The opens, the confirmations and the last acknowledgements.
  for (int i = 0; i < 20; ++i) {
    now += 10'000;
    alice.tick(now);
    bob.tick(now);
    wire.deliverAll(now);
  }
  BOOST_REQUIRE(alice.isEstablished(bA, 1));
  BOOST_REQUIRE(bob.isEstablished(aA, 200));

  now += 10'000;
  alice.tick(now);
  bob.tick(now);
  BOOST_TEST(alice._testTickWork() == 0u);
  BOOST_TEST(bob._testTickWork() == 0u);

  // One channel with a message is work, and the message arrives.
  BOOST_REQUIRE(alice.push(bA, 7, Bytes{'x'}, /*reliable=*/true));
  now += 10'000;
  alice.tick(now);
  BOOST_TEST(alice._testTickWork() == 1u);
  wire.deliverAll(now);
  BOOST_TEST(bobL.handler(aA, 7)->reliableMessages.size() == 1u);

  // The idle end still comes for all of them.
  now += 61'000'000;
  alice.tick(now);
  BOOST_TEST(alice.channelCount(bA) == 0u);
}

// Regression (Fable #3): an idle 3-way open (no client data pushed yet) whose
// Leg 3 confirm packet is dropped on the wire must recover automatically via
// PTO retransmission of the ack-eliciting confirm probe.
BOOST_AUTO_TEST_CASE(TestRudpThreeWayIdleOpenRecoversFromDroppedLeg3) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.rngSeed = 0x3B01;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x3B02;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41211), bA = makeAddr(41212);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);
  BOOST_REQUIRE(aliceL.registerChannel(alice, bA, 88) != nullptr);
  alice.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);

  // Leg 1: HS_OPEN -> Bob; Bob queues Leg 2 HS_ACCEPT (no peer/channel yet).
  wire.deliverN(1, now += 5'000);
  BOOST_TEST(bob.peerCount() == 0u);
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);

  // Leg 2: HS_ACCEPT -> Alice; Alice promotes and queues Leg 3 confirm probe.
  wire.deliverN(1, now += 5'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 88));
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);

  // DROP Leg 3 confirm packet on the wire!
  wire.clearQueue();
  BOOST_TEST(!bob.isEstablished(aA, 88));
  BOOST_TEST(bob.peerCount() == 0u);

  // Advance time past PTO: Alice's PTO timer retransmits the probe, Bob
  // receives it, promotes to ESTABLISHED, and ACKs it.
  for (int i = 0; i < 6; ++i) {
    now += 100'000;
    alice.tick(now);
    wire.deliverAll(now);
    bob.tick(now);
    wire.deliverAll(now);
  }
  BOOST_REQUIRE(bob.isEstablished(aA, 88));
  BOOST_TEST(bob.pendingOpenCount() == 0u);
  const auto st = alice.transportStatsFor(bA, 88);
  BOOST_REQUIRE(st.has_value());
  BOOST_TEST(st->bytesInFlight == 0u);
}

// Regression (Fable #3): because PendingOpen is keyed by (peer, cid, token),
// spraying spoofed HS_OPENs during a real PEER_RESTART cannot overwrite the
// legitimate peer's pending restart token.
BOOST_AUTO_TEST_CASE(TestRudpThreeWayPeerRestartSurvivesSpoofedOpenSpray) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x3C01;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x3C02;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41221), bA = makeAddr(41222);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  BOOST_REQUIRE(aliceL.push(alice, bA, 50, B("v1"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 50));

  auto sendRawOpen = [&](uint64_t nonce) {
    minx::Bytes body;
    body.resize(body.max_size());
    minx::Buffer fb(body);
    fb.put<uint32_t>(50);
    fb.put<uint8_t>(Rudp::HS_OPEN);
    fb.put<uint64_t>(nonce);
    fb.put<uint32_t>(0xFFFFFFFFu);
    fb.put<uint32_t>(0xFFFFFFFFu);
    fb.put<uint32_t>(2 * 1024 * 1024);
    fb.put<uint16_t>(1024);
    fb.put<uint16_t>(0);
    body.resize(fb.getSize());
    appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);
    bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, body, now);
  };

  // Real restarted peer sends fresh HS_OPEN; capture Bob's HS_ACCEPT for it.
  wire.clearQueue();
  sendRawOpen(0xAAAA111122223333ULL);
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);
  const auto realAccept = wire.queue.back();
  wire.clearQueue();

  // Attacker sprays 50 spoofed HS_OPENs for the same (aA, 50) before Leg 3 arrives.
  for (uint64_t k = 0; k < 50; ++k) {
    sendRawOpen(0xBAD0000000000000ULL + k);
  }
  wire.clearQueue();
  // Live session is still completely untouched.
  BOOST_TEST(bobL.closedCount() == 0u);

  // Real peer's Leg 3 confirms using realAccept's token -> succeeds cleanly!
  wire.queue.push_back(realAccept);
  confirmRestartFromQueuedAccept(wire, bob, aA, 50, now);
  BOOST_REQUIRE_EQUAL(bobL.closedCount(), 1u);
  BOOST_TEST(static_cast<int>(bobL.closes[0].reason) ==
             static_cast<int>(Rudp::CloseReason::PEER_RESTART));
  BOOST_TEST(bob.isEstablished(aA, 50));
}

// Regression (Scan #2 M1): staggered simultaneous open where Bob's HS_OPEN
// arrives at Alice (creating a PendingOpen) before Alice calls registerChannel().
// Alice must reuse the pending local nonce, promote her registered OPEN_SENT
// channel directly when Bob's Leg 3 CHANNEL arrives (without onAccept,
// STRAY_CHANNEL_PACKET, or PEER_RESTART), and deliver both directions cleanly.
BOOST_AUTO_TEST_CASE(TestRudpThreeWayStaggeredSimultaneousOpenConverges) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x3D01;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x3D02;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41231), bA = makeAddr(41232);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);

  // 1) Bob opens channel 61 and sends HS_OPEN to Alice (Alice has no channel yet).
  BOOST_REQUIRE(bobL.push(bob, aA, 61, B("from-bob"), true));
  bob.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);

  // Deliver Bob's HS_OPEN to Alice -> Alice creates PendingOpen & sends HS_ACCEPT.
  wire.deliverN(1, now += 2'000);
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_TEST(alice.pendingOpenCount() == 1u);
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u); // Alice's HS_ACCEPT to Bob

  // 2) Before Alice's HS_ACCEPT reaches Bob, Alice's app registers channel 61!
  BOOST_REQUIRE(aliceL.push(alice, bA, 61, B("from-alice"), true));
  alice.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 2u); // [Alice's HS_ACCEPT, Alice's HS_OPEN]

  // 3) Deliver Alice's HS_ACCEPT to Bob first (normal arrival order): Bob
  // promotes to ESTABLISHED and immediately sends Leg 3 CHANNEL("from-bob").
  // Deliver all remaining packets; Alice must promote directly in OPEN_SENT!
  wire.deliverAll(now += 2'000);
  for (int i = 0; i < 4; ++i) {
    alice.tick(now += 5'000);
    wire.deliverAll(now);
    bob.tick(now += 5'000);
    wire.deliverAll(now);
  }

  BOOST_REQUIRE(alice.isEstablished(bA, 61));
  BOOST_REQUIRE(bob.isEstablished(aA, 61));
  BOOST_TEST(alice.sessionToken(bA, 61) == bob.sessionToken(aA, 61));
  BOOST_TEST(aliceL.acceptCalls.empty()); // kept Alice's registered handler
  BOOST_TEST(bobL.acceptCalls.empty());
  BOOST_TEST(aliceL.closedCount() == 0u); // no spurious PEER_RESTART
  BOOST_TEST(bobL.closedCount() == 0u);
  BOOST_TEST(aliceL.abuses.empty());
  BOOST_TEST(bobL.abuses.empty());
  BOOST_TEST(alice.pendingOpenCount() == 0u);
  BOOST_TEST(bob.pendingOpenCount() == 0u);
  BOOST_REQUIRE_EQUAL(aliceL.received.size(), 1u);
  BOOST_TEST(aliceL.received[0].data == B("from-bob"));
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 1u);
  BOOST_TEST(bobL.received[0].data == B("from-alice"));
}

// Regression (Scan #2 M1 deep audit — Order-2 split-brain): staggered
// simultaneous open WITH spoofed HS_OPENs AND packet reordering so Alice's
// HS_OPEN arrives at Bob BEFORE Alice's earlier HS_ACCEPT. Because Alice
// reuses her pending local nonce across spoofed OPENs and registerChannel(),
// both sides derive the exact same session_token with zero split-brain, zero
// PEER_RESTART, and all spoofed PendingOpens swept upon promotion.
BOOST_AUTO_TEST_CASE(TestRudpThreeWayStaggeredReorderedWithSpoofsNoSplitBrain) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x3E01;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x3E02;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41241), bA = makeAddr(41242);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);

  auto injectSpoofOpenToAlice = [&](uint64_t nonce) {
    minx::Bytes body;
    body.resize(body.max_size());
    minx::Buffer fb(body);
    fb.put<uint32_t>(62);
    fb.put<uint8_t>(Rudp::HS_OPEN);
    fb.put<uint64_t>(nonce);
    fb.put<uint32_t>(0xFFFFFFFFu);
    fb.put<uint32_t>(0xFFFFFFFFu);
    fb.put<uint32_t>(2 * 1024 * 1024);
    fb.put<uint16_t>(1024);
    fb.put<uint16_t>(0);
    body.resize(fb.getSize());
    appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, body);
    alice.onPacket(bA, Rudp::KEY_V1_HANDSHAKE, body, now);
  };

  // Spoof arrives at Alice before Bob's real HS_OPEN.
  injectSpoofOpenToAlice(0xDEAD000000000001ULL);
  wire.clearQueue();

  // Bob opens channel 62 and sends HS_OPEN -> Alice.
  BOOST_REQUIRE(bobL.push(bob, aA, 62, B("bob-msg"), true));
  bob.flush();
  wire.deliverN(1, now += 1'000);
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u); // Alice's HS_ACCEPT for Bob

  // Another spoof arrives at Alice before Alice registers.
  injectSpoofOpenToAlice(0xDEAD000000000002ULL);
  // Drop the HS_ACCEPT generated for the second spoof (keep Bob's HS_ACCEPT).
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 2u);
  const auto aliceAcceptForBob = wire.queue.front();
  wire.clearQueue();

  // Alice calls registerChannel + pushes data -> Alice emits HS_OPEN.
  BOOST_REQUIRE(aliceL.push(alice, bA, 62, B("alice-msg"), true));
  alice.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);
  const auto aliceOpen = wire.queue.front();
  wire.clearQueue();

  // REORDER: deliver Alice's HS_OPEN to Bob BEFORE Alice's HS_ACCEPT!
  wire.queue.push_back(aliceOpen);
  wire.queue.push_back(aliceAcceptForBob);
  wire.deliverAll(now += 2'000);
  for (int i = 0; i < 4; ++i) {
    alice.tick(now += 5'000);
    wire.deliverAll(now);
    bob.tick(now += 5'000);
    wire.deliverAll(now);
  }

  BOOST_REQUIRE(alice.isEstablished(bA, 62));
  BOOST_REQUIRE(bob.isEstablished(aA, 62));
  BOOST_TEST(alice.sessionToken(bA, 62) == bob.sessionToken(aA, 62));
  BOOST_TEST(aliceL.closedCount() == 0u);
  BOOST_TEST(bobL.closedCount() == 0u);
  BOOST_TEST(aliceL.abuses.empty());
  BOOST_TEST(bobL.abuses.empty());
  BOOST_TEST(alice.pendingOpenCount() == 0u);
  BOOST_TEST(bob.pendingOpenCount() == 0u);
  BOOST_REQUIRE_EQUAL(aliceL.received.size(), 1u);
  BOOST_TEST(aliceL.received[0].data == B("bob-msg"));
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 1u);
  BOOST_TEST(bobL.received[0].data == B("alice-msg"));
}

// Regression (Scan #2 M1 deep audit): crossing simultaneous open where Bob's
// HS_ACCEPT to Alice is dropped on the wire. Because OPEN_SENT + HS_OPEN also
// records a PendingOpen, Bob's Leg 3 CHANNEL promotes Alice immediately with
// zero handshake retry delay and zero STRAY_CHANNEL_PACKET abuse.
BOOST_AUTO_TEST_CASE(TestRudpThreeWayCrossingOpenDroppedAcceptRecoversImmediately) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.handshakeRetryInterval = std::chrono::seconds(10); // prove no retry wait
  cfg.rngSeed = 0x3F01;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x3F02;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41251), bA = makeAddr(41252);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);

  BOOST_REQUIRE(aliceL.push(alice, bA, 63, B("a-data"), true));
  BOOST_REQUIRE(bobL.push(bob, aA, 63, B("b-data"), true));
  alice.flush();
  bob.flush();
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 2u); // [Alice OPEN, Bob OPEN]

  // Deliver Alice's OPEN -> Bob (Bob sends HS_ACCEPT to Alice -> DROP IT!).
  wire.deliverN(1, now += 1'000);
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 2u); // [Bob OPEN, Bob HS_ACCEPT]
  wire.queue.pop_back(); // drop Bob's HS_ACCEPT

  // Now deliver Bob's OPEN -> Alice (Alice sends HS_ACCEPT -> Bob promotes ->
  // Bob sends Leg 3 CHANNEL -> Alice promotes directly in OPEN_SENT!).
  wire.deliverAll(now += 1'000);

  BOOST_REQUIRE(alice.isEstablished(bA, 63));
  BOOST_REQUIRE(bob.isEstablished(aA, 63));
  BOOST_TEST(alice.sessionToken(bA, 63) == bob.sessionToken(aA, 63));
  BOOST_TEST(aliceL.abuses.empty());
  BOOST_TEST(bobL.abuses.empty());
  BOOST_TEST(alice.pendingOpenCount() == 0u);
  BOOST_TEST(bob.pendingOpenCount() == 0u);
  BOOST_REQUIRE_EQUAL(aliceL.received.size(), 1u);
  BOOST_TEST(aliceL.received[0].data == B("b-data"));
  BOOST_REQUIRE_EQUAL(bobL.received.size(), 1u);
  BOOST_TEST(bobL.received[0].data == B("a-data"));
}

// Regression (Scan #2 M1 deep audit): if a restarting peer sends HS_CLOSE for
// its PendingOpen token before sending Leg 3 (while responder still holds the
// old ESTABLISHED session), responder must consume the PendingOpen silently
// without firing FORGED_SESSION_TOKEN_HS_CLOSE (which would IP-ban the peer).
BOOST_AUTO_TEST_CASE(TestRudpThreeWayHsCloseForPendingRestartDoesNotTriggerAbuse) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x3901;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x3902;
  TestListener bobL;
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41261), bA = makeAddr(41262);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  BOOST_REQUIRE(aliceL.push(alice, bA, 64, B("live"), true));
  alice.tick(now);
  wire.deliverAll(now);
  BOOST_REQUIRE(bob.isEstablished(aA, 64));
  const uint64_t oldTok = bob.sessionToken(aA, 64);

  // Restarted peer sends fresh HS_OPEN to Bob; capture Bob's HS_ACCEPT token.
  minx::Bytes openBody;
  openBody.resize(openBody.max_size());
  minx::Buffer ob(openBody);
  ob.put<uint32_t>(64);
  ob.put<uint8_t>(Rudp::HS_OPEN);
  ob.put<uint64_t>(0x777788889999AAAAULL);
  ob.put<uint32_t>(0xFFFFFFFFu);
  ob.put<uint32_t>(0xFFFFFFFFu);
  ob.put<uint32_t>(2 * 1024 * 1024);
  ob.put<uint16_t>(1024);
  ob.put<uint16_t>(0);
  openBody.resize(ob.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, openBody);

  wire.clearQueue();
  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, openBody, now += 1'000);
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);
  BOOST_REQUIRE_EQUAL(bob.pendingOpenCount(), 1u);

  // Extract new session_token from Bob's HS_ACCEPT wire packet.
  const auto& accWire = wire.queue.front().bytes;
  minx::ConstBuffer ab(accWire);
  ab.setReadPos(MinxStdExtensions::KEY_SIZE + 4 + 1 + 8 + 4 + 4 + 4 + 2 + 2);
  const uint64_t pendingTok = ab.get<uint64_t>();
  BOOST_REQUIRE(pendingTok != oldTok);
  wire.clearQueue();

  // Peer closes the pending restart via HS_CLOSE(pendingTok) before Leg 3.
  minx::Bytes closeBody;
  closeBody.resize(closeBody.max_size());
  minx::Buffer cb(closeBody);
  cb.put<uint32_t>(64);
  cb.put<uint8_t>(Rudp::HS_CLOSE);
  cb.put<uint64_t>(pendingTok);
  closeBody.resize(cb.getSize());
  appendCrcTrailer(Rudp::KEY_V1_HANDSHAKE, closeBody);
  bob.onPacket(aA, Rudp::KEY_V1_HANDSHAKE, closeBody, now += 1'000);

  // PendingOpen consumed cleanly, live session untouched, ZERO abuse signals!
  BOOST_TEST(bob.pendingOpenCount() == 0u);
  BOOST_TEST(bob.isEstablished(aA, 64));
  BOOST_TEST(bob.sessionToken(aA, 64) == oldTok);
  BOOST_TEST(bobL.abuses.empty());
}

// Regression (Scan #2 M2): PTO probes and retransmits must not refresh
// lastActivityUs, and unacked ack-eliciting probes (such as an idle 3-way
// Leg 3 confirm when onAccept rejected and HS_CLOSE was lost) must reap cleanly
// after channelInactivityTimeout instead of probing forever as a zombie.
BOOST_AUTO_TEST_CASE(TestRudpPtoProbesDoNotDefeatIdleGcOnRejectedIdleOpen) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(50);
  cfg.channelInactivityTimeout = std::chrono::seconds(2);
  cfg.rngSeed = 0x4201;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);
  cfg.rngSeed = 0x4202;
  TestListener bobL;
  bobL.acceptPredicate = [](const SockAddr&, uint32_t) { return false; }; // Bob rejects onAccept on Leg 3
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41271), bA = makeAddr(41272);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);

  // Idle open (no data pushed): Alice registers channel 65.
  auto h = aliceL.registerChannel(alice, bA, 65);
  BOOST_REQUIRE(h != nullptr);
  alice.flush();

  // Leg 1 (HS_OPEN) -> Bob queues HS_ACCEPT.
  wire.deliverN(1, now += 5'000);
  // Leg 2 (HS_ACCEPT) -> Alice promotes and emits Leg 3 confirm probe.
  wire.deliverN(1, now += 5'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 65));
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);

  // Leg 3 -> Bob rejects onAccept() and emits HS_CLOSE -> DROP HS_CLOSE!
  wire.deliverN(1, now += 5'000);
  BOOST_TEST(bob.peerCount() == 0u);
  BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);
  wire.clearQueue(); // HS_CLOSE lost on the wire

  // Advance past channelInactivityTimeout (2s): Alice fires PTO probes during
  // the 2s window, but must NOT reset lastActivityUs — Alice must GC with IDLE!
  size_t probesBeforeReap = 0;
  for (int step = 0; step < 60; ++step) {
    now += 50'000; // 50ms steps -> 3.0s total
    alice.tick(now);
    probesBeforeReap += wire.queue.size();
    wire.clearQueue();
    if (!alice.isEstablished(bA, 65))
      break;
  }

  BOOST_TEST(probesBeforeReap > 0u); // PTO actually fired before GC
  BOOST_TEST(!alice.isEstablished(bA, 65));
  BOOST_TEST(alice.channelCount(bA) == 0u);
  BOOST_REQUIRE(h->closed);
  BOOST_REQUIRE(h->closedReason.has_value());
  BOOST_TEST(static_cast<int>(*h->closedReason) ==
             static_cast<int>(Rudp::CloseReason::IDLE));

  // No probe goes on after the GC. Only the two copies of its HS_CLOSE go out.
  size_t packetsAfterReap = 0;
  for (int step = 0; step < 100; ++step) {
    alice.tick(now += 50'000); // 5 s
    packetsAfterReap += wire.queue.size();
    wire.clearQueue();
  }
  BOOST_TEST(packetsAfterReap == 2u);
}

// Regression (Scan #2 L5): ACK-range pruning must only prune lower ranges that
// were ACTUALLY encoded in the acknowledged outbound packet and unmodified
// since that packet was sent — never pruning (a) delayed out-of-order packets
// that arrived after the ACKed packet was sent, nor (b) ranges beyond the
// MAX_ACK_RANGES (16) wire cap.
BOOST_AUTO_TEST_CASE(TestRudpAckPruningPreservesUnreportedAndPostSendRanges) {
  auto parseChannelPktNumAndAckRanges =
    [](const minx::Bytes& wirePkt)
      -> std::pair<uint32_t, std::vector<std::pair<uint32_t, uint32_t>>> {
    minx::ConstBuffer buf(wirePkt);
    buf.setReadPos(MinxStdExtensions::KEY_SIZE);
    (void)buf.get<uint32_t>(); // channel_id
    (void)buf.get<uint64_t>(); // session_token
    const uint32_t pktNum = buf.get<uint32_t>();
    const uint8_t flags = buf.get<uint8_t>();
    (void)buf.get<uint64_t>(); // max_data
    (void)buf.get<uint16_t>(); // rwnd_msgs
    (void)buf.get<uint32_t>(); // solid_ack
    (void)buf.get<uint8_t>();  // reliable_count
    std::vector<std::pair<uint32_t, uint32_t>> out;
    if ((flags & Rudp::FLAG_HAS_ACK) == 0)
      return {pktNum, out};
    const uint32_t ackLargest = buf.get<uint32_t>();
    (void)buf.get<uint16_t>(); // delayUnits
    const uint8_t count = buf.get<uint8_t>();
    const uint16_t firstLen = buf.get<uint16_t>();
    uint32_t low = ackLargest - firstLen;
    out.emplace_back(low, ackLargest);
    uint32_t cursor = low;
    for (uint8_t i = 1; i < count; ++i) {
      const uint16_t gapMinus1 = buf.get<uint16_t>();
      const uint16_t rLen = buf.get<uint16_t>();
      const uint32_t high = cursor - static_cast<uint32_t>(gapMinus1) - 2;
      const uint32_t rLow = high - rLen;
      out.emplace_back(rLow, high);
      cursor = rLow;
    }
    return {pktNum, out};
  };

  auto forgeProbeWithAck = [](uint32_t cid, uint64_t tok, uint32_t pktNum,
                              uint32_t ackPktNum) -> minx::Bytes {
    minx::Bytes out;
    out.resize(out.max_size());
    minx::Buffer buf(out);
    buf.put<uint32_t>(cid);
    buf.put<uint64_t>(tok);
    buf.put<uint32_t>(pktNum);
    buf.put<uint8_t>(Rudp::FLAG_HAS_ACK | Rudp::FLAG_ACK_ELICITING |
                     Rudp::FLAG_PROBE);
    buf.put<uint64_t>(2 * 1024 * 1024);
    buf.put<uint16_t>(1024);
    buf.put<uint32_t>(0);
    buf.put<uint8_t>(0);
    buf.put<uint32_t>(ackPktNum); // ackLargest
    buf.put<uint16_t>(0);         // ackDelay
    buf.put<uint8_t>(1);          // ackRangeCount
    buf.put<uint16_t>(0);         // firstRangeLen = 0 (single pkt ackPktNum)
    out.resize(buf.getSize());
    appendCrcTrailer(Rudp::KEY_V1_CHANNEL, out);
    return out;
  };

  auto containsPkt = [](const std::vector<std::pair<uint32_t, uint32_t>>& rs,
                        uint32_t p) {
    for (auto [lo, hi] : rs) {
      if (p >= lo && p <= hi)
        return true;
    }
    return false;
  };

  // Part A: delayed packet arriving AFTER outbound ACK packet P was sent must
  // NOT be pruned when P is ACKed.
  {
    minx::RudpConfig cfg;
    cfg.baseTickInterval = std::chrono::microseconds::zero();
    cfg.rngSeed = 0x5101;
    TestListener aliceL, bobL;
    Rudp alice(&aliceL, cfg);
    cfg.rngSeed = 0x5102;
    Rudp bob(&bobL, cfg);
    const SockAddr aA = makeAddr(41281), bA = makeAddr(41282);
    FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

    uint64_t now = 10'000;
    BOOST_REQUIRE(aliceL.push(alice, bA, 70, B("init"), true));
    alice.tick(now);
    wire.deliverAll(now);
    BOOST_REQUIRE(bob.isEstablished(aA, 70));
    const uint64_t tok = bob.sessionToken(aA, 70);
    wire.clearQueue();

    // Inject out-of-order pkt 10 and pkt 20 into Bob -> ranges: [20,20],[10,10],[1,1]
    bob.onPacket(aA, Rudp::KEY_V1_CHANNEL,
                 forgeChannelBody(70, tok, 0, 10, {}), now += 1'000);
    bob.onPacket(aA, Rudp::KEY_V1_CHANNEL,
                 forgeChannelBody(70, tok, 0, 20, {}), now += 1'000);
    wire.clearQueue();

    // Bob sends ack-eliciting packet P carrying ACK for [20,20],[10,10],[1,1].
    BOOST_REQUIRE(bob.push(aA, 70, B("ack-carrier"), true));
    bob.flush();
    BOOST_REQUIRE_EQUAL(wire.queue.size(), 1u);
    const auto [bobPktP, ackRangesInP] =
      parseChannelPktNumAndAckRanges(wire.queue.front().bytes);
    BOOST_REQUIRE(containsPkt(ackRangesInP, 20));
    BOOST_REQUIRE(containsPkt(ackRangesInP, 10));
    BOOST_REQUIRE(containsPkt(ackRangesInP, 1));
    BOOST_REQUIRE(!containsPkt(ackRangesInP, 15));
    wire.clearQueue();

    // Delayed packet 15 arrives at Bob AFTER P was already sent!
    bob.onPacket(aA, Rudp::KEY_V1_CHANNEL,
                 forgeChannelBody(70, tok, 0, 15, {}), now += 1'000);
    wire.clearQueue();

    // Alice sends pkt 21 ACKing Bob's packet P (triggering pruneAckedBy + fresh ACK).
    bob.onPacket(aA, Rudp::KEY_V1_CHANNEL,
                 forgeProbeWithAck(70, tok, 21, bobPktP), now += 1'000);
    BOOST_REQUIRE(!wire.queue.empty());
    const auto [_, rangesAfter] =
      parseChannelPktNumAndAckRanges(wire.queue.back().bytes);

    // [10,10] and [1,1] were encoded in P -> pruned; [15,15] arrived AFTER P -> KEPT!
    BOOST_TEST(containsPkt(rangesAfter, 21));
    BOOST_TEST(containsPkt(rangesAfter, 20));
    BOOST_TEST(containsPkt(rangesAfter, 15));
    BOOST_TEST(!containsPkt(rangesAfter, 10));
    BOOST_TEST(!containsPkt(rangesAfter, 1));
  }

  // Part B: when > MAX_ACK_RANGES (16) disjoint ranges exist, ACKing an
  // outbound packet P that only encoded the top 16 ranges must NOT prune the
  // unencoded lower ranges.
  {
    minx::RudpConfig cfg;
    cfg.baseTickInterval = std::chrono::microseconds::zero();
    cfg.rngSeed = 0x5201;
    TestListener aliceL, bobL;
    Rudp alice(&aliceL, cfg);
    cfg.rngSeed = 0x5202;
    Rudp bob(&bobL, cfg);
    const SockAddr aA = makeAddr(41291), bA = makeAddr(41292);
    FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

    uint64_t now = 10'000;
    BOOST_REQUIRE(aliceL.push(alice, bA, 71, B("init"), true));
    alice.tick(now);
    wire.deliverAll(now);
    BOOST_REQUIRE(bob.isEstablished(aA, 71));
    const uint64_t tok = bob.sessionToken(aA, 71);
    wire.clearQueue();

    // Inject 20 disjoint even pkt_nums: 10, 12, 14, ..., 48.
    for (uint32_t p = 10; p <= 48; p += 2) {
      bob.onPacket(aA, Rudp::KEY_V1_CHANNEL,
                   forgeChannelBody(71, tok, 0, p, {}), now += 100);
    }
    wire.clearQueue();

    // Bob emits ack-eliciting packet P encoding ONLY top 16 ranges: 48 down to 18.
    BOOST_REQUIRE(bob.push(aA, 71, B("top16"), true));
    bob.flush();
    BOOST_REQUIRE(!wire.queue.empty());
    const auto [bobPktP, ackRangesInP] =
      parseChannelPktNumAndAckRanges(wire.queue.back().bytes);
    BOOST_REQUIRE_EQUAL(ackRangesInP.size(), Rudp::MAX_ACK_RANGES);
    BOOST_REQUIRE(containsPkt(ackRangesInP, 48));
    BOOST_REQUIRE(containsPkt(ackRangesInP, 18));
    BOOST_REQUIRE(!containsPkt(ackRangesInP, 16));
    wire.clearQueue();

    // Alice sends pkt 49 ACKing Bob's packet P.
    bob.onPacket(aA, Rudp::KEY_V1_CHANNEL,
                 forgeProbeWithAck(71, tok, 49, bobPktP), now += 1'000);
    BOOST_REQUIRE(!wire.queue.empty());
    const auto [_, rangesAfter] =
      parseChannelPktNumAndAckRanges(wire.queue.back().bytes);

    // Encoded ranges 46..18 were pruned, while unencoded 16, 14, 12, 10 survive!
    BOOST_TEST(containsPkt(rangesAfter, 49));
    BOOST_TEST(containsPkt(rangesAfter, 48));
    BOOST_TEST(!containsPkt(rangesAfter, 46));
    BOOST_TEST(!containsPkt(rangesAfter, 18));
    BOOST_TEST(containsPkt(rangesAfter, 16));
    BOOST_TEST(containsPkt(rangesAfter, 14));
    BOOST_TEST(containsPkt(rangesAfter, 12));
    BOOST_TEST(containsPkt(rangesAfter, 10));
  }
}

// Regression (Scan #2 H1 Piece B): a malicious peer that ignores our
// advertised MAX_DATA and keeps streaming IN-ORDER reliable messages while the
// receiving handler (e.g. a paused RudpStream) has its receive buffer full must
// be terminated immediately with REORDER_BREACH / REORDER_CAP_BREACH instead of
// growing receiver memory without bound.
BOOST_AUTO_TEST_CASE(TestRudpEnforcesMaxDataAgainstInOrderOverflow) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::microseconds::zero();
  cfg.rngSeed = 0x6101;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);

  cfg.rngSeed = 0x6102;
  TestListener bobL;
  // Simulate a paused RudpStream with a 2048-byte receive window.
  struct PausedStreamHandler : TestChannelHandler {
    size_t buffered = 0;
    size_t cap = 2048;
    void onOpened() override {
      TestChannelHandler::onOpened();
      rudp()->updateReceiveBuffer(peer(), channelId(), 0, cap);
    }
    void onReliableMessage(const Bytes& m) override {
      TestChannelHandler::onReliableMessage(m);
      buffered += m.size();
      rudp()->updateReceiveBuffer(peer(), channelId(), buffered, cap);
    }
  };
  std::shared_ptr<PausedStreamHandler> bobH;
  bobL.handlerFactory = [&](const SockAddr&, uint32_t) {
    bobH = std::make_shared<PausedStreamHandler>();
    return bobH;
  };
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41301), bA = makeAddr(41302);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  // Open channel with 1000-byte initial message (within 2048 window).
  BOOST_REQUIRE(aliceL.push(alice, bA, 72, Bn('A', 1000), true));
  alice.tick(now);
  wire.deliverAll(now += 1'000);
  BOOST_REQUIRE(bob.isEstablished(aA, 72));
  BOOST_REQUIRE(bobH != nullptr);
  BOOST_REQUIRE_EQUAL(bobH->buffered, 1000u);
  const uint64_t tok = bob.sessionToken(aA, 72);
  wire.clearQueue();

  // Fill the remaining 1048 bytes of Bob's advertised 2048-byte window (msg 2).
  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL,
               forgeChannelBody(72, tok, 0, 2, {{2, Bn('B', 1048)}}),
               now += 1'000);
  BOOST_REQUIRE(bob.isEstablished(aA, 72));
  BOOST_REQUIRE_EQUAL(bobH->buffered, 2048u);
  BOOST_TEST(bobL.abuses.empty());

  // Malicious peer ignores MAX_DATA = 2048 and sends 1 more IN-ORDER byte (msg 3)!
  bob.onPacket(aA, Rudp::KEY_V1_CHANNEL,
               forgeChannelBody(72, tok, 0, 3, {{3, Bn('C', 1)}}),
               now += 1'000);

  // Must be closed immediately BEFORE delivering msg 3 to bobH!
  BOOST_TEST(!bob.isEstablished(aA, 72));
  BOOST_TEST(bob.channelCount(aA) == 0u);
  BOOST_TEST(bobH->buffered == 2048u); // 2049th byte was NEVER delivered!
  BOOST_REQUIRE(bobH->closed);
  BOOST_REQUIRE(bobH->closedReason.has_value());
  BOOST_TEST(static_cast<int>(*bobH->closedReason) ==
             static_cast<int>(Rudp::CloseReason::REORDER_BREACH));
  BOOST_REQUIRE_EQUAL(bobL.abuses.size(), 1u);
  BOOST_TEST(static_cast<int>(bobL.abuses[0].signal) ==
             static_cast<int>(Rudp::AbuseSignal::REORDER_CAP_BREACH));
}

// Regression (Scan #2 L1): Zero-Window Probe (ZWP) backoff must NOT reset
// zwpCount when the probe itself puts ackElicitingInFlight > 0; consecutive
// ZWP intervals while rwnd stays 0 must back off exponentially (100ms -> 200ms
// -> 400ms -> 800ms -> 1600ms -> 2000ms) and reset once the window reopens.
BOOST_AUTO_TEST_CASE(TestRudpZwpBacksOffExponentiallyAndResetsOnReopen) {
  minx::RudpConfig cfg;
  cfg.baseTickInterval = std::chrono::milliseconds(10);
  cfg.rngSeed = 0x6201;
  TestListener aliceL;
  Rudp alice(&aliceL, cfg);

  cfg.rngSeed = 0x6202;
  TestListener bobL;
  struct WindowHolder : TestChannelHandler {
    size_t buffered = 0;
    size_t cap = 2048;
    void onOpened() override {
      TestChannelHandler::onOpened();
      rudp()->updateReceiveBuffer(peer(), channelId(), 0, cap);
    }
    void onReliableMessage(const Bytes& m) override {
      TestChannelHandler::onReliableMessage(m);
      buffered += m.size();
      rudp()->updateReceiveBuffer(peer(), channelId(), buffered, cap);
    }
    void drainAll() {
      buffered = 0;
      rudp()->updateReceiveBuffer(peer(), channelId(), 0, cap);
    }
  };
  std::shared_ptr<WindowHolder> bobH;
  bobL.handlerFactory = [&](const SockAddr&, uint32_t) {
    bobH = std::make_shared<WindowHolder>();
    return bobH;
  };
  Rudp bob(&bobL, cfg);

  const SockAddr aA = makeAddr(41311), bA = makeAddr(41312);
  FakeWire wire(alice, aliceL, bob, bobL, aA, bA);

  uint64_t now = 10'000;
  alice.tick(now);
  bob.tick(now);

  // Establish channel and fill Bob's 2048-byte window, plus queue a blocked msg.
  BOOST_REQUIRE(aliceL.push(alice, bA, 73, Bn('A', 1024), true));
  alice.flush();
  wire.deliverAll(now += 1'000);
  BOOST_REQUIRE(alice.isEstablished(bA, 73));
  BOOST_REQUIRE(bob.isEstablished(aA, 73));
  BOOST_REQUIRE(alice.push(bA, 73, Bn('B', 1024), true));
  BOOST_REQUIRE(alice.push(bA, 73, Bn('C', 512), true)); // blocked by rwnd==0
  alice.flush();
  wire.deliverAll(now += 1'000);
  bob.tick(now += 10'000);
  wire.deliverAll(now += 1'000);

  // Confirm Bob received 2048 B and Alice's 3rd msg is blocked with 0 in flight.
  BOOST_REQUIRE_EQUAL(bobH->buffered, 2048u);
  const auto st0 = alice.transportStatsFor(bA, 73);
  BOOST_REQUIRE(st0.has_value());
  BOOST_REQUIRE_EQUAL(st0->bytesInFlight, 0u);
  wire.clearQueue();

  // Record timestamps of 4 consecutive ZWP probes while Bob keeps rwnd == 0.
  std::vector<uint64_t> zwpTimes;
  for (int step = 0; step < 300 && zwpTimes.size() < 4; ++step) {
    now += 10'000; // 10ms steps
    alice.tick(now);
    if (!wire.queue.empty()) {
      zwpTimes.push_back(now);
      wire.deliverAll(now); // Bob immediately ACKs the probe (still rwnd == 0)
    }
    bob.tick(now);
    wire.deliverAll(now);
  }

  BOOST_REQUIRE_EQUAL(zwpTimes.size(), 4u);
  const uint64_t gap1 = zwpTimes[1] - zwpTimes[0]; // expected ~200ms
  const uint64_t gap2 = zwpTimes[2] - zwpTimes[1]; // expected ~400ms
  const uint64_t gap3 = zwpTimes[3] - zwpTimes[2]; // expected ~800ms
  BOOST_TEST((gap1 >= 180'000u && gap1 <= 240'000u), "gap1=" << gap1);
  BOOST_TEST((gap2 >= 360'000u && gap2 <= 440'000u), "gap2=" << gap2);
  BOOST_TEST((gap3 >= 760'000u && gap3 <= 860'000u), "gap3=" << gap3);

  // Now Bob drains his buffer -> window reopens, msg C is delivered, and
  // zwpCount must reset back to 0! Verify by refilling Bob's window and
  // checking the next ZWP fires promptly (~100ms, NOT ~1600ms).
  bobH->drainAll();
  wire.deliverAll(now += 1'000);
  alice.tick(now += 10'000);
  wire.deliverAll(now += 1'000);
  BOOST_REQUIRE_EQUAL(bobH->buffered, 512u);

  // Refill Bob's 2048-byte window (1536 more bytes) + push another blocked msg.
  BOOST_REQUIRE(alice.push(bA, 73, Bn('D', 1024), true));
  BOOST_REQUIRE(alice.push(bA, 73, Bn('E', 512), true));
  BOOST_REQUIRE(alice.push(bA, 73, Bn('F', 512), true)); // blocked again
  alice.flush();
  wire.deliverAll(now += 1'000);
  bob.tick(now += 10'000);
  wire.deliverAll(now += 1'000);
  BOOST_REQUIRE_EQUAL(bobH->buffered, 2048u);
  wire.clearQueue();

  const uint64_t blockedAt = now;
  uint64_t firstResetZwp = 0;
  for (int step = 0; step < 30; ++step) {
    now += 10'000;
    alice.tick(now);
    if (!wire.queue.empty()) {
      firstResetZwp = now;
      break;
    }
  }
  BOOST_REQUIRE(firstResetZwp > 0u);
  const uint64_t resetDelay = firstResetZwp - blockedAt;
  BOOST_TEST(resetDelay <= 150'000u,
             "ZWP backoff did not reset after window reopened: " << resetDelay);
}

BOOST_AUTO_TEST_SUITE_END()
