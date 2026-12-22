#ifndef _MINX_PROXY_MINXPROXY_H_
#define _MINX_PROXY_MINXPROXY_H_

/**
 * MinxProxy — TCP-to-UDP MINX proxy.
 *
 * Owns a TcpServer (client-facing) and a Minx instance (upstream-facing).
 * TCP clients send length-prefixed MINX messages; the proxy rewrites
 * tickets (gpassword/spassword), forwards via UDP, and routes responses
 * back to the originating client.
 *
 * The proxy maintains N independent ticket chains ("channels") with the
 * upstream server.  Each channel does its own GET_INFO handshake to obtain
 * a spendable password.  When a client request needs forwarding, a READY
 * channel spends its ticket, transitions to BUSY, and waits for the
 * server's response (which carries the next ticket).  If no response
 * arrives within channelTimeout, the channel re-handshakes.
 *
 * - GET_INFO from clients is served from cache (never forwarded).
 * - INIT from clients is swallowed (never forwarded).
 * - All other messages are forwarded via a channel with proper tickets.
 *
 * Subclasses can override the filter methods to inspect and reject
 * incoming client messages before they are forwarded upstream.
 * Returning false from a filter closes the client connection.
 *
 * The proxy owns its own io_context and event-loop thread. Callers just
 * construct it and call stop() when done.
 */

#include <minx/csprng.h>
#include <minx/minx.h>
#include <minx/powengine.h>
#include <minx/proxy/tcp_server.h>

#include <boost/asio.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <memory>
#include <thread>
#include <unordered_map>
#include <vector>

namespace minx {

inline MinxConfig defaultProxyMinxConfig() {
  MinxConfig cfg;
  cfg.trustLoopback = true;
  cfg.spamThreshold = 65535;
  return cfg;
}

struct MinxProxyConfig {
  /** Maximum simultaneous TCP client connections. */
  size_t maxClients = 1000;

  /** Number of independent ticket channels to the upstream server. */
  size_t numChannels = 8;

  /** How long a request waits for its response. */
  std::chrono::milliseconds channelTimeout = std::chrono::seconds(10);

  /** How long a channel waits for the ticket in a response. A server can leave
   *  a request with no response. After this time the channel gets a ticket with
   *  a new handshake, and the request goes on waiting. */
  std::chrono::milliseconds ticketWait = std::chrono::seconds(2);

  /** Age at which the ticket of an idle channel is replaced. A MINX node keeps
   *  a ticket that it gave for at least 60 s, and drops a message that spends
   *  an older one. */
  std::chrono::milliseconds ticketRefresh = std::chrono::seconds(30);

  /** Sweep interval for checking channel timeouts and cleaning queues. */
  std::chrono::milliseconds sweepInterval = std::chrono::seconds(1);

  /** Maximum queued requests waiting for a channel (0 = unlimited). */
  size_t maxQueueSize = 0;

  /** Maximum queued requests from one client connection (0 = unlimited). */
  size_t maxQueuePerClient = 256;

  /** Simulated packet loss in basis points (0 = none, 10000 = 100%).
   *  For testing only. Uses evenly-spaced drops with exact math:
   *  expectedDeliveries(N, packetLossBps) gives the precise count. */
  uint16_t packetLossBps = 0;

  /** Minx configuration for the upstream connection.
   *  The proxy multiplexes many TCP clients onto one UDP upstream, so
   *  the spam threshold is maximized to avoid self-rate-limiting. */
  MinxConfig minxConfig = defaultProxyMinxConfig();

  /** Whether to use full RandomX dataset (true) or cache-only (false)
   *  for PoW verification. Full dataset uses ~2GB RAM but verifies faster.
   *  Only relevant if verifyProveWork() is called. */
  bool powFullDataset = true;
};

static constexpr size_t BASIS_POINTS = 10000;

/**
 * Given N packets sent with the given loss rate, returns exactly how many
 * will be delivered. Matches the proxy emulator's evenly-spaced drop pattern.
 */
inline size_t expectedDeliveries(size_t packetsSent, uint16_t lossBps) {
  if (lossBps == 0 || packetsSent == 0)
    return packetsSent;
  size_t fullWindows = packetsSent / BASIS_POINTS;
  size_t remainder = packetsSent % BASIS_POINTS;
  size_t drops = fullWindows * lossBps + remainder * lossBps / BASIS_POINTS;
  return packetsSent - drops;
}

class MinxProxy : public TcpServerHandler, public MinxListener {
public:
  MinxProxy(const boost::asio::ip::tcp::endpoint& listenEp,
            const boost::asio::ip::udp::endpoint& upstreamEp,
            const MinxProxyConfig& config = {});

  virtual ~MinxProxy();

  /** Stop the proxy synchronously. Joins the event-loop thread. */
  void stop();

  // Diagnostic / observability getters: intentionally read underlying
  // containers directly instead of maintaining shadow atomic counters that
  // can drift from container state (WONTFIX).
  size_t clientCount() const { return server_.clientCount(); }
  bool hasCachedInfo() const { return !cachedInfo_.empty(); }
  size_t pendingCount() const { return pendingResponses_.size(); }
  size_t queuedCount() const { return queued_.load(); }
  uint16_t port() const { return server_.port(); }
  size_t readyChannelCount() const;

  /** Make one sweep now, and return when it is done. For tests. */
  void _testSweep();

  /**
   * Verify a PoW solution by computing the RandomX hash and comparing.
   * Lazy-initializes the PoW engine on first call using the upstream server
   * key (from cached INFO). Returns false if the engine is not ready yet
   * (no INFO received) or the hash doesn't match.
   */
  bool verifyProveWork(const MinxProveWork& msg);

protected:
  // Return true to forward, false to drop and close the connection.
  //
  // WARNING (subclassing): MinxProxy starts its IO thread in its base
  // constructor and joins it in ~MinxProxy(). Because these hooks are
  // dispatched from that thread, any subclass overriding them MUST call stop()
  // at the start of its own destructor (before derived members are destroyed)
  // and must not assume derived members are already constructed if traffic
  // arrives during construction.
  virtual bool filterMessage(const TcpSessionPtr& /*session*/,
                             const MinxMessage& /*msg*/) {
    return true;
  }
  virtual bool filterProveWork(const TcpSessionPtr& /*session*/,
                               const MinxProveWork& /*msg*/) {
    return true;
  }

private:
  void onConnect(const TcpSessionPtr& session) override;
  void onMessage(const TcpSessionPtr& session, const uint8_t* data,
                 size_t len) override;
  void onDisconnect(const TcpSessionPtr& session) override;

  bool isConnected(const SockAddr& addr) override;
  bool delegateProveWork(const SockAddr& addr,
                         const MinxProveWork& msg) override;
  void incomingInit(const SockAddr& addr, const MinxInit& msg) override;
  void incomingMessage(const SockAddr& addr, const MinxMessage& msg) override;
  void incomingGetInfo(const SockAddr& addr, const MinxGetInfo& msg) override;
  void incomingInfo(const SockAddr& addr, const MinxInfo& msg) override;
  void incomingProveWork(const SockAddr& addr, const MinxProveWork& msg,
                         int difficulty) override;
  struct Channel {
    enum class State {
      IDLE,
      HANDSHAKING,
      READY,
      BUSY
    };
    State state = State::IDLE;
    uint64_t spendable = 0;     // server's gpassword we can spend next
    uint64_t sentGPassword = 0; // the gpassword we sent, for correlation
    std::chrono::steady_clock::time_point sentAt;
    std::chrono::steady_clock::time_point readyAt; // when `spendable` came
  };

  void handshakeChannel(size_t idx);
  size_t findReadyChannel() const;
  void onChannelReady(size_t idx, uint64_t newSpendable);
  void tryProcessQueue();

  void parseAndForward(const TcpSessionPtr& session, const uint8_t* data,
                       size_t len);
  void forwardMessage(const TcpSessionPtr& session, MinxMessage&& msg);
  void forwardProveWork(const TcpSessionPtr& session, MinxProveWork&& msg);
  void buildAndSendInfo(const TcpSessionPtr& session, uint64_t clientGPassword);
  void scheduleSweep();
  void sweep();

  boost::asio::io_context io_;
  MinxProxyConfig config_;
  boost::asio::executor_work_guard<boost::asio::io_context::executor_type>
    workGuard_;
  SockAddr upstreamAddr_;
  Minx minx_;
  TcpServer server_;
  boost::asio::steady_timer sweepTimer_;

  std::vector<uint8_t> cachedInfo_;
  Hash upstreamSkey_{};
  Hash powEngineKey_{};
  std::unique_ptr<PoWEngine> powEngine_;
  std::vector<Channel> channels_;

  struct PendingInfo {
    TcpSessionPtr client;
    uint64_t clientGPassword;
    size_t channelIdx;
    uint8_t msgType;
    std::chrono::steady_clock::time_point sentAt =
      std::chrono::steady_clock::now();
  };
  std::unordered_map<uint64_t, PendingInfo> pendingResponses_;

  struct QueuedRequest {
    TcpSessionPtr client;
    uint64_t clientGPassword;
    std::vector<uint8_t> data;
  };
  std::deque<QueuedRequest> queue_;
  std::unordered_map<const TcpSession*, size_t> queuedPerClient_;
  std::atomic<size_t> queued_{0};
  void dequeued(const TcpSessionPtr& client);

  Csprng rng_;

  static constexpr uint64_t LOSS_BIT = uint64_t(1) << 63;
  size_t lossFwdCount_ = 0;
  size_t lossRetCount_ = 5000;
  bool shouldDropForward();
  uint64_t generateProxyGPassword();

  std::thread thread_;
  std::atomic<bool> running_{false};
};

} // namespace minx

#endif
