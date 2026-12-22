#ifndef MINX_MOCK_H
#define MINX_MOCK_H

#include <minx/minx.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace minx_test {

// Looks at `cond` until it is true or `limit` passes. The limit only bounds a
// failure, so it is generous. The first looks come quickly after each other.
template <class F>
bool waitUntil(F&& cond, std::chrono::steady_clock::duration limit =
                           std::chrono::seconds(60)) {
  const auto end = std::chrono::steady_clock::now() + limit;
  std::chrono::steady_clock::duration pause = std::chrono::microseconds(50);
  for (;;) {
    if (cond())
      return true;
    if (std::chrono::steady_clock::now() >= end)
      return false;
    std::this_thread::sleep_for(pause);
    pause = std::min<std::chrono::steady_clock::duration>(
      pause * 2, std::chrono::milliseconds(2));
  }
}

class MinxMockListener : public minx::MinxListener {
public:
  struct Stats {
    std::atomic<int> init{0}, message{0}, getInfo{0}, info{0};
    std::atomic<int> proveWork{0}, extension{0}, application{0};
  } stats;

  std::function<bool(const minx::SockAddr&)> onIsConnected;
  std::function<void(const minx::SockAddr&, const minx::MinxInit&)> onInit;
  std::function<void(const minx::SockAddr&, const minx::MinxMessage&)>
    onMessage;
  std::function<void(const minx::SockAddr&, const minx::MinxGetInfo&)>
    onGetInfo;
  std::function<void(const minx::SockAddr&, const minx::MinxInfo&)> onInfo;
  std::function<void(const minx::SockAddr&, const minx::MinxProveWork&, int)>
    onProveWork;
  std::function<void(const minx::SockAddr&, const minx::Bytes&)> onExtension;
  std::function<void(const minx::SockAddr&, uint8_t, const minx::Bytes&)>
    onApplication;

  // The sender of MinxMockFixture::fence(). Its packet passes all filters.
  std::atomic<uint16_t> fencePort{0};
  std::atomic<int> fences{0};
  bool isFence(const minx::SockAddr& addr) const {
    return fencePort != 0 && addr.port() == fencePort;
  }

  bool isConnected(const minx::SockAddr& addr) override {
    if (isFence(addr))
      return true;
    return onIsConnected ? onIsConnected(addr) : false;
  }
  void incomingInit(const minx::SockAddr& addr,
                    const minx::MinxInit& msg) override {
    stats.init++;
    if (onInit)
      onInit(addr, msg);
  }
  void incomingMessage(const minx::SockAddr& addr,
                       const minx::MinxMessage& msg) override {
    stats.message++;
    if (onMessage)
      onMessage(addr, msg);
  }
  void incomingGetInfo(const minx::SockAddr& addr,
                       const minx::MinxGetInfo& msg) override {
    stats.getInfo++;
    if (onGetInfo)
      onGetInfo(addr, msg);
  }
  void incomingInfo(const minx::SockAddr& addr,
                    const minx::MinxInfo& msg) override {
    stats.info++;
    if (onInfo)
      onInfo(addr, msg);
  }
  void incomingProveWork(const minx::SockAddr& addr,
                         const minx::MinxProveWork& msg, int diff) override {
    stats.proveWork++;
    if (onProveWork)
      onProveWork(addr, msg, diff);
  }
  void handleExtension(const minx::SockAddr& addr, const minx::Bytes& data) {
    stats.extension++;
    if (onExtension)
      onExtension(addr, data);
  }
  void incomingApplication(const minx::SockAddr& addr, const uint8_t code,
                           const minx::Bytes& data) override {
    if (isFence(addr)) {
      ++fences;
      return;
    }
    stats.application++;
    if (onApplication)
      onApplication(addr, code, data);
  }
};

struct TestNode {
  std::string name;
  minx::IOContext netio;
  minx::IOContext taskio;
  minx::SockAddr addr;
  minx::Hash key;

  MinxMockListener listener;
  std::unique_ptr<minx::Minx> minx;

  TestNode(std::string n, std::string ip, uint16_t port);
  TestNode(std::string n, std::string ip, uint16_t port,
           const minx::MinxConfig& config);
  ~TestNode();

  void createServerPoWEngine(bool useDataset);

  void createClientPoWEngine(const minx::Hash& targetKey, bool useDataset);

  void createPoWEngine(const minx::Hash& engineKey,
                       const std::string& logLabel);

  void startNetwork(int minDiff = 1);
  uint16_t boundPort() const { return boundPort_; }

  void startFull(bool useDataset, int minDiff = 1) {
    createServerPoWEngine(useDataset);
    startNetwork(minDiff);
  }

  // Runs the handlers that are ready. Returns true if there was one.
  bool poll();
  void processPoW();

private:
  uint16_t boundPort_ = 0;
};

struct MinxMockFixture {

  std::vector<TestNode*> activeNodes;

  MinxMockFixture();
  ~MinxMockFixture();

  void registerNode(TestNode& node);
  // One round of all nodes. Returns true if there was work.
  bool pollAll();
  void waitForCondition(std::function<bool()> predicate, int timeoutSecs = 5);

  // Returns when `node` has handled all that was sent to it before the call. A
  // packet that did not come through by then was dropped, and is not late.
  void fence(TestNode& node);

  minx::MinxProveWork mineValidPoW(TestNode& miner, const minx::Hash& targetKey,
                                   int diff, uint64_t spassword);
};

} // namespace minx_test

#endif