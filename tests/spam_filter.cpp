#include <boost/asio.hpp>
#include <boost/test/unit_test.hpp>
#include <atomic>
#include <chrono>
#include <latch>
#include <minx/filter.h>
#include <thread>
#include <vector>

namespace {

using boost::asio::ip::address;
using boost::asio::ip::make_address;

using namespace minx;

struct SpamFilterFixture {
  static constexpr size_t TEST_WIDTH = 1000;
  static constexpr size_t TEST_DEPTH = 3;
  static constexpr uint32_t TEST_THRESHOLD = 5;
  static constexpr int ROTATION_SEC = 60;
  static constexpr int PASSING_CAPACITY = TEST_THRESHOLD * TEST_DEPTH;

  std::unique_ptr<SpamFilter> filter;
  std::chrono::steady_clock::time_point mockClock;

  SpamFilterFixture() {
    filter = std::make_unique<SpamFilter>(TEST_WIDTH, TEST_DEPTH,
                                          TEST_THRESHOLD, ROTATION_SEC);
    mockClock = std::chrono::steady_clock::now();
  }

  void advanceTime(int seconds) { mockClock += std::chrono::seconds(seconds); }

  void spam(const std::string& ip_str, int count) {
    address addr = make_address(ip_str);
    for (int i = 0; i < count; ++i) {
      filter->updateAndCheck(addr, &mockClock);
    }
  }

  bool check(const std::string& ip_str) {
    return filter->updateAndCheck(make_address(ip_str), &mockClock);
  }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(SpamFilterSuite, SpamFilterFixture)

BOOST_AUTO_TEST_CASE(TestBelowThreshold) {
  std::string ip = "192.168.1.1";
  for (int i = 0; i < PASSING_CAPACITY; ++i) {
    BOOST_TEST(check(ip) == false, "Packet " << i + 1 << " should pass");
  }
}

BOOST_AUTO_TEST_CASE(TestAboveThreshold) {
  std::string ip = "192.168.1.1";
  spam(ip, PASSING_CAPACITY);
  BOOST_TEST(check(ip) == true, "Packet Capacity+1 should drop");
}

BOOST_AUTO_TEST_CASE(TestIPv4_IPv6_Independence) {
  std::string ipv4 = "192.168.1.1";
  std::string ipv6 = "2001:db8::1";
  spam(ipv4, PASSING_CAPACITY + 1);
  BOOST_TEST(check(ipv4) == true, "IPv4 should be blocked");
  BOOST_TEST(check(ipv6) == false,
             "IPv6 address should not be affected by IPv4 spam");
}

BOOST_AUTO_TEST_CASE(TestRotationRetention) {
  std::string ip = "10.0.0.5";
  int half_load = PASSING_CAPACITY / 2;
  spam(ip, half_load);
  BOOST_TEST(check(ip) == false);
  advanceTime(ROTATION_SEC + 1);
  BOOST_TEST(check(ip) == false, "Packet after rotation should pass");
  int remaining_to_fill = PASSING_CAPACITY - half_load;
  spam(ip, remaining_to_fill);
  BOOST_TEST(check(ip) == true,
             "Accumulated history in Older bucket should trigger block");
}

BOOST_AUTO_TEST_CASE(TestExpiration) {
  std::string ip = "10.0.0.5";
  spam(ip, PASSING_CAPACITY + 5);
  BOOST_TEST(check(ip) == true);
  advanceTime(ROTATION_SEC + 1);
  BOOST_TEST(check(ip) == true);
  advanceTime(ROTATION_SEC + 1);
  BOOST_TEST(check(ip) == false, "After two rotations, the ban should expire");
}

BOOST_AUTO_TEST_CASE(TestHotInOldPersistsToNew) {
  std::string ip = "10.0.0.99";
  spam(ip, PASSING_CAPACITY + 1);
  BOOST_TEST(check(ip) == true);
  advanceTime(ROTATION_SEC + 1);
  BOOST_TEST(check(ip) == true);
  advanceTime(ROTATION_SEC + 1);
  BOOST_TEST(check(ip) == false,
             "Ban drops after 2nd rotation because logic short-circuits");
}

BOOST_AUTO_TEST_CASE(TestCounterSaturation) {
  std::string ip = "1.2.3.4";
  int huge_load = 255 * TEST_DEPTH + 100;
  spam(ip, huge_load);
  BOOST_TEST(check(ip) == true);
  BOOST_TEST(check(ip) == true, "Counter should saturate, not wrap");
}

BOOST_AUTO_TEST_CASE(TestDifferentIPs) {
  std::string bad_ip = "6.6.6.6";
  std::string good_ip = "1.1.1.1";
  spam(bad_ip, PASSING_CAPACITY + 1);
  BOOST_TEST(check(bad_ip) == true);
  BOOST_TEST(check(good_ip) == false, "Innocent IP should not be blocked");
}

BOOST_AUTO_TEST_CASE(TestExactThresholdBoundary) {
  std::string ip = "192.168.9.9";
  spam(ip, PASSING_CAPACITY);
  BOOST_TEST(check(ip) == true, "Packet Capacity+1 should drop");
  filter = std::make_unique<SpamFilter>(TEST_WIDTH, TEST_DEPTH, TEST_THRESHOLD,
                                        ROTATION_SEC);
  std::string ip2 = "192.168.10.10";
  spam(ip2, PASSING_CAPACITY - 1);
  BOOST_TEST(check(ip2) == false, "Packet Capacity should still pass");
}

BOOST_AUTO_TEST_CASE(TestSubnetMasking) {
  std::string v4_target = "192.168.50.5";
  std::string v4_neighbor = "192.168.50.200";
  std::string v4_outsider = "192.168.51.5";
  spam(v4_target, PASSING_CAPACITY + 1);
  BOOST_TEST(check(v4_target) == true, "Target should be blocked");
  BOOST_TEST(check(v4_neighbor) == true,
             "Neighbor in same /24 should be blocked");
  BOOST_TEST(check(v4_outsider) == false, "IP in different /24 should pass");
  std::string v6_target = "2001:db8:1:2200::1";
  std::string v6_neighbor = "2001:db8:1:22ff::1";
  std::string v6_outsider = "2001:db8:1:2300::1";
  spam(v6_target, PASSING_CAPACITY + 1);
  BOOST_TEST(check(v6_target) == true, "v6 Target should be blocked");
  BOOST_TEST(check(v6_neighbor) == true,
             "v6 Neighbor in same /56 should be blocked");
  BOOST_TEST(check(v6_outsider) == false, "v6 IP in different /56 should pass");
}

BOOST_AUTO_TEST_CASE(TestDisabledThreshold) {
  SpamFilter disabled(TEST_WIDTH, TEST_DEPTH, 0, ROTATION_SEC);
  address addr = make_address("203.0.113.7");
  for (int i = 0; i < PASSING_CAPACITY * 10; ++i) {
    BOOST_TEST(disabled.updateAndCheck(addr, &mockClock) == false,
               "disabled filter (threshold 0) must never reject");
  }
}

BOOST_AUTO_TEST_CASE(TestNoWraparoundAtCellMax) {
  PacketGuard guard(16, 1, std::numeric_limits<uint16_t>::max());
  address addr = make_address("198.51.100.42");
  for (int i = 0; i < 70000; ++i) {
    guard.check(addr, true);
  }
  BOOST_TEST(guard.check(addr) == true,
             "saturated cell must stay at 0xffff, not wrap to 0");
}

// Concurrent callers share one budget of threshold * depth packets.
BOOST_AUTO_TEST_CASE(TestConcurrentUpdatesAreCounted) {
  constexpr uint16_t threshold = 20000;
  constexpr int depth = 3;
  constexpr int threads = 8;
  constexpr int perThread = threshold * depth / threads;
  static_assert(perThread * threads == threshold * depth);
  SpamFilter shared(TEST_WIDTH, depth, threshold, ROTATION_SEC);
  address addr = make_address("10.20.30.40");
  std::atomic<int> rejected{0};
  std::latch start(threads);
  std::vector<std::thread> pool;
  for (int t = 0; t < threads; ++t) {
    pool.emplace_back([&]() {
      start.arrive_and_wait();
      for (int i = 0; i < perThread; ++i) {
        if (shared.updateAndCheck(addr)) {
          ++rejected;
        }
      }
    });
  }
  for (auto& th : pool) {
    th.join();
  }
  BOOST_TEST(rejected == 0, "no packet within the budget may be rejected");
  BOOST_TEST(shared.updateAndCheck(addr) == true,
             "the packet after the budget must be rejected");
}

// Regression: BucketCache must expire entries on get()/erase() and clear both
// buckets after >= 2 * autoFlipSecs idle, so IPFilter bans and tickets expire
// even with no subsequent writes.
BOOST_AUTO_TEST_CASE(TestBucketCacheAndIPFilterExpireOnIdle) {
  const auto clock = [this]() { return mockClock; };
  BucketCache<uint64_t, int> kv(100, ROTATION_SEC, clock);
  BucketCache<uint64_t, void> ks(100, ROTATION_SEC, clock);
  IPFilter ipFilter(100, ROTATION_SEC, clock);

  const address badIp = make_address("198.51.100.7");
  kv.put(1, 42);
  ks.put(1);
  ipFilter.reportIP(badIp);

  BOOST_TEST(kv.get(1).value_or(0) == 42);
  BOOST_TEST(ks.get(1) == true);
  BOOST_TEST(ipFilter.checkIP(badIp) == true);

  // 2 * autoFlipSecs with no writes at all.
  advanceTime(2 * ROTATION_SEC);

  BOOST_TEST(!kv.get(1).has_value(), "KV entry must expire on get()");
  BOOST_TEST(ks.erase(1) == false, "Set entry must expire on erase()");
  BOOST_TEST(ipFilter.checkIP(badIp) == false,
             "IPFilter ban must expire without further reportIP() calls");
}

// Regression: an idle gap >= 2 * rotationInterval must clear both buckets
// instead of leaving stale counts in the older bucket for another window.
BOOST_AUTO_TEST_CASE(TestLongIdleClearsBothBuckets) {
  const std::string ip = "10.0.0.42";
  spam(ip, PASSING_CAPACITY + 5);
  BOOST_TEST(check(ip) == true);

  advanceTime(ROTATION_SEC * 3);
  BOOST_TEST(check(ip) == false,
             "Stale counts must be cleared after >= 2 rotation intervals");
}

BOOST_AUTO_TEST_SUITE_END()