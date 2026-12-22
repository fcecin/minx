#include <boost/test/unit_test.hpp>

#include <minx/minx.h>
#include <minx/powengine.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <span>
#include <thread>

BOOST_AUTO_TEST_SUITE(PoWEngineSuite)

// vmsToKeep < 1 selects the default pool size.
BOOST_AUTO_TEST_CASE(TestDefaultPoolKeepsReleasedVM) {
  std::array<uint8_t, 32> key{};
  key[0] = 0x42;
  PoWEngine engine(std::span<const uint8_t>(key), /*full_mem=*/false,
                   /*vmsToKeep=*/0);
  BOOST_REQUIRE(engine.initialize(1));

  auto first = engine.acquireVM();
  BOOST_REQUIRE(first);
  engine.releaseVM(first);
  auto second = engine.acquireVM();
  BOOST_REQUIRE(second);
  BOOST_TEST(second == first, "the pooled VM must be reused");
}

// Regression: destroying a queued PoWEngine before workerLoop pops it must not
// throw an uncaught exception (std::terminate) on the worker thread.
BOOST_AUTO_TEST_CASE(TestDestroyQueuedPoWEngineDoesNotCrash) {
  minx::MinxListener listener;
  minx::Minx m(&listener);
  m.setUseDataset(false);

  minx::Hash k1{}, k2{}, k3{};
  k1[0] = 0x01;
  k2[0] = 0x02;
  k3[0] = 0x03;

  m.createPoWEngine(k1);
  m.createPoWEngine(k2);
  BOOST_TEST(m.destroyPoWEngine(k2) == true);
  m.createPoWEngine(k3);

  // Two debug builds of a RandomX cache take over 10 s on a busy machine.
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
  while (!m.checkPoWEngine(k3) &&
         std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  BOOST_TEST(m.checkPoWEngine(k3) == true);
  BOOST_TEST(m.getPoWEngine(k2) == nullptr);
}

// Regression: initialize() failure must preserve error_message_ (not wipe it in
// cleanup()), and RandomXVMReleaser must be non-copyable/non-movable.
BOOST_AUTO_TEST_CASE(TestInitializeErrorPreservesMessageAndReleaserNonCopyable) {
  static_assert(!std::is_copy_constructible_v<RandomXVMReleaser>);
  static_assert(!std::is_copy_assignable_v<RandomXVMReleaser>);
  static_assert(!std::is_move_constructible_v<RandomXVMReleaser>);
  static_assert(!std::is_move_assignable_v<RandomXVMReleaser>);

  std::array<uint8_t, 32> key{};
  key[0] = 0x99;
  PoWEngine engine(std::span<const uint8_t>(key), /*full_mem=*/false);
  engine.stop();
  BOOST_TEST(engine.initialize(1) == false);
  BOOST_TEST(engine.hasError() == true);
  BOOST_TEST(!engine.getErrorMessage().empty());
}

BOOST_AUTO_TEST_SUITE_END()
