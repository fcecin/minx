#include <boost/test/unit_test.hpp>
#include <minx/blog.h>
#include <minx/types.h>

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct UtilsFixture {
  UtilsFixture() = default;
  minx::Hash makeHashWithDifficulty(int n) {
    minx::Hash h;
    h.fill(0xFF);
    if (n >= 256) {
      h.fill(0x00);
      return h;
    }
    int byte_idx = n / 8;
    int bit_idx = n % 8;
    for (int i = 0; i < byte_idx; ++i) {
      h[i] = 0x00;
    }
    uint8_t terminator = static_cast<uint8_t>(0x80 >> bit_idx);
    h[byte_idx] = terminator;
    return h;
  }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(UtilsSuite, UtilsFixture)

BOOST_AUTO_TEST_CASE(TestGetDifficulty_AllPrefixes) {
  for (int expected_diff = 0; expected_diff <= 256; ++expected_diff) {
    minx::Hash h = makeHashWithDifficulty(expected_diff);
    int calculated = minx::getDifficulty(h);
    if (calculated != expected_diff) {
      BOOST_TEST_MESSAGE("Failed at expected difficulty: " << expected_diff);
      BOOST_TEST_MESSAGE("Calculated: " << calculated);
      std::stringstream ss;
      ss << std::hex << std::setfill('0');
      for (auto b : h)
        ss << std::setw(2) << (int)b;
      BOOST_TEST_MESSAGE("Hash: " << ss.str());
    }
    BOOST_TEST(calculated == expected_diff);
  }
}

BOOST_AUTO_TEST_CASE(TestGetDifficulty_ByteBoundaries) {
  std::vector<int> boundaries = {0, 8, 16, 24, 32, 40, 48, 56, 64};
  for (int diff : boundaries) {
    minx::Hash h = makeHashWithDifficulty(diff);
    BOOST_TEST(minx::getDifficulty(h) == diff,
               "Failed at byte boundary " << diff);
  }
}

BOOST_AUTO_TEST_CASE(TestGetDifficulty_Word64Boundaries) {
  std::vector<int> boundaries = {64, 128, 192, 256};
  for (int diff : boundaries) {
    minx::Hash h = makeHashWithDifficulty(diff);
    BOOST_TEST(minx::getDifficulty(h) == diff,
               "Failed at 64-bit word boundary " << diff);
  }
}

BOOST_AUTO_TEST_CASE(TestHexConversions) {
  minx::Hash original;
  original.fill(0xAB);

  std::string hex = minx::hashToString(original);
  BOOST_TEST(hex.size() == 64);
  BOOST_TEST(hex.substr(0, 2) == "ab");

  minx::Hash restored;
  minx::stringToHash(restored, hex);
  BOOST_TEST(original == restored);

  minx::Bytes b;
  b.resize(64);
  minx::hashToBytes(b, original);
  BOOST_TEST(b.size() == 64);

  minx::Hash fromBytes;
  minx::bytesToHash(fromBytes, b);
  BOOST_TEST(original == fromBytes);

  std::string hexOut;
  hexOut.resize(64);
  minx::hashToString(original, hexOut);
  BOOST_TEST(hexOut == hex);
}

BOOST_AUTO_TEST_CASE(TestSecureHashHasherUsesTrailingBytes) {
  minx::SecureHashHasher hasher;
  minx::Hash a{};
  minx::Hash b{};
  // Both hashes have 64 leading zero bits (high-difficulty PoW solutions) and
  // differ only in their trailing bytes.
  a[31] = 0x01;
  a[24] = 0x11;
  b[31] = 0x02;
  b[24] = 0x22;

  const size_t ha = hasher(a);
  const size_t hb = hasher(b);
  BOOST_TEST(ha != 0u);
  BOOST_TEST(hb != 0u);
  BOOST_TEST(ha != hb);
  BOOST_TEST((ha & 0xFFu) == 0x11u);
  BOOST_TEST((hb & 0xFFu) == 0x22u);
}

BOOST_AUTO_TEST_CASE(TestBlogTurnOffPersistsAcrossSetLevel) {
  blog::turn_off();
  BOOST_TEST(blog::fast_min_level == static_cast<int>(blog::none));

  blog::set_level(blog::trace);
  BOOST_TEST(blog::fast_min_level == static_cast<int>(blog::none));

  blog::turn_on();
  BOOST_TEST(blog::fast_min_level == static_cast<int>(blog::trace));

  // Restore default test log level.
  blog::set_level(blog::default_log_level);
  const char* nullStr = nullptr;
  BOOST_TEST(blog::to_str(nullStr).empty());
}

BOOST_AUTO_TEST_CASE(TestBlogPrintable) {
  BOOST_TEST(blog::printable("/p/\x1b]52;c;x\x07.lua") ==
             "/p/\\x1b]52;c;x\\x07.lua");
  BOOST_TEST(blog::printable("a\nERR b\r") == "a\\nERR b\\r");
  BOOST_TEST(blog::printable("\xC2\x9B"
                             "2J") == "\\xc2\\x9b2J");
  BOOST_TEST(blog::printable("caf\xC3\xA9\tok\xC2") == "caf\xC3\xA9\tok\xC2");
}

// A text from outside stays on its log line, and gives no code to the terminal.
BOOST_AUTO_TEST_CASE(TestConsoleLineTakesNoControlCodeOfAText) {
  blog::init();
  std::ostringstream lines;
  std::streambuf* console = std::cout.rdbuf(lines.rdbuf());
  const std::string name = "/p/x\nERR y\x1b[2J";
  LOGERROR << "bad\nname" << SVAR(name);
  std::cout.rdbuf(console);
  const std::string text = lines.str();
  BOOST_TEST(text.find("bad\\nname") != std::string::npos);
  BOOST_TEST(text.find("/p/x\\nERR y\\x1b[2J") != std::string::npos);
  BOOST_TEST(std::count(text.begin(), text.end(), '\n') == 1);
}

BOOST_AUTO_TEST_SUITE_END()