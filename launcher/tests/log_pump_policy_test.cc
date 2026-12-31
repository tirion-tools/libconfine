// Unit tests for launcher/log_pump_policy.h: LogPumpLimits, TokenBucket, BoundedLogRing, and LogStreamFilter.
#include <chrono>
#include <cstdio>
#include <string>
#include <vector>

#include "log_pump_policy.h"

namespace {

int g_failures = 0;

void check(bool ok, const char* name) {
  if (ok) {
    std::printf("ok   %s\n", name);
  } else {
    std::fprintf(stderr, "FAIL %s\n", name);
    ++g_failures;
  }
}

using Clock = confine::TokenBucket::Clock;

void test_escape_and_line_cut() {
  const auto t0 = Clock::now();
  confine::LogPumpLimits lim;
  lim.max_line = 12;
  confine::TokenBucket total(lim.total_rate, lim.total_burst, t0);
  confine::LogStreamFilter filter("mail", lim, t0);

  std::vector<std::string> emitted;
  auto emit = [&](const std::string& s) { emitted.push_back(s); };

  // ESC sequence must be escaped as \x1b, CR stripped, tab preserved.
  filter.feed("hi\t\x1b[31m\r\n", total, t0, emit);
  check(emitted.size() == 1 && emitted[0] == "[mail] hi\t\\x1b[31m\n", "escapes ANSI CSI and preserves tab");

  // Overlong line is cut at max_line and suffixed with " [cut]".
  filter.feed("0123456789abcdef\n", total, t0, emit);
  check(emitted.size() == 2 && emitted[1] == "[mail] 0123456789ab [cut]\n", "cuts overlong line with [cut]");

  // Trailing partial line flushed on finish().
  filter.feed("tail", total, t0, emit);
  check(emitted.size() == 2, "partial line waits for newline or finish");
  filter.finish(total, t0, emit);
  check(emitted.size() == 3 && emitted[2] == "[mail] tail\n", "finish() flushes trailing partial line");
}

void test_rate_limit_and_dual_bucket_fairness() {
  const auto t0 = Clock::now();
  confine::LogPumpLimits lim;
  lim.max_line = 128;
  lim.stream_rate = 100.0;
  lim.stream_burst = 30.0;  // fits one ~16-byte line, rejects the second immediately
  lim.total_rate = 1000.0;
  lim.total_burst = 30.0;

  confine::TokenBucket total(lim.total_rate, lim.total_burst, t0);
  confine::LogStreamFilter s1("a", lim, t0);
  confine::LogStreamFilter s2("b", lim, t0);

  std::vector<std::string> emitted;
  auto emit = [&](const std::string& s) { emitted.push_back(s); };

  // s1 consumes 16 bytes ("[a] 01234567890\n") from both s1 and total (total left = 14).
  s1.feed("01234567890\n", total, t0, emit);
  check(emitted.size() == 1, "first line admitted");

  // s2 wants 16 bytes: s2 has 30, total has only 14 -> rejected, and s2 MUST NOT lose tokens.
  s2.feed("01234567890\n", total, t0, emit);
  check(emitted.size() == 1 && s2.dropped() == 1, "total bucket rejection counts dropped line");

  // Advance 1 second: both buckets refill; next s2 line prints dropped note then line.
  const auto t1 = t0 + std::chrono::seconds(1);
  s2.feed("recovered\n", total, t1, emit);
  check(emitted.size() == 3 && emitted[1] == "[b] 1 line dropped (log rate limit)\n" &&
            emitted[2] == "[b] recovered\n",
        "recovery emits dropped-line summary before next admitted line");

  // Plural dropped note on finish() when multiple lines are dropped.
  s1.feed("aaaaaaaaaaaaaaa\n", total, t1, emit);
  s1.feed("bbbbbbbbbbbbbbb\n", total, t1, emit);
  s1.feed("ccccccccccccccc\n", total, t1, emit);
  const size_t before_finish = emitted.size();
  s1.finish(total, t1, emit);
  check(emitted.size() == before_finish + 1 && emitted.back().find("lines dropped (log rate limit)\n") != std::string::npos,
        "finish() reports remaining dropped lines");
}

void test_bounded_log_ring() {
  confine::BoundedLogRing ring(/*max_lines=*/3, /*max_bytes=*/20);
  ring.push("123456\n");   // 7
  ring.push("abcdef\n");   // 14
  ring.push("ghijkl\n");   // 21 -> evicts first (now 14)
  check(ring.size() == 2 && ring.total_bytes() == 14, "ring evicts oldest to stay within max_bytes");

  ring.push("xy\n");       // 17 (3 lines)
  ring.push("zw\n");       // 4th line -> evicts oldest to stay within max_lines
  const auto snap = ring.snapshot();
  check(snap.size() == 3 && snap[0] == "ghijkl\n" && snap[1] == "xy\n" && snap[2] == "zw\n",
        "ring preserves FIFO order within max_lines");

  // Oversize single entry is clamped to max_bytes.
  ring.push("012345678901234567890123456789");
  check(ring.size() == 1 && ring.total_bytes() == 20, "oversize entry clamped to max_bytes");
}

}  // namespace

int main() {
  test_escape_and_line_cut();
  test_rate_limit_and_dual_bucket_fairness();
  test_bounded_log_ring();
  if (g_failures != 0) std::fprintf(stderr, "%d case(s) failed\n", g_failures);
  return g_failures == 0 ? 0 : 1;
}
