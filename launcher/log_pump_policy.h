// Reusable bounded line-sanitizing, dual-token-bucket rate-limiting, and bounded-ring log-pump policy (C++20,
// header-only, OS-neutral).
//
// Prevents hostile sandboxed helpers from growing supervisor memory, injecting terminal escape sequences, or
// flooding logs on Linux, macOS, and Windows:
//   - Bytes outside printable ASCII (0x20..0x7e) and '\t' are escaped as `\xNN`.
//   - Escaped lines exceeding `max_line` are truncated and suffixed with " [cut]" (remaining bytes until '\n' dropped).
//   - Lines are admitted only if BOTH the per-stream and global token buckets have enough tokens; both buckets are
//     refilled and checked before either is charged, so a rejected line costs zero tokens.
//   - Dropped lines are counted and reported as "[<kind>] N line(s) dropped (log rate limit)\n" on the next admitted
//     line or stream EOF.
#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace confine {

struct LogPumpLimits {
  size_t max_line = 512;                     // max escaped bytes per line, prefix and " [cut]\n" excluded
  double stream_rate = 2048.0;               // bytes per second per helper stream
  double stream_burst = 32768.0;             // burst capacity in bytes per helper stream
  double total_rate = 8192.0;                // bytes per second across all helper streams
  double total_burst = 131072.0;             // burst capacity in bytes across all helper streams
  size_t max_read_per_wake = size_t{1} << 20;  // per-wake drain fairness cap (1 MiB)
};

// Monotonic byte-cost token bucket. Accepts an explicit `time_point` so unit tests are deterministic.
class TokenBucket {
 public:
  using Clock = std::chrono::steady_clock;

  TokenBucket(double rate, double burst, Clock::time_point now = Clock::now()) noexcept
      : rate_(std::max(0.0, rate)), burst_(std::max(0.0, burst)), tokens_(burst_), last_(now) {}

  [[nodiscard]] bool has(double cost, Clock::time_point now) noexcept {
    if (now > last_) {
      const double elapsed = std::chrono::duration<double>(now - last_).count();
      tokens_ = std::min(burst_, tokens_ + elapsed * rate_);
      last_ = now;
    }
    return tokens_ >= cost;
  }

  void take(double cost) noexcept { tokens_ = std::max(0.0, tokens_ - std::max(0.0, cost)); }

  [[nodiscard]] double tokens() const noexcept { return tokens_; }

 private:
  double rate_;
  double burst_;
  double tokens_;
  Clock::time_point last_;
};

// Fixed-capacity in-memory ring of recent admitted log lines bounded by both line count and total byte size.
class BoundedLogRing {
 public:
  BoundedLogRing(size_t max_lines, size_t max_bytes) noexcept
      : max_lines_(max_lines), max_bytes_(max_bytes) {}

  void push(std::string line) {
    if (max_lines_ == 0 || max_bytes_ == 0) return;
    if (line.size() > max_bytes_) {
      lines_.clear();
      total_bytes_ = 0;
      line.resize(max_bytes_);
      total_bytes_ = line.size();
      lines_.push_back(std::move(line));
      return;
    }
    while (!lines_.empty() && (lines_.size() >= max_lines_ || total_bytes_ + line.size() > max_bytes_)) {
      total_bytes_ -= lines_.front().size();
      lines_.pop_front();
    }
    total_bytes_ += line.size();
    lines_.push_back(std::move(line));
  }

  [[nodiscard]] size_t size() const noexcept { return lines_.size(); }
  [[nodiscard]] size_t total_bytes() const noexcept { return total_bytes_; }
  [[nodiscard]] bool empty() const noexcept { return lines_.empty(); }

  [[nodiscard]] std::vector<std::string> snapshot() const {
    return std::vector<std::string>(lines_.begin(), lines_.end());
  }

  void clear() noexcept {
    lines_.clear();
    total_bytes_ = 0;
  }

 private:
  size_t max_lines_;
  size_t max_bytes_;
  size_t total_bytes_ = 0;
  std::deque<std::string> lines_;
};

// Per-helper log stream state: escapes bytes, enforces max_line, applies stream + total token buckets, and tracks
// dropped-line counts.
class LogStreamFilter {
 public:
  using Clock = TokenBucket::Clock;

  LogStreamFilter(std::string kind, const LogPumpLimits& limits, Clock::time_point now = Clock::now(),
                  bool strip_cr = true)
      : prefix_("[" + std::move(kind) + "] "),
        max_line_(limits.max_line),
        strip_cr_(strip_cr),
        bucket_(limits.stream_rate, limits.stream_burst, now) {}

  template <typename EmitFn>
  void feed(std::string_view chunk, TokenBucket& total, Clock::time_point now, EmitFn&& emit) {
    static constexpr char kHex[] = "0123456789abcdef";
    for (char raw : chunk) {
      const auto c = static_cast<unsigned char>(raw);
      if (strip_cr_ && c == '\r') continue;
      if (c == '\n') {
        flush_line(total, now, emit);
        continue;
      }
      if (cut_) continue;
      const bool plain = (c >= 0x20U && c < 0x7fU) || c == '\t';
      const size_t need = plain ? 1U : 4U;
      if (line_.size() + need > max_line_) {
        cut_ = true;
        continue;
      }
      if (plain) {
        line_.push_back(static_cast<char>(c));
      } else {
        const std::array<char, 4> esc{'\\', 'x', kHex[c >> 4U], kHex[c & 15U]};
        line_.append(esc.data(), esc.size());
      }
    }
  }

  template <typename EmitFn>
  void flush_line(TokenBucket& total, Clock::time_point now, EmitFn&& emit) {
    if (line_.empty() && !cut_) return;
    std::string out = prefix_;
    out += line_;
    if (cut_) out += " [cut]";
    out += '\n';
    line_.clear();
    cut_ = false;

    const auto cost = static_cast<double>(out.size());
    // Refill and check both buckets before consuming from either so denied lines spend zero tokens.
    const bool own_ok = bucket_.has(cost, now);
    const bool total_ok = total.has(cost, now);
    if (!own_ok || !total_ok) {
      ++dropped_;
      return;
    }
    bucket_.take(cost);
    total.take(cost);
    if (dropped_ != 0) {
      emit(dropped_note());
      dropped_ = 0;
    }
    emit(out);
  }

  template <typename EmitFn>
  void finish(TokenBucket& total, Clock::time_point now, EmitFn&& emit) {
    flush_line(total, now, emit);
    if (dropped_ != 0) {
      emit(dropped_note());
      dropped_ = 0;
    }
  }

  [[nodiscard]] uint64_t dropped() const noexcept { return dropped_; }
  [[nodiscard]] const std::string& prefix() const noexcept { return prefix_; }

 private:
  [[nodiscard]] std::string dropped_note() const {
    return prefix_ + std::to_string(dropped_) + (dropped_ == 1 ? " line" : " lines") +
           " dropped (log rate limit)\n";
  }

  std::string prefix_;
  size_t max_line_;
  bool strip_cr_;
  std::string line_;
  bool cut_ = false;
  uint64_t dropped_ = 0;
  TokenBucket bucket_;
};

}  // namespace confine
