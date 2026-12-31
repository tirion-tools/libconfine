// Linear handle ownership and safe async I/O primitives for sandboxed helper supervisors (C++20, header-only).
//
// - confine::UniqueFd (POSIX): move-only file descriptor RAII with no implicit conversion to `int`.
// - confine::UntrustedPeerHandle: opaque wrapper around wire `uint64_t` handle values with NO implicit conversion
//   to `void*`, `HANDLE`, `int`, or `uintptr_t` — prevents ISO-01 (passing forged peer integers to OS primitives)
//   at compile time.
// - confine::BrokerHandleRegistry: thread-safe linear registry of handles explicitly minted/duplicated by the local
//   broker; the only way to convert an UntrustedPeerHandle into a verified local handle integer.
// - confine::BasicDrainedOverlapped / confine::DrainedOverlapped (Win32): non-copyable, non-movable OVERLAPPED RAII
//   guaranteeing CancelIoEx + synchronous GetOverlappedResult(..., TRUE) drain before scope exit — prevents DEF-01
//   at compile time.
#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <mutex>
#include <optional>
#include <type_traits>
#include <unordered_set>
#include <utility>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace confine {

#if !defined(_WIN32)
// Move-only POSIX file descriptor owner. Never implicitly converts to `int`.
class UniqueFd {
 public:
  constexpr UniqueFd() noexcept = default;
  explicit UniqueFd(int fd) noexcept : fd_(fd) {}

  UniqueFd(const UniqueFd&) = delete;
  UniqueFd& operator=(const UniqueFd&) = delete;

  UniqueFd(UniqueFd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
  UniqueFd& operator=(UniqueFd&& other) noexcept {
    if (this != &other) reset(other.release());
    return *this;
  }

  ~UniqueFd() noexcept { reset(); }

  [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }
  explicit operator bool() const noexcept { return valid(); }
  [[nodiscard]] int get() const noexcept { return fd_; }

  [[nodiscard]] int release() noexcept { return std::exchange(fd_, -1); }

  void reset(int new_fd = -1) noexcept {
    if (fd_ >= 0 && fd_ != new_fd) (void)::close(fd_);
    fd_ = new_fd;
  }

  void swap(UniqueFd& other) noexcept { std::swap(fd_, other.fd_); }

 private:
  int fd_ = -1;
};
#endif  // !defined(_WIN32)

// Opaque wrapper for a peer-supplied wire handle integer (e.g. from an IPC frame).
//
// Deliberately provides NO implicit conversion to `void*`, `HANDLE`, `int`, `uintptr_t`, or `uint64_t`:
// callers cannot accidentally pass a forged wire value to `CloseHandle`, `DuplicateHandle`, `MapViewOfFile`,
// or `close` (ISO-01). The value may only be adopted after authenticating it through a broker registry
// (such as `BrokerHandleRegistry::take_verified`) or explicit `verify_and_adopt`.
class UntrustedPeerHandle {
 public:
  constexpr UntrustedPeerHandle() noexcept = default;

  [[nodiscard]] static constexpr UntrustedPeerHandle from_wire(uint64_t raw) noexcept {
    return UntrustedPeerHandle(raw);
  }

  [[nodiscard]] constexpr bool is_zero() const noexcept { return raw_ == 0; }

  // Explicit accessor for wire serialization, logging, or verifier callbacks.
  [[nodiscard]] constexpr uint64_t raw_wire_bits() const noexcept { return raw_; }

  template <typename Verifier>
  [[nodiscard]] auto verify_and_adopt(Verifier&& verifier) const
      noexcept(noexcept(std::forward<Verifier>(verifier)(raw_))) {
    return std::forward<Verifier>(verifier)(raw_);
  }

  friend constexpr bool operator==(UntrustedPeerHandle a, UntrustedPeerHandle b) noexcept = default;

 private:
  explicit constexpr UntrustedPeerHandle(uint64_t raw) noexcept : raw_(raw) {}
  uint64_t raw_ = 0;
};

static_assert(!std::is_convertible_v<UntrustedPeerHandle, void*>);
static_assert(!std::is_convertible_v<UntrustedPeerHandle, int>);
static_assert(!std::is_convertible_v<UntrustedPeerHandle, uintptr_t>);
static_assert(!std::is_convertible_v<UntrustedPeerHandle, uint64_t>);
#if defined(_WIN32)
static_assert(!std::is_convertible_v<UntrustedPeerHandle, HANDLE>);
#endif

// Thread-safe linear registry of handles explicitly duplicated into the current process by its own broker.
// Each registered handle can be taken at most once; any forged, zero, or already-claimed UntrustedPeerHandle
// is rejected without touching OS handles (ISO-01).
class BrokerHandleRegistry {
 public:
  void register_handle(uintptr_t handle) {
    if (handle == 0 || handle == std::numeric_limits<uintptr_t>::max()) return;
    std::lock_guard<std::mutex> lock(mu_);
    handles_.insert(handle);
  }

  [[nodiscard]] bool take_verified(UntrustedPeerHandle untrusted, uintptr_t* out) {
    if (out != nullptr) *out = 0;
    const uint64_t bits = untrusted.raw_wire_bits();
    if (bits == 0 || bits > static_cast<uint64_t>(std::numeric_limits<uintptr_t>::max())) return false;
    const auto candidate = static_cast<uintptr_t>(bits);
    if (candidate == std::numeric_limits<uintptr_t>::max()) return false;
    std::lock_guard<std::mutex> lock(mu_);
    if (handles_.erase(candidate) == 0) return false;
    if (out != nullptr) *out = candidate;
    return true;
  }

  [[nodiscard]] size_t size() const {
    std::lock_guard<std::mutex> lock(mu_);
    return handles_.size();
  }

 private:
  mutable std::mutex mu_;
  std::unordered_set<uintptr_t> handles_;
};

// Generic pinned RAII wrapper for kernel-referenced asynchronous I/O state (e.g. Win32 OVERLAPPED).
//
// Non-copyable and non-movable because the OS holds a pointer to `ov_` while armed. On destruction,
// if an operation is still armed, calls `cancel(handle_, &ov_)` followed unconditionally by
// `drain(handle_, &ov_, &dummy, true)` so the kernel never writes to freed stack/heap memory (DEF-01).
template <typename HandleT, typename OverlappedT, typename CancelFn, typename DrainFn>
class BasicDrainedOverlapped {
 public:
  BasicDrainedOverlapped(CancelFn cancel, DrainFn drain) noexcept
      : cancel_(std::move(cancel)), drain_(std::move(drain)) {}

  BasicDrainedOverlapped(const BasicDrainedOverlapped&) = delete;
  BasicDrainedOverlapped& operator=(const BasicDrainedOverlapped&) = delete;
  BasicDrainedOverlapped(BasicDrainedOverlapped&&) = delete;
  BasicDrainedOverlapped& operator=(BasicDrainedOverlapped&&) = delete;

  ~BasicDrainedOverlapped() noexcept { cancel_and_drain(); }

  // Marks an async operation in flight against `io_handle` and returns the pinned overlapped pointer.
  [[nodiscard]] OverlappedT* arm(HandleT io_handle) noexcept {
    cancel_and_drain();
    handle_ = io_handle;
    armed_ = true;
    return &ov_;
  }

  // Call when the initiating syscall completed synchronously or failed with an error other than IO_PENDING.
  void mark_completed() noexcept { armed_ = false; }

  // Waits for completion and disarms the operation.
  [[nodiscard]] bool wait_and_complete(uint32_t* bytes_out) noexcept {
    if (!armed_) return false;
    uint32_t got = 0;
    const bool ok = drain_(handle_, &ov_, &got, true);
    armed_ = false;
    if (bytes_out != nullptr) *bytes_out = got;
    return ok;
  }

  // Cancels any pending I/O and synchronously drains kernel completion before returning.
  void cancel_and_drain() noexcept {
    if (!armed_) return;
    cancel_(handle_, &ov_);
    uint32_t dummy = 0;
    (void)drain_(handle_, &ov_, &dummy, true);
    armed_ = false;
  }

  [[nodiscard]] bool is_armed() const noexcept { return armed_; }
  [[nodiscard]] OverlappedT& raw() noexcept { return ov_; }
  [[nodiscard]] const OverlappedT& raw() const noexcept { return ov_; }

 private:
  HandleT handle_{};
  OverlappedT ov_{};
  bool armed_ = false;
  CancelFn cancel_;
  DrainFn drain_;
};

#if defined(_WIN32)
// Win32 OVERLAPPED RAII wrapper guaranteeing CancelIoEx + GetOverlappedResult(..., TRUE) before destruction (DEF-01).
//
// Typical use:
//   confine::DrainedOverlapped ov(write_event);
//   BOOL ok = WriteFile(pipe, buf, len, &wrote, ov.arm(pipe));
//   if (ok || GetLastError() != ERROR_IO_PENDING) {
//     ov.mark_completed();
//   } else if (WaitForSingleObject(ov.event(), wait_ms) == WAIT_OBJECT_0) {
//     ok = ov.complete(&wrote, TRUE);
//   }
//   // Any timeout, wait failure, or early return cancels and drains in ~DrainedOverlapped().
class DrainedOverlapped {
 public:
  explicit DrainedOverlapped(HANDLE event = nullptr) noexcept { ov_.hEvent = event; }

  DrainedOverlapped(const DrainedOverlapped&) = delete;
  DrainedOverlapped& operator=(const DrainedOverlapped&) = delete;
  DrainedOverlapped(DrainedOverlapped&&) = delete;
  DrainedOverlapped& operator=(DrainedOverlapped&&) = delete;

  ~DrainedOverlapped() noexcept { cancel_and_drain(); }

  void set_event(HANDLE event) noexcept {
    cancel_and_drain();
    ov_.hEvent = event;
  }

  // Cancels any previous pending I/O, resets the event (if set), zeros OVERLAPPED fields (preserving hEvent),
  // marks the operation armed against `io_handle`, and returns `&ov_`.
  [[nodiscard]] OVERLAPPED* arm(HANDLE io_handle) noexcept {
    cancel_and_drain();
    const HANDLE ev = ov_.hEvent;
    ov_ = OVERLAPPED{};
    ov_.hEvent = ev;
    if (ev != nullptr) (void)::ResetEvent(ev);
    handle_ = io_handle;
    armed_ = (io_handle != nullptr && io_handle != INVALID_HANDLE_VALUE);
    return &ov_;
  }

  // Call when ReadFile/WriteFile completed synchronously or failed with an error != ERROR_IO_PENDING.
  void mark_completed() noexcept { armed_ = false; }

  // Harvests completion via GetOverlappedResult. Disarms unless `wait == FALSE` and GetLastError() == ERROR_IO_INCOMPLETE.
  [[nodiscard]] BOOL complete(DWORD* bytes_out, BOOL wait = TRUE) noexcept {
    if (!armed_) return FALSE;
    DWORD got = 0;
    const BOOL ok = ::GetOverlappedResult(handle_, &ov_, &got, wait);
    if (ok || wait || ::GetLastError() != ERROR_IO_INCOMPLETE) armed_ = false;
    if (bytes_out != nullptr) *bytes_out = got;
    return ok;
  }

  // Cancels in-flight I/O and blocks until the kernel finishes referencing `ov_`.
  void cancel_and_drain() noexcept {
    if (!armed_) return;
    if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
      (void)::CancelIoEx(handle_, &ov_);
      DWORD dummy = 0;
      (void)::GetOverlappedResult(handle_, &ov_, &dummy, TRUE);
    }
    armed_ = false;
  }

  [[nodiscard]] bool is_armed() const noexcept { return armed_; }
  [[nodiscard]] HANDLE event() const noexcept { return ov_.hEvent; }
  [[nodiscard]] OVERLAPPED& native() noexcept { return ov_; }
  [[nodiscard]] const OVERLAPPED& native() const noexcept { return ov_; }

 private:
  HANDLE handle_ = INVALID_HANDLE_VALUE;
  OVERLAPPED ov_{};
  bool armed_ = false;
};
#endif  // defined(_WIN32)

}  // namespace confine
