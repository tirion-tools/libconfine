// Unit tests for launcher/handles.h: UniqueFd, UntrustedPeerHandle (compile-time ISO-01 enforcement),
// BrokerHandleRegistry, and BasicDrainedOverlapped (compile-time DEF-01 drain guarantee).
#include <fcntl.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <optional>
#include <type_traits>

#include "handles.h"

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

bool fd_is_open(int fd) { return ::fcntl(fd, F_GETFD) >= 0; }

// Compile-time invariants for ISO-01 and move-only / pinned ownership.
static_assert(!std::is_copy_constructible_v<confine::UniqueFd>);
static_assert(!std::is_copy_assignable_v<confine::UniqueFd>);
static_assert(std::is_move_constructible_v<confine::UniqueFd>);
static_assert(std::is_move_assignable_v<confine::UniqueFd>);
static_assert(!std::is_convertible_v<confine::UniqueFd, int>);

static_assert(!std::is_convertible_v<confine::UntrustedPeerHandle, void*>);
static_assert(!std::is_convertible_v<confine::UntrustedPeerHandle, int>);
static_assert(!std::is_convertible_v<confine::UntrustedPeerHandle, uintptr_t>);
static_assert(!std::is_convertible_v<confine::UntrustedPeerHandle, uint64_t>);
static_assert(!std::is_constructible_v<void*, confine::UntrustedPeerHandle>);
static_assert(!std::is_constructible_v<int, confine::UntrustedPeerHandle>);

struct FakeOverlapped {
  int tag = 0;
};

struct FakeIoState {
  int cancel_calls = 0;
  int drain_calls = 0;
  bool last_drain_wait = false;
  uint32_t next_bytes = 42;
};

using TestDrained = confine::BasicDrainedOverlapped<
    FakeIoState*, FakeOverlapped,
    void (*)(FakeIoState*, FakeOverlapped*),
    bool (*)(FakeIoState*, FakeOverlapped*, uint32_t*, bool)>;

static_assert(!std::is_copy_constructible_v<TestDrained>);
static_assert(!std::is_copy_assignable_v<TestDrained>);
static_assert(!std::is_move_constructible_v<TestDrained>);
static_assert(!std::is_move_assignable_v<TestDrained>);

void fake_cancel(FakeIoState* s, FakeOverlapped*) {
  if (s != nullptr) ++s->cancel_calls;
}

bool fake_drain(FakeIoState* s, FakeOverlapped*, uint32_t* bytes, bool wait) {
  if (s != nullptr) {
    ++s->drain_calls;
    s->last_drain_wait = wait;
    if (bytes != nullptr) *bytes = s->next_bytes;
  }
  return true;
}

void test_unique_fd() {
  int p[2] = {-1, -1};
  check(::pipe(p) == 0, "pipe created for UniqueFd test");
  const int raw0 = p[0];
  const int raw1 = p[1];
  {
    confine::UniqueFd a(raw0);
    confine::UniqueFd b(raw1);
    check(a.valid() && a.get() == raw0, "UniqueFd holds open fd");
    confine::UniqueFd moved(std::move(a));
    check(!a.valid() && a.get() == -1, "moved-from UniqueFd is invalid");
    check(moved.valid() && moved.get() == raw0, "moved-to UniqueFd owns fd");

    const int released = b.release();
    check(released == raw1 && !b.valid(), "release() transfers ownership without closing");
    check(fd_is_open(released), "released fd remains open");
    ::close(released);
  }
  check(!fd_is_open(raw0), "UniqueFd closes fd on scope exit");
}

void test_untrusted_peer_handle_and_registry() {
  const auto zero = confine::UntrustedPeerHandle::from_wire(0);
  check(zero.is_zero() && zero.raw_wire_bits() == 0, "zero UntrustedPeerHandle");

  const auto forged = confine::UntrustedPeerHandle::from_wire(0x1234);
  check(!forged.is_zero() && forged.raw_wire_bits() == 0x1234, "non-zero UntrustedPeerHandle");

  confine::BrokerHandleRegistry reg;
  reg.register_handle(0);
  reg.register_handle(~uintptr_t{0});
  check(reg.size() == 0, "BrokerHandleRegistry ignores 0 and INVALID_HANDLE_VALUE");

  uintptr_t out = 0xdead;
  check(!reg.take_verified(forged, &out) && out == 0, "forged peer handle rejected");

  reg.register_handle(0x1234);
  check(reg.size() == 1, "broker registers minted handle");
  check(reg.take_verified(forged, &out) && out == 0x1234, "verified handle adopted once");
  check(!reg.take_verified(forged, &out) && out == 0, "replayed handle rejected (linear consumption)");

  const auto verified_opt = forged.verify_and_adopt([&](uint64_t raw) -> std::optional<uintptr_t> {
    return raw == 0x1234 ? std::optional<uintptr_t>{0x1234} : std::nullopt;
  });
  check(verified_opt.has_value() && *verified_opt == 0x1234, "verify_and_adopt callback works");
}

void test_drained_overlapped() {
  // 1. Armed operation left in scope MUST cancel + synchronously drain on destruction (DEF-01).
  FakeIoState st{};
  {
    TestDrained ov(fake_cancel, fake_drain);
    FakeOverlapped* ptr = ov.arm(&st);
    ptr->tag = 7;
    check(ov.is_armed() && ov.raw().tag == 7, "BasicDrainedOverlapped arms pinned state");
  }
  check(st.cancel_calls == 1 && st.drain_calls == 1 && st.last_drain_wait,
        "destructor cancels and synchronously drains armed overlapped I/O");

  // 2. Synchronous completion suppresses cancel+drain.
  FakeIoState sync_st{};
  {
    TestDrained ov(fake_cancel, fake_drain);
    (void)ov.arm(&sync_st);
    ov.mark_completed();
    check(!ov.is_armed(), "mark_completed disarms overlapped");
  }
  check(sync_st.cancel_calls == 0 && sync_st.drain_calls == 0,
        "completed overlapped skips cancel+drain on destruction");

  // 3. Explicit wait_and_complete drains once without cancel.
  FakeIoState wait_st{};
  {
    TestDrained ov(fake_cancel, fake_drain);
    (void)ov.arm(&wait_st);
    uint32_t got = 0;
    check(ov.wait_and_complete(&got) && got == 42 && !ov.is_armed(), "wait_and_complete harvests bytes and disarms");
  }
  check(wait_st.cancel_calls == 0 && wait_st.drain_calls == 1 && wait_st.last_drain_wait,
        "wait_and_complete does not re-drain in destructor");
}

}  // namespace

int main() {
  test_unique_fd();
  test_untrusted_peer_handle_and_registry();
  test_drained_overlapped();
  if (g_failures != 0) std::fprintf(stderr, "%d case(s) failed\n", g_failures);
  return g_failures == 0 ? 0 : 1;
}
