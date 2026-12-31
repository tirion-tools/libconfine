# libconfine

Fail-closed sandboxing and linear handle ownership for small helper processes across Linux, macOS, and Windows, split into two components:

- **`confine`** (Rust crate, `src/`):
  - **Linux (`x86_64`)**: self-confinement called at the start of `main` in a single-threaded, statically linked helper (rlimits, `NO_NEW_PRIVS`, non-dumpable, Landlock with a minimum ABI, `KILL_PROCESS` seccomp-BPF allowlist, and post-install self-check).
  - **macOS (`macos`, `macos_ipc`)**: deny-default Seatbelt SBPL policy builders (unit-testable on all targets), `setrlimit`, `sandbox_init`, `sandbox_check == 1` attestation, and 4-byte LE framed `AF_UNIX` `SOCK_STREAM` IPC with `SCM_RIGHTS` `OwnedFd` / `LeaseFd` ownership and `FD_CLOEXEC` enforcement.
  - **Unix FD leases (`owned_fd`)**: `LeaseFd` (`Mutex<Option<Arc<OwnedFd>>>`) that wakes blocked socket syscalls via `shutdown(SHUT_RDWR)` on close and only closes the descriptor when the final lease drops.
  - **Windows (`win`)**: cross-platform LPAC AppContainer & Job Object policy types plus `#[cfg(windows)]` `WinHandle` RAII, LPAC/mitigation self-check, Job Object limit application, framed named-pipe IPC, sealed read-only section mapping, and response-section writers.
- **`confine_launcher` & `confine_handles`** (C++20 library, `launcher/`):
  - **`confine_handles`** (header-only, cross-platform): `confine::UniqueFd`, `confine::UntrustedPeerHandle`, `confine::BrokerHandleRegistry`, `confine::DrainedOverlapped` / `BasicDrainedOverlapped`, and `confine::LogPumpLimits` / `TokenBucket` / `BoundedLogRing` / `LogStreamFilter`.
  - **`confine_launcher`** (Linux static library): verifies a strict file-descriptor and credential contract, then launches static or dynamically linked helpers inside empty user, mount, PID, IPC, net, UTS, and cgroup namespaces as a direct child of the caller (`CLONE_PARENT`).

## Usage

In Rust (`confine`), pass a caller-owned `Policy` to `confine::enter(&policy)` on Linux, `confine::macos::enter_policy` / `enter` on macOS, or `confine::win::self_check` on Windows first thing in `main`.

In C++, `add_subdirectory(launcher)` and link `confine_handles` (any OS) or `confine_launcher` (Linux, launching via `confine::lnx::launch` or `confine::lnx::launch_dynamic`). Every Linux launcher refusal or box failure exits with code `78`.

## Testing

```sh
tools/container.sh tools/gate.sh            # fmt, clippy, test, launcher, launcher-san, audit
tools/container.sh tools/gate.sh test       # Rust unit tests only
```

## Reference

See [`docs/reference.md`](docs/reference.md) for the full Rust and C++ API table, descriptor contract, kernel/glibc requirements, and security model.

## Security and licence

Report security issues privately as described in [`SECURITY.md`](SECURITY.md). This repository is not accepting pull requests or issues at this time.

MIT ([`LICENSE`](LICENSE)). The Linux C++ launcher dynamically links `libseccomp` (LGPL-2.1). See [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
