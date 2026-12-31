//! Cross-platform fail-closed self-confinement and handle-ownership primitives for sandboxed
//! helper processes.
//!
//! - **Linux (`x86_64`)**: [`enter`] applies process layers, optional launcher box checks
//!   ([`checks::descriptor_only_box`]), Landlock at a hard minimum ABI, one `KILL_PROCESS`
//!   seccomp-BPF filter compiled from a caller-supplied [`Policy`], and a post-install self-check,
//!   returning a [`Report`]. The pieces are public for denial-matrix drivers ([`probe`]).
//! - **macOS (Seatbelt + Unix IPC)**: [`macos`] provides a pure-Rust deny-default SBPL builder
//!   (unit-testable on every platform) plus macOS `setrlimit`, `sandbox_init`, and
//!   `sandbox_check == 1` attestation; [`macos_ipc`] provides 4-byte LE framed `AF_UNIX`
//!   `SOCK_STREAM` IPC with `SCM_RIGHTS` `OwnedFd` / [`owned_fd::LeaseFd`] ownership, `FD_CLOEXEC`
//!   enforcement, and non-exec regular-file checks.
//! - **Unix FD leases**: [`owned_fd::LeaseFd`] wraps `Mutex<Option<Arc<OwnedFd>>>` so closing
//!   wakes blocked I/O with `shutdown(SHUT_RDWR)` and only calls `close(2)` when the final lease
//!   drops (eliminating concurrent close/FD-reuse races).
//! - **Windows (LPAC + Job Objects)**: [`win`] provides cross-platform LPAC and Job Object policy
//!   types plus `#[cfg(windows)]` `WinHandle` RAII, LPAC/mitigation self-check, Job Object limit
//!   application, framed named-pipe IPC, sealed read-only section mapping, and response-section
//!   writers.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod alloc;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod allowlist;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod bpf;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod checks;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod error;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod filter;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod landlock;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod policy;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod probe;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod process;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod syscalls;

/// macOS Seatbelt (SBPL) policy builder and confinement attestation (compiled & unit-tested on all
/// targets; `sandbox_init` / `sandbox_check` applied on macOS).
pub mod macos;

/// Ref-counted Unix file-descriptor lease (`Mutex<Option<Arc<OwnedFd>>>`) that wakes blocked
/// socket syscalls via `shutdown(SHUT_RDWR)` on close and defers `close(2)` until the final lease
/// drops.
#[cfg(unix)]
pub mod owned_fd;

/// Framed `AF_UNIX` `SOCK_STREAM` IPC with `SCM_RIGHTS`, `LeaseFd`/`OwnedFd` ownership,
/// `FD_CLOEXEC` enforcement, and non-exec regular-file checks.
#[cfg(unix)]
pub mod macos_ipc;

/// Windows LPAC AppContainer & Job Object policies (cross-platform) and Win32 handle/pipe/section
/// primitives (`#[cfg(windows)]`).
pub mod win;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use error::{ConfineError, errno, errno_name};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use policy::{Policy, Report, SelfCheck, enter};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use probe::{Matrix, Probe};
