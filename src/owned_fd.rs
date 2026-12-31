//! Reference-counted Unix file-descriptor lease (`Mutex<Option<Arc<OwnedFd>>>`).
//!
//! Prevents concurrent close / FD-reuse races (`PERS-09`): callers performing blocking I/O
//! (`poll`, `read`, `recv`, `recvmsg`, `sendmsg`) acquire a cloned `Arc<OwnedFd>` lease via
//! [`LeaseFd::lease`]. Calling [`LeaseFd::close`] removes the owner's reference and invokes
//! `shutdown(SHUT_RDWR)` to wake any thread blocked on the socket without closing the descriptor
//! number while active leases remain. The kernel `close(2)` runs automatically only when the final
//! `Arc<OwnedFd>` drops.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex};

/// A cloned lease keeping an underlying Unix file descriptor open until dropped.
pub type FdLease = Arc<OwnedFd>;

/// Owns a Unix file descriptor behind `Mutex<Option<Arc<OwnedFd>>>` so concurrent I/O threads
/// never operate on a closed or recycled FD number.
#[derive(Debug)]
pub struct LeaseFd {
    inner: Mutex<Option<FdLease>>,
}

impl LeaseFd {
    /// Wraps an already-owned file descriptor.
    pub fn new(fd: OwnedFd) -> Self {
        Self {
            inner: Mutex::new(Some(Arc::new(fd))),
        }
    }

    /// Creates an already-closed `LeaseFd`.
    pub fn empty() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }

    /// Takes ownership of `fd` if `fd >= 0`, returning `None` for negative descriptors.
    ///
    /// # Safety
    /// If `fd >= 0`, `fd` must be a valid open file descriptor whose ownership is transferred
    /// exclusively to this `LeaseFd`.
    pub unsafe fn from_raw_fd(fd: RawFd) -> Option<Self> {
        if fd < 0 {
            return None;
        }
        // SAFETY: caller guarantees `fd` is an exclusively owned, open descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        Some(Self::new(owned))
    }

    /// Acquires a ref-counted lease keeping the descriptor open until the returned `Arc<OwnedFd>`
    /// drops. Returns `None` once [`LeaseFd::close`] has been called.
    pub fn lease(&self) -> Option<FdLease> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(Arc::clone)
    }

    /// Returns `true` if the descriptor has not yet been closed.
    pub fn is_open(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Transitions the `LeaseFd` to closed, invokes `shutdown(SHUT_RDWR)` to wake blocked socket
    /// syscalls, and drops the owner's `Arc<OwnedFd>`.
    ///
    /// Returns `true` if this call closed an open descriptor, or `false` if already closed.
    /// If the descriptor is not a socket (`ENOTSOCK`), `shutdown` is harmlessly ignored and the
    /// final `Arc` drop still closes it cleanly.
    pub fn close(&self) -> bool {
        let taken = self.inner.lock().unwrap_or_else(|e| e.into_inner()).take();
        let Some(owned) = taken else {
            return false;
        };
        // SAFETY: `owned` holds an active `Arc<OwnedFd>` keeping the FD open for this call;
        // `shutdown(SHUT_RDWR)` wakes blocked peers/readers without closing the FD number.
        unsafe {
            libc::shutdown(owned.as_raw_fd(), libc::SHUT_RDWR);
        }
        true
    }

    /// Transitions the `LeaseFd` to closed without calling `shutdown(2)`, deferring `close(2)`
    /// until the final active lease drops.
    pub fn close_without_shutdown(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .is_some()
    }
}

impl Drop for LeaseFd {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn socket_pair() -> (OwnedFd, OwnedFd) {
        let mut sv = [-1i32; 2];
        // SAFETY: valid 2-element output array.
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) },
            0
        );
        // SAFETY: freshly created valid descriptors.
        unsafe {
            libc::fcntl(sv[0], libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(sv[1], libc::F_SETFD, libc::FD_CLOEXEC);
            (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1]))
        }
    }

    fn fd_is_valid(fd: RawFd) -> bool {
        // SAFETY: querying FD flags does not mutate state.
        unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
    }

    #[test]
    fn lease_keeps_fd_open_after_close_until_final_drop() {
        let (a, _b) = socket_pair();
        let raw = a.as_raw_fd();
        let leased = LeaseFd::new(a);
        assert!(leased.is_open());

        let hold = leased.lease().expect("open lease");
        assert_eq!(hold.as_raw_fd(), raw);

        assert!(leased.close());
        assert!(!leased.close());
        assert!(!leased.is_open());
        assert!(leased.lease().is_none());

        // The FD number MUST still be open (never recycled) while `hold` is alive.
        assert!(fd_is_valid(raw));

        drop(hold);
        assert!(!fd_is_valid(raw));
    }

    #[test]
    fn close_wakes_blocked_reader_thread() {
        let (a, _b) = socket_pair();
        let leased = Arc::new(LeaseFd::new(a));
        let reader_fd = Arc::clone(&leased);

        let t = std::thread::spawn(move || {
            let hold = reader_fd.lease().expect("lease before close");
            let mut buf = [0u8; 16];
            // SAFETY: `hold` guarantees the FD stays open for the duration of `recv`.
            unsafe { libc::recv(hold.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) }
        });

        std::thread::sleep(Duration::from_millis(25));
        let start = Instant::now();
        assert!(leased.close());
        let rc = t.join().expect("reader thread joined");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "close() must wake blocked recv promptly"
        );
        assert!(rc <= 0, "expected EOF or error after shutdown, got {rc}");
    }

    #[test]
    fn empty_and_negative_raw_fd_are_closed() {
        let empty = LeaseFd::empty();
        assert!(!empty.is_open());
        assert!(empty.lease().is_none());
        assert!(!empty.close());

        // SAFETY: negative FD is rejected before `OwnedFd::from_raw_fd`.
        assert!(unsafe { LeaseFd::from_raw_fd(-1) }.is_none());
    }

    #[test]
    fn concurrent_lease_and_close_never_hits_ebadf() {
        let (a, _b) = socket_pair();
        let leased = Arc::new(LeaseFd::new(a));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let shared = Arc::clone(&leased);
            workers.push(std::thread::spawn(move || {
                for _ in 0..200 {
                    let Some(hold) = shared.lease() else {
                        break;
                    };
                    let mut pfd = libc::pollfd {
                        fd: hold.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: `hold` keeps `pfd.fd` valid across `poll`.
                    let rc = unsafe { libc::poll(&raw mut pfd, 1, 1) };
                    assert!(rc >= 0);
                    assert_eq!(
                        pfd.revents & libc::POLLNVAL,
                        0,
                        "FD became invalid mid-poll"
                    );
                }
            }));
        }
        std::thread::sleep(Duration::from_millis(10));
        assert!(leased.close());
        for w in workers {
            w.join().expect("worker joined");
        }
    }
}
