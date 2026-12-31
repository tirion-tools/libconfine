//! Framed `AF_UNIX` `SOCK_STREAM` IPC with `SCM_RIGHTS`, [`LeaseFd`]/[`OwnedFd`] ownership,
//! `FD_CLOEXEC` enforcement, and non-exec regular-file checks.
//!
//! Wire framing:
//! - Every IPC record is prefixed by a 4-byte little-endian `u32` record length (`rec_len`),
//!   followed immediately by `rec_len` bytes of payload.
//! - Any `SCM_RIGHTS` file descriptors are attached to the `sendmsg` carrying the 4-byte header,
//!   and collected during the `recvmsg` loop reading the 4-byte header. Every received descriptor
//!   is immediately wrapped in an [`OwnedFd`] and forced to `FD_CLOEXEC` via `fcntl` (plus
//!   `MSG_CMSG_CLOEXEC` on Linux).
//! - Unlinked `0600` regular-file buffers passed on macOS in place of Linux sealed memfds are
//!   verified with [`check_regular_nonexec`] (`S_ISREG`, `(st_mode & 0o111) == 0`, `st_size >= 0`).

use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};

use crate::owned_fd::{FdLease, LeaseFd};

/// Maximum number of descriptors attached to a single IPC record.
pub const MAX_ATTACH_FDS: usize = 4;

/// Failure returned by [`recv_record_owned_into`], [`recv_record_owned`], [`recv_record_into`],
/// [`recv_record`], and [`FramedChannel::recv`].
#[derive(Debug)]
pub enum RecvError {
    /// Framing or descriptor violation (truncated header/body, `MSG_CTRUNC`, oversize record,
    /// or unexpected descriptors).
    Protocol(&'static str),
    /// Underlying socket I/O error.
    Io(io::Error),
}

impl fmt::Display for RecvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecvError::Protocol(why) => f.write_str(why),
            RecvError::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for RecvError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RecvError::Protocol(_) => None,
            RecvError::Io(err) => Some(err),
        }
    }
}

/// Sets `SO_NOSIGPIPE = 1` on `fd` on macOS so `sendmsg`/`send`/`write` returns `EPIPE` instead of
/// delivering `SIGPIPE`. On Linux this is a no-op because [`send_record`] passes `MSG_NOSIGNAL`.
pub fn set_nosigpipe(fd: RawFd) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let one: libc::c_int = 1;
        // SAFETY: `one` is a valid `c_int` for `SO_NOSIGPIPE`.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const one).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
        Ok(())
    }
}

/// Verifies that `fd` refers to a non-executable regular file (`S_ISREG`, `(st_mode & 0o111) == 0`,
/// `st_size >= 0`) and returns its `stat`. Used on macOS in place of Linux `F_GET_SEALS`.
pub fn check_regular_nonexec(fd: RawFd) -> Option<libc::stat> {
    // SAFETY: zeroed `libc::stat` is a valid out-parameter.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is writable.
    let r = unsafe { libc::fstat(fd, &raw mut st) };
    if r != 0 {
        return None;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return None;
    }
    if (st.st_mode & 0o111) != 0 {
        return None;
    }
    if st.st_size < 0 {
        return None;
    }
    Some(st)
}

/// Sends one 4-byte LE length-prefixed record (`payload`) over an `AF_UNIX` `SOCK_STREAM` socket,
/// attaching any `SCM_RIGHTS` descriptors (`fds`) to the `sendmsg` carrying the 4-byte header.
pub fn send_record(fd: RawFd, payload: &[u8], fds: &[RawFd]) -> io::Result<()> {
    if fds.len() > MAX_ATTACH_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many descriptors",
        ));
    }
    let rec_len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "record exceeds u32::MAX"))?;
    let hdr = rec_len.to_le_bytes();

    // 128 bytes, 8-byte aligned: amply holds CMSG_SPACE(sizeof(c_int) * MAX_ATTACH_FDS).
    let mut control = [0u64; 16];
    let mut iovs = [
        libc::iovec {
            iov_base: hdr.as_ptr() as *mut libc::c_void,
            iov_len: hdr.len(),
        },
        libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        },
    ];

    // SAFETY: zeroed `msghdr` is valid; pointers set below outlive the `sendmsg` loop.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iovs.as_mut_ptr();
    msg.msg_iovlen = if payload.is_empty() { 1 } else { 2 };

    if !fds.is_empty() {
        let fds_bytes = std::mem::size_of_val(fds);
        // SAFETY: `CMSG_SPACE` and `CMSG_LEN` are pure size computations.
        let space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) } as usize;
        assert!(space <= std::mem::size_of_val(&control));
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: `msg.msg_control` is valid and `msg.msg_controllen == space`.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&raw const msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(c), fds_bytes);
        }
    }

    #[cfg(target_os = "macos")]
    let flags: libc::c_int = 0;
    #[cfg(not(target_os = "macos"))]
    let flags: libc::c_int = libc::MSG_NOSIGNAL;

    let total = 4 + payload.len();
    let mut sent = 0usize;
    while sent < total {
        let n = loop {
            // SAFETY: `msg` references live `iovs`, `hdr`, `payload`, and `control`.
            let r = unsafe { libc::sendmsg(fd, &raw const msg, flags) };
            if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break r;
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short sendmsg"));
        }
        sent += n as usize;
        // Clear ancillary data after the first successful write so descriptors are sent once.
        msg.msg_control = std::ptr::null_mut();
        msg.msg_controllen = 0;
        if sent < total {
            if sent < 4 {
                // SAFETY: `sent < 4 == hdr.len()`.
                iovs[0] = libc::iovec {
                    iov_base: unsafe { hdr.as_ptr().add(sent) } as *mut libc::c_void,
                    iov_len: 4 - sent,
                };
                msg.msg_iov = iovs.as_mut_ptr();
                msg.msg_iovlen = if payload.is_empty() { 1 } else { 2 };
            } else {
                let body_off = sent - 4;
                // SAFETY: `body_off < payload.len()`.
                iovs[0] = libc::iovec {
                    iov_base: unsafe { payload.as_ptr().add(body_off) } as *mut libc::c_void,
                    iov_len: payload.len() - body_off,
                };
                msg.msg_iov = iovs.as_mut_ptr();
                msg.msg_iovlen = 1;
            }
        }
    }
    Ok(())
}

/// Receives one 4-byte LE length-prefixed record from `fd` into `out`, returning `Ok(None)` on
/// clean EOF at byte 0 of the header, or `Ok(Some(owned_fds))` with `FD_CLOEXEC` enforced on
/// every received descriptor.
///
/// Rejects `max_fds > MAX_ATTACH_FDS`, `MSG_CTRUNC`, `rec_len > max_len`, `fds.len() > max_fds`,
/// and mid-record EOF, closing any received descriptors automatically via `OwnedFd` drop before
/// returning an error.
pub fn recv_record_owned_into(
    fd: RawFd,
    max_len: usize,
    max_fds: usize,
    out: &mut Vec<u8>,
) -> Result<Option<Vec<OwnedFd>>, RecvError> {
    if max_fds > MAX_ATTACH_FDS {
        out.clear();
        return Err(RecvError::Protocol("requested max_fds exceeds limit"));
    }
    let mut hdr = [0u8; 4];
    let mut got_hdr = 0usize;
    let mut fds: Vec<OwnedFd> = Vec::new();
    let mut control = [0u64; 16];
    let cmsg_slots = MAX_ATTACH_FDS + 1;
    // SAFETY: pure size computation; `cmsg_slots == 5` always fits in 128-byte `control`.
    let cmsg_space =
        unsafe { libc::CMSG_SPACE((std::mem::size_of::<libc::c_int>() * cmsg_slots) as u32) }
            as usize;
    debug_assert!(cmsg_space <= std::mem::size_of_val(&control));

    #[cfg(target_os = "linux")]
    let recv_flags: libc::c_int = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let recv_flags: libc::c_int = 0;

    while got_hdr < 4 {
        let mut iov = libc::iovec {
            iov_base: hdr[got_hdr..].as_mut_ptr().cast(),
            iov_len: 4 - got_hdr,
        };
        control.fill(0);
        // SAFETY: zeroed `msghdr` is valid; pointers below outlive the `recvmsg` call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space as _;

        let n = loop {
            // SAFETY: `msg` points at valid writable `hdr` and `control` buffers.
            let r = unsafe { libc::recvmsg(fd, &raw mut msg, recv_flags) };
            if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break r;
        };
        if n < 0 {
            out.clear();
            return Err(RecvError::Io(io::Error::last_os_error()));
        }

        if msg.msg_controllen > 0 {
            // SAFETY: walks kernel-populated control messages within `msg.msg_controllen`.
            unsafe {
                let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
                while !c.is_null() {
                    if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                        let hdr_len = libc::CMSG_LEN(0) as usize;
                        let total_len = (*c).cmsg_len as usize;
                        if total_len >= hdr_len {
                            let count = (total_len - hdr_len) / std::mem::size_of::<libc::c_int>();
                            let data = libc::CMSG_DATA(c);
                            for i in 0..count {
                                let mut rfd: libc::c_int = -1;
                                std::ptr::copy_nonoverlapping(
                                    data.add(i * std::mem::size_of::<libc::c_int>()),
                                    (&raw mut rfd).cast::<u8>(),
                                    std::mem::size_of::<libc::c_int>(),
                                );
                                if rfd >= 0 {
                                    // Immediately adopt into OwnedFd so any error closes it.
                                    let owned = OwnedFd::from_raw_fd(rfd);
                                    if libc::fcntl(
                                        owned.as_raw_fd(),
                                        libc::F_SETFD,
                                        libc::FD_CLOEXEC,
                                    ) != 0
                                    {
                                        out.clear();
                                        return Err(RecvError::Io(io::Error::last_os_error()));
                                    }
                                    fds.push(owned);
                                }
                            }
                        }
                    }
                    c = libc::CMSG_NXTHDR(&raw const msg, c);
                }
            }
        }

        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            out.clear();
            return Err(RecvError::Protocol("truncated control message"));
        }
        if n == 0 {
            out.clear();
            if got_hdr == 0 && fds.is_empty() {
                return Ok(None);
            }
            return Err(RecvError::Protocol("truncated stream header"));
        }
        got_hdr += n as usize;
    }

    let rec_len = u32::from_le_bytes(hdr) as usize;
    if rec_len > max_len {
        out.clear();
        return Err(RecvError::Protocol("oversize record"));
    }
    if fds.len() > max_fds {
        out.clear();
        return Err(RecvError::Protocol("unexpected descriptors from peer"));
    }

    out.resize(rec_len, 0);
    let mut got = 0usize;
    while got < rec_len {
        let n = loop {
            // SAFETY: `out[got..rec_len]` is valid writable memory.
            let r = unsafe { libc::recv(fd, out[got..].as_mut_ptr().cast(), rec_len - got, 0) };
            if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break r;
        };
        if n < 0 {
            out.clear();
            return Err(RecvError::Io(io::Error::last_os_error()));
        }
        if n == 0 {
            out.clear();
            return Err(RecvError::Protocol("truncated stream record"));
        }
        got += n as usize;
    }

    Ok(Some(fds))
}

/// Decoded framed IPC record paired with its received owned file descriptors.
pub type OwnedRecord = (Vec<u8>, Vec<OwnedFd>);

/// Decoded framed IPC record paired with raw file descriptors (`FD_CLOEXEC` already set).
pub type RawRecord = (Vec<u8>, Vec<i32>);

/// Allocating convenience wrapper around [`recv_record_owned_into`].
pub fn recv_record_owned(
    fd: RawFd,
    max_len: usize,
    max_fds: usize,
) -> Result<Option<OwnedRecord>, RecvError> {
    let mut buf = Vec::new();
    match recv_record_owned_into(fd, max_len, max_fds, &mut buf)? {
        Some(fds) => Ok(Some((buf, fds))),
        None => Ok(None),
    }
}

/// Compatibility wrapper returning raw descriptors (`FD_CLOEXEC` already set); prefer
/// [`recv_record_owned_into`] for new callers.
pub fn recv_record_into(
    fd: RawFd,
    max_len: usize,
    max_fds: usize,
    out: &mut Vec<u8>,
) -> Result<Option<Vec<i32>>, RecvError> {
    match recv_record_owned_into(fd, max_len, max_fds, out)? {
        Some(fds) => Ok(Some(fds.into_iter().map(IntoRawFd::into_raw_fd).collect())),
        None => Ok(None),
    }
}

/// Compatibility wrapper returning raw descriptors (`FD_CLOEXEC` already set); prefer
/// [`recv_record_owned`] for new callers.
pub fn recv_record(
    fd: RawFd,
    max_len: usize,
    max_fds: usize,
) -> Result<Option<RawRecord>, RecvError> {
    let mut buf = Vec::new();
    match recv_record_into(fd, max_len, max_fds, &mut buf)? {
        Some(fds) => Ok(Some((buf, fds))),
        None => Ok(None),
    }
}

/// Lease-owned framed `AF_UNIX` `SOCK_STREAM` IPC channel backed by [`LeaseFd`].
///
/// Safe to share across concurrent sender/receiver threads (`Arc<FramedChannel>`): calling
/// [`FramedChannel::close`] wakes blocked I/O via `shutdown(SHUT_RDWR)` without closing the
/// underlying FD number until all active I/O leases drop.
#[derive(Debug)]
pub struct FramedChannel {
    fd: LeaseFd,
}

impl FramedChannel {
    /// Wraps `fd`, applying `SO_NOSIGPIPE` on macOS.
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        set_nosigpipe(fd.as_raw_fd())?;
        Ok(Self {
            fd: LeaseFd::new(fd),
        })
    }

    /// Wraps an existing [`LeaseFd`].
    pub fn from_lease(fd: LeaseFd) -> Self {
        Self { fd }
    }

    /// Acquires the underlying `Arc<OwnedFd>` lease if open.
    pub fn lease(&self) -> Option<FdLease> {
        self.fd.lease()
    }

    /// Sends one framed record with optional `SCM_RIGHTS` descriptors while holding an
    /// `Arc<OwnedFd>` lease.
    pub fn send(&self, payload: &[u8], fds: &[RawFd]) -> io::Result<()> {
        let Some(owned) = self.fd.lease() else {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"));
        };
        send_record(owned.as_raw_fd(), payload, fds)
    }

    /// Receives one framed record into `out` while holding an `Arc<OwnedFd>` lease.
    pub fn recv_into(
        &self,
        max_len: usize,
        max_fds: usize,
        out: &mut Vec<u8>,
    ) -> Result<Option<Vec<OwnedFd>>, RecvError> {
        let Some(owned) = self.fd.lease() else {
            out.clear();
            return Ok(None);
        };
        recv_record_owned_into(owned.as_raw_fd(), max_len, max_fds, out)
    }

    /// Receives one framed record while holding an `Arc<OwnedFd>` lease.
    pub fn recv(&self, max_len: usize, max_fds: usize) -> Result<Option<OwnedRecord>, RecvError> {
        let mut buf = Vec::new();
        match self.recv_into(max_len, max_fds, &mut buf)? {
            Some(fds) => Ok(Some((buf, fds))),
            None => Ok(None),
        }
    }

    /// Shuts down and closes the channel without racing active leases.
    pub fn close(&self) -> bool {
        self.fd.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn stream_pair() -> (OwnedFd, OwnedFd) {
        let mut sv = [-1i32; 2];
        // SAFETY: valid 2-int array.
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) },
            0
        );
        for fd in sv {
            // SAFETY: valid socketpair fd.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            set_nosigpipe(fd).expect("set_nosigpipe");
        }
        // SAFETY: freshly created valid descriptors.
        unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) }
    }

    fn temp_unlinked_file(content: &[u8], mode: libc::mode_t) -> OwnedFd {
        let mut path = std::env::temp_dir()
            .join("confine-macos-ipc-XXXXXX")
            .into_os_string()
            .into_encoded_bytes();
        path.push(0);
        // SAFETY: NUL-terminated writable template.
        let fd = unsafe { libc::mkstemp(path.as_mut_ptr().cast()) };
        assert!(fd >= 0);
        // SAFETY: unlink immediately; set cloexec and requested mode.
        unsafe {
            libc::unlink(path.as_ptr().cast());
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            assert_eq!(libc::fchmod(fd, mode), 0);
            if !content.is_empty() {
                let w = libc::write(fd, content.as_ptr().cast(), content.len());
                assert_eq!(w as usize, content.len());
                assert_eq!(libc::lseek(fd, 0, libc::SEEK_SET), 0);
            }
            OwnedFd::from_raw_fd(fd)
        }
    }

    #[test]
    fn framing_round_trip_and_eof() {
        let (a, b) = stream_pair();
        let big = vec![0x5Au8; 64 * 1024 + 13];
        let big_send = big.clone();
        let writer = std::thread::spawn(move || {
            let ch = FramedChannel::new(a).unwrap();
            ch.send(b"", &[]).unwrap();
            ch.send(b"hello", &[]).unwrap();
            ch.send(&big_send, &[]).unwrap();
            ch.close();
        });

        let reader = FramedChannel::new(b).unwrap();
        let (r0, f0) = reader.recv(128 * 1024, 0).unwrap().unwrap();
        assert!(r0.is_empty() && f0.is_empty());
        let (r1, f1) = reader.recv(128 * 1024, 0).unwrap().unwrap();
        assert_eq!(r1, b"hello");
        assert!(f1.is_empty());
        let (r2, f2) = reader.recv(128 * 1024, 0).unwrap().unwrap();
        assert_eq!(r2, big);
        assert!(f2.is_empty());
        assert!(reader.recv(128 * 1024, 0).unwrap().is_none());
        writer.join().unwrap();
    }

    #[test]
    fn scm_rights_round_trip_sets_cloexec_and_checks_nonexec_file() {
        let (a, b) = stream_pair();
        let f1 = temp_unlinked_file(b"payload-one", 0o600);
        let f2 = temp_unlinked_file(b"payload-two", 0o600);
        let exec_f = temp_unlinked_file(b"nope", 0o700);

        assert!(check_regular_nonexec(f1.as_raw_fd()).is_some());
        assert!(check_regular_nonexec(exec_f.as_raw_fd()).is_none());
        assert!(check_regular_nonexec(a.as_raw_fd()).is_none());
        drop(exec_f);

        let sender = FramedChannel::new(a).unwrap();
        sender
            .send(b"with-two-fds", &[f1.as_raw_fd(), f2.as_raw_fd()])
            .unwrap();
        drop(f1);
        drop(f2);
        sender.close();

        let reader = FramedChannel::new(b).unwrap();
        let (payload, fds) = reader.recv(1024, 2).unwrap().unwrap();
        assert_eq!(payload, b"with-two-fds");
        assert_eq!(fds.len(), 2);

        for (owned, expected) in fds
            .into_iter()
            .zip([b"payload-one".as_slice(), b"payload-two"])
        {
            // SAFETY: querying FD flags.
            let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0 && (flags & libc::FD_CLOEXEC) != 0);
            let st = check_regular_nonexec(owned.as_raw_fd()).expect("regular non-exec file");
            assert_eq!(st.st_size as usize, expected.len());
            let mut file = std::fs::File::from(owned);
            let mut got = Vec::new();
            file.read_to_end(&mut got).unwrap();
            assert_eq!(got, expected);
        }

        assert!(reader.recv(1024, 2).unwrap().is_none());
    }

    #[test]
    fn fragmented_header_and_body_reassemble() {
        let (a, b) = stream_pair();
        let sender = std::thread::spawn(move || {
            let mut w = std::fs::File::from(a);
            let msg = b"fragmented-record-body";
            let hdr = (msg.len() as u32).to_le_bytes();
            for byte in hdr {
                w.write_all(&[byte]).unwrap();
                std::thread::sleep(Duration::from_millis(2));
            }
            for chunk in msg.chunks(5) {
                w.write_all(chunk).unwrap();
                std::thread::sleep(Duration::from_millis(2));
            }
        });

        let (got, fds) = recv_record_owned(b.as_raw_fd(), 1024, 0).unwrap().unwrap();
        assert_eq!(got, b"fragmented-record-body");
        assert!(fds.is_empty());
        sender.join().unwrap();
        assert!(recv_record_owned(b.as_raw_fd(), 1024, 0).unwrap().is_none());
    }

    #[test]
    fn rejects_oversize_unexpected_fds_and_truncation() {
        // 1. Oversize record
        let (a, b) = stream_pair();
        send_record(a.as_raw_fd(), b"0123456789", &[]).unwrap();
        assert!(matches!(
            recv_record_owned(b.as_raw_fd(), 5, 0),
            Err(RecvError::Protocol("oversize record"))
        ));

        // 2. Too many descriptors
        let (a, b) = stream_pair();
        let f1 = temp_unlinked_file(b"x", 0o600);
        send_record(a.as_raw_fd(), b"ok", &[f1.as_raw_fd()]).unwrap();
        drop(f1);
        assert!(matches!(
            recv_record_owned(b.as_raw_fd(), 1024, 0),
            Err(RecvError::Protocol("unexpected descriptors from peer"))
        ));

        // 3. Requested max_fds above MAX_ATTACH_FDS
        let (_a, b) = stream_pair();
        assert!(matches!(
            recv_record_owned(b.as_raw_fd(), 1024, MAX_ATTACH_FDS + 1),
            Err(RecvError::Protocol("requested max_fds exceeds limit"))
        ));

        // 4. Truncated header
        let (a, b) = stream_pair();
        let partial_hdr = [0x05u8, 0x00u8];
        // SAFETY: writing 2 bytes to valid socketpair end.
        unsafe {
            assert_eq!(
                libc::write(
                    a.as_raw_fd(),
                    partial_hdr.as_ptr().cast(),
                    partial_hdr.len()
                ),
                2
            );
        }
        drop(a);
        assert!(matches!(
            recv_record_owned(b.as_raw_fd(), 1024, 0),
            Err(RecvError::Protocol("truncated stream header"))
        ));

        // 5. Truncated body
        let (a, b) = stream_pair();
        // SAFETY: writing partial framed payload to valid socketpair end.
        unsafe {
            assert_eq!(
                libc::write(a.as_raw_fd(), b"\x08\x00\x00\x00abc".as_ptr().cast(), 7),
                7
            );
        }
        drop(a);
        assert!(matches!(
            recv_record_owned(b.as_raw_fd(), 1024, 0),
            Err(RecvError::Protocol("truncated stream record"))
        ));
    }

    #[test]
    fn framed_channel_close_wakes_blocked_receiver() {
        let (a, _b) = stream_pair();
        let ch = Arc::new(FramedChannel::new(a).unwrap());
        let rx = Arc::clone(&ch);
        let t = std::thread::spawn(move || rx.recv(1024, 0));

        std::thread::sleep(Duration::from_millis(25));
        let start = Instant::now();
        assert!(ch.close());
        let res = t.join().expect("receiver joined");
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(matches!(res, Ok(None) | Err(RecvError::Io(_))));
        assert!(ch.send(b"after-close", &[]).is_err());
    }
}
