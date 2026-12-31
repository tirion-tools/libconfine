//! macOS Seatbelt (SBPL) confinement policy builders and attestation.
//!
//! Pure-Rust SBPL builders ([`SeatbeltPolicy`], [`build_sbpl`], [`HelperRole`],
//! [`build_sbpl_profile`], [`escape_sbpl_path`]) compile and unit-test on every platform, while
//! [`enter_policy`], [`enter`], [`is_sandboxed`], and [`verify_self_sandboxed`] apply and attest
//! Seatbelt confinement (`sandbox_init` + `sandbox_check == 1`) on `target_os = "macos"` before
//! any untrusted input is read.

use std::path::Path;

/// Helper role presets for macOS Seatbelt confinement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperRole {
    /// Zero-network, zero-filesystem untrusted content parsers (HTML sanitizer, previewer, docscan).
    PureContent,
    /// Read-only access to `$data/search` + zero network (`indexer --query`).
    IndexerQuery,
    /// Read-write access confined strictly to `$data/search` + zero network (`indexer`).
    IndexerWriter,
    /// Read-write access confined strictly to `$data/mail` + zero direct sockets (sockets arrive
    /// from the parent broker over IPC).
    MailEngine,
    /// Read-only system fonts + CoreText/CoreGraphics + zero network (lite renderer).
    RendererLite,
    /// Zero direct sockets (sockets arrive via `SCM_RIGHTS` from broker), zero local profile
    /// filesystem access (`fetcher`).
    Fetcher,
}

/// Role-specific macOS resource limits applied before `sandbox_init`.
///
/// Note: `RLIMIT_AS` is intentionally omitted on macOS arm64 where dyld/allocator/SQLite mmap
/// virtual address reservations are large; `RLIMIT_CPU` is omitted for long-lived helpers so
/// engine/fetcher/indexer processes are not killed during long syncs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacOsRlimits {
    pub core: u64,
    pub fsize: u64,
    pub nofile: u64,
}

/// Data-driven macOS Seatbelt policy for any helper process.
///
/// Every generated profile is deny-default, denies `process-exec`, denies `network*`, omits
/// `process-fork`, and denies `file-write*` unless `read_write_dirs` is non-empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatbeltPolicy<'a> {
    pub rlimits: MacOsRlimits,
    pub allow_file_read_metadata: bool,
    pub allow_system_fonts: bool,
    pub read_only_dirs: &'a [&'a Path],
    pub read_write_dirs: &'a [&'a Path],
    pub extra_mach_lookups: &'a [&'a str],
}

/// Returns the macOS `setrlimit` caps enforced before entering Seatbelt for `role`.
pub const fn rlimits_for_role(role: HelperRole) -> MacOsRlimits {
    match role {
        HelperRole::PureContent => MacOsRlimits {
            core: 0,
            fsize: 160 << 20, // covers sanitizer/previewer/docscan/crypto/smime-op response buffers
            nofile: 256,
        },
        HelperRole::IndexerQuery => MacOsRlimits {
            core: 0,
            fsize: 1 << 20, // read-only query; bounds only test stderr log redirects
            nofile: 512,
        },
        HelperRole::IndexerWriter => MacOsRlimits {
            core: 0,
            fsize: 4 << 30, // matches Linux RLIMIT_FSIZE for large Tantivy segments
            nofile: 512,
        },
        HelperRole::MailEngine => MacOsRlimits {
            core: 0,
            fsize: 8 << 30, // covers large SQLite databases while bounding TMPDIR/disk fill
            nofile: 1024,
        },
        HelperRole::RendererLite => MacOsRlimits {
            core: 0,
            fsize: 64 << 20, // covers frame-pool buffers
            nofile: 256,
        },
        HelperRole::Fetcher => MacOsRlimits {
            core: 0,
            fsize: 128 << 20, // covers fetcher image (32 MiB) & feed snapshot (128 MiB) buffers
            nofile: 256,
        },
    }
}

/// Escapes a filesystem path for an SBPL string literal (`"..."`).
pub fn escape_sbpl_path(path: &Path) -> Result<String, &'static str> {
    let s = path.to_str().ok_or("non-UTF-8 path")?;
    if s.is_empty() || !s.starts_with('/') {
        return Err("path must be absolute");
    }
    if s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("path contains control characters");
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    Ok(out)
}

/// Validates a Mach service name for inclusion in an SBPL `(global-name "...")` rule.
pub fn validate_mach_service_name(name: &str) -> Result<&str, &'static str> {
    if name.is_empty() {
        return Err("mach service name must not be empty");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err("mach service name contains disallowed characters");
    }
    Ok(name)
}

/// Builds a deny-default macOS Seatbelt SBPL profile from a data-driven [`SeatbeltPolicy`].
pub fn build_sbpl(policy: &SeatbeltPolicy<'_>) -> Result<String, &'static str> {
    let mut sbpl = String::from(
        "(version 1)\n\
         (deny default)\n\
         (deny process-exec)\n\
         (allow sysctl-read)\n\
         (allow mach-lookup (global-name \"com.apple.system.logger\"))\n\
         (allow file-read* (subpath \"/usr/lib\") (subpath \"/System/Library/Frameworks\") \
         (subpath \"/System/Library/PrivateFrameworks\") (literal \"/dev/null\") (literal \"/dev/urandom\"))\n\
         (deny network*)\n",
    );

    if policy.read_write_dirs.is_empty() {
        sbpl.push_str("(deny file-write*)\n");
    }
    if policy.allow_file_read_metadata {
        sbpl.push_str("(allow file-read-metadata)\n");
    }
    if policy.allow_system_fonts {
        sbpl.push_str(
            "(allow file-read* (subpath \"/System/Library/Fonts\") (subpath \"/Library/Fonts\"))\n\
             (allow mach-lookup (global-name \"com.apple.fonts\"))\n",
        );
    }
    for dir in policy.read_only_dirs {
        let escaped = escape_sbpl_path(dir)?;
        sbpl.push_str(&format!("(allow file-read* (subpath \"{escaped}\"))\n"));
    }
    for dir in policy.read_write_dirs {
        let escaped = escape_sbpl_path(dir)?;
        sbpl.push_str(&format!(
            "(allow file-read* file-write* file-ioctl (subpath \"{escaped}\"))\n"
        ));
    }
    for svc in policy.extra_mach_lookups {
        let valid = validate_mach_service_name(svc)?;
        sbpl.push_str(&format!("(allow mach-lookup (global-name \"{valid}\"))\n"));
    }

    Ok(sbpl)
}

/// Builds a deny-default macOS Seatbelt SBPL profile for `role`.
/// `allowed_dir` is required for `IndexerQuery`, `IndexerWriter`, and `MailEngine`.
pub fn build_sbpl_profile(
    role: HelperRole,
    allowed_dir: Option<&Path>,
) -> Result<String, &'static str> {
    let rlimits = rlimits_for_role(role);
    match role {
        HelperRole::PureContent => build_sbpl(&SeatbeltPolicy {
            rlimits,
            allow_file_read_metadata: false,
            allow_system_fonts: false,
            read_only_dirs: &[],
            read_write_dirs: &[],
            extra_mach_lookups: &[],
        }),
        HelperRole::IndexerQuery => {
            let dir = allowed_dir.ok_or("IndexerQuery requires search dir")?;
            build_sbpl(&SeatbeltPolicy {
                rlimits,
                allow_file_read_metadata: true,
                allow_system_fonts: false,
                read_only_dirs: &[dir],
                read_write_dirs: &[],
                extra_mach_lookups: &[],
            })
        }
        HelperRole::IndexerWriter => {
            let dir = allowed_dir.ok_or("IndexerWriter requires search dir")?;
            build_sbpl(&SeatbeltPolicy {
                rlimits,
                allow_file_read_metadata: true,
                allow_system_fonts: false,
                read_only_dirs: &[],
                read_write_dirs: &[dir],
                extra_mach_lookups: &[],
            })
        }
        HelperRole::MailEngine => {
            let dir = allowed_dir.ok_or("MailEngine requires profile dir")?;
            build_sbpl(&SeatbeltPolicy {
                rlimits,
                allow_file_read_metadata: true,
                allow_system_fonts: false,
                read_only_dirs: &[],
                read_write_dirs: &[dir],
                extra_mach_lookups: &[],
            })
        }
        HelperRole::RendererLite => build_sbpl(&SeatbeltPolicy {
            rlimits,
            allow_file_read_metadata: true,
            allow_system_fonts: true,
            read_only_dirs: &[],
            read_write_dirs: &[],
            extra_mach_lookups: &[],
        }),
        HelperRole::Fetcher => build_sbpl(&SeatbeltPolicy {
            rlimits,
            allow_file_read_metadata: true,
            allow_system_fonts: false,
            read_only_dirs: &[],
            read_write_dirs: &[],
            extra_mach_lookups: &[],
        }),
    }
}

#[cfg(target_os = "macos")]
fn lower_rlimit(resource: libc::c_int, cap: u64, name: &str) -> Result<(), String> {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `cur` is a valid mutable `rlimit` struct.
    if unsafe { libc::getrlimit(resource, &mut cur) } != 0 {
        return Err(format!(
            "getrlimit({name}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let next = libc::rlimit {
        rlim_cur: cur.rlim_cur.min(cap),
        rlim_max: cur.rlim_max.min(cap),
    };
    // SAFETY: `next` only lowers existing soft/hard limits.
    if unsafe { libc::setrlimit(resource, &next) } != 0 {
        return Err(format!(
            "setrlimit({name}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn sandbox_init(
        profile: *const std::ffi::c_char,
        flags: u64,
        errorbuf: *mut *mut std::ffi::c_char,
    ) -> std::ffi::c_int;
    fn sandbox_free_error(errorbuf: *mut std::ffi::c_char);
    fn sandbox_check(
        pid: libc::pid_t,
        operation: *const std::ffi::c_char,
        filter_type: std::ffi::c_int,
        ...
    ) -> std::ffi::c_int;
}

/// Checks Apple Seatbelt confinement for `pid` via `sandbox_check(pid, NULL, 0)`.
///
/// Returns `Ok(true)` when confined (`rc == 1`), `Ok(false)` when unconfined (`rc == 0`), or
/// `Err` on error (`rc < 0`, e.g. `ESRCH`).
#[cfg(target_os = "macos")]
pub fn is_sandboxed(pid: libc::pid_t) -> Result<bool, String> {
    // SAFETY: `sandbox_check(pid, NULL, 0)` queries whether `pid` has a Seatbelt sandbox attached.
    let rc = unsafe { sandbox_check(pid, std::ptr::null(), 0) };
    match rc {
        1 => Ok(true),
        0 => Ok(false),
        _ => Err(format!(
            "sandbox_check({pid}) failed (rc={rc}): {}",
            std::io::Error::last_os_error()
        )),
    }
}

/// Fail-closed self-attestation that the current process is confined by Apple Seatbelt
/// (`sandbox_check(getpid(), NULL, 0) == 1`).
#[cfg(target_os = "macos")]
pub fn verify_self_sandboxed() -> Result<(), String> {
    // SAFETY: `getpid()` has no preconditions.
    let pid = unsafe { libc::getpid() };
    if is_sandboxed(pid)? {
        Ok(())
    } else {
        Err("Seatbelt attestation failed: sandbox_check != 1".into())
    }
}

/// Lowers rlimits, installs `policy` via `sandbox_init`, and verifies `sandbox_check == 1`.
#[cfg(target_os = "macos")]
pub fn enter_policy(policy: &SeatbeltPolicy<'_>) -> Result<(), String> {
    use std::ffi::{CStr, CString, c_char};
    use std::path::PathBuf;

    lower_rlimit(libc::RLIMIT_CORE, policy.rlimits.core, "RLIMIT_CORE")?;
    lower_rlimit(libc::RLIMIT_FSIZE, policy.rlimits.fsize, "RLIMIT_FSIZE")?;
    lower_rlimit(libc::RLIMIT_NOFILE, policy.rlimits.nofile, "RLIMIT_NOFILE")?;

    let ro_owned: Vec<PathBuf> = policy
        .read_only_dirs
        .iter()
        .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
        .collect();
    let rw_owned: Vec<PathBuf> = policy
        .read_write_dirs
        .iter()
        .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
        .collect();
    let ro_refs: Vec<&Path> = ro_owned.iter().map(PathBuf::as_path).collect();
    let rw_refs: Vec<&Path> = rw_owned.iter().map(PathBuf::as_path).collect();
    let canonical = SeatbeltPolicy {
        rlimits: policy.rlimits,
        allow_file_read_metadata: policy.allow_file_read_metadata,
        allow_system_fonts: policy.allow_system_fonts,
        read_only_dirs: &ro_refs,
        read_write_dirs: &rw_refs,
        extra_mach_lookups: policy.extra_mach_lookups,
    };

    let profile = build_sbpl(&canonical).map_err(str::to_string)?;
    let c_profile = CString::new(profile).map_err(|_| "SBPL profile contained NUL".to_string())?;
    let mut err_buf: *mut c_char = std::ptr::null_mut();
    // SAFETY: `c_profile` is a valid NUL-terminated SBPL string; `err_buf` is freed via
    // `sandbox_free_error`.
    let rc = unsafe { sandbox_init(c_profile.as_ptr(), 0, &mut err_buf) };
    if rc != 0 {
        let msg = if !err_buf.is_null() {
            // SAFETY: kernel-allocated NUL-terminated error string from `sandbox_init`.
            let s = unsafe { CStr::from_ptr(err_buf) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: freed with matching `sandbox_free_error`.
            unsafe { sandbox_free_error(err_buf) };
            s
        } else {
            format!("sandbox_init failed ({rc})")
        };
        return Err(msg);
    }
    verify_self_sandboxed()
}

/// Lowers role rlimits, installs the Seatbelt profile for `role`, and verifies `sandbox_check == 1`.
#[cfg(target_os = "macos")]
pub fn enter(role: HelperRole, allowed_dir: Option<&Path>) -> Result<(), String> {
    let rlimits = rlimits_for_role(role);
    match role {
        HelperRole::PureContent => enter_policy(&SeatbeltPolicy {
            rlimits,
            allow_file_read_metadata: false,
            allow_system_fonts: false,
            read_only_dirs: &[],
            read_write_dirs: &[],
            extra_mach_lookups: &[],
        }),
        HelperRole::IndexerQuery => {
            let dir = allowed_dir.ok_or_else(|| "IndexerQuery requires search dir".to_string())?;
            enter_policy(&SeatbeltPolicy {
                rlimits,
                allow_file_read_metadata: true,
                allow_system_fonts: false,
                read_only_dirs: &[dir],
                read_write_dirs: &[],
                extra_mach_lookups: &[],
            })
        }
        HelperRole::IndexerWriter => {
            let dir = allowed_dir.ok_or_else(|| "IndexerWriter requires search dir".to_string())?;
            enter_policy(&SeatbeltPolicy {
                rlimits,
                allow_file_read_metadata: true,
                allow_system_fonts: false,
                read_only_dirs: &[],
                read_write_dirs: &[dir],
                extra_mach_lookups: &[],
            })
        }
        HelperRole::MailEngine => {
            let dir = allowed_dir.ok_or_else(|| "MailEngine requires profile dir".to_string())?;
            enter_policy(&SeatbeltPolicy {
                rlimits,
                allow_file_read_metadata: true,
                allow_system_fonts: false,
                read_only_dirs: &[],
                read_write_dirs: &[dir],
                extra_mach_lookups: &[],
            })
        }
        HelperRole::RendererLite => enter_policy(&SeatbeltPolicy {
            rlimits,
            allow_file_read_metadata: true,
            allow_system_fonts: true,
            read_only_dirs: &[],
            read_write_dirs: &[],
            extra_mach_lookups: &[],
        }),
        HelperRole::Fetcher => enter_policy(&SeatbeltPolicy {
            rlimits,
            allow_file_read_metadata: true,
            allow_system_fonts: false,
            read_only_dirs: &[],
            read_write_dirs: &[],
            extra_mach_lookups: &[],
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_content_denies_network_and_writes() {
        let sbpl = build_sbpl_profile(HelperRole::PureContent, None).unwrap();
        assert!(sbpl.contains("(deny default)"));
        assert!(sbpl.contains("(deny process-exec)"));
        assert!(sbpl.contains("(deny network*)"));
        assert!(sbpl.contains("(deny file-write*)"));
    }

    #[test]
    fn indexer_query_is_strictly_read_only_and_offline() {
        assert!(build_sbpl_profile(HelperRole::IndexerQuery, None).is_err());
        let sbpl = build_sbpl_profile(
            HelperRole::IndexerQuery,
            Some(Path::new("/Users/test/search")),
        )
        .unwrap();
        assert!(sbpl.contains("(deny network*)"));
        assert!(sbpl.contains("(deny file-write*)"));
        assert!(sbpl.contains("(allow file-read* (subpath \"/Users/test/search\"))"));
    }

    #[test]
    fn renderer_lite_reads_only_system_fonts_and_no_network() {
        let sbpl = build_sbpl_profile(HelperRole::RendererLite, None).unwrap();
        assert!(sbpl.contains("(deny network*)"));
        assert!(sbpl.contains("(deny file-write*)"));
        assert!(sbpl.contains("/System/Library/Fonts"));
        assert!(sbpl.contains("(allow mach-lookup (global-name \"com.apple.fonts\"))"));
    }

    #[test]
    fn mail_engine_and_indexer_allow_metadata_and_scoped_rw() {
        let mail = build_sbpl_profile(HelperRole::MailEngine, Some(Path::new("/private/tmp/prof")))
            .unwrap();
        assert!(mail.contains("(deny default)"));
        assert!(mail.contains("(deny network*)"));
        assert!(!mail.contains("(deny file-write*)"));
        assert!(mail.contains("(allow file-read-metadata)"));
        assert!(
            mail.contains(
                "(allow file-read* file-write* file-ioctl (subpath \"/private/tmp/prof\"))"
            )
        );

        let idx = build_sbpl_profile(
            HelperRole::IndexerWriter,
            Some(Path::new("/private/tmp/search")),
        )
        .unwrap();
        assert!(idx.contains("(deny network*)"));
        assert!(idx.contains("(allow file-read-metadata)"));
        assert!(idx.contains(
            "(allow file-read* file-write* file-ioctl (subpath \"/private/tmp/search\"))"
        ));
    }

    #[test]
    fn escape_sbpl_path_rejects_relative_and_control_chars() {
        assert!(escape_sbpl_path(Path::new("")).is_err());
        assert!(escape_sbpl_path(Path::new("relative/dir")).is_err());
        assert!(escape_sbpl_path(Path::new("/tmp/bad\nline")).is_err());
        assert!(escape_sbpl_path(Path::new("/tmp/bad\rline")).is_err());
        assert_eq!(
            escape_sbpl_path(Path::new("/tmp/a\"b\\c")).unwrap(),
            "/tmp/a\\\"b\\\\c"
        );
    }

    #[test]
    fn custom_seatbelt_policy_validates_mach_services() {
        let ro = Path::new("/private/tmp/ro");
        let good = SeatbeltPolicy {
            rlimits: rlimits_for_role(HelperRole::PureContent),
            allow_file_read_metadata: true,
            allow_system_fonts: false,
            read_only_dirs: &[ro],
            read_write_dirs: &[],
            extra_mach_lookups: &["com.apple.CoreServices.coreservicesd"],
        };
        let sbpl = build_sbpl(&good).unwrap();
        assert!(sbpl.contains("(allow file-read* (subpath \"/private/tmp/ro\"))"));
        assert!(sbpl.contains(
            "(allow mach-lookup (global-name \"com.apple.CoreServices.coreservicesd\"))"
        ));

        let bad = SeatbeltPolicy {
            extra_mach_lookups: &["com.evil\") (allow default) (\""],
            ..good
        };
        assert!(build_sbpl(&bad).is_err());
    }

    #[test]
    fn fetcher_denies_network_and_all_roles_deny_fork() {
        let dir = Path::new("/private/tmp/confine-test");
        for (role, opt_dir) in [
            (HelperRole::PureContent, None),
            (HelperRole::IndexerQuery, Some(dir)),
            (HelperRole::IndexerWriter, Some(dir)),
            (HelperRole::MailEngine, Some(dir)),
            (HelperRole::RendererLite, None),
            (HelperRole::Fetcher, None),
        ] {
            let sbpl = build_sbpl_profile(role, opt_dir).unwrap();
            assert!(
                !sbpl.contains("(allow process-fork)"),
                "{role:?} must not allow process-fork"
            );
            assert!(
                sbpl.contains("(deny network*)"),
                "{role:?} must deny direct network access"
            );
            assert!(
                !sbpl.contains("(allow network-outbound"),
                "{role:?} must not allow outbound network"
            );
            assert!(
                !sbpl.contains("DNSConfiguration"),
                "{role:?} must not grant DNS mach-lookup"
            );
            let lim = rlimits_for_role(role);
            assert_eq!(lim.core, 0, "{role:?} must disable core dumps");
            assert!(lim.fsize > 0, "{role:?} must cap RLIMIT_FSIZE");
            assert!(
                (128..=1024).contains(&lim.nofile),
                "{role:?} RLIMIT_NOFILE {} out of bounds",
                lim.nofile
            );
        }
    }
}
