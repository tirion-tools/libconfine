//! Windows LPAC AppContainer & Job Object policies (cross-platform) and Win32 confinement /
//! IPC / section primitives (`#[cfg(windows)]`, built on `windows-sys 0.61`).
//!
//! Policy types ([`JobObjectLimits`], [`LpacPolicy`]) and pure framing/CLI helpers
//! ([`parse_hex_handle`], [`arg_eq`], [`encode_pipe_header`], [`decode_pipe_header`]) compile and
//! unit-test on every platform. On Windows, [`self_check`], [`self_check_with_policy`],
//! [`apply_job_limits`], [`create_job_object`], [`WinHandle`], [`PipeHandle`], [`MappedReadOnly`],
//! [`write_output_section`], [`SectionWriter`], [`write_response_section`], and
//! [`DuplexPipeStream`] enforce the confinement boundary directly via Win32 APIs.
//!
//! Wire format on the Windows named-pipe control channel:
//! `[u32 le payload_len][u32 le handle_count][handle_count * (u64 h1, u64 h2, u64 meta)][payload]`.

/// Exit status when a helper refuses to run because a confinement layer is missing.
pub const EXIT_REFUSED: i32 = 78;

/// Response-buffer data offset and max payload for growable `SEC_RESERVE` sections.
pub const RESPONSE_DATA_OFFSET: u64 = 65536;
pub const RESPONSE_MAX_PAYLOAD: usize = 64 * 1024 * 1024;

/// Eight classic Win32 Job Object UI restrictions (`0xFF`; Windows 11 26100 rejects `0x3FF`).
pub const JOB_UI_LIMITS_CLASSIC: u32 = 0xFF;

/// Data-driven Win32 Job Object limits applied to sandboxed helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobObjectLimits {
    /// Terminate all job processes when the job handle closes (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
    pub kill_on_job_close: bool,
    /// Maximum concurrent processes in the job (typically `1`).
    pub active_process_limit: u32,
    /// Per-process virtual commit cap in bytes (`0` = unset).
    pub process_memory_limit: usize,
    /// Job-wide virtual commit cap in bytes (`0` = unset).
    pub job_memory_limit: usize,
    /// Minimum working set size in bytes when [`Self::working_set_max`] is non-zero (`0` = unset).
    pub working_set_min: usize,
    /// Maximum working set size in bytes (`0` = unset).
    pub working_set_max: usize,
    /// Hard CPU rate cap in hundredths of a percent (`1..=10_000`, `0` = unset).
    pub cpu_rate_hundredths_percent: u32,
    /// Job UI restriction flags (default [`JOB_UI_LIMITS_CLASSIC`]).
    pub ui_restrictions: u32,
}

impl JobObjectLimits {
    /// Low-memory toaster defaults: `256 MiB` commit cap, `96 MiB` working-set cap, single process,
    /// kill-on-close, 50% CPU cap, classic 8 UI restrictions.
    pub const fn toaster_default() -> Self {
        Self {
            kill_on_job_close: true,
            active_process_limit: 1,
            process_memory_limit: 256 << 20,
            job_memory_limit: 256 << 20,
            working_set_min: 4 << 20,
            working_set_max: 96 << 20,
            cpu_rate_hundredths_percent: 5000,
            ui_restrictions: JOB_UI_LIMITS_CLASSIC,
        }
    }

    /// Validates that the job-object limits are internally consistent and fail-closed.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.kill_on_job_close {
            return Err("kill_on_job_close must be enabled");
        }
        if self.active_process_limit == 0 {
            return Err("active_process_limit must be at least 1");
        }
        if self.process_memory_limit > 0
            && self.job_memory_limit > 0
            && self.process_memory_limit > self.job_memory_limit
        {
            return Err("process_memory_limit exceeds job_memory_limit");
        }
        if self.working_set_max > 0 {
            if self.working_set_min == 0 {
                return Err("working_set_min must be non-zero when working_set_max is set");
            }
            if self.working_set_min > self.working_set_max {
                return Err("working_set_min exceeds working_set_max");
            }
        } else if self.working_set_min > 0 {
            return Err("working_set_max must be non-zero when working_set_min is set");
        }
        if self.cpu_rate_hundredths_percent > 10_000 {
            return Err("cpu_rate_hundredths_percent must be <= 10000");
        }
        if (self.ui_restrictions & !JOB_UI_LIMITS_CLASSIC) != 0 {
            return Err("unsupported Job UI restriction bits (must be subset of 0xFF)");
        }
        Ok(())
    }
}

/// Data-driven Windows LPAC AppContainer & process-mitigation self-check policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LpacPolicy {
    pub require_appcontainer: bool,
    pub require_lpac: bool,
    pub max_capabilities: u32,
    pub forbid_all_app_packages_sid: bool,
    pub require_no_child_process: bool,
    pub require_acg: bool,
    pub require_win32k_lockdown: bool,
    pub require_image_load_mitigations: bool,
    pub job: JobObjectLimits,
}

impl LpacPolicy {
    /// Strict zero-capability LPAC policy with every mitigation required.
    pub const fn strict_zero_cap() -> Self {
        Self {
            require_appcontainer: true,
            require_lpac: true,
            max_capabilities: 0,
            forbid_all_app_packages_sid: true,
            require_no_child_process: true,
            require_acg: true,
            require_win32k_lockdown: true,
            require_image_load_mitigations: true,
            job: JobObjectLimits::toaster_default(),
        }
    }

    /// Validates that mandatory AppContainer/LPAC invariants and Job Object limits hold.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.require_appcontainer {
            return Err("LPAC policy must require AppContainer");
        }
        if !self.require_lpac {
            return Err("LPAC policy must require Less-Privileged AppContainer");
        }
        self.job.validate()
    }
}

/// Parse a hex-encoded handle value (`--ipc-handle=<hex>`), rejecting `0` and `usize::MAX`.
pub fn parse_hex_handle(s: &str) -> Option<usize> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    let v = usize::from_str_radix(s, 16).ok()?;
    (v != 0 && v != usize::MAX).then_some(v)
}

/// Find `--flag=<val>` in `args`.
pub fn arg_eq<'a>(args: &'a [String], prefix: &str) -> Option<&'a str> {
    args.iter().find_map(|a| a.strip_prefix(prefix))
}

/// Encodes the 8-byte little-endian Windows named-pipe record header
/// (`[u32 payload_len][u32 handle_count]`).
pub fn encode_pipe_header(
    payload_len: usize,
    handle_count: usize,
) -> Result<[u8; 8], &'static str> {
    let plen = u32::try_from(payload_len).map_err(|_| "payload exceeds u32::MAX")?;
    let hcnt = u32::try_from(handle_count).map_err(|_| "handle count exceeds u32::MAX")?;
    let mut hdr = [0u8; 8];
    hdr[0..4].copy_from_slice(&plen.to_le_bytes());
    hdr[4..8].copy_from_slice(&hcnt.to_le_bytes());
    Ok(hdr)
}

/// Decodes and bounds-checks the 8-byte little-endian Windows named-pipe record header.
pub fn decode_pipe_header(
    hdr: [u8; 8],
    max_payload: usize,
    max_handles: usize,
) -> Result<(usize, usize), &'static str> {
    let payload_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let handle_count = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    if payload_len > max_payload || handle_count > max_handles {
        return Err("record or handle count exceeds limit");
    }
    Ok((payload_len, handle_count))
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use std::io::{self, Read, Write};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING,
        ERROR_OPERATION_ABORTED, ERROR_PIPE_NOT_CONNECTED, GetLastError, HANDLE, LocalFree,
        UNICODE_STRING, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS,
        TOKEN_QUERY, TokenCapabilities, TokenGroups, TokenIsAppContainer,
        TokenIsLessPrivilegedAppContainer, TokenSecurityAttributes,
    };
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOB_OBJECT_LIMIT_WORKINGSET, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
        JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Memory::{
        FILE_MAP_READ, FILE_MAP_WRITE, MEM_COMMIT, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
        PAGE_READWRITE, UnmapViewOfFile, VirtualAlloc,
    };
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, GetProcessMitigationPolicy, OpenProcessToken,
        ProcessChildProcessPolicy, ProcessDynamicCodePolicy, ProcessImageLoadPolicy,
        ProcessSystemCallDisablePolicy, Sleep, WaitForSingleObject,
    };

    // Undocumented NT `TOKEN_SECURITY_ATTRIBUTES_INFORMATION` layout (not exposed by windows-sys).
    #[repr(C)]
    struct TokenSecurityAttributeV1 {
        name: UNICODE_STRING,
        value_type: u16,
        reserved: u16,
        flags: u32,
        value_count: u32,
        values: usize,
    }

    #[repr(C)]
    struct TokenSecurityAttributesInfo {
        version: u16,
        reserved: u16,
        attribute_count: u32,
        attributes: *const TokenSecurityAttributeV1,
    }

    #[inline]
    fn raw_to_handle(h: usize) -> HANDLE {
        h as HANDLE
    }

    /// Owned Win32 kernel handle, closed on drop.
    #[derive(Debug)]
    pub struct WinHandle(usize);

    impl WinHandle {
        /// Wraps a raw handle value; returns `None` for 0 or `INVALID_HANDLE_VALUE` (`usize::MAX`).
        pub fn from_raw(h: usize) -> Option<Self> {
            if h == 0 || h == usize::MAX {
                None
            } else {
                Some(Self(h))
            }
        }

        pub fn raw(&self) -> usize {
            self.0
        }

        pub fn into_raw(self) -> usize {
            let h = self.0;
            std::mem::forget(self);
            h
        }
    }

    impl Drop for WinHandle {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != usize::MAX {
                // SAFETY: owned kernel handle.
                unsafe {
                    CloseHandle(raw_to_handle(self.0));
                }
                self.0 = 0;
            }
        }
    }

    /// Applies [`JobObjectLimits`] (commit caps, working-set caps, process count, kill-on-close,
    /// UI restrictions, CPU rate cap) to an existing Win32 Job Object handle.
    pub fn apply_job_limits(job_handle: usize, limits: &JobObjectLimits) -> io::Result<()> {
        limits
            .validate()
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        let job = raw_to_handle(job_handle);
        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut flags = 0u32;
        if limits.kill_on_job_close {
            flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        }
        if limits.active_process_limit > 0 {
            flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            ext.BasicLimitInformation.ActiveProcessLimit = limits.active_process_limit;
        }
        if limits.process_memory_limit > 0 {
            flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            ext.ProcessMemoryLimit = limits.process_memory_limit;
        }
        if limits.job_memory_limit > 0 {
            flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            ext.JobMemoryLimit = limits.job_memory_limit;
        }
        if limits.working_set_max > 0 {
            flags |= JOB_OBJECT_LIMIT_WORKINGSET;
            ext.BasicLimitInformation.MinimumWorkingSetSize = limits.working_set_min;
            ext.BasicLimitInformation.MaximumWorkingSetSize = limits.working_set_max;
        }
        ext.BasicLimitInformation.LimitFlags = flags;

        // SAFETY: `ext` is a valid `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
        if unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const ext).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
        } {
            return Err(io::Error::last_os_error());
        }

        if limits.ui_restrictions != 0 {
            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: limits.ui_restrictions,
            };
            // SAFETY: `ui` is a valid `JOBOBJECT_BASIC_UI_RESTRICTIONS`.
            if unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectBasicUIRestrictions,
                    (&raw const ui).cast(),
                    std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                ) == 0
            } {
                return Err(io::Error::last_os_error());
            }
        }

        if limits.cpu_rate_hundredths_percent > 0 {
            let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                    | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
                    CpuRate: limits.cpu_rate_hundredths_percent,
                },
            };
            // SAFETY: `cpu` is a valid `JOBOBJECT_CPU_RATE_CONTROL_INFORMATION`.
            if unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectCpuRateControlInformation,
                    (&raw const cpu).cast(),
                    std::mem::size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
                ) == 0
            } {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Creates an unnamed Win32 Job Object and applies `limits`, failing closed on any error.
    pub fn create_job_object(limits: &JobObjectLimits) -> io::Result<WinHandle> {
        limits
            .validate()
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        // SAFETY: unnamed job with default security attributes.
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        let Some(job) = WinHandle::from_raw(raw as usize) else {
            return Err(io::Error::last_os_error());
        };
        apply_job_limits(job.raw(), limits)?;
        Ok(job)
    }

    fn query_token_buf(tok: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u8>> {
        let mut need: u32 = 0;
        // SAFETY: probing required buffer size.
        unsafe {
            GetTokenInformation(tok, class, std::ptr::null_mut(), 0, &raw mut need);
        }
        if need == 0 {
            return None;
        }
        let mut buf = vec![0u8; need as usize];
        let mut got: u32 = 0;
        // SAFETY: buffer is `need` bytes long.
        let ok = unsafe {
            GetTokenInformation(tok, class, buf.as_mut_ptr().cast(), need, &raw mut got) != 0
        };
        ok.then_some(buf)
    }

    fn token_has_noallapppkg(tok: HANDLE) -> bool {
        let Some(buf) = query_token_buf(tok, TokenSecurityAttributes) else {
            return false;
        };
        if buf.len() < std::mem::size_of::<TokenSecurityAttributesInfo>() {
            return false;
        }
        // SAFETY: kernel-populated `TOKEN_SECURITY_ATTRIBUTES_INFORMATION` inside `buf`.
        unsafe {
            let info = &*buf.as_ptr().cast::<TokenSecurityAttributesInfo>();
            if info.attributes.is_null() {
                return false;
            }
            let attrs = std::slice::from_raw_parts(info.attributes, info.attribute_count as usize);
            for a in attrs {
                if a.name.Buffer.is_null() || a.name.Length == 0 {
                    continue;
                }
                let units = std::slice::from_raw_parts(a.name.Buffer, (a.name.Length / 2) as usize);
                if String::from_utf16_lossy(units).eq_ignore_ascii_case("WIN://NOALLAPPPKG") {
                    return true;
                }
            }
        }
        false
    }

    fn sid_to_string(sid: *mut c_void) -> Option<String> {
        let mut wide: *mut u16 = std::ptr::null_mut();
        // SAFETY: `ConvertSidToStringSidW` allocates a `LocalAlloc` NUL-terminated UTF-16 string.
        let ok = unsafe { ConvertSidToStringSidW(sid, &raw mut wide) != 0 };
        if !ok || wide.is_null() {
            return None;
        }
        // SAFETY: valid NUL-terminated UTF-16 buffer freed with `LocalFree`.
        let s = unsafe {
            let mut len = 0usize;
            while *wide.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide, len));
            LocalFree(wide.cast());
            s
        };
        Some(s)
    }

    /// Verifies the strict zero-capability LPAC helper sandbox before any untrusted input is read.
    pub fn self_check() -> Result<String, String> {
        self_check_with_policy(&LpacPolicy::strict_zero_cap())
    }

    /// Verifies the calling process satisfies `policy` before any untrusted input is read.
    pub fn self_check_with_policy(policy: &LpacPolicy) -> Result<String, String> {
        policy.validate().map_err(str::to_string)?;
        // SAFETY: suppresses OS crash/error dialogs.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
        }
        let mut failures: Vec<&'static str> = Vec::new();
        // SAFETY: pseudo-handle for current process.
        let proc = unsafe { GetCurrentProcess() };
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: queries current process token with `TOKEN_QUERY`.
        if unsafe { OpenProcessToken(proc, TOKEN_QUERY, &raw mut tok) == 0 } {
            return Err("OpenProcessToken failed".into());
        }
        let _tok_guard = WinHandle(tok as usize);

        if policy.require_appcontainer {
            let mut is_ac: u32 = 0;
            let mut len: u32 = 0;
            // SAFETY: querying 4-byte `TokenIsAppContainer`.
            if unsafe {
                GetTokenInformation(
                    tok,
                    TokenIsAppContainer,
                    (&raw mut is_ac).cast(),
                    4,
                    &raw mut len,
                ) == 0
            } || is_ac == 0
            {
                failures.push("not-appcontainer");
            }
        }

        if policy.require_lpac {
            let mut is_lpac: u32 = 0;
            let mut len: u32 = 0;
            // SAFETY: querying 4-byte `TokenIsLessPrivilegedAppContainer`.
            let lpac_ok = (unsafe {
                GetTokenInformation(
                    tok,
                    TokenIsLessPrivilegedAppContainer,
                    (&raw mut is_lpac).cast(),
                    4,
                    &raw mut len,
                ) != 0
            } && is_lpac != 0)
                || token_has_noallapppkg(tok);
            if !lpac_ok {
                failures.push("not-lpac");
            }
        }

        if let Some(cap_buf) = query_token_buf(tok, TokenCapabilities) {
            if cap_buf.len() >= 4 {
                let count = u32::from_ne_bytes([cap_buf[0], cap_buf[1], cap_buf[2], cap_buf[3]]);
                if count > policy.max_capabilities {
                    failures.push("unexpected-capabilities");
                }
            } else {
                failures.push("caps-unreadable");
            }
        } else {
            failures.push("caps-unreadable");
        }

        if policy.forbid_all_app_packages_sid {
            if let Some(grp_buf) = query_token_buf(tok, TokenGroups) {
                if grp_buf.len() >= std::mem::size_of::<TOKEN_GROUPS>() {
                    // SAFETY: kernel-filled `TOKEN_GROUPS` inside `grp_buf`.
                    unsafe {
                        let hdr = &*grp_buf.as_ptr().cast::<TOKEN_GROUPS>();
                        let base = &raw const hdr.Groups as *const SID_AND_ATTRIBUTES;
                        for i in 0..(hdr.GroupCount as usize) {
                            let s = (*base.add(i)).Sid;
                            if let Some(str_sid) = sid_to_string(s)
                                && str_sid == "S-1-15-2-1"
                            {
                                failures.push("has-all-app-packages");
                                break;
                            }
                        }
                    }
                } else {
                    failures.push("groups-unreadable");
                }
            } else {
                failures.push("groups-unreadable");
            }
        }

        if policy.require_no_child_process {
            let mut child: u32 = 0;
            // SAFETY: querying 4-byte `ProcessChildProcessPolicy`.
            if unsafe {
                GetProcessMitigationPolicy(
                    proc,
                    ProcessChildProcessPolicy,
                    (&raw mut child).cast(),
                    4,
                ) == 0
            } || (child & 1) == 0
            {
                failures.push("no-child-mitigation");
            }
        }

        if policy.require_acg {
            let mut acg: u32 = 0;
            // SAFETY: querying 4-byte `ProcessDynamicCodePolicy`.
            if unsafe {
                GetProcessMitigationPolicy(proc, ProcessDynamicCodePolicy, (&raw mut acg).cast(), 4)
                    == 0
            } || (acg & 1) == 0
            {
                failures.push("no-acg");
            }
        }

        if policy.require_win32k_lockdown {
            let mut sc: u32 = 0;
            // SAFETY: querying 4-byte `ProcessSystemCallDisablePolicy`.
            if unsafe {
                GetProcessMitigationPolicy(
                    proc,
                    ProcessSystemCallDisablePolicy,
                    (&raw mut sc).cast(),
                    4,
                ) == 0
            } || (sc & 1) == 0
            {
                failures.push("no-win32k-lockdown");
            }
        }

        if policy.require_image_load_mitigations {
            let mut img: u32 = 0;
            // SAFETY: querying 4-byte `ProcessImageLoadPolicy`.
            if unsafe {
                GetProcessMitigationPolicy(proc, ProcessImageLoadPolicy, (&raw mut img).cast(), 4)
                    == 0
            } || (img & 0x7) != 0x7
            {
                failures.push("no-image-load-mitigation");
            }
        }

        if failures.is_empty() {
            Ok("lpac+0caps+win32k+acg+nochild+imageload".into())
        } else {
            Err(failures.join(","))
        }
    }

    /// One handle tuple received over the Windows control pipe.
    #[derive(Debug)]
    pub struct AttachedHandle {
        pub h1: WinHandle,
        pub h2: Option<WinHandle>,
        pub meta: u64,
    }

    #[derive(Debug)]
    pub enum PipeError {
        Protocol(&'static str),
        Io(io::Error),
    }

    impl std::fmt::Display for PipeError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                PipeError::Protocol(why) => f.write_str(why),
                PipeError::Io(err) => err.fmt(f),
            }
        }
    }

    impl std::error::Error for PipeError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match self {
                PipeError::Protocol(_) => None,
                PipeError::Io(err) => Some(err),
            }
        }
    }

    /// Framed duplex named-pipe handle matching the desktop Windows IPC transport.
    pub struct PipeHandle {
        handle: WinHandle,
        overlapped: bool,
    }

    impl PipeHandle {
        pub fn new(handle: WinHandle, overlapped: bool) -> Self {
            Self { handle, overlapped }
        }

        fn read_exact_sync(&self, dst: &mut [u8]) -> Result<bool, io::Error> {
            let h = raw_to_handle(self.handle.raw());
            let mut off = 0usize;
            while off < dst.len() {
                let mut got: u32 = 0;
                // SAFETY: reading into `dst[off..]`.
                let ok = unsafe {
                    ReadFile(
                        h,
                        dst.as_mut_ptr().add(off),
                        (dst.len() - off) as u32,
                        &raw mut got,
                        std::ptr::null_mut(),
                    ) != 0
                };
                if !ok {
                    // SAFETY: querying thread-local last Win32 error.
                    let e = unsafe { GetLastError() };
                    if (e == ERROR_BROKEN_PIPE || e == ERROR_PIPE_NOT_CONNECTED) && off == 0 {
                        return Ok(false);
                    }
                    return Err(io::Error::from_raw_os_error(e as i32));
                }
                if got == 0 {
                    if off == 0 {
                        return Ok(false);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "short pipe read",
                    ));
                }
                off += got as usize;
            }
            Ok(true)
        }

        fn read_exact_overlapped(
            &self,
            dst: &mut [u8],
            first_timeout: Option<Duration>,
        ) -> Result<Option<bool>, io::Error> {
            let h = raw_to_handle(self.handle.raw());
            // SAFETY: creates manual-reset unnamed event.
            let ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if ev.is_null() {
                return Err(io::Error::last_os_error());
            }
            let _ev_guard = WinHandle(ev as usize);
            let mut off = 0usize;
            while off < dst.len() {
                let mut ov = OVERLAPPED {
                    hEvent: ev,
                    ..Default::default()
                };
                let mut got: u32 = 0;
                // SAFETY: `ov` stays pinned in scope and is drained before returning.
                let ok = unsafe {
                    ReadFile(
                        h,
                        dst.as_mut_ptr().add(off),
                        (dst.len() - off) as u32,
                        &raw mut got,
                        &raw mut ov,
                    ) != 0
                };
                if !ok {
                    // SAFETY: querying last Win32 error.
                    let mut e = unsafe { GetLastError() };
                    if e == ERROR_IO_PENDING {
                        let wait_ms = if off == 0 {
                            first_timeout
                                .map(|d| {
                                    u32::try_from(d.as_millis().max(1)).unwrap_or(u32::MAX - 1)
                                })
                                .unwrap_or(u32::MAX)
                        } else {
                            u32::MAX
                        };
                        // SAFETY: waiting on owned event handle.
                        let w = unsafe { WaitForSingleObject(ev, wait_ms) };
                        if w == WAIT_TIMEOUT {
                            // SAFETY: cancel and drain before leaving `ov` scope (DEF-01).
                            unsafe {
                                CancelIoEx(h, &raw const ov);
                                let mut dummy: u32 = 0;
                                let res = GetOverlappedResult(h, &raw const ov, &raw mut dummy, 1);
                                if res != 0 && dummy > 0 {
                                    off += dummy as usize;
                                    continue;
                                }
                            }
                            return Ok(None);
                        }
                        if w != WAIT_OBJECT_0 {
                            let err = io::Error::last_os_error();
                            // SAFETY: drain `ov` before returning error (DEF-01).
                            unsafe {
                                CancelIoEx(h, &raw const ov);
                                let mut dummy: u32 = 0;
                                GetOverlappedResult(h, &raw const ov, &raw mut dummy, 1);
                            }
                            return Err(err);
                        }
                        // SAFETY: waits for completed result on `ov`.
                        let res = unsafe { GetOverlappedResult(h, &raw const ov, &raw mut got, 1) };
                        if res == 0 {
                            e = unsafe { GetLastError() };
                        } else {
                            e = 0;
                        }
                    }
                    if e != 0 {
                        if (e == ERROR_BROKEN_PIPE
                            || e == ERROR_PIPE_NOT_CONNECTED
                            || e == ERROR_OPERATION_ABORTED)
                            && off == 0
                        {
                            return Ok(Some(false));
                        }
                        return Err(io::Error::from_raw_os_error(e as i32));
                    }
                }
                if got == 0 {
                    if off == 0 {
                        return Ok(Some(false));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "short pipe read",
                    ));
                }
                off += got as usize;
            }
            Ok(Some(true))
        }

        fn read_exact(&self, dst: &mut [u8]) -> Result<bool, io::Error> {
            if self.overlapped {
                match self.read_exact_overlapped(dst, None)? {
                    Some(v) => Ok(v),
                    None => Ok(false),
                }
            } else {
                self.read_exact_sync(dst)
            }
        }

        fn write_exact(&self, src: &[u8]) -> Result<(), io::Error> {
            let h = raw_to_handle(self.handle.raw());
            if self.overlapped {
                // SAFETY: creates manual-reset unnamed event.
                let ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
                if ev.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let _ev_guard = WinHandle(ev as usize);
                let mut off = 0usize;
                while off < src.len() {
                    let mut ov = OVERLAPPED {
                        hEvent: ev,
                        ..Default::default()
                    };
                    let mut wrote: u32 = 0;
                    // SAFETY: `ov` stays live until `GetOverlappedResult(..., TRUE)` completes.
                    let ok = unsafe {
                        WriteFile(
                            h,
                            src.as_ptr().add(off),
                            (src.len() - off) as u32,
                            &raw mut wrote,
                            &raw mut ov,
                        ) != 0
                    };
                    if !ok {
                        // SAFETY: querying last Win32 error.
                        let mut e = unsafe { GetLastError() };
                        if e == ERROR_IO_PENDING {
                            let res =
                                unsafe { GetOverlappedResult(h, &raw const ov, &raw mut wrote, 1) };
                            if res == 0 {
                                e = unsafe { GetLastError() };
                            } else {
                                e = 0;
                            }
                        }
                        if e != 0 {
                            return Err(io::Error::from_raw_os_error(e as i32));
                        }
                    }
                    if wrote == 0 {
                        return Err(io::Error::new(io::ErrorKind::WriteZero, "short pipe write"));
                    }
                    off += wrote as usize;
                }
                return Ok(());
            }
            let mut off = 0usize;
            while off < src.len() {
                let mut wrote: u32 = 0;
                // SAFETY: writing from `src[off..]`.
                let ok = unsafe {
                    WriteFile(
                        h,
                        src.as_ptr().add(off),
                        (src.len() - off) as u32,
                        &raw mut wrote,
                        std::ptr::null_mut(),
                    ) != 0
                };
                if !ok {
                    return Err(io::Error::last_os_error());
                }
                if wrote == 0 {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "short pipe write"));
                }
                off += wrote as usize;
            }
            Ok(())
        }

        /// Reads one framed record. Returns `Ok(None)` on clean EOF.
        pub fn recv_record(
            &self,
            max_payload: usize,
            max_handles: usize,
        ) -> Result<Option<(Vec<u8>, Vec<AttachedHandle>)>, PipeError> {
            let mut hdr = [0u8; 8];
            if !self.read_exact(&mut hdr).map_err(PipeError::Io)? {
                return Ok(None);
            }
            self.recv_rest(hdr, max_payload, max_handles).map(Some)
        }

        /// Reads one framed record on an overlapped pipe with a timeout before the first byte.
        pub fn recv_record_timeout(
            &self,
            timeout: Option<Duration>,
            max_payload: usize,
            max_handles: usize,
        ) -> Result<RecvTimeout, PipeError> {
            let mut hdr = [0u8; 8];
            match self
                .read_exact_overlapped(&mut hdr, timeout)
                .map_err(PipeError::Io)?
            {
                None => Ok(RecvTimeout::Timeout),
                Some(false) => Ok(RecvTimeout::Eof),
                Some(true) => Ok(RecvTimeout::Record(self.recv_rest(
                    hdr,
                    max_payload,
                    max_handles,
                )?)),
            }
        }

        fn recv_rest(
            &self,
            hdr: [u8; 8],
            max_payload: usize,
            max_handles: usize,
        ) -> Result<(Vec<u8>, Vec<AttachedHandle>), PipeError> {
            let (payload_len, handle_count) =
                decode_pipe_header(hdr, max_payload, max_handles).map_err(PipeError::Protocol)?;
            let mut handles = Vec::with_capacity(handle_count);
            if handle_count > 0 {
                let mut hbuf = vec![0u8; handle_count * 24];
                if !self.read_exact(&mut hbuf).map_err(PipeError::Io)? {
                    return Err(PipeError::Protocol("truncated handle table"));
                }
                for chunk in hbuf.chunks_exact(24) {
                    let raw1 = u64::from_le_bytes(chunk[0..8].try_into().unwrap()) as usize;
                    let raw2 = u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize;
                    let meta = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
                    let h1 = WinHandle::from_raw(raw1)
                        .ok_or(PipeError::Protocol("null attached handle"))?;
                    let h2 = WinHandle::from_raw(raw2);
                    handles.push(AttachedHandle { h1, h2, meta });
                }
            }
            let mut payload = vec![0u8; payload_len];
            if payload_len > 0 && !self.read_exact(&mut payload).map_err(PipeError::Io)? {
                return Err(PipeError::Protocol("truncated payload"));
            }
            Ok((payload, handles))
        }

        /// Sends one framed record with 0 handles attached.
        pub fn send_record(&self, payload: &[u8]) -> Result<(), io::Error> {
            let hdr = encode_pipe_header(payload.len(), 0)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
            self.write_exact(&hdr)?;
            if !payload.is_empty() {
                self.write_exact(payload)?;
            }
            Ok(())
        }
    }

    pub enum RecvTimeout {
        Record((Vec<u8>, Vec<AttachedHandle>)),
        Eof,
        Timeout,
    }

    /// Read-only view of a sealed Windows file-mapping section; verifies writable mapping is denied.
    pub struct MappedReadOnly {
        ptr: *const u8,
        len: usize,
    }

    impl MappedReadOnly {
        pub fn map(handle: usize, len: usize) -> Result<Self, &'static str> {
            let h = raw_to_handle(handle);
            // Security check: a sealed section must refuse FILE_MAP_WRITE with ERROR_ACCESS_DENIED.
            // SAFETY: probing write access on section handle.
            let probe = unsafe { MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 1) };
            if !probe.Value.is_null() {
                // SAFETY: unmapping probe view.
                unsafe {
                    UnmapViewOfFile(probe);
                }
                return Err("input-not-sealed");
            }
            // SAFETY: querying last Win32 error.
            let err = unsafe { GetLastError() };
            if err != ERROR_ACCESS_DENIED {
                return Err("input-seal-check");
            }
            if len == 0 {
                return Ok(Self {
                    ptr: std::ptr::null(),
                    len: 0,
                });
            }
            // SAFETY: mapping read-only view of `len` bytes.
            let p = unsafe { MapViewOfFile(h, FILE_MAP_READ, 0, 0, len) };
            if p.Value.is_null() {
                return Err("input-mmap");
            }
            Ok(Self {
                ptr: p.Value.cast::<u8>(),
                len,
            })
        }

        pub fn bytes(&self) -> &[u8] {
            if self.len == 0 {
                &[]
            } else {
                // SAFETY: valid read-only mapping of `self.len` bytes.
                unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
            }
        }
    }

    impl Drop for MappedReadOnly {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: unmaps our own view.
                unsafe {
                    UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                        Value: self.ptr.cast_mut().cast(),
                    });
                }
            }
        }
    }

    /// Writes `slices` sequentially at offset 0 of a fixed-capacity output section.
    pub fn write_output_section(
        handle: usize,
        capacity: usize,
        slices: &[&[u8]],
    ) -> Result<(), &'static str> {
        let total: usize = slices.iter().map(|s| s.len()).sum();
        if total > capacity {
            return Err("output-limit");
        }
        if total == 0 {
            return Ok(());
        }
        // SAFETY: mapping writable view of `total` bytes.
        let view = unsafe { MapViewOfFile(raw_to_handle(handle), FILE_MAP_WRITE, 0, 0, total) };
        if view.Value.is_null() {
            return Err("output-mmap");
        }
        let p = view.Value.cast::<u8>();
        let mut off = 0usize;
        for s in slices {
            if !s.is_empty() {
                // SAFETY: `off + s.len() <= total`, within the mapped view.
                unsafe {
                    std::ptr::copy_nonoverlapping(s.as_ptr(), p.add(off), s.len());
                }
                off += s.len();
            }
        }
        // SAFETY: unmapping our own view.
        unsafe {
            UnmapViewOfFile(view);
        }
        Ok(())
    }

    /// Streaming writer into a fixed-capacity Windows output section.
    pub struct SectionWriter {
        ptr: *mut u8,
        cap: usize,
        written: usize,
    }

    impl SectionWriter {
        pub fn open(handle: usize, cap: usize) -> Result<Self, io::Error> {
            if cap == 0 {
                return Ok(Self {
                    ptr: std::ptr::null_mut(),
                    cap: 0,
                    written: 0,
                });
            }
            // SAFETY: mapping writable view of `cap` bytes.
            let view = unsafe { MapViewOfFile(raw_to_handle(handle), FILE_MAP_WRITE, 0, 0, cap) };
            if view.Value.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                ptr: view.Value.cast::<u8>(),
                cap,
                written: 0,
            })
        }
    }

    impl Write for SectionWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.written.saturating_add(buf.len()) > self.cap {
                return Err(io::Error::other(format!(
                    "output exceeds {} bytes",
                    self.cap
                )));
            }
            if !buf.is_empty() {
                // SAFETY: `self.written + buf.len() <= self.cap`, within the mapped view.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        buf.as_ptr(),
                        self.ptr.add(self.written),
                        buf.len(),
                    );
                }
                self.written += buf.len();
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for SectionWriter {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: unmaps our own view.
                unsafe {
                    UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                        Value: self.ptr.cast(),
                    });
                }
            }
        }
    }

    /// Writes a growable `SEC_RESERVE` response section: payload committed at offset 65536,
    /// little-endian `u64` byte length written at offset 0.
    pub fn write_response_section(handle: usize, data: &[u8]) -> Result<(), &'static str> {
        if data.len() > RESPONSE_MAX_PAYLOAD {
            return Err("response-too-large");
        }
        let h = raw_to_handle(handle);
        if !data.is_empty() {
            let off_hi = (RESPONSE_DATA_OFFSET >> 32) as u32;
            let off_lo = (RESPONSE_DATA_OFFSET & 0xffff_ffff) as u32;
            // SAFETY: mapping reserved section payload region.
            let view = unsafe { MapViewOfFile(h, FILE_MAP_WRITE, off_hi, off_lo, data.len()) };
            if view.Value.is_null() {
                return Err("response-mmap-payload");
            }
            // SAFETY: committing pages inside our mapped view.
            let committed =
                unsafe { VirtualAlloc(view.Value, data.len(), MEM_COMMIT, PAGE_READWRITE) };
            if committed.is_null() {
                // SAFETY: unmapping view before returning error.
                unsafe {
                    UnmapViewOfFile(view);
                }
                return Err("response-commit");
            }
            // SAFETY: committed writable view of `data.len()` bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), view.Value.cast::<u8>(), data.len());
                UnmapViewOfFile(view);
            }
        }
        // SAFETY: page 0 is committed by the parent before launch.
        let hdr = unsafe { MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 4096) };
        if hdr.Value.is_null() {
            return Err("response-mmap-hdr");
        }
        let len_bytes = (data.len() as u64).to_le_bytes();
        // SAFETY: writing 8-byte length header into committed page 0.
        unsafe {
            std::ptr::copy_nonoverlapping(len_bytes.as_ptr(), hdr.Value.cast::<u8>(), 8);
            UnmapViewOfFile(hdr);
        }
        Ok(())
    }

    /// Deadline-enforced stream over a desktop byte-proxy `(down_r, up_w)` anonymous pipe pair
    /// (zero sockets inside LPAC helpers).
    pub struct DuplexPipeStream {
        down_r: WinHandle,
        up_w: WinHandle,
        deadline: Instant,
    }

    impl DuplexPipeStream {
        pub fn new(down_r: WinHandle, up_w: WinHandle, deadline: Instant) -> Self {
            Self {
                down_r,
                up_w,
                deadline,
            }
        }

        pub fn set_deadline(&mut self, deadline: Instant) {
            self.deadline = deadline;
        }

        fn wait_readable(&self) -> io::Result<bool> {
            let h = raw_to_handle(self.down_r.raw());
            loop {
                let mut avail: u32 = 0;
                // SAFETY: querying available bytes on owned pipe handle.
                let ok = unsafe {
                    PeekNamedPipe(
                        h,
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        &raw mut avail,
                        std::ptr::null_mut(),
                    ) != 0
                };
                if !ok {
                    // SAFETY: querying last Win32 error.
                    let e = unsafe { GetLastError() };
                    if e == ERROR_BROKEN_PIPE || e == ERROR_PIPE_NOT_CONNECTED {
                        return Ok(false);
                    }
                    return Err(io::Error::from_raw_os_error(e as i32));
                }
                if avail > 0 {
                    return Ok(true);
                }
                let left = self.deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "per-URL deadline exceeded",
                    ));
                }
                let nap = u32::try_from(left.as_millis().min(2)).unwrap_or(1).max(1);
                // SAFETY: sleeping for 1-2ms.
                unsafe {
                    Sleep(nap);
                }
            }
        }
    }

    impl Read for DuplexPipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if !self.wait_readable()? {
                return Ok(0);
            }
            let mut got: u32 = 0;
            let to_read = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // SAFETY: reading into `buf`.
            let ok = unsafe {
                ReadFile(
                    raw_to_handle(self.down_r.raw()),
                    buf.as_mut_ptr(),
                    to_read,
                    &raw mut got,
                    std::ptr::null_mut(),
                ) != 0
            };
            if !ok {
                // SAFETY: querying last Win32 error.
                let e = unsafe { GetLastError() };
                if e == ERROR_BROKEN_PIPE || e == ERROR_PIPE_NOT_CONNECTED {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(e as i32));
            }
            Ok(got as usize)
        }
    }

    impl Write for DuplexPipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "per-URL deadline exceeded",
                ));
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let mut wrote: u32 = 0;
            let to_write = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // SAFETY: writing from `buf`.
            let ok = unsafe {
                WriteFile(
                    raw_to_handle(self.up_w.raw()),
                    buf.as_ptr(),
                    to_write,
                    &raw mut wrote,
                    std::ptr::null_mut(),
                ) != 0
            };
            if !ok {
                return Err(io::Error::last_os_error());
            }
            Ok(wrote as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(windows)]
pub use platform::{
    AttachedHandle, DuplexPipeStream, MappedReadOnly, PipeError, PipeHandle, RecvTimeout,
    SectionWriter, WinHandle, apply_job_limits, create_job_object, self_check,
    self_check_with_policy, write_output_section, write_response_section,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toaster_job_limits_and_strict_lpac_policy_validate() {
        let job = JobObjectLimits::toaster_default();
        assert_eq!(job.process_memory_limit, 256 << 20);
        assert_eq!(job.job_memory_limit, 256 << 20);
        assert_eq!(job.working_set_max, 96 << 20);
        assert_eq!(job.ui_restrictions, JOB_UI_LIMITS_CLASSIC);
        assert!(job.validate().is_ok());

        let lpac = LpacPolicy::strict_zero_cap();
        assert!(lpac.validate().is_ok());
        assert_eq!(lpac.max_capabilities, 0);
        assert!(lpac.require_win32k_lockdown);
    }

    #[test]
    fn job_limits_reject_invalid_configurations() {
        let base = JobObjectLimits::toaster_default();

        assert!(
            JobObjectLimits {
                kill_on_job_close: false,
                ..base
            }
            .validate()
            .is_err()
        );
        assert!(
            JobObjectLimits {
                active_process_limit: 0,
                ..base
            }
            .validate()
            .is_err()
        );
        assert!(
            JobObjectLimits {
                process_memory_limit: 512 << 20,
                job_memory_limit: 256 << 20,
                ..base
            }
            .validate()
            .is_err()
        );
        assert!(
            JobObjectLimits {
                working_set_min: 0,
                working_set_max: 96 << 20,
                ..base
            }
            .validate()
            .is_err()
        );
        assert!(
            JobObjectLimits {
                working_set_min: 128 << 20,
                working_set_max: 96 << 20,
                ..base
            }
            .validate()
            .is_err()
        );
        assert!(
            JobObjectLimits {
                working_set_min: 4 << 20,
                working_set_max: 0,
                ..base
            }
            .validate()
            .is_err()
        );
        assert!(
            JobObjectLimits {
                cpu_rate_hundredths_percent: 10_001,
                ..base
            }
            .validate()
            .is_err()
        );
        assert!(
            JobObjectLimits {
                ui_restrictions: 0x3FF,
                ..base
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn lpac_policy_requires_appcontainer_and_lpac() {
        let base = LpacPolicy::strict_zero_cap();
        assert!(
            LpacPolicy {
                require_appcontainer: false,
                ..base
            }
            .validate()
            .is_err()
        );
        assert!(
            LpacPolicy {
                require_lpac: false,
                ..base
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn parse_hex_handle_and_arg_eq_handle_edge_cases() {
        assert_eq!(parse_hex_handle("0x1a4"), Some(0x1a4));
        assert_eq!(parse_hex_handle("0X1A4"), Some(0x1a4));
        assert_eq!(parse_hex_handle("deadbeef"), Some(0xdeadbeef));
        assert_eq!(parse_hex_handle("0"), None);
        assert_eq!(parse_hex_handle("0x0"), None);
        assert_eq!(parse_hex_handle(""), None);
        assert_eq!(parse_hex_handle("0x"), None);
        assert_eq!(parse_hex_handle(&format!("{:x}", usize::MAX)), None);
        assert_eq!(parse_hex_handle("not-hex"), None);

        let args = vec![
            "helper".to_string(),
            "--ipc-handle=0x104".to_string(),
            "--mode=feed".to_string(),
        ];
        assert_eq!(arg_eq(&args, "--ipc-handle="), Some("0x104"));
        assert_eq!(arg_eq(&args, "--mode="), Some("feed"));
        assert_eq!(arg_eq(&args, "--missing="), None);
    }

    #[test]
    fn pipe_header_round_trip_and_bounds() {
        let hdr = encode_pipe_header(4096, 2).unwrap();
        assert_eq!(decode_pipe_header(hdr, 8192, 4).unwrap(), (4096, 2));
        assert!(decode_pipe_header(hdr, 4095, 4).is_err());
        assert!(decode_pipe_header(hdr, 8192, 1).is_err());
    }
}
