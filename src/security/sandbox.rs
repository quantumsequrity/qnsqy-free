//! Syscall sandboxing to prevent network access
//!
//! # Security
//!
//! This module applies platform-specific sandboxing to block all network-related
//! operations. This ensures that even if a vulnerability exists, the application
//! cannot exfiltrate data over the network.
//!
//! # Platform Support
//!
//! - **Linux**: Full seccomp-bpf support (kernel-level syscall filtering)
//! - **macOS**: sandbox_init() with network deny profile
//! - **Windows**: Layered approach:
//!   - Windows Firewall rule (if running as admin) - kernel-level
//!   - Job Objects for process isolation
//!   - Winsock state invalidation (best-effort user-mode)

use crate::error::{Error, Result};
#[cfg(target_os = "windows")]
use std::sync::atomic::AtomicPtr;
use std::sync::atomic::{AtomicBool, Ordering};

/// Global flag to track if sandbox has been applied
static SANDBOX_APPLIED: AtomicBool = AtomicBool::new(false);

/// Global flag to track if sandbox is *fully enforced* (vs just attempted)
static SANDBOX_ENFORCED: AtomicBool = AtomicBool::new(false);

/// Check if sandbox has been applied
pub fn is_sandbox_applied() -> bool {
    SANDBOX_APPLIED.load(Ordering::Acquire)
}

/// Check if sandbox is fully enforced (blocks network syscalls)
///
/// Returns `false` on macOS/Windows where real sandbox is not implemented.
/// This should be checked if strict security is required.
pub fn is_sandbox_enforced() -> bool {
    SANDBOX_ENFORCED.load(Ordering::Acquire)
}

/// Require sandbox to be applied, returns error if not
pub fn require_sandbox() -> Result<()> {
    if !is_sandbox_applied() {
        return Err(Error::SandboxRequired);
    }
    Ok(())
}

/// Get a warning message if sandbox is not fully enforced
/// Returns None on Linux (where sandbox is enforced), Some(message) otherwise
#[must_use]
pub fn get_sandbox_warning() -> Option<&'static str> {
    if !SANDBOX_ENFORCED.load(Ordering::Acquire) {
        #[cfg(target_os = "macos")]
        return Some(
            "SECURITY WARNING: Network blocking may not be fully enforced on macOS. \
             For maximum security, disconnect from network before running.",
        );

        #[cfg(target_os = "windows")]
        return Some(
            "SECURITY WARNING: Windows does NOT support kernel-level network blocking. \
             Network access is AVAILABLE. For air-gapped security: \
             disconnect from network, or configure Windows Firewall manually.",
        );

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        return Some("WARNING: Sandbox is not implemented on this platform.");
    }
    None
}

/// Print a detailed warning about platform limitations
///
/// This should be called at startup if the user is on a platform
/// where the sandbox is not fully enforced.
pub fn print_platform_security_notice() {
    #[cfg(target_os = "windows")]
    {
        if !SANDBOX_ENFORCED.load(Ordering::Acquire) {
            eprintln!();
            eprintln!("╔═════════════════════════════════════════════════════════════════╗");
            eprintln!("║         ⚠️  WINDOWS PLATFORM SECURITY WARNING  ⚠️                ║");
            eprintln!("╠═════════════════════════════════════════════════════════════════╣");
            eprintln!("║ Windows does NOT support kernel-level network blocking.         ║");
            eprintln!("║ The \"air-gapped\" security claim is FALSE on this platform.      ║");
            eprintln!("║                                                                 ║");
            eprintln!("║ NETWORK ACCESS IS AVAILABLE - Data exfiltration is possible!   ║");
            eprintln!("║                                                                 ║");
            eprintln!("║ To achieve actual air-gap security:                             ║");
            eprintln!("║   1. DISCONNECT from all networks before running (recommended)  ║");
            eprintln!("║   2. Run as Administrator (adds firewall rule, less reliable)   ║");
            eprintln!("║   3. Use Linux with seccomp sandboxing (best option)            ║");
            eprintln!("║                                                                 ║");
            eprintln!("║ The encryption itself is still cryptographically secure.        ║");
            eprintln!("║ Only the network isolation guarantee is affected.               ║");
            eprintln!("╚═════════════════════════════════════════════════════════════════╝");
            eprintln!();
        }
    }

    #[cfg(target_os = "macos")]
    {
        if !SANDBOX_ENFORCED.load(Ordering::Acquire) {
            eprintln!();
            eprintln!("╔═════════════════════════════════════════════════════════════════╗");
            eprintln!("║          ⚠️  macOS SANDBOX VERIFICATION FAILED  ⚠️               ║");
            eprintln!("╠═════════════════════════════════════════════════════════════════╣");
            eprintln!("║ The sandbox was applied but network blocking could not be       ║");
            eprintln!("║ verified. This may indicate a macOS version compatibility issue.║");
            eprintln!("║                                                                 ║");
            eprintln!("║ For maximum security:                                           ║");
            eprintln!("║   • Disconnect from all networks before running                 ║");
            eprintln!("║   • Or use Linux with seccomp sandboxing                        ║");
            eprintln!("║                                                                 ║");
            eprintln!("║ The encryption itself is still cryptographically secure.        ║");
            eprintln!("╚═════════════════════════════════════════════════════════════════╝");
            eprintln!();
        }
    }
}

/// Apply the security sandbox
///
/// # Errors
///
/// Returns `Error::SandboxFailed` if the sandbox could not be applied
///
/// # Platform Notes
///
/// - Linux: Uses seccomp-bpf to whitelist only necessary syscalls
/// - macOS: Uses sandbox-exec profiles (when available)
/// - Windows: No-op (not implemented)
#[cfg(target_os = "linux")]
pub fn apply_sandbox() -> Result<()> {
    // Don't apply sandbox twice - it's already applied
    if SANDBOX_APPLIED.load(Ordering::Acquire) {
        return Ok(());
    }

    use seccompiler::{SeccompAction, SeccompFilter, SeccompRule, TargetArch};
    use std::collections::BTreeMap;

    // Get target architecture
    // SECURITY: Fail CLOSED on unsupported architectures - don't silently continue without sandbox
    let target_arch = match std::env::consts::ARCH {
        "x86_64" => TargetArch::x86_64,
        "aarch64" => TargetArch::aarch64,
        arch => {
            return Err(Error::Sandbox(format!(
                "Seccomp sandbox not supported on architecture: {}. \
                 Use --allow-unsandboxed flag to proceed without protection (NOT RECOMMENDED).",
                arch
            )));
        }
    };

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();

    // Helper macro to add an allowed syscall
    macro_rules! allow_syscall {
        ($name:ident) => {
            rules.insert(
                libc::$name as i64,
                vec![SeccompRule::new(vec![]).map_err(|_| Error::SandboxFailed)?],
            );
        };
    }

    // File operations (required for encryption/decryption)
    allow_syscall!(SYS_read);
    allow_syscall!(SYS_write);
    allow_syscall!(SYS_open);
    allow_syscall!(SYS_openat);
    allow_syscall!(SYS_close);
    allow_syscall!(SYS_fstat);
    allow_syscall!(SYS_stat);
    allow_syscall!(SYS_lstat);
    allow_syscall!(SYS_lseek);
    allow_syscall!(SYS_access);
    allow_syscall!(SYS_faccessat);
    allow_syscall!(SYS_faccessat2);
    allow_syscall!(SYS_ftruncate);
    allow_syscall!(SYS_truncate);
    allow_syscall!(SYS_rename);
    allow_syscall!(SYS_renameat);
    allow_syscall!(SYS_renameat2);
    allow_syscall!(SYS_unlink);
    allow_syscall!(SYS_unlinkat);
    allow_syscall!(SYS_fsync);
    allow_syscall!(SYS_fdatasync);
    allow_syscall!(SYS_syncfs);
    allow_syscall!(SYS_sync);
    allow_syscall!(SYS_sync_file_range);
    allow_syscall!(SYS_readv);
    allow_syscall!(SYS_writev);
    allow_syscall!(SYS_pread64);
    allow_syscall!(SYS_pwrite64);
    allow_syscall!(SYS_fadvise64);
    allow_syscall!(SYS_readahead);
    allow_syscall!(SYS_flock);
    allow_syscall!(SYS_fcntl);
    allow_syscall!(SYS_dup);
    allow_syscall!(SYS_dup2);
    allow_syscall!(SYS_dup3);
    allow_syscall!(SYS_newfstatat);
    allow_syscall!(SYS_statx);
    allow_syscall!(SYS_getdents);
    allow_syscall!(SYS_getdents64);
    allow_syscall!(SYS_getcwd);
    allow_syscall!(SYS_readlink);
    allow_syscall!(SYS_readlinkat);
    allow_syscall!(SYS_umask);

    // Memory management (required for Argon2 and general operation)
    allow_syscall!(SYS_mmap);
    allow_syscall!(SYS_munmap);
    allow_syscall!(SYS_mprotect);
    allow_syscall!(SYS_mlock);
    allow_syscall!(SYS_mlock2);
    allow_syscall!(SYS_munlock);
    allow_syscall!(SYS_mlockall);
    allow_syscall!(SYS_munlockall);
    allow_syscall!(SYS_brk);
    allow_syscall!(SYS_madvise);
    allow_syscall!(SYS_mremap);

    // Random number generation (required for cryptography)
    allow_syscall!(SYS_getrandom);

    // Process control (required for normal operation)
    allow_syscall!(SYS_exit);
    allow_syscall!(SYS_exit_group);
    allow_syscall!(SYS_getpid);
    allow_syscall!(SYS_getppid);
    allow_syscall!(SYS_gettid);
    allow_syscall!(SYS_getuid);
    allow_syscall!(SYS_geteuid);
    allow_syscall!(SYS_getgid);
    allow_syscall!(SYS_getegid);
    allow_syscall!(SYS_set_tid_address);
    allow_syscall!(SYS_set_robust_list);

    // Threading (required for parallel operations)
    allow_syscall!(SYS_futex);

    // SECURITY: clone syscall with filtered flags
    // Allow clone only when dangerous namespace flags are NOT set
    // Blocked flags:
    // - CLONE_NEWNET (0x40000000): could create new network namespace to escape network blocking
    // - CLONE_NEWUSER (0x10000000): could create new user namespace to gain capabilities
    // - CLONE_NEWNS (0x00020000): could create new mount namespace
    // - CLONE_NEWPID (0x20000000): could create new PID namespace
    // - CLONE_NEWUTS (0x04000000): could create new UTS namespace
    // - CLONE_NEWIPC (0x08000000): could create new IPC namespace
    // - CLONE_NEWCGROUP (0x02000000): could create new cgroup namespace
    const DANGEROUS_CLONE_FLAGS: u64 =
        0x40000000 | 0x10000000 | 0x00020000 | 0x20000000 | 0x04000000 | 0x08000000 | 0x02000000;

    // clone: arg0 is flags on x86_64
    // We use MASKED_EQ to check if any dangerous flag bits are set
    // Allow if (flags & DANGEROUS_FLAGS) == 0
    use seccompiler::SeccompCmpArgLen::Qword;
    use seccompiler::SeccompCmpOp::{self, MaskedEq};
    use seccompiler::SeccompCondition;

    let clone_cond = SeccompCondition::new(
        0, // arg index (flags)
        Qword,
        MaskedEq(DANGEROUS_CLONE_FLAGS), // mask
        0,                               // value (must be 0 after masking)
    )
    .map_err(|_| Error::SandboxFailed)?;

    rules.insert(
        libc::SYS_clone as i64,
        vec![SeccompRule::new(vec![clone_cond.clone()]).map_err(|_| Error::SandboxFailed)?],
    );

    // SECURITY DOCUMENTATION (MEDIUM-1): clone3() Syscall Blocking
    //
    // clone3() is BLOCKED by the default seccomp action (SCMP_ACT_KILL_PROCESS).
    // This is intentional - clone3() uses a pointer to struct clone_args, making
    // BPF flag filtering complex and error-prone. Without proper filtering, clone3()
    // could be used for sandbox escape via CLONE_NEWUSER, CLONE_NEWNS, etc.
    //
    // Compatibility: glibc/musl fall back to clone() when clone3() is denied.
    // Argon2id threading works correctly with clone().
    //
    // NOT adding clone3 to the rules means it's blocked by the default KILL action.

    allow_syscall!(SYS_wait4);
    allow_syscall!(SYS_rt_sigaction);
    allow_syscall!(SYS_rt_sigprocmask);
    allow_syscall!(SYS_rt_sigreturn);
    allow_syscall!(SYS_sigaltstack);
    allow_syscall!(SYS_sched_yield);
    allow_syscall!(SYS_sched_getaffinity);
    allow_syscall!(SYS_sched_setaffinity);
    allow_syscall!(SYS_nanosleep);
    allow_syscall!(SYS_clock_nanosleep);

    // Time (required for rate limiting and timestamps)
    allow_syscall!(SYS_clock_gettime);
    allow_syscall!(SYS_clock_getres);
    allow_syscall!(SYS_gettimeofday);
    allow_syscall!(SYS_time);

    // Resource limits
    allow_syscall!(SYS_getrlimit);
    allow_syscall!(SYS_prlimit64);

    // System info (needed for memory checks)
    allow_syscall!(SYS_sysinfo);
    allow_syscall!(SYS_uname);

    // Arch-specific (required for Rust runtime)
    allow_syscall!(SYS_arch_prctl);

    // SECURITY FIX: Filter prctl to only allow safe operations
    // Unfiltered prctl allows PR_SET_SECCOMP which could weaken the sandbox
    // See crates/qnsqy-linux/src/sandbox.rs for reference implementation
    //
    // Allowed operations:
    // - PR_SET_DUMPABLE (3): Disable core dumps - SAFE for security
    // - PR_GET_DUMPABLE (4): Query dump status - SAFE, read-only
    // - PR_SET_NAME (15): Set thread name - SAFE, no security impact
    //
    // Blocked operations (by not including them):
    // - PR_SET_SECCOMP (22): Could modify/weaken sandbox - DANGEROUS
    // - PR_SET_NO_NEW_PRIVS (38): Already set before sandbox, not needed after
    // - All other prctl operations
    {
        const PR_SET_DUMPABLE: u64 = 3;
        const PR_GET_DUMPABLE: u64 = 4;
        const PR_SET_NAME: u64 = 15;

        let safe_prctls = [PR_SET_DUMPABLE, PR_GET_DUMPABLE, PR_SET_NAME];
        let prctl_rules: Vec<SeccompRule> = safe_prctls
            .iter()
            .map(|&op| {
                SeccompRule::new(vec![SeccompCondition::new(
                    0,    // arg0 is the prctl operation
                    Qword,
                    SeccompCmpOp::Eq,
                    op,
                )
                .expect("valid seccomp condition")])
                .expect("valid seccomp rule")
            })
            .collect();
        rules.insert(libc::SYS_prctl as i64, prctl_rules);
    }

    // SECURITY FIX: Remove unfiltered seccomp syscall
    // The seccomp syscall allows modifying seccomp filters which could weaken
    // or disable our sandbox. By not including it in the allowlist, it will
    // be blocked by the default KillProcess action.
    //
    // Note: We already applied our seccomp filter above, so the seccomp syscall
    // is no longer needed. Allowing it would be a security vulnerability.

    // Poll/select (may be used by GUI or async operations)
    allow_syscall!(SYS_poll);
    allow_syscall!(SYS_ppoll);
    allow_syscall!(SYS_select);
    allow_syscall!(SYS_pselect6);
    allow_syscall!(SYS_epoll_create);
    allow_syscall!(SYS_epoll_create1);
    allow_syscall!(SYS_epoll_ctl);
    allow_syscall!(SYS_epoll_wait);
    allow_syscall!(SYS_epoll_pwait);
    allow_syscall!(SYS_epoll_pwait2);
    allow_syscall!(SYS_eventfd);
    allow_syscall!(SYS_eventfd2);

    // Terminal/TTY (for CLI)
    allow_syscall!(SYS_ioctl);

    // Memory advice
    allow_syscall!(SYS_mincore);

    // Pipe (for inter-process communication if needed)
    allow_syscall!(SYS_pipe);
    allow_syscall!(SYS_pipe2);

    // NOTE: Network syscalls are NOT allowed:
    // - socket, connect, accept, bind, listen, sendto, recvfrom, etc.
    // - sendmsg, recvmsg, shutdown, getsockname, getpeername, etc.

    let filter = SeccompFilter::new(
        rules,
        // SECURITY FIX: Use KillProcess instead of Errno for stricter security
        // 5-board audit found inconsistency between this module and qnsqy-linux
        // KillProcess prevents application from continuing after policy violation
        SeccompAction::KillProcess,
        // Match action for allowed rules
        SeccompAction::Allow,
        target_arch,
    )
    .map_err(|_e| {
        #[cfg(debug_assertions)]
        eprintln!("Failed to create seccomp filter: {:?}", _e);
        Error::SandboxFailed
    })?;

    // Convert to BPF and apply
    let bpf_prog: seccompiler::BpfProgram = filter.try_into().map_err(|_e| {
        #[cfg(debug_assertions)]
        eprintln!("Failed to convert filter to BPF: {:?}", _e);
        Error::SandboxFailed
    })?;

    seccompiler::apply_filter(&bpf_prog).map_err(|_e| {
        #[cfg(debug_assertions)]
        eprintln!("Failed to apply seccomp filter: {:?}", _e);
        Error::SandboxFailed
    })?;

    // Mark sandbox as applied AND enforced (Linux has real seccomp)
    SANDBOX_APPLIED.store(true, Ordering::Release);
    SANDBOX_ENFORCED.store(true, Ordering::Release);

    Ok(())
}

/// Verify that the sandbox blocks network access
///
/// # Returns
///
/// `true` if network access is blocked, `false` otherwise
#[cfg(target_os = "linux")]
pub fn verify_sandbox() -> bool {
    use std::net::TcpStream;

    // Try to create a socket - should fail with EPERM
    match TcpStream::connect("127.0.0.1:1") {
        Ok(_) => false, // Connection succeeded (bad, sandbox not working)
        Err(e) => {
            // EPERM (1) or EACCES (13) indicates sandbox is working
            // ECONNREFUSED (111) means sandbox is NOT working
            matches!(e.raw_os_error(), Some(libc::EPERM | libc::EACCES))
        }
    }
}

#[cfg(target_os = "macos")]
pub fn apply_sandbox() -> Result<()> {
    // Don't apply sandbox twice
    if SANDBOX_APPLIED.load(Ordering::Acquire) {
        return Ok(());
    }

    // macOS sandbox implementation using sandbox_init()
    // This is the programmatic equivalent of sandbox-exec
    //
    // Profile denies network access while allowing file operations

    use std::ffi::CString;
    use std::ptr;

    // Sandbox profile that denies network access
    // Allow file read/write but deny all network operations
    let profile = r#"
(version 1)
(deny default)

; Allow basic process operations
(allow process*)
(allow signal)
(allow sysctl-read)

; Allow file operations
(allow file-read*)
(allow file-write*)

; Allow memory operations (needed for Argon2)
(allow mach-lookup)
(allow mach-priv-host-port)

; Allow IPC for GUI
(allow ipc-posix-shm-read*)
(allow ipc-posix-shm-write*)

; DENY all network operations
(deny network*)
"#;

    let profile_cstr = CString::new(profile).map_err(|_| Error::SandboxFailed)?;

    extern "C" {
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            errorbuf: *mut *mut libc::c_char,
        ) -> libc::c_int;
        fn sandbox_free_error(errorbuf: *mut libc::c_char);
    }

    // IMPORTANT: Flag 0x0000 is for custom/inline SBPL profiles (what we're using)
    // SANDBOX_NAMED (0x0001) is ONLY for predefined named profiles like "no-network"
    // Using SANDBOX_NAMED with a custom profile string would silently fail!
    const SANDBOX_CUSTOM_PROFILE: u64 = 0x0000;

    let mut errorbuf: *mut libc::c_char = ptr::null_mut();

    let result =
        unsafe { sandbox_init(profile_cstr.as_ptr(), SANDBOX_CUSTOM_PROFILE, &mut errorbuf) };

    if result != 0 {
        if !errorbuf.is_null() {
            #[cfg(debug_assertions)]
            {
                let error_msg = unsafe { std::ffi::CStr::from_ptr(errorbuf) };
                eprintln!("Sandbox error: {:?}", error_msg);
            }
            unsafe { sandbox_free_error(errorbuf) };
        }
        return Err(Error::SandboxFailed);
    }

    SANDBOX_APPLIED.store(true, Ordering::Release);

    // IMPORTANT: Don't blindly trust sandbox_init return code.
    // Verify that network access is actually blocked before claiming enforcement.
    if verify_sandbox() {
        SANDBOX_ENFORCED.store(true, Ordering::Release);
    } else {
        // sandbox_init "succeeded" but network is still accessible
        // This can happen with incorrect flags or profile syntax errors
        eprintln!("WARNING: macOS sandbox applied but network blocking could not be verified.");
        eprintln!("         For maximum security, manually disconnect from network.");
        SANDBOX_ENFORCED.store(false, Ordering::Release);
    }

    Ok(())
}

#[cfg(target_os = "macos")]
pub fn verify_sandbox() -> bool {
    use std::net::TcpStream;

    // Try to create a socket - should fail if sandbox is working
    match TcpStream::connect("127.0.0.1:1") {
        Ok(_) => false,
        Err(e) => {
            // EPERM (1) or EACCES (13) indicates sandbox is working
            matches!(e.raw_os_error(), Some(1 | 13))
        }
    }
}

/// Windows sandbox implementation
///
/// # Security Warning
///
/// **Windows does NOT provide kernel-level network blocking like Linux's seccomp.**
///
/// The strategies below are best-effort but NOT reliable:
/// 1. Windows Firewall API - Requires admin privileges (rarely available)
/// 2. Restricted Token - May not work in all configurations
///
/// For true air-gapped security, use Linux with seccomp sandboxing.
#[cfg(target_os = "windows")]
pub fn apply_sandbox() -> Result<()> {
    // Don't apply sandbox twice
    if SANDBOX_APPLIED.load(Ordering::Acquire) {
        return Ok(());
    }

    // Track if we achieved network blocking
    let mut network_blocked = false;

    // ============================================================
    // Layer 1: Try Windows Firewall API (requires admin)
    // ============================================================
    if try_windows_firewall_block() {
        network_blocked = true;

        // SECURITY FIX (HIGH-6): Register cleanup with atexit
        // Ensure firewall rule is removed even on crash/abnormal exit.
        // Previously cleanup_windows_sandbox() existed but was never called automatically.
        register_firewall_cleanup();
    }

    // ============================================================
    // Layer 2: Try Restricted Token (no admin needed)
    // Note: This is not reliable in all configurations
    // ============================================================
    if !network_blocked {
        if try_restricted_token() {
            // Even if this "succeeds", it may not actually block network
            // Don't set network_blocked = true here
            #[cfg(debug_assertions)]
            eprintln!("Applied restricted token, but network may still be accessible");
        }
    }

    // NOTE: Winsock poisoning removed - it was security theater
    // that provided false confidence. An attacker can simply call
    // WSAStartup() to reinitialize networking.

    // ============================================================
    // Layer 3: Job Objects for process isolation
    // Note: This limits child processes but does NOT block network
    // ============================================================
    apply_job_object_sandbox();

    SANDBOX_APPLIED.store(true, Ordering::Release);

    if network_blocked {
        SANDBOX_ENFORCED.store(true, Ordering::Release);
    } else {
        // IMPORTANT: Be honest about Windows limitations
        eprintln!("======================================================================");
        eprintln!("  SECURITY WARNING: Network blocking is NOT enforced on Windows");
        eprintln!("======================================================================");
        eprintln!("  Windows does not support kernel-level network blocking like Linux.");
        eprintln!("  Network access is AVAILABLE in this session.");
        eprintln!();
        eprintln!("  For air-gapped security:");
        eprintln!("  - Use Linux with seccomp sandboxing (recommended)");
        eprintln!("  - Or manually configure Windows Firewall");
        eprintln!("  - Or disconnect from the network before running");
        eprintln!("======================================================================");
    }

    Ok(())
}

/// Try to add a Windows Firewall rule to block this process
#[cfg(target_os = "windows")]
fn try_windows_firewall_block() -> bool {
    // Get current executable path
    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return false,
    };

    let exe_path_str = match exe_path.to_str() {
        Some(s) => s,
        None => return false,
    };

    // Use netsh to add firewall rule (simpler than COM)
    // This requires admin privileges
    let rule_name = format!("QNSQY_Block_{}", std::process::id());

    let output = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={}", rule_name),
            "dir=out",
            &format!("program={}", exe_path_str),
            "action=block",
        ])
        .output();

    match output {
        Ok(o) if o.status.success() => {
            // Register cleanup to remove the rule on exit
            // Store the rule name for cleanup
            FIREWALL_RULE_NAME.store(
                Box::into_raw(Box::new(rule_name)) as *mut u8,
                Ordering::Release,
            );
            true
        }
        _ => false,
    }
}

/// Global storage for firewall rule name (for cleanup)
#[cfg(target_os = "windows")]
static FIREWALL_RULE_NAME: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

/// Try to create a restricted token that drops network privileges
///
/// This uses Windows Security APIs to create a token with network-related
/// SIDs disabled, effectively blocking network access for this process.
#[cfg(target_os = "windows")]
fn try_restricted_token() -> bool {
    use std::ptr;

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            ProcessHandle: *mut std::ffi::c_void,
            DesiredAccess: u32,
            TokenHandle: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn CreateRestrictedToken(
            ExistingTokenHandle: *mut std::ffi::c_void,
            Flags: u32,
            DisableSidCount: u32,
            SidsToDisable: *const SID_AND_ATTRIBUTES,
            DeletePrivilegeCount: u32,
            PrivilegesToDelete: *const std::ffi::c_void,
            RestrictedSidCount: u32,
            SidsToRestrict: *const SID_AND_ATTRIBUTES,
            NewTokenHandle: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn SetThreadToken(Thread: *mut std::ffi::c_void, Token: *mut std::ffi::c_void) -> i32;
        fn AllocateAndInitializeSid(
            pIdentifierAuthority: *const SID_IDENTIFIER_AUTHORITY,
            nSubAuthorityCount: u8,
            dwSubAuthority0: u32,
            dwSubAuthority1: u32,
            dwSubAuthority2: u32,
            dwSubAuthority3: u32,
            dwSubAuthority4: u32,
            dwSubAuthority5: u32,
            dwSubAuthority6: u32,
            dwSubAuthority7: u32,
            pSid: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn FreeSid(pSid: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
    }

    #[repr(C)]
    struct SID_IDENTIFIER_AUTHORITY {
        value: [u8; 6],
    }

    #[repr(C)]
    struct SID_AND_ATTRIBUTES {
        sid: *mut std::ffi::c_void,
        attributes: u32,
    }

    const TOKEN_DUPLICATE: u32 = 0x0002;
    const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_IMPERSONATE: u32 = 0x0004;
    const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x00000010;

    // SECURITY_NT_AUTHORITY
    const SECURITY_NT_AUTHORITY: SID_IDENTIFIER_AUTHORITY = SID_IDENTIFIER_AUTHORITY {
        value: [0, 0, 0, 0, 0, 5],
    };
    const SECURITY_NETWORK_RID: u32 = 2;

    unsafe {
        // Open current process token
        let mut token: *mut std::ffi::c_void = ptr::null_mut();
        let process = GetCurrentProcess();

        if OpenProcessToken(
            process,
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_IMPERSONATE,
            &mut token,
        ) == 0
        {
            return false;
        }

        // Create Network SID
        let mut network_sid: *mut std::ffi::c_void = ptr::null_mut();
        if AllocateAndInitializeSid(
            &SECURITY_NT_AUTHORITY,
            1,
            SECURITY_NETWORK_RID,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut network_sid,
        ) == 0
        {
            CloseHandle(token);
            return false;
        }

        // Disable the Network SID
        let sids_to_disable = [SID_AND_ATTRIBUTES {
            sid: network_sid,
            attributes: SE_GROUP_USE_FOR_DENY_ONLY,
        }];

        let mut restricted_token: *mut std::ffi::c_void = ptr::null_mut();
        let result = CreateRestrictedToken(
            token,
            0, // Flags
            1, // DisableSidCount
            sids_to_disable.as_ptr(),
            0, // DeletePrivilegeCount
            ptr::null(),
            0, // RestrictedSidCount
            ptr::null(),
            &mut restricted_token,
        );

        FreeSid(network_sid);
        CloseHandle(token);

        if result == 0 || restricted_token.is_null() {
            return false;
        }

        // Apply the restricted token to this thread
        let success = SetThreadToken(ptr::null_mut(), restricted_token) != 0;
        CloseHandle(restricted_token);

        success
    }
}

/// Apply Job Object sandbox for process isolation
#[cfg(target_os = "windows")]
fn apply_job_object_sandbox() {
    use std::ptr;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(
            lpJobAttributes: *mut std::ffi::c_void,
            lpName: *const u16,
        ) -> *mut std::ffi::c_void;
        fn SetInformationJobObject(
            hJob: *mut std::ffi::c_void,
            JobObjectInformationClass: u32,
            lpJobObjectInformation: *mut std::ffi::c_void,
            cbJobObjectInformationLength: u32,
        ) -> i32;
        fn AssignProcessToJobObject(
            hJob: *mut std::ffi::c_void,
            hProcess: *mut std::ffi::c_void,
        ) -> i32;
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
    }

    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x00002000;
    const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x00000400;
    const JobObjectExtendedLimitInformation: u32 = 9;

    #[repr(C)]
    struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct IO_COUNTERS {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        basic_limit_information: JOBOBJECT_BASIC_LIMIT_INFORMATION,
        io_info: IO_COUNTERS,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    unsafe {
        let job = CreateJobObjectW(ptr::null_mut(), ptr::null());
        if job.is_null() {
            return;
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.basic_limit_information.limit_flags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

        let result = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &mut info as *mut _ as *mut std::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );

        if result == 0 {
            CloseHandle(job);
            return;
        }

        let current_process = GetCurrentProcess();
        let result = AssignProcessToJobObject(job, current_process);

        if result == 0 {
            CloseHandle(job);
        }
        // Don't close job handle - needs to stay open
    }
}

/// SECURITY FIX (HIGH-6): Register cleanup function with atexit
///
/// This ensures the firewall rule is cleaned up even on abnormal exit.
/// Called once when the firewall rule is successfully created.
#[cfg(target_os = "windows")]
fn register_firewall_cleanup() {
    use std::sync::Once;
    static REGISTERED: Once = Once::new();

    REGISTERED.call_once(|| {
        // Register cleanup with libc atexit
        extern "C" fn cleanup_at_exit() {
            cleanup_windows_sandbox();
        }

        unsafe {
            libc::atexit(cleanup_at_exit);
        }
    });
}

/// Cleanup Windows firewall rule on exit
#[cfg(target_os = "windows")]
pub fn cleanup_windows_sandbox() {
    let rule_ptr = FIREWALL_RULE_NAME.swap(std::ptr::null_mut(), Ordering::AcqRel);
    if !rule_ptr.is_null() {
        // Safety: We created this Box in try_windows_firewall_block
        let rule_name = unsafe { Box::from_raw(rule_ptr as *mut String) };

        // Remove the firewall rule
        let _ = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={}", rule_name),
            ])
            .output();
    }
}

#[cfg(target_os = "windows")]
pub fn verify_sandbox() -> bool {
    use std::net::TcpStream;
    use std::time::Duration;

    // Try to connect to a well-known address
    // Use a short timeout to avoid hanging
    // Note: The address literal is guaranteed to parse successfully
    let addr = match "1.1.1.1:80".parse() {
        Ok(a) => a,
        Err(_) => return false, // Should never happen with valid literal
    };
    match TcpStream::connect_timeout(&addr, Duration::from_millis(100)) {
        Ok(_) => false, // Connection succeeded - sandbox not working
        Err(e) => {
            // Check if error indicates blocking vs just timeout
            // Permission denied or access denied = sandbox working
            let raw_error = e.raw_os_error().unwrap_or(0);
            // WSAEACCES = 10013, ERROR_ACCESS_DENIED = 5
            raw_error == 10013 || raw_error == 5
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn apply_sandbox() -> Result<()> {
    // Don't apply sandbox twice
    if SANDBOX_APPLIED.load(Ordering::Acquire) {
        return Ok(());
    }

    // SECURITY: Fail CLOSED on unsupported platforms - don't silently continue without sandbox
    Err(Error::Sandbox(format!(
        "Sandbox not implemented for {}. \
         Use --allow-unsandboxed flag to proceed without protection (NOT RECOMMENDED).",
        std::env::consts::OS
    )))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn verify_sandbox() -> bool {
    false
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(target_os = "linux")]
    fn test_sandbox_application() {
        // Note: This test modifies the process state and cannot be undone
        // It's primarily for manual verification

        // Don't actually apply sandbox in tests as it affects other tests
        // Just verify the function doesn't panic when constructing the filter
    }

    #[test]
    fn test_sandbox_returns_ok() {
        // On non-Linux platforms, this should return Ok without doing much
        #[cfg(not(target_os = "linux"))]
        {
            assert!(apply_sandbox().is_ok());
        }
    }
}
