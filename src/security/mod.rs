//! Security primitives for QNSQY
//!
//! This module provides:
//! - Secure memory wiping (`zeroize`)
//! - Memory locking to prevent swap (`mlock`)
//! - Constant-time comparisons (`constant_time`)
//! - Checked arithmetic (`safe_math`)
//! - Syscall sandboxing (`sandbox`)
//! - Rate limiting (`rate_limit`)
//! - Temp file cleanup on signal (`cleanup`)
//! - Binary integrity verification (`integrity`)
//! - Debugger detection (`antidebug`)
//! - Telemetry verification (`telemetry`)
//! - Path validation (`path_validation`) - prevents path traversal attacks

pub mod antidebug;
pub mod cleanup;
pub mod constant_time;
pub mod integrity;
#[cfg(any(kani, test))]
pub mod kani_tier_proofs;
pub mod mlock;
pub mod path_validation;
pub mod rate_limit;
pub mod safe_math;
pub mod sandbox;
pub mod telemetry;
pub mod zeroize;

pub use self::antidebug::{check_debugger, require_no_debugger, DebuggerStatus};
pub use self::cleanup::{init_signal_handler, TempFileGuard};
pub use self::constant_time::{constant_time_compare, constant_time_select};
pub use self::integrity::{
    is_integrity_check_available, print_integrity_warning, require_binary_integrity,
    require_integrity_if_configured, verify_binary_integrity, IntegrityStatus,
};
pub use self::mlock::{lock_memory, unlock_memory, LockedMemory, LOCKED_BUFFER_SIZE};
pub use self::rate_limit::{RateLimitConfig, RateLimiter};
pub use self::safe_math::{
    calculate_chunk_count, calculate_chunk_offset, checked_add, checked_mul, checked_sub,
};
pub use self::sandbox::{apply_sandbox, print_platform_security_notice};
pub use self::path_validation::{
    contains_parent_traversal, safe_env_path, safe_env_path_join, validate_dirs_path,
    validate_path_components, validate_path_in_dir, PathValidationOptions,
};
pub use self::telemetry::{describe_telemetry_policy, verify_no_telemetry, TelemetryStatus};
pub use self::zeroize::{secure_wipe, Secret, SecretBytes, SecretVec};
