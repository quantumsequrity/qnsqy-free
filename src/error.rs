//! Error types for QNSQY
//!
//! # Security Note
//!
//! Error messages MUST NEVER contain:
//! - Key material
//! - MAC values
//! - Expected vs actual comparisons
//! - Memory addresses
//! - Internal state

use std::path::PathBuf;
use thiserror::Error;

/// Result type alias for QNSQY operations
pub type Result<T> = std::result::Result<T, Error>;

/// All possible errors in QNSQY
#[derive(Debug, Error)]
pub enum Error {
    // ===== IO Errors =====
    /// File not found with path
    #[error("File not found: {0}")]
    FileNotFoundPath(PathBuf),

    /// Permission denied
    #[error("Permission denied: {0}")]
    PermissionDenied(PathBuf),

    /// Disk is full
    #[error("Disk full - cannot write output")]
    DiskFull,

    /// Generic IO error
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Path-related IO error
    #[error("IO error for {path}")]
    IoPath {
        /// Path that caused the error
        path: PathBuf,
        /// Underlying IO error
        #[source]
        source: std::io::Error,
    },

    // ===== Format Errors =====
    /// Invalid magic bytes in file header
    #[error("Invalid file format - not a QNSQY file")]
    InvalidMagic,

    /// Unsupported file format version (too old)
    #[error("File version {found} is too old (minimum supported: {min_supported})")]
    VersionTooOld {
        /// Version found in file
        found: u16,
        /// Minimum version this binary supports
        min_supported: u16,
    },

    /// Unsupported file format version (too new)
    #[error("File version {found} is too new (maximum supported: {max_supported})")]
    UnsupportedVersion {
        /// Version found in file
        found: u16,
        /// Maximum version this binary supports
        max_supported: u16,
    },

    /// File tier higher than binary tier
    #[error("This file requires a higher tier binary")]
    TierMismatch {
        /// Tier the file was created with
        file_tier: u8,
        /// Tier of this binary
        binary_tier: u8,
    },

    /// Unknown algorithm tag in file header
    #[error("Unsupported encryption algorithm")]
    UnsupportedAlgorithm {
        /// Algorithm tag that was not recognized
        tag: u8,
    },

    /// Corrupted file header
    #[error("File header is corrupted")]
    CorruptedHeader,

    /// Corrupted chunk during decryption
    #[error("File data is corrupted")]
    CorruptedChunk {
        /// Index of the corrupted chunk
        index: u64,
    },

    /// Merkle tree verification failed
    #[error("File integrity check failed")]
    MerkleVerificationFailed,

    /// Invalid key file format (e.g., wrong header, size mismatch)
    #[error("Invalid key file format")]
    InvalidKeyFormat,

    /// Invalid chunk size in header
    #[error("Invalid chunk size in file")]
    InvalidChunkSize {
        /// The invalid chunk size
        size: u64,
    },

    /// Chunk count calculation would overflow
    #[error("File too large for chunk count calculation")]
    ChunkCountOverflow,

    /// Invalid header MAC
    #[error("File header integrity check failed")]
    HeaderMacInvalid,

    // ===== Crypto Errors =====
    /// Wrong password or corrupted file
    /// Note: We intentionally combine these to prevent password oracle attacks
    #[error("Wrong password or corrupted file")]
    WrongPassword,

    /// Key commitment mismatch
    /// Note: User sees same message as [`WrongPassword`](Self::WrongPassword)
    #[error("Wrong password or corrupted file")]
    KeyCommitmentMismatch,

    /// Generic decryption failure
    #[error("Decryption failed - file may be corrupted")]
    DecryptionFailed,

    /// Signature verification failed
    #[error("Digital signature verification failed")]
    SignatureInvalid,

    /// Internal crypto error
    #[error("Cryptographic operation failed")]
    CryptoInternal,

    /// Argon2 error
    #[error("Key derivation failed")]
    Argon2Failed,

    /// Argon2 configuration invalid (would cause silent truncation)
    #[error("Invalid Argon2 config: {field}={value} exceeds limit {max}")]
    Argon2ConfigInvalid {
        /// Field name that is invalid
        field: &'static str,
        /// Value that was provided
        value: u32,
        /// Maximum allowed value
        max: u32,
    },

    /// Argon2 parameters mismatch between fixed and encrypted headers
    /// This indicates potential tampering of the fixed header
    #[error("Argon2 parameters mismatch - file may be tampered")]
    Argon2ParamsMismatch,

    /// Invalid Argon2 preset name
    #[error("Invalid Argon2 preset: '{0}'. Valid options: standard, high, maximum")]
    InvalidArgon2Preset(String),

    /// Argon2 preset not allowed for tier
    #[error("Argon2 preset '{preset}' requires {required_tier} tier (current: {current_tier})")]
    Argon2PresetNotAllowed {
        /// Preset that was requested
        preset: String,
        /// Tier required to use this preset
        required_tier: &'static str,
        /// Current tier
        current_tier: &'static str,
    },

    /// Partial Argon2 configuration provided (SECURITY FIX HIGH-8)
    /// All three parameters (memory, iterations, parallelism) must be provided together
    #[error(
        "Incomplete Argon2 configuration - provide all three parameters or use --argon2-preset"
    )]
    InvalidArgon2Config,

    /// HKDF expansion error
    #[error("Key derivation failed")]
    HkdfFailed,

    // ===== Limit Errors =====
    /// File exceeds tier size limit
    #[error("File too large ({size} bytes, max {max} bytes for this tier)")]
    FileTooLarge {
        /// Actual file size
        size: u64,
        /// Maximum allowed size
        max: u64,
    },

    /// Insufficient memory for operation
    #[error("Insufficient memory (need {need} bytes, have {available} bytes)")]
    InsufficientMemory {
        /// Memory needed
        need: u64,
        /// Memory available
        available: u64,
    },

    /// Rate limited due to too many failed attempts
    #[error("Too many failed attempts. Try again in {retry_after_seconds} seconds")]
    RateLimitedWithTime {
        /// Seconds until lockout expires
        retry_after_seconds: u64,
    },

    /// Rate limited (simple version without time)
    #[error("Too many failed attempts")]
    RateLimited,

    /// Rate limit state corrupted or tampered
    #[error("Rate limit state corrupted: {0}")]
    RateLimitCorrupted(String),

    // ===== Security Errors =====
    /// Binary integrity check failed
    #[error("Binary integrity verification failed - file may be tampered")]
    BinaryCorrupted,

    /// Debugger detected
    #[error("Debugger detected - refusing to perform sensitive operations")]
    DebuggerDetected,

    /// Integrity check failed
    #[error("Integrity check failed")]
    IntegrityCheckFailed,

    /// File not found (simple)
    #[error("File not found")]
    FileNotFound,

    /// Sandbox application failed
    #[error("Failed to apply security sandbox")]
    SandboxFailed,

    /// Sandbox not applied before crypto operation
    #[error("Security sandbox not applied")]
    SandboxRequired,

    /// Sandbox error with detailed message
    #[error("Sandbox error: {0}")]
    Sandbox(String),

    /// Memory locking failed
    #[error("Failed to lock memory")]
    MlockFailed,

    /// Memory unlocking failed (non-fatal, logged only)
    #[error("Failed to unlock memory")]
    MunlockFailed,

    // ===== Arithmetic Errors =====
    /// Integer overflow in calculation
    #[error("Integer overflow in {operation}")]
    IntegerOverflow {
        /// Operation that caused the overflow
        operation: &'static str,
    },

    // ===== Configuration Errors =====
    /// Configuration file corrupted
    #[error("Configuration file corrupted")]
    ConfigCorrupted,

    /// Configuration directory not found
    #[error("Could not find configuration directory")]
    ConfigDirNotFound,

    // ===== License Errors =====
    /// License file is invalid or corrupted
    #[error("Invalid or corrupted license file")]
    LicenseInvalid,

    /// License has expired
    #[error("License has expired")]
    LicenseExpired,

    /// License tier mismatch
    #[error("License is for a different tier")]
    LicenseTierMismatch,

    // ===== Audit Errors =====
    /// Audit log corrupted
    #[error("Audit log integrity check failed")]
    AuditLogCorrupted,

    /// Audit chain verification failed
    #[error("Audit chain verification failed at entry {sequence}")]
    AuditChainBroken {
        /// Sequence number where chain broke
        sequence: u64,
    },

    // ===== Validation Errors =====
    /// Invalid tier value
    #[error("Invalid tier value")]
    InvalidTier,

    /// Invalid algorithm combination
    #[error("Invalid algorithm combination for this tier")]
    InvalidAlgorithmForTier,

    /// Feature not available in this tier
    #[error("This feature requires a higher tier")]
    FeatureNotAvailable,

    /// Missing required argument
    #[error("Missing required argument: {0}")]
    MissingArgument(String),

    /// Invalid input or parameter
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Batch operation partially failed
    /// SECURITY FIX (ISSUE-8): Include details about which files failed and why
    #[error("{succeeded} succeeded, {failed} failed: {details}")]
    BatchPartialFailure {
        /// Number of files that succeeded
        succeeded: usize,
        /// Number of files that failed
        failed: usize,
        /// Details about failures (file paths and error messages)
        details: String,
    },

    /// Empty password
    #[error("Password cannot be empty")]
    EmptyPassword,

    /// Password mismatch during confirmation
    #[error("Passwords do not match")]
    PasswordMismatch,

    /// Not a regular file
    #[error("Not a regular file")]
    NotAFile,

    /// Symbolic link not allowed
    /// SECURITY FIX (HIGH-008): Reject symlinks to prevent symlink attacks
    /// 5-board adversarial audit (BE-009) found symlink following attack vector
    #[error("Symbolic links are not allowed for security - use actual file path")]
    SymlinkNotAllowed,

    /// Password flag has been removed for security
    /// SECURITY FIX (HIGH-003): --password flag removed
    /// 5-board adversarial audit (BB-H-002, BC-M-005) found password exposure
    #[error("--password flag removed for security - use interactive prompt or stdin")]
    PasswordFlagRemoved,

    /// Length mismatch in constant-time operation
    #[error("Internal length mismatch")]
    LengthMismatch,

    /// Output file already exists
    #[error("Output file already exists - use --force to overwrite")]
    OutputExists,

    // ===== GUI Errors =====
    /// GUI initialization failed
    #[error("Failed to initialize GUI: {0}")]
    GuiInitFailed(String),

    /// Passphrase-protected signing keys not supported in GUI
    #[error("Passphrase-protected signing keys are not supported in GUI")]
    GuiEncryptedKeyNotSupported,

    // ===== Path Security Errors =====
    /// Path traversal attempt detected
    /// SECURITY FIX: Prevent directory traversal attacks via environment variables
    #[error("Path traversal detected - path escapes expected directory")]
    PathTraversal,

    /// Path contains invalid components
    /// SECURITY FIX: Reject paths with ".." or other dangerous components
    #[error("Path contains invalid components")]
    PathInvalidComponents,

    /// Path canonicalization failed
    #[error("Failed to resolve path")]
    PathCanonicalizeFailed,
}

impl Error {
    /// Convert error to a user-safe message
    ///
    /// # Security
    ///
    /// This method MUST NEVER return:
    /// - Key material or derived keys
    /// - MAC values (expected or computed)
    /// - Memory addresses or pointers
    /// - Internal state information
    /// - Specific comparison failures that could leak information
    #[must_use]
    pub fn to_user_message(&self) -> String {
        match self {
            // Crypto errors - deliberately vague to prevent oracle attacks
            Self::WrongPassword | Self::KeyCommitmentMismatch => {
                "Wrong password or corrupted file".into()
            }
            Self::DecryptionFailed => "Decryption failed - file may be corrupted".into(),
            Self::CryptoInternal | Self::Argon2Failed | Self::HkdfFailed => {
                "Cryptographic operation failed".into()
            }
            Self::Argon2ConfigInvalid { field, value, max } => {
                format!("Invalid Argon2 configuration: {field}={value} exceeds maximum {max}")
            }
            Self::Argon2ParamsMismatch => {
                "File header parameters mismatch - file may have been tampered with".into()
            }
            Self::InvalidArgon2Preset(name) => {
                format!(
                    "Invalid Argon2 preset: '{}'. Valid options: standard, high, maximum",
                    name
                )
            }
            Self::Argon2PresetNotAllowed {
                preset,
                required_tier,
                current_tier,
            } => {
                format!(
                    "Argon2 preset '{}' requires {} tier (you have {})",
                    preset, required_tier, current_tier
                )
            }
            Self::InvalidArgon2Config => {
                "Partial Argon2 configuration: provide all three parameters or use --argon2-preset"
                    .into()
            }

            // Format errors - safe to be specific
            Self::InvalidMagic => "Not a valid QNSQY encrypted file".into(),
            Self::VersionTooOld {
                found,
                min_supported,
            } => {
                format!("File format version {found} is too old (minimum: {min_supported})")
            }
            Self::UnsupportedVersion {
                found,
                max_supported,
            } => {
                format!("File format version {found} is too new (maximum: {max_supported})")
            }
            Self::TierMismatch { .. } => {
                "This file was created with a higher-tier version of QNSQY".into()
            }
            Self::UnsupportedAlgorithm { .. } => {
                "File uses an unsupported encryption algorithm".into()
            }
            Self::CorruptedHeader => "File header is corrupted".into(),
            Self::CorruptedChunk { .. } => "File data is corrupted".into(),
            Self::MerkleVerificationFailed => "File integrity verification failed".into(),
            Self::InvalidChunkSize { .. } => "File contains invalid chunk size".into(),
            Self::ChunkCountOverflow => "File is too large".into(),
            Self::HeaderMacInvalid => "File header integrity check failed".into(),

            // IO errors - use underlying message
            Self::FileNotFoundPath(path) => format!("File not found: {}", path.display()),
            Self::FileNotFound => "File not found".into(),
            Self::IntegrityCheckFailed => "Integrity check failed".into(),
            Self::PermissionDenied(path) => format!("Permission denied: {}", path.display()),
            Self::DiskFull => "Disk is full".into(),
            Self::Io(e) => format!("I/O error: {e}"),
            Self::IoPath { path, source } => {
                format!("I/O error for {}: {source}", path.display())
            }

            // Security errors
            Self::BinaryCorrupted => {
                "Binary integrity check failed - the application may have been tampered with".into()
            }
            Self::SandboxFailed => "Failed to initialize security sandbox".into(),
            Self::SandboxRequired => "Security sandbox not applied".into(),
            Self::Sandbox(msg) => format!("Sandbox error: {msg}"),
            Self::MlockFailed | Self::MunlockFailed => "Memory security operation failed".into(),

            // Limit errors
            Self::FileTooLarge { size, max } => {
                let size_mb = size / (1024 * 1024);
                let max_mb = max / (1024 * 1024);
                format!("File too large ({size_mb} MB, max {max_mb} MB for this tier)")
            }
            Self::InsufficientMemory { need, available } => {
                let need_mb = need / (1024 * 1024);
                let avail_mb = available / (1024 * 1024);
                format!("Not enough memory (need {need_mb} MB, have {avail_mb} MB)")
            }
            Self::RateLimitedWithTime {
                retry_after_seconds,
            } => {
                format!("Too many failed attempts. Try again in {retry_after_seconds} seconds")
            }
            Self::RateLimited => "Too many failed attempts".into(),
            Self::RateLimitCorrupted(msg) => format!(
                "Rate limit state corrupted or tampered: {}. Delete the state file to reset.",
                msg
            ),

            // Arithmetic
            Self::IntegerOverflow { .. } => "Internal calculation error".into(),

            // Signature
            Self::SignatureInvalid => "Digital signature verification failed".into(),

            // Config
            Self::ConfigCorrupted => "Configuration file is corrupted".into(),
            Self::ConfigDirNotFound => "Cannot find configuration directory".into(),

            // Audit
            Self::AuditLogCorrupted => "Audit log is corrupted".into(),
            Self::AuditChainBroken { sequence } => {
                format!("Audit chain broken at entry {sequence}")
            }

            // Validation
            Self::InvalidTier => "Invalid tier value".into(),
            Self::InvalidAlgorithmForTier => {
                "Selected algorithm is not available in this tier".into()
            }
            Self::FeatureNotAvailable => "This feature requires a higher tier".into(),
            Self::MissingArgument(msg) => format!("Missing required argument: {msg}"),
            Self::InvalidInput(msg) => format!("Invalid input: {msg}"),
            Self::BatchPartialFailure { succeeded, failed, details } => {
                format!("Batch operation: {succeeded} succeeded, {failed} failed\n{details}")
            }
            Self::EmptyPassword => "Password cannot be empty".into(),
            Self::PasswordMismatch => "Passwords do not match".into(),
            Self::NotAFile => "Not a regular file".into(),
            Self::SymlinkNotAllowed => {
                "Symbolic links are not allowed for security - use actual file path".into()
            }
            Self::PasswordFlagRemoved => {
                "--password flag removed for security - use interactive prompt or stdin".into()
            }
            Self::LengthMismatch => "Internal error".into(),
            Self::OutputExists => "Output file already exists - use --force to overwrite".into(),

            // License
            Self::LicenseInvalid => "Invalid or corrupted license file".into(),
            Self::LicenseExpired => "License has expired".into(),
            Self::LicenseTierMismatch => "License is for a different tier".into(),

            // Keys
            Self::InvalidKeyFormat => "Invalid key file format".into(),

            // GUI
            Self::GuiInitFailed(msg) => format!("Failed to start GUI: {msg}"),
            Self::GuiEncryptedKeyNotSupported => {
                "Passphrase-protected signing keys are not yet supported in GUI. Please generate a key without passphrase, or use the CLI for signing.".into()
            }

            // Security
            Self::DebuggerDetected => {
                "Debugger detected - refusing to perform sensitive operations".into()
            }

            // Path Security
            Self::PathTraversal => {
                "Path traversal detected - path escapes expected directory boundary".into()
            }
            Self::PathInvalidComponents => {
                "Path contains invalid components (e.g., '..')".into()
            }
            Self::PathCanonicalizeFailed => "Failed to resolve path".into(),
        }
    }

    /// Check if this error indicates wrong password
    ///
    /// Used for rate limiting purposes
    #[must_use]
    pub const fn is_wrong_password(&self) -> bool {
        matches!(
            self,
            Self::WrongPassword | Self::KeyCommitmentMismatch | Self::DecryptionFailed
        )
    }

    /// Check if this error is recoverable
    #[must_use]
    pub const fn is_recoverable(&self) -> bool {
        matches!(
            self,
            Self::RateLimitedWithTime { .. }
                | Self::RateLimited
                | Self::WrongPassword
                | Self::KeyCommitmentMismatch
                | Self::PasswordMismatch
                | Self::EmptyPassword
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_user_messages_contain_no_secrets() {
        // Ensure error messages don't leak sensitive info
        let errors = [
            Error::WrongPassword,
            Error::KeyCommitmentMismatch,
            Error::DecryptionFailed,
            Error::CryptoInternal,
            Error::CorruptedChunk { index: 42 },
        ];

        for error in &errors {
            let msg = error.to_user_message();
            // Should not contain hex-like strings that could be keys/MACs
            assert!(
                !msg.chars().all(|c| c.is_ascii_hexdigit()),
                "Message should not be pure hex"
            );
            // Should not contain memory addresses
            assert!(!msg.contains("0x"), "Message should not contain addresses");
        }
    }

    #[test]
    fn test_wrong_password_detection() {
        assert!(Error::WrongPassword.is_wrong_password());
        assert!(Error::KeyCommitmentMismatch.is_wrong_password());
        assert!(Error::DecryptionFailed.is_wrong_password());
        assert!(!Error::InvalidMagic.is_wrong_password());
    }

    #[test]
    fn test_recoverable_errors() {
        assert!(Error::RateLimitedWithTime {
            retry_after_seconds: 60
        }
        .is_recoverable());
        assert!(Error::RateLimited.is_recoverable());
        assert!(Error::WrongPassword.is_recoverable());
        assert!(!Error::BinaryCorrupted.is_recoverable());
    }
}
