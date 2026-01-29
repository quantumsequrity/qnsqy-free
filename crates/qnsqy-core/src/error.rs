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

    /// Invalid key format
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

    /// Argon2 memory exceeds tier limit (DoS prevention)
    ///
    /// SECURITY: Prevents malformed file headers from exhausting memory
    #[error("Argon2 memory {requested} KB exceeds tier limit {max} KB")]
    Argon2MemoryExceedsLimit {
        /// Requested memory in KB
        requested: u32,
        /// Maximum allowed for tier in KB
        max: u32,
    },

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

    // ===== Security Errors =====
    /// Binary integrity check failed
    #[error("Binary integrity verification failed - file may be tampered")]
    BinaryCorrupted,

    /// Debugger detected - refuse to perform sensitive operations
    #[error("Debugger detected - sensitive operations disabled")]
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

    /// Sandbox initialization failed with details
    #[error("Sandbox initialization failed: {0}")]
    SandboxInitFailed(String),

    /// Sandbox not enforced (verification failed)
    #[error("Security sandbox is not enforced")]
    SandboxNotEnforced,

    /// Sandbox not applied before crypto operation
    #[error("Security sandbox not applied")]
    SandboxRequired,

    /// Memory locking failed
    #[error("Failed to lock memory")]
    MlockFailed,

    /// Memory unlocking failed (non-fatal, logged only)
    #[error("Failed to unlock memory")]
    MunlockFailed,

    /// Entropy source unavailable - FATAL
    #[error("Cryptographic entropy source unavailable")]
    EntropyUnavailable,

    /// Entropy quality too low
    #[error("Entropy quality too low for cryptographic operations")]
    EntropyQualityLow,

    // ===== FIDO2/YubiKey Errors =====
    /// Generic FIDO2/YubiKey error
    #[error("FIDO2 error: {0}")]
    Fido2Error(String),

    /// FIDO2 device not found
    #[error("No FIDO2 device found")]
    Fido2DeviceNotFound,

    /// FIDO2 user verification required
    #[error("FIDO2 user verification required (touch/PIN)")]
    Fido2UserVerificationRequired,

    // ===== HSM/TPM Errors =====
    /// Generic HSM error
    #[error("HSM error: {0}")]
    HsmError(String),

    /// HSM not available or not configured
    #[error("HSM not available: {0}")]
    HsmNotAvailable(String),

    /// HSM not initialized
    #[error("HSM not initialized - call initialize() first")]
    HsmNotInitialized,

    /// HSM authentication failed
    #[error("HSM authentication failed")]
    HsmAuthFailed,

    /// HSM key not found
    #[error("HSM key not found: {0}")]
    HsmKeyNotFound(String),

    /// HSM operation failed
    #[error("HSM operation failed: {0}")]
    HsmOperationFailed(String),

    /// TPM not available
    #[error("TPM not available: {0}")]
    TpmNotAvailable(String),

    /// TPM binding failed
    #[error("TPM binding failed")]
    TpmBindingFailed,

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

    /// Batch operation partially failed
    #[error("Some files in batch operation failed")]
    BatchPartialFailure,

    /// Empty password
    #[error("Password cannot be empty")]
    EmptyPassword,

    /// Password mismatch during confirmation
    #[error("Passwords do not match")]
    PasswordMismatch,

    /// Not a regular file
    #[error("Not a regular file")]
    NotAFile,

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

    // ===== Platform Errors =====
    /// Platform-specific error
    #[error("Platform error: {0}")]
    Platform(String),

    // ===== License Errors =====
    /// License data is corrupted
    #[error("License data is corrupted")]
    LicenseCorrupted,

    /// License decryption failed
    #[error("License decryption failed")]
    LicenseDecryptionFailed,

    /// License version not supported
    #[error("License version {0} is not supported")]
    LicenseVersionUnsupported(u8),

    /// License signature invalid
    #[error("License signature is invalid")]
    LicenseSignatureInvalid,

    /// No valid license found
    #[error("No valid license found - running in Free tier mode")]
    NoLicense,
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
            // SECURITY FIX (M-002): Sanitize error messages to avoid leaking exact values
            // Exact parameter values could help attackers craft files that pass validation
            Self::Argon2ConfigInvalid { field, .. } => {
                format!(
                    "Invalid Argon2 configuration: {} exceeds allowed limit",
                    field
                )
            }
            Self::Argon2MemoryExceedsLimit { .. } => {
                "Argon2 memory request exceeds tier limit".into()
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
            Self::DebuggerDetected => "Debugger detected - sensitive operations disabled".into(),
            Self::SandboxFailed => "Failed to initialize security sandbox".into(),
            Self::SandboxInitFailed(msg) => format!("Sandbox initialization failed: {msg}"),
            Self::SandboxNotEnforced => "Security sandbox is not enforced".into(),
            Self::SandboxRequired => "Security sandbox not applied".into(),
            Self::MlockFailed | Self::MunlockFailed => "Memory security operation failed".into(),
            Self::EntropyUnavailable => {
                "FATAL: Cryptographic entropy source unavailable. Cannot proceed.".into()
            }
            Self::EntropyQualityLow => {
                "FATAL: Entropy quality too low for cryptographic operations.".into()
            }

            // FIDO2/YubiKey errors
            Self::Fido2Error(msg) => format!("FIDO2 error: {msg}"),
            Self::Fido2DeviceNotFound => "No FIDO2/YubiKey device found".into(),
            Self::Fido2UserVerificationRequired => {
                "Please touch your security key or enter PIN".into()
            }

            // HSM/TPM errors
            Self::HsmError(msg) => format!("HSM error: {msg}"),
            Self::HsmNotAvailable(msg) => format!("HSM not available: {msg}"),
            Self::HsmNotInitialized => "HSM not initialized".into(),
            Self::HsmAuthFailed => "HSM authentication failed".into(),
            Self::HsmKeyNotFound(label) => format!("HSM key not found: {label}"),
            Self::HsmOperationFailed(msg) => format!("HSM operation failed: {msg}"),
            Self::TpmNotAvailable(msg) => format!("TPM not available: {msg}"),
            Self::TpmBindingFailed => "TPM binding failed".into(),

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
            Self::BatchPartialFailure => "Some files in batch operation failed".into(),
            Self::EmptyPassword => "Password cannot be empty".into(),
            Self::PasswordMismatch => "Passwords do not match".into(),
            Self::NotAFile => "Not a regular file".into(),
            Self::LengthMismatch => "Internal error".into(),
            Self::OutputExists => "Output file already exists - use --force to overwrite".into(),

            // GUI
            Self::GuiInitFailed(msg) => format!("Failed to start GUI: {msg}"),

            // Platform
            Self::Platform(msg) => format!("Platform error: {msg}"),

            // License
            Self::LicenseCorrupted => "License data is corrupted".into(),
            Self::LicenseDecryptionFailed => "License verification failed".into(),
            Self::LicenseVersionUnsupported(v) => format!("License version {} not supported", v),
            Self::LicenseSignatureInvalid => "License signature is invalid".into(),
            Self::NoLicense => "No valid license - running in Free tier".into(),

            // Key format
            Self::InvalidKeyFormat => "Invalid key file format".into(),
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
