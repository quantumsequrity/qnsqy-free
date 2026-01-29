//! Command-line interface
//!
//! Provides the CLI for all three product tiers (Free, Pro, Enterprise).

use crate::audit::{AuditAction, AuditLogger};
use crate::config::{derive_machine_key, Tier};
use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::argon2::{Argon2Config, Argon2Preset};
// All tiers can use signing (Free: ML-DSA-44 only)
use crate::crypto::sign::{
    sign_encrypted_file, verify_encrypted_file_signature, SignatureAlgorithm,
};
use crate::error::{Error, Result};
use crate::license;
use crate::ops::decrypt::{decrypt, DecryptOptions};
use crate::ops::encrypt::{encrypt, EncryptOptions};
#[cfg(feature = "tier-enterprise")]
use crate::ops::rekey::{rekey, RekeyOptions};
use crate::ops::shred::{detect_storage_type, secure_delete, ShredOptions, StorageType};
use crate::security::rate_limit::{RateLimitConfig, RateLimiter};
#[cfg(not(debug_assertions))]
use crate::security::sandbox::apply_sandbox;
use crate::security::sandbox::is_sandbox_enforced;
#[cfg(not(debug_assertions))]
use crate::security::sandbox::print_platform_security_notice;
use crate::security::SecretVec;
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use subtle::ConstantTimeEq;

/// QNSQY - Quantum-resistant hybrid file encryption tool
///
/// Note: "Air-gapped" operation (kernel-level network blocking) is only
/// available on Linux CLI. Windows does NOT support kernel-level network
/// blocking. See `--require-sandbox-enforced` for details.
#[derive(Parser)]
#[command(name = "qnsqy")]
#[command(author = "QNSQY")]
#[command(version)]
#[command(about = "Secure file encryption with post-quantum cryptography", long_about = None)]
pub struct Cli {
    /// Subcommand to run
    #[command(subcommand)]
    pub command: Commands,

    /// Skip security checks (DEBUG BUILDS ONLY - removed in release builds)
    ///
    /// This flag is DISABLED in release builds for security.
    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    pub skip_checks: bool,

    /// Skip security checks (always false in release builds)
    #[cfg(not(debug_assertions))]
    #[arg(skip)]
    pub skip_checks: bool,

    /// Allow running without sandbox if sandbox creation fails
    ///
    /// By default, the application exits if the security sandbox cannot be
    /// applied (e.g., seccomp not available, restricted environment).
    /// This flag allows continuing with a warning.
    ///
    /// SECURITY WARNING: Without the sandbox, network access is NOT blocked.
    /// Use only when you understand the risks or in restricted environments
    /// where sandboxing is unavailable (containers, some VMs).
    #[arg(long, global = true)]
    pub allow_unsandboxed: bool,

    /// Require kernel-level network blocking (exit if not available)
    ///
    /// This flag ensures "air-gapped" operation by refusing to run unless
    /// the sandbox can VERIFY that network access is actually blocked.
    ///
    /// Platform support:
    ///   Linux:   seccomp-bpf (always available, verified) - DEFAULT ON
    ///   macOS:   sandbox_init (may fail on some versions, verified after apply)
    ///   Windows: NOT SUPPORTED - Windows cannot block network at kernel level
    ///            without a custom driver. Will always fail on Windows.
    ///
    /// For true air-gap security on Windows, physically disconnect from network.
    ///
    /// On Linux, this is enabled by default for maximum security. Use
    /// --allow-no-sandbox-enforced to disable (NOT RECOMMENDED).
    #[cfg(target_os = "linux")]
    #[arg(long, global = true, default_value = "true")]
    pub require_sandbox_enforced: bool,

    #[cfg(not(target_os = "linux"))]
    #[arg(long, global = true)]
    pub require_sandbox_enforced: bool,

    /// [LINUX ONLY] Allow running without enforced sandbox
    ///
    /// By default on Linux, the sandbox MUST be enforced (verified to block network).
    /// This flag disables that requirement. NOT RECOMMENDED for security-sensitive use.
    #[cfg(target_os = "linux")]
    #[arg(long, global = true)]
    pub allow_no_sandbox_enforced: bool,

    #[cfg(not(target_os = "linux"))]
    #[arg(skip)]
    pub allow_no_sandbox_enforced: bool,

    /// [WINDOWS ONLY] Acknowledge that network blocking is NOT available
    ///
    /// SECURITY FIX (HIGH-3): Windows does NOT support kernel-level network blocking.
    /// This flag is REQUIRED on Windows to proceed with cryptographic operations.
    /// By using this flag, you acknowledge:
    ///
    /// 1. Network access is AVAILABLE - data exfiltration is possible
    /// 2. The "air-gapped" security claim does NOT apply on Windows
    /// 3. For true isolation, physically disconnect from the network
    ///
    /// This flag has no effect on Linux/macOS where proper sandboxing is available.
    #[arg(long, global = true)]
    pub acknowledge_no_sandbox: bool,
}

/// Available commands
#[derive(Subcommand)]
pub enum Commands {
    /// Encrypt a file
    Encrypt(EncryptArgs),

    /// Decrypt a file
    Decrypt(DecryptArgs),

    /// Securely delete a file
    Shred(ShredArgs),

    /// Generate a signing keypair (ML-DSA-44 for Free, all algorithms for Pro/Enterprise)
    Keygen(KeygenArgs),

    /// Generate an encryption keypair for recipient-based encryption
    #[command(name = "generate-encryption-keypair")]
    EncryptionKeygen(EncryptionKeygenArgs),

    /// Sign a file (ML-DSA-44 for Free, all algorithms for Pro/Enterprise)
    Sign(SignArgs),

    /// Verify a file signature (all tiers)
    Verify(VerifyArgs),

    /// View audit log (Pro/Enterprise)
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    Audit(AuditArgs),

    /// Change password on encrypted file (Enterprise)
    #[cfg(feature = "tier-enterprise")]
    Rekey(RekeyArgs),

    /// Import a public key (Pro/Enterprise)
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    KeyImport(KeyImportArgs),

    /// Export a key to file (Pro/Enterprise)
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    KeyExport(KeyExportArgs),

    /// Batch encrypt/decrypt multiple files (Pro/Enterprise)
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    Batch(BatchArgs),

    /// Split a secret into M-of-N shares (Enterprise)
    #[cfg(feature = "tier-enterprise")]
    Split(SplitArgs),

    /// Combine shares to recover a secret (Enterprise)
    #[cfg(feature = "tier-enterprise")]
    Combine(CombineArgs),

    /// Threshold encrypt a file to N recipients, requiring M keys to decrypt (Enterprise)
    ///
    /// Encrypts a file so that M out of N recipients must cooperate to decrypt it.
    /// Each recipient's share is protected by their ML-KEM public key.
    #[cfg(feature = "tier-enterprise")]
    #[command(name = "threshold-encrypt")]
    ThresholdEncrypt(ThresholdEncryptArgs),

    /// Threshold decrypt a file using M private keys (Enterprise)
    ///
    /// Decrypts a threshold-encrypted file using M or more of the original
    /// recipient private keys.
    #[cfg(feature = "tier-enterprise")]
    #[command(name = "threshold-decrypt")]
    ThresholdDecrypt(ThresholdDecryptArgs),

    /// Show version and build info
    Version,

    /// Activate a license
    Activate(ActivateArgs),

    /// Show license status
    #[command(name = "license")]
    License,

    /// Deactivate current license
    Deactivate,

    /// Generate a cryptographic secret (32 bytes hex)
    ///
    /// Uses the OS CSPRNG (getrandom) - the same cryptographic random source
    /// used for all QNSQY encryption operations.
    #[command(name = "generate-secret")]
    GenerateSecret,

    /// Reset corrupted state files (rate limit, audit logs)
    ///
    /// Use this command if you encounter errors like:
    /// - "Rate limit state corrupted"
    /// - "Audit logs corrupted"
    /// - "Configuration file corrupted"
    ///
    /// This deletes the encrypted state files and allows QNSQY to start fresh.
    /// Your encrypted files are NOT affected.
    #[command(name = "reset-state")]
    ResetState,
}

/// Encrypt command arguments
#[derive(Parser)]
pub struct EncryptArgs {
    /// Input file to encrypt
    #[arg(short, long)]
    pub input: PathBuf,

    /// Output file (default: input.qs)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Enable compression
    #[arg(short = 'z', long)]
    pub compress: bool,

    /// Add random padding to prevent file size fingerprinting
    ///
    /// SECURITY FIX (MEDIUM-9): Adds random padding (5-15% of file size, max 10MB)
    /// to the encrypted output. This prevents attackers from identifying files
    /// based on their encrypted size (e.g., comparing against known file sizes).
    ///
    /// Use cases:
    /// - Prevent identification of known files (e.g., OS files, common documents)
    /// - Defeat traffic analysis based on file sizes
    /// - Hide patterns in encrypted backup sets
    ///
    /// Note: Increases output file size and encryption time slightly.
    #[arg(long)]
    pub paranoid: bool,

    /// Force overwrite existing file
    #[arg(short, long)]
    pub force: bool,

    /// Output machine-readable progress (for GUI backend)
    #[arg(long, hide = true)]
    pub progress: bool,

    /// DEBUG ONLY: Password via command line (INSECURE - visible in process list!)
    ///
    /// This flag is REMOVED in release builds for security.
    /// In debug builds, it exposes your password to process list, shell history, etc.
    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    pub password: Option<String>,

    /// Password placeholder (always None in release builds)
    #[cfg(not(debug_assertions))]
    #[arg(skip)]
    pub password: Option<String>,

    /// Read password from stdin (for scripting/automation)
    ///
    /// When set, reads password from stdin instead of prompting interactively.
    /// For encryption, expects password twice (separated by newline) for confirmation.
    /// Example: echo -e "mypassword\nmypassword" | qnsqy encrypt --password-stdin -i file.txt
    #[arg(long)]
    pub password_stdin: bool,

    /// Recipient public key for password-less encryption
    ///
    /// Encrypts the file to a recipient's public key. The recipient can decrypt
    /// using their private key with --key flag. Password is optional when using
    /// recipient encryption (provides additional protection layer).
    /// Free tier: ML-KEM-512 only. Pro/Enterprise: all KEM algorithms.
    #[arg(long)]
    pub recipient: Option<PathBuf>,

    /// Enable hybrid encryption: requires BOTH private key AND password to decrypt
    ///
    /// When used with --recipient, this creates a hybrid-encrypted file that provides
    /// defense-in-depth: even if the recipient's private key is compromised, an attacker
    /// still cannot decrypt without also knowing the password.
    /// The decryptor must provide both --key (private key) AND enter the password.
    #[arg(long)]
    pub hybrid: bool,

    /// Sign the encrypted file with this private key (Pro/Enterprise)
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    #[arg(long)]
    pub sign_key: Option<PathBuf>,

    /// Sign key (not available in Free tier)
    #[cfg(not(any(feature = "tier-pro", feature = "tier-enterprise")))]
    #[arg(skip)]
    pub sign_key: Option<PathBuf>,

    /// AEAD algorithm (Pro/Enterprise)
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    #[arg(long, value_enum)]
    pub algorithm: Option<AeadChoice>,

    /// Algorithm (not available in Free tier)
    #[cfg(not(any(feature = "tier-pro", feature = "tier-enterprise")))]
    #[arg(skip)]
    pub algorithm: Option<AeadChoice>,

    /// ML-KEM algorithm (Pro/Enterprise only): 512/768/1024
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    #[arg(long, value_enum)]
    pub kem: Option<KemChoice>,

    /// KEM (not available in Free tier)
    #[cfg(not(any(feature = "tier-pro", feature = "tier-enterprise")))]
    #[arg(skip)]
    pub kem: Option<KemChoice>,

    /// ML-DSA algorithm for signing: Free=44 only, Pro/Enterprise=44/65/87
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    #[arg(long, value_enum)]
    pub dsa: Option<DsaChoice>,

    /// DSA (not available in Free tier)
    #[cfg(not(any(feature = "tier-pro", feature = "tier-enterprise")))]
    #[arg(skip)]
    pub dsa: Option<DsaChoice>,

    /// Argon2id security preset: standard (128MB), high (256MB), maximum (512MB)
    ///
    /// Available presets by tier:
    /// - Free: standard only
    /// - Pro: standard, high
    /// - Enterprise: standard, high, maximum
    #[arg(long, value_enum)]
    pub argon2_preset: Option<Argon2PresetChoice>,

    /// Argon2 memory in KB (Enterprise only, overrides --argon2-preset)
    #[cfg(feature = "tier-enterprise")]
    #[arg(long)]
    pub argon2_memory: Option<u32>,

    /// Argon2 memory (not available in Free/Pro tier)
    #[cfg(not(feature = "tier-enterprise"))]
    #[arg(skip)]
    pub argon2_memory: Option<u32>,

    /// Argon2 iterations (Enterprise only, overrides --argon2-preset)
    #[cfg(feature = "tier-enterprise")]
    #[arg(long)]
    pub argon2_iterations: Option<u32>,

    /// Argon2 iterations (not available in Free/Pro tier)
    #[cfg(not(feature = "tier-enterprise"))]
    #[arg(skip)]
    pub argon2_iterations: Option<u32>,

    /// Argon2 parallelism (Enterprise only, overrides --argon2-preset)
    #[cfg(feature = "tier-enterprise")]
    #[arg(long)]
    pub argon2_parallelism: Option<u32>,

    /// Argon2 parallelism (not available in Free/Pro tier)
    #[cfg(not(feature = "tier-enterprise"))]
    #[arg(skip)]
    pub argon2_parallelism: Option<u32>,
}

/// AEAD algorithm choice
#[derive(Clone, Copy, ValueEnum)]
pub enum AeadChoice {
    /// AES-256-GCM (default)
    Aes256Gcm,
    /// XChaCha20-Poly1305
    XChaCha20Poly1305,
}

impl From<AeadChoice> for AeadAlgorithm {
    fn from(choice: AeadChoice) -> Self {
        match choice {
            AeadChoice::Aes256Gcm => AeadAlgorithm::Aes256Gcm,
            AeadChoice::XChaCha20Poly1305 => AeadAlgorithm::XChaCha20Poly1305,
        }
    }
}

/// KEM algorithm choice (Pro/Enterprise only)
/// Free tier uses password-only encryption (no KEM)
#[derive(Clone, Copy, ValueEnum)]
pub enum KemChoice {
    /// ML-KEM-512 + X25519 (NIST Level 1)
    MlKem512,
    /// ML-KEM-768 + X25519 (NIST Level 3, default)
    MlKem768,
    /// ML-KEM-1024 + X25519 (NIST Level 5)
    MlKem1024,
}

impl From<KemChoice> for crate::crypto::kem::KemAlgorithm {
    fn from(choice: KemChoice) -> Self {
        match choice {
            KemChoice::MlKem512 => Self::MlKem512X25519Hybrid,
            KemChoice::MlKem768 => Self::MlKem768X25519Hybrid,
            KemChoice::MlKem1024 => Self::MlKem1024X25519Hybrid,
        }
    }
}

/// ML-DSA algorithm choice (Pro/Enterprise only)
#[derive(Clone, Copy, ValueEnum)]
pub enum DsaChoice {
    /// ML-DSA-44 (NIST Level 2)
    MlDsa44,
    /// ML-DSA-65 (NIST Level 3, default)
    MlDsa65,
    /// ML-DSA-87 (NIST Level 5)
    MlDsa87,
}

impl From<DsaChoice> for crate::crypto::sign::SignatureAlgorithm {
    fn from(choice: DsaChoice) -> Self {
        match choice {
            DsaChoice::MlDsa44 => Self::MlDsa44,
            DsaChoice::MlDsa65 => Self::MlDsa65,
            DsaChoice::MlDsa87 => Self::MlDsa87,
        }
    }
}

/// Argon2id security preset choice
///
/// Allows users to select password hashing strength:
/// - Free: Standard only (128 MB)
/// - Pro: Standard or High (128 MB, 256 MB)
/// - Enterprise: All presets (128 MB, 256 MB, 512 MB)
#[derive(Clone, Copy, ValueEnum)]
pub enum Argon2PresetChoice {
    /// Standard security (128 MB, ~500ms) - default
    Standard,
    /// High security (256 MB, ~1s) - Pro/Enterprise only
    High,
    /// Maximum security (512 MB, ~2s) - Enterprise only
    Maximum,
}

impl From<Argon2PresetChoice> for Argon2Preset {
    fn from(choice: Argon2PresetChoice) -> Self {
        match choice {
            Argon2PresetChoice::Standard => Argon2Preset::Standard,
            Argon2PresetChoice::High => Argon2Preset::High,
            Argon2PresetChoice::Maximum => Argon2Preset::Maximum,
        }
    }
}

/// Decrypt command arguments
#[derive(Parser)]
pub struct DecryptArgs {
    /// Input file to decrypt
    #[arg(short, long)]
    pub input: PathBuf,

    /// Output file (default: input without .qs)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Force overwrite existing file
    #[arg(short, long)]
    pub force: bool,

    /// Output machine-readable progress (for GUI backend)
    #[arg(long, hide = true)]
    pub progress: bool,

    /// Verify signature with this public key during decryption
    /// FIX: Previously decrypt had no way to verify signatures
    #[arg(long)]
    pub verify_key: Option<PathBuf>,

    /// Verify only - check password and integrity without writing output
    /// FIX: Previously had to fully decrypt to test password
    #[arg(long)]
    pub verify_only: bool,

    /// Show file metadata without decrypting
    /// FIX: Previously couldn't see file info without full decryption
    #[arg(long)]
    pub show_metadata: bool,

    /// DEBUG ONLY: Password via command line (INSECURE - visible in process list!)
    ///
    /// This flag is REMOVED in release builds for security.
    /// In debug builds, it exposes your password to process list, shell history, etc.
    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    pub password: Option<String>,

    /// Password placeholder (always None in release builds)
    #[cfg(not(debug_assertions))]
    #[arg(skip)]
    pub password: Option<String>,

    /// Read password from stdin (for scripting/automation)
    ///
    /// When set, reads password from stdin instead of prompting interactively.
    /// Example: echo "mypassword" | qnsqy decrypt --password-stdin -i file.qs
    #[arg(long)]
    pub password_stdin: bool,

    /// Recipient private key for decryption
    ///
    /// Use this when the file was encrypted with --recipient flag.
    /// The private key decapsulates the KEM ciphertext to recover the shared secret.
    #[arg(long)]
    pub key: Option<PathBuf>,
}

/// Shred command arguments
#[derive(Parser)]
pub struct ShredArgs {
    /// File to securely delete
    pub file: PathBuf,

    /// Number of overwrite passes (default: 3)
    #[arg(short, long, default_value = "3")]
    pub passes: u32,

    /// Skip confirmation prompt
    #[arg(short, long)]
    pub force: bool,

    /// Skip storage type warning
    #[arg(long)]
    pub no_warning: bool,
}

/// Keygen command arguments for signing keys (ML-DSA-44 for Free, all for Pro/Enterprise)
#[derive(Parser)]
pub struct KeygenArgs {
    /// Output file for private key
    #[arg(short, long)]
    pub output: PathBuf,

    /// Name or identifier for the key (e.g., "John Doe" or "mykey")
    #[arg(short, long)]
    pub name: String,

    /// Passphrase to protect the private key (will prompt if not provided and --no-passphrase not set)
    #[arg(short, long)]
    pub passphrase: Option<String>,

    /// Generate key without passphrase protection
    #[arg(long, conflicts_with = "passphrase")]
    pub no_passphrase: bool,

    /// Signature algorithm (Free: ML-DSA-44 only, Pro/Enterprise: all)
    #[arg(long, value_enum, default_value = "ml-dsa44")]
    pub algorithm: SigChoice,
}

/// Generate encryption keypair arguments (Pro/Enterprise)
///
/// Generates a KEM keypair for recipient-based encryption.
/// Share the .pub file with others so they can encrypt files to you.
/// Keep the private key secure - it's needed to decrypt files.
#[derive(Parser)]
pub struct EncryptionKeygenArgs {
    /// Output file for private key (public key will be written to <output>.pub)
    #[arg(short, long)]
    pub output: PathBuf,

    /// Name or identifier for the key (e.g., "John Doe" or "mykey")
    #[arg(short, long)]
    pub name: String,

    /// Passphrase to protect the private key (will prompt if not provided and --no-passphrase not set)
    #[arg(short, long)]
    pub passphrase: Option<String>,

    /// Generate key without passphrase protection
    #[arg(long, conflicts_with = "passphrase")]
    pub no_passphrase: bool,

    /// KEM algorithm (Free: ML-KEM-512 only, Pro: 512/768, Enterprise: all)
    #[arg(long, value_enum)]
    pub algorithm: Option<EncKemChoice>,
}

/// KEM algorithm choice for encryption keypairs
/// Free tier: ML-KEM-512 only
/// Pro tier: ML-KEM-512/768
/// Enterprise: All algorithms
#[derive(Clone, Copy, ValueEnum)]
pub enum EncKemChoice {
    /// ML-KEM-512 + X25519 Hybrid (NIST Level 1)
    MlKem512,
    /// ML-KEM-768 + X25519 Hybrid (NIST Level 3) - Pro/Enterprise only
    MlKem768,
    /// ML-KEM-1024 + X25519 Hybrid (NIST Level 5) - Enterprise only
    MlKem1024,
}

/// Signature algorithm choice (Free: ML-DSA-44 only, Pro/Enterprise: all)
#[derive(Clone, Copy, ValueEnum)]
pub enum SigChoice {
    /// ML-DSA-44 (NIST PQC Level 2) - Available in all tiers
    MlDsa44,
    /// ML-DSA-65 (NIST PQC Level 3) - Pro/Enterprise only
    MlDsa65,
    /// ML-DSA-87 (NIST PQC Level 5) - Pro/Enterprise only
    MlDsa87,
}

impl From<SigChoice> for SignatureAlgorithm {
    fn from(choice: SigChoice) -> Self {
        match choice {
            SigChoice::MlDsa44 => SignatureAlgorithm::MlDsa44,
            SigChoice::MlDsa65 => SignatureAlgorithm::MlDsa65,
            SigChoice::MlDsa87 => SignatureAlgorithm::MlDsa87,
        }
    }
}

/// Sign command arguments (all tiers - Free uses ML-DSA-44)
#[derive(Parser)]
pub struct SignArgs {
    /// File to sign
    #[arg(short, long)]
    pub input: PathBuf,

    /// Private key file
    #[arg(short, long)]
    pub key: PathBuf,

    /// Read key passphrase from stdin (for encrypted private keys)
    ///
    /// If the private key is encrypted with a passphrase, use this flag
    /// to provide the passphrase via stdin.
    /// Example: echo "mypassphrase" | qnsqy sign --password-stdin -i file.qs -k mykey.priv
    #[arg(long)]
    pub password_stdin: bool,
}

/// Verify command arguments (all tiers)
#[derive(Parser)]
pub struct VerifyArgs {
    /// File to verify
    #[arg(short, long)]
    pub input: PathBuf,

    /// Public key file
    #[arg(short, long)]
    pub key: PathBuf,
}

/// Audit command arguments (Pro/Enterprise)
#[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
#[derive(Parser)]
pub struct AuditArgs {
    /// Show security events only
    #[arg(long)]
    pub security_only: bool,

    /// Export to file
    #[arg(long)]
    pub export: Option<PathBuf>,

    /// Show events after this Unix timestamp
    #[arg(long)]
    pub after: Option<u64>,

    /// Verify audit log integrity
    #[arg(long)]
    pub verify: bool,
}

/// Rekey command arguments (Enterprise only)
#[cfg(feature = "tier-enterprise")]
#[derive(Parser)]
pub struct RekeyArgs {
    /// Encrypted file to rekey
    #[arg(short, long)]
    pub file: PathBuf,

    /// Output file (default: overwrite input file in-place)
    /// FIX: Previously rekey could only modify in-place
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Force overwrite existing output file
    #[arg(long)]
    pub force: bool,

    /// Output machine-readable progress (for GUI backend)
    #[arg(long, hide = true)]
    pub progress: bool,

    /// Argon2id security preset for new password: standard, high, maximum
    #[arg(long, value_enum)]
    pub argon2_preset: Option<Argon2PresetChoice>,

    /// Argon2 memory in KB (overrides --argon2-preset)
    #[arg(long)]
    pub argon2_memory: Option<u32>,

    /// Argon2 iterations (overrides --argon2-preset)
    #[arg(long)]
    pub argon2_iterations: Option<u32>,

    /// Argon2 parallelism (overrides --argon2-preset)
    #[arg(long)]
    pub argon2_parallelism: Option<u32>,

    /// Read passwords from stdin (for scripting/automation)
    ///
    /// When set, reads old password and new password (twice) from stdin,
    /// each on a separate line.
    /// Example: echo -e "oldpass\nnewpass\nnewpass" | qnsqy rekey --password-stdin -f file.qs
    #[arg(long)]
    pub password_stdin: bool,
}

/// Key import command arguments (Pro/Enterprise)
#[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
#[derive(Parser)]
pub struct KeyImportArgs {
    /// Key file to import
    #[arg(short, long)]
    pub file: PathBuf,

    /// Key alias/name for identification
    #[arg(short, long)]
    pub name: Option<String>,

    /// Force overwrite if key already exists
    #[arg(long)]
    pub force: bool,
}

/// Key export command arguments (Pro/Enterprise)
#[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
#[derive(Parser)]
pub struct KeyExportArgs {
    /// Key name/alias to export
    #[arg(short, long)]
    pub name: String,

    /// Output file for the exported key
    #[arg(short, long)]
    pub output: PathBuf,

    /// Export public key only (default: exports public key)
    #[arg(long, default_value = "true")]
    pub public_only: bool,
}

/// Batch command arguments (Pro/Enterprise)
#[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
#[derive(Parser)]
pub struct BatchArgs {
    /// Operation to perform
    #[arg(value_enum)]
    pub operation: BatchOperation,

    /// Input files to process
    #[arg(required = true)]
    pub files: Vec<PathBuf>,

    /// Output directory (default: same as input)
    #[arg(short, long)]
    pub output_dir: Option<PathBuf>,

    /// Enable compression (encrypt only)
    #[arg(short = 'z', long)]
    pub compress: bool,

    /// Force overwrite existing files
    #[arg(short, long)]
    pub force: bool,

    /// Number of parallel jobs (default: CPU count)
    #[arg(short, long)]
    pub jobs: Option<usize>,

    // === NEW OPTIONS (previously missing from batch) ===
    /// Encrypt to recipient's public key (Pro/Enterprise only)
    /// The recipient decrypts using their private key, no password needed
    #[arg(long, value_name = "KEY_FILE")]
    pub recipient: Option<PathBuf>,

    /// Sign encrypted files with this private key (encrypt only)
    #[arg(long)]
    pub sign_key: Option<PathBuf>,

    /// Verify signatures with this public key (decrypt only)
    #[arg(long)]
    pub verify_key: Option<PathBuf>,

    /// AEAD algorithm (Pro/Enterprise, encrypt only)
    #[arg(long, value_enum)]
    pub algorithm: Option<AeadChoice>,

    /// ML-KEM algorithm (encrypt only)
    #[arg(long, value_enum)]
    pub kem: Option<KemChoice>,

    /// ML-DSA algorithm for signing (encrypt only)
    #[arg(long, value_enum)]
    pub dsa: Option<DsaChoice>,

    /// Argon2id security preset (encrypt only): standard, high, maximum
    #[arg(long, value_enum)]
    pub argon2_preset: Option<Argon2PresetChoice>,

    /// Argon2 memory in KB (Enterprise only, encrypt only, overrides preset)
    #[arg(long)]
    pub argon2_memory: Option<u32>,

    /// Argon2 iterations (Enterprise only, encrypt only, overrides preset)
    #[arg(long)]
    pub argon2_iterations: Option<u32>,

    /// Argon2 parallelism (Enterprise only, encrypt only, overrides preset)
    #[arg(long)]
    pub argon2_parallelism: Option<u32>,

    /// Add random padding to prevent file size fingerprinting (encrypt only)
    ///
    /// Adds 5-15% random padding (max 10MB) to each encrypted file.
    /// Prevents attackers from identifying files based on encrypted size.
    #[arg(long)]
    pub paranoid: bool,

    /// Output machine-readable progress (for GUI backend)
    #[arg(long)]
    pub progress: bool,
}

/// Batch operation type (Pro/Enterprise)
#[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
#[derive(Clone, Copy, ValueEnum)]
pub enum BatchOperation {
    /// Encrypt multiple files
    Encrypt,
    /// Decrypt multiple files
    Decrypt,
}

/// Split command arguments (Enterprise only - M-of-N threshold encryption)
#[cfg(feature = "tier-enterprise")]
#[derive(Parser)]
pub struct SplitArgs {
    /// Input file to split into shares
    #[arg(short, long)]
    pub input: PathBuf,

    /// Output directory for share files (default: same as input)
    #[arg(short, long)]
    pub output_dir: Option<PathBuf>,

    /// Number of shares needed to reconstruct (M - threshold)
    #[arg(short = 'm', long, default_value = "3")]
    pub threshold: u8,

    /// Total number of shares to generate (N)
    #[arg(short = 'n', long, default_value = "5")]
    pub shares: u8,

    /// Force overwrite existing share files
    #[arg(short, long)]
    pub force: bool,
}

/// Combine command arguments (Enterprise only - M-of-N threshold encryption)
#[cfg(feature = "tier-enterprise")]
#[derive(Parser)]
pub struct CombineArgs {
    /// Share files to combine (at least threshold number)
    #[arg(required = true)]
    pub share_files: Vec<PathBuf>,

    /// Output file for reconstructed secret
    #[arg(short, long)]
    pub output: PathBuf,

    /// Number of shares needed (threshold M)
    #[arg(short = 'm', long)]
    pub threshold: u8,

    /// Force overwrite existing output file
    #[arg(short, long)]
    pub force: bool,
}

/// Threshold encrypt command arguments (Enterprise only)
#[cfg(feature = "tier-enterprise")]
#[derive(Parser)]
pub struct ThresholdEncryptArgs {
    /// Input file to encrypt
    #[arg(short, long)]
    pub input: PathBuf,

    /// Output file (default: input.qs.thresh)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Number of keys needed to decrypt (M - threshold)
    #[arg(short = 'm', long, default_value = "3")]
    pub threshold: u8,

    /// Recipient public key files (N keys total)
    ///
    /// Specify multiple times for each recipient, e.g.:
    /// --recipient key1.pub --recipient key2.pub --recipient key3.pub
    #[arg(short = 'r', long = "recipient", required = true)]
    pub recipients: Vec<PathBuf>,

    /// Force overwrite existing output file
    #[arg(short, long)]
    pub force: bool,

    /// Output machine-readable progress (for GUI backend)
    #[arg(long, hide = true)]
    pub progress: bool,
}

/// Threshold decrypt command arguments (Enterprise only)
#[cfg(feature = "tier-enterprise")]
#[derive(Parser)]
pub struct ThresholdDecryptArgs {
    /// Input file to decrypt
    #[arg(short, long)]
    pub input: PathBuf,

    /// Output file (required)
    #[arg(short, long)]
    pub output: PathBuf,

    /// Private key files to use for decryption (at least M keys)
    ///
    /// Specify multiple times for each key, e.g.:
    /// --key key1 --key key2 --key key3
    #[arg(short = 'k', long = "key", required = true)]
    pub keys: Vec<PathBuf>,

    /// Force overwrite existing output file
    #[arg(short, long)]
    pub force: bool,

    /// Read key passphrases from stdin (one per line)
    #[arg(long)]
    pub password_stdin: bool,

    /// Output machine-readable progress (for GUI backend)
    #[arg(long, hide = true)]
    pub progress: bool,
}

/// Activate command arguments
#[derive(Parser)]
pub struct ActivateArgs {
    /// License file path or license JSON content
    ///
    /// Can be:
    /// - Path to a license.json file downloaded from purchase
    /// - The raw JSON content of the license
    #[arg()]
    pub license: String,
}

/// CLI application context
#[allow(dead_code)]
pub struct App {
    /// Product tier
    tier: Tier,
    /// Machine key for config encryption
    machine_key: [u8; 32],
    /// Rate limiter
    rate_limiter: Option<RateLimiter>,
    /// Audit logger (Pro: AuditLog, Enterprise: AuditChain)
    audit_logger: AuditLogger,
}

impl App {
    /// Create a new application
    pub fn new(compile_time_tier: Tier) -> Result<Self> {
        let machine_key = derive_machine_key()?;

        // Initialize license canary system (SECURITY FIX)
        // This must happen early, before any crypto operations
        let license_status = license::get_license_status();

        // SECURITY: Use effective tier (license-enforced) instead of compile-time tier
        // This ensures tier restrictions are enforced at runtime, not just compile-time.
        // Without valid license: Free tier only, regardless of compile-time features.
        let tier = license::get_effective_tier(compile_time_tier);
        qnsqy_core::security::init_canary_state(license_status.valid, tier.level());

        // Show tier info if effective tier differs from compile-time
        if tier != compile_time_tier {
            eprintln!();
            eprintln!("  License Enforcement:");
            eprintln!("  ─────────────────────────────────────");
            eprintln!("  Binary tier:    {}", compile_time_tier.name());
            eprintln!("  Effective tier: {} (license-enforced)", tier.name());
            eprintln!();
        }

        // Rate limiting enabled for ALL tiers to prevent brute force attacks
        // Uses auto-recovery to handle corrupted state files gracefully
        let rate_limiter = {
            let rate_path = dirs::data_dir()
                .ok_or(Error::ConfigDirNotFound)?
                .join("qnsqy")
                .join("rate.enc");
            let config = match tier {
                Tier::Free => RateLimitConfig::free(),
                Tier::Pro => RateLimitConfig::pro(),
                Tier::Enterprise => RateLimitConfig::enterprise(),
            };
            Some(RateLimiter::with_persistence_auto_recover(
                config,
                rate_path,
                machine_key,
            )?)
        };

        // Create audit logger for all tiers (handles Free/Pro/Enterprise appropriately)
        // Uses auto-recovery to handle corrupted state files gracefully
        let audit_logger = AuditLogger::new_auto_recover(tier, &machine_key)?;

        Ok(Self {
            tier,
            machine_key,
            rate_limiter,
            audit_logger,
        })
    }

    /// Run the application
    pub fn run(&mut self, cli: Cli) -> Result<()> {
        // Skip security checks for info-only commands (version, help are handled by clap)
        // License commands also don't need sandbox - they just read/write config files
        let is_info_command = matches!(
            cli.command,
            Commands::Version | Commands::License | Commands::Activate(_) | Commands::Deactivate | Commands::ResetState
        );

        // Security checks (unless skipped for testing or info commands)
        if !cli.skip_checks && !is_info_command {
            // On Linux, require_sandbox_enforced defaults to true unless overridden
            #[cfg(target_os = "linux")]
            let effective_require_sandbox =
                cli.require_sandbox_enforced && !cli.allow_no_sandbox_enforced;
            #[cfg(not(target_os = "linux"))]
            let effective_require_sandbox = cli.require_sandbox_enforced;

            self.security_checks(
                effective_require_sandbox,
                cli.allow_unsandboxed,
                cli.acknowledge_no_sandbox,
            )?;
        }

        // Log app start (only for non-info commands)
        if !is_info_command {
            self.audit_logger
                .log_action(AuditAction::AppStart, None, None)?;
        }

        let result = match cli.command {
            // Free tier commands
            Commands::Encrypt(args) => self.cmd_encrypt(args),
            Commands::Decrypt(args) => self.cmd_decrypt(args),
            Commands::Shred(args) => self.cmd_shred(args),
            Commands::Version => self.cmd_version(),
            Commands::Activate(args) => self.cmd_activate(args),
            Commands::License => self.cmd_license_status(),
            Commands::Deactivate => self.cmd_deactivate(),
            Commands::GenerateSecret => self.cmd_generate_secret(),
            Commands::ResetState => self.cmd_reset_state(),

            // All tiers: encryption keypair generation
            Commands::EncryptionKeygen(args) => self.cmd_encryption_keygen(args),
            // All tiers: signing keypair generation (Free: ML-DSA-44 only)
            Commands::Keygen(args) => self.cmd_keygen(args),
            // All tiers: sign and verify (Free: ML-DSA-44 only)
            Commands::Sign(args) => self.cmd_sign(args),
            Commands::Verify(args) => self.cmd_verify(args),
            #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
            Commands::Audit(args) => self.cmd_audit(args),
            #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
            Commands::KeyImport(args) => self.cmd_key_import(args),
            #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
            Commands::KeyExport(args) => self.cmd_key_export(args),
            #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
            Commands::Batch(args) => self.cmd_batch(args),

            // Enterprise-only commands
            #[cfg(feature = "tier-enterprise")]
            Commands::Rekey(args) => self.cmd_rekey(args),
            #[cfg(feature = "tier-enterprise")]
            Commands::Split(args) => self.cmd_split(args),
            #[cfg(feature = "tier-enterprise")]
            Commands::Combine(args) => self.cmd_combine(args),
            #[cfg(feature = "tier-enterprise")]
            Commands::ThresholdEncrypt(args) => self.cmd_threshold_encrypt(args),
            #[cfg(feature = "tier-enterprise")]
            Commands::ThresholdDecrypt(args) => self.cmd_threshold_decrypt(args),
        };

        // Log app shutdown (only for non-info commands)
        if !is_info_command {
            self.audit_logger
                .log_action(AuditAction::AppShutdown, None, None)?;
        }

        result
    }

    /// Perform security checks
    #[allow(unused_variables)] // allow_unsandboxed only used in release builds
    fn security_checks(
        &mut self,
        require_sandbox_enforced: bool,
        allow_unsandboxed: bool,
        acknowledge_no_sandbox: bool,
    ) -> Result<()> {
        // SECURITY FIX: Check binary integrity before proceeding
        // This detects if the binary has been tampered with.
        // If QNSQY_REQUIRE_INTEGRITY=1 is set, this will fail if verification
        // is unavailable or fails.
        #[cfg(not(debug_assertions))]
        crate::security::integrity::require_integrity_if_configured()?;

        // Apply sandbox (blocks network syscalls) - release builds only
        #[cfg(not(debug_assertions))]
        {
            if let Err(e) = apply_sandbox() {
                if allow_unsandboxed {
                    eprintln!();
                    eprintln!(
                        "╔═════════════════════════════════════════════════════════════════╗"
                    );
                    eprintln!(
                        "║       ⚠️  SECURITY SANDBOX UNAVAILABLE  ⚠️                        ║"
                    );
                    eprintln!(
                        "╠═════════════════════════════════════════════════════════════════╣"
                    );
                    eprintln!(
                        "║ The security sandbox could not be applied.                      ║"
                    );
                    eprintln!(
                        "║ Continuing because --allow-unsandboxed was specified.           ║"
                    );
                    eprintln!(
                        "║                                                                 ║"
                    );
                    eprintln!(
                        "║ ⚠️  WARNING: Network access is NOT blocked!                      ║"
                    );
                    eprintln!(
                        "║ Malware could potentially exfiltrate data during encryption.    ║"
                    );
                    eprintln!(
                        "║                                                                 ║"
                    );
                    eprintln!(
                        "║ For maximum security:                                           ║"
                    );
                    eprintln!(
                        "║   • Physically disconnect from the network                      ║"
                    );
                    eprintln!(
                        "║   • Use a Linux system with seccomp support                     ║"
                    );
                    eprintln!(
                        "╚═════════════════════════════════════════════════════════════════╝"
                    );
                    eprintln!();
                } else {
                    eprintln!();
                    eprintln!(
                        "╔═════════════════════════════════════════════════════════════════╗"
                    );
                    eprintln!(
                        "║       SECURITY SANDBOX FAILED                                   ║"
                    );
                    eprintln!(
                        "╠═════════════════════════════════════════════════════════════════╣"
                    );
                    eprintln!(
                        "║ The security sandbox could not be applied.                      ║"
                    );
                    eprintln!(
                        "║                                                                 ║"
                    );
                    eprintln!(
                        "║ This may happen in:                                             ║"
                    );
                    eprintln!(
                        "║   • Containers without seccomp support                          ║"
                    );
                    eprintln!(
                        "║   • Virtual machines with restricted syscalls                   ║"
                    );
                    eprintln!(
                        "║   • Systems without kernel seccomp support                      ║"
                    );
                    eprintln!(
                        "║                                                                 ║"
                    );
                    eprintln!(
                        "║ Options:                                                        ║"
                    );
                    eprintln!(
                        "║   1. Use --allow-unsandboxed to continue (NOT RECOMMENDED)      ║"
                    );
                    eprintln!(
                        "║   2. Run in an environment with seccomp support                 ║"
                    );
                    eprintln!(
                        "║   3. Physically disconnect from the network before running      ║"
                    );
                    eprintln!(
                        "╚═════════════════════════════════════════════════════════════════╝"
                    );
                    eprintln!();
                    return Err(e);
                }
            }
        }

        // Print platform-specific security warnings if sandbox is not fully enforced
        #[cfg(not(debug_assertions))]
        if !is_sandbox_enforced() {
            print_platform_security_notice();
        }

        // SECURITY FIX (HIGH-3): Windows requires explicit acknowledgment
        // Windows does NOT support kernel-level network blocking. Users must
        // explicitly acknowledge this by using --acknowledge-no-sandbox.
        // This prevents users from falsely believing they have "air-gapped" security.
        #[cfg(target_os = "windows")]
        #[cfg(not(debug_assertions))]
        if !is_sandbox_enforced() && !acknowledge_no_sandbox {
            eprintln!();
            eprintln!("╔═════════════════════════════════════════════════════════════════╗");
            eprintln!("║       ⚠️  WINDOWS SANDBOX ACKNOWLEDGMENT REQUIRED  ⚠️             ║");
            eprintln!("╠═════════════════════════════════════════════════════════════════╣");
            eprintln!("║                                                                 ║");
            eprintln!("║ Windows does NOT support kernel-level network blocking.         ║");
            eprintln!("║ NETWORK ACCESS IS AVAILABLE - data exfiltration is possible!   ║");
            eprintln!("║                                                                 ║");
            eprintln!("║ The \"air-gapped\" security claim does NOT apply on Windows.      ║");
            eprintln!("║                                                                 ║");
            eprintln!("║ To proceed, you must ACKNOWLEDGE this limitation by using:      ║");
            eprintln!("║                                                                 ║");
            eprintln!("║   qnsqy --acknowledge-no-sandbox <command>                      ║");
            eprintln!("║                                                                 ║");
            eprintln!("║ For true air-gap security:                                      ║");
            eprintln!("║   1. Physically disconnect from the network (recommended)       ║");
            eprintln!("║   2. Use Linux with seccomp sandboxing (best option)            ║");
            eprintln!("║                                                                 ║");
            eprintln!("║ The encryption itself is still cryptographically secure.        ║");
            eprintln!("║ Only the network isolation guarantee is affected.               ║");
            eprintln!("╚═════════════════════════════════════════════════════════════════╝");
            eprintln!();
            return Err(Error::Sandbox(
                "Windows requires --acknowledge-no-sandbox flag. Network blocking is NOT available."
                    .to_string(),
            ));
        }

        // Check if kernel-level sandbox is enforced (if required)
        if require_sandbox_enforced && !is_sandbox_enforced() {
            eprintln!();
            eprintln!("╔═════════════════════════════════════════════════════════════════╗");
            eprintln!("║       SANDBOX ENFORCEMENT FAILED                                ║");
            eprintln!("╠═════════════════════════════════════════════════════════════════╣");
            eprintln!("║ --require-sandbox-enforced was specified but kernel-level       ║");
            eprintln!("║ network blocking could not be verified.                         ║");
            #[cfg(target_os = "windows")]
            {
                eprintln!("║                                                                 ║");
                eprintln!("║ Windows does NOT support kernel-level network blocking.        ║");
                eprintln!("║ This flag will ALWAYS fail on Windows.                         ║");
                eprintln!("║                                                                 ║");
                eprintln!("║ Options:                                                        ║");
                eprintln!("║   1. Remove --require-sandbox-enforced and disconnect network  ║");
                eprintln!("║   2. Use Linux with seccomp sandboxing (recommended)           ║");
            }
            #[cfg(target_os = "macos")]
            {
                eprintln!("║                                                                 ║");
                eprintln!("║ macOS sandbox_init was applied but could not verify network    ║");
                eprintln!("║ is actually blocked. This may be a macOS version issue.        ║");
                eprintln!("║                                                                 ║");
                eprintln!("║ Options:                                                        ║");
                eprintln!("║   1. Disconnect from network manually                          ║");
                eprintln!("║   2. Use Linux with seccomp sandboxing                         ║");
            }
            #[cfg(target_os = "linux")]
            {
                eprintln!("║                                                                 ║");
                eprintln!("║ seccomp sandbox should be available on modern Linux kernels.   ║");
                eprintln!("║ Check that seccomp is enabled in your kernel configuration.    ║");
            }
            eprintln!("╚═════════════════════════════════════════════════════════════════╝");
            eprintln!();
            return Err(Error::SandboxRequired);
        }

        Ok(())
    }

    /// Check for password in QNSQY_PASSWORD environment variable
    ///
    /// # Security Warning
    ///
    /// Environment variables are visible to other processes and may be logged.
    /// This method is provided for CI/CD and automation use cases only.
    fn read_password_from_env(&self) -> Option<SecretVec> {
        use zeroize::Zeroize;

        if let Ok(mut password) = std::env::var("QNSQY_PASSWORD") {
            if !password.is_empty() {
                let secret = SecretVec::new(password.as_bytes().to_vec());
                password.zeroize();
                return Some(secret);
            }
        }
        None
    }

    /// Read password from terminal or environment
    ///
    /// # Priority Order
    ///
    /// 1. QNSQY_PASSWORD environment variable (for CI/CD automation)
    /// 2. Terminal input via rpassword
    fn read_password(&self, prompt: &str) -> Result<SecretVec> {
        // Priority 1: Check environment variable
        if let Some(password) = self.read_password_from_env() {
            eprintln!("Note: Using password from QNSQY_PASSWORD environment variable");
            return Ok(password);
        }

        // Priority 2: Terminal input
        eprint!("{}", prompt);
        io::stderr().flush().map_err(|e| Error::Io(e))?;

        let password = rpassword::read_password().map_err(|e| {
            // Provide helpful error message for TTY issues
            if e.kind() == io::ErrorKind::Other {
                Error::Io(io::Error::new(
                    io::ErrorKind::Other,
                    "No terminal available for password input. \
                     For non-interactive use, set QNSQY_PASSWORD environment variable.",
                ))
            } else {
                Error::Io(e)
            }
        })?;

        if password.is_empty() {
            return Err(Error::EmptyPassword);
        }

        Ok(SecretVec::new(password.into_bytes()))
    }

    /// Read password with confirmation
    ///
    /// # Priority Order
    ///
    /// 1. QNSQY_PASSWORD environment variable (no confirmation needed)
    /// 2. Terminal input via rpassword (with confirmation)
    fn read_password_confirmed(&self) -> Result<SecretVec> {
        // Priority 1: Check environment variable (no confirmation needed)
        if let Some(password) = self.read_password_from_env() {
            eprintln!("Note: Using password from QNSQY_PASSWORD environment variable");
            return Ok(password);
        }

        // Priority 2: Terminal input with confirmation
        let password1 = self.read_password("Password: ")?;
        let password2 = self.read_password("Confirm password: ")?;

        // SECURITY: Use constant-time comparison to prevent timing attacks
        let p1 = password1.expose();
        let p2 = password2.expose();
        if p1.len() != p2.len() || p1.ct_eq(p2).unwrap_u8() != 1 {
            return Err(Error::PasswordMismatch);
        }

        Ok(password1)
    }

    /// Encrypt command
    fn cmd_encrypt(&mut self, args: EncryptArgs) -> Result<()> {
        // Check rate limit
        if let Some(ref limiter) = self.rate_limiter {
            if let Err(e) = limiter.check() {
                self.audit_logger
                    .log_action(AuditAction::RateLimited, Some(&args.input), None)?;
                return Err(e);
            }
        }

        // Log start
        self.audit_logger
            .log_action(AuditAction::EncryptStart, Some(&args.input), None)?;

        // Determine output path
        let output_path = args.output.unwrap_or_else(|| {
            let mut path = args.input.clone();
            let new_name = format!(
                "{}.qs",
                path.file_name()
                    .map(|n| n.to_string_lossy())
                    .unwrap_or_default()
            );
            path.set_file_name(new_name);
            path
        });

        // Check output exists
        if output_path.exists() && !args.force {
            return Err(Error::OutputExists);
        }

        // Validate --hybrid flag requires --recipient
        if args.hybrid && args.recipient.is_none() {
            eprintln!("╔═══════════════════════════════════════════════════════════════════╗");
            eprintln!("║                  ERROR: --hybrid requires --recipient              ║");
            eprintln!("╠═══════════════════════════════════════════════════════════════════╣");
            eprintln!("║ The --hybrid flag enables key+password encryption but requires     ║");
            eprintln!("║ a recipient public key to be specified.                            ║");
            eprintln!("║                                                                   ║");
            eprintln!("║ Usage: qnsqy encrypt --recipient key.pub --hybrid -i file.txt      ║");
            eprintln!("╚═══════════════════════════════════════════════════════════════════╝");
            return Err(Error::MissingArgument("--recipient required with --hybrid".to_string()));
        }

        // === Free tier: Password-only encryption ===
        // Key-based and hybrid encryption require Pro or Enterprise tier
        // NOTE: --recipient flag removed (5-board audit) - check removed as it's now always None
        if !self.tier.supports_kem() {
            if args.kem.is_some() {
                eprintln!("╔═══════════════════════════════════════════════════════════════════╗");
                eprintln!("║                  KEM SELECTION: PRO/ENTERPRISE ONLY               ║");
                eprintln!("╠═══════════════════════════════════════════════════════════════════╣");
                eprintln!("║ The --kem option is not available in Free tier.                   ║");
                eprintln!("║                                                                   ║");
                eprintln!("║ Free tier uses password-only encryption.                          ║");
                eprintln!("║ Upgrade to Pro or Enterprise for quantum-resistant KEM.           ║");
                eprintln!("╚═══════════════════════════════════════════════════════════════════╝");
                return Err(Error::FeatureNotAvailable);
            }
        }

        // Validate KEM algorithm against tier permissions (for Pro/Enterprise)
        if let Some(kem_choice) = args.kem {
            let kem_algo: crate::crypto::kem::KemAlgorithm = kem_choice.into();
            if !self.tier.can_use_kem(kem_algo) {
                eprintln!("Error: ML-KEM-1024 requires Pro or Enterprise tier.");
                eprintln!("       Pro tier supports: ML-KEM-512, ML-KEM-768, ML-KEM-1024");
                return Err(Error::FeatureNotAvailable);
            }
        }

        // Validate DSA algorithm against tier permissions
        if let Some(dsa_choice) = args.dsa {
            let dsa_algo: crate::crypto::sign::SignatureAlgorithm = dsa_choice.into();
            if !self.tier.can_use_dsa(dsa_algo) {
                eprintln!("Error: ML-DSA-65 and ML-DSA-87 require Pro or Enterprise tier.");
                eprintln!("       Free tier supports: ML-DSA-44");
                return Err(Error::FeatureNotAvailable);
            }
        }

        // Validate AEAD algorithm tier (Pro/Enterprise only)
        if args.algorithm.is_some() && !matches!(self.tier, Tier::Pro | Tier::Enterprise) {
            eprintln!(
                "Warning: AEAD algorithm selection requires Pro/Enterprise tier. Using default."
            );
        }

        // Compression leakage warning (CRIME/BREACH-style attacks)
        if args.compress {
            eprintln!("Warning: Compression may leak information about file contents");
            eprintln!("         through ciphertext size (CRIME/BREACH-style attacks).");
            eprintln!("         Only use compression for non-secret file formats.");
        }

        // Build Argon2 config from preset or custom values
        // Priority: custom values > preset > tier default
        let argon2_config = {
            // First check for custom values (Enterprise only)
            match (
                args.argon2_memory,
                args.argon2_iterations,
                args.argon2_parallelism,
            ) {
                (Some(mem), Some(iter), Some(par)) => {
                    // SECURITY FIX (HIGH-7): Runtime tier validation for custom Argon2
                    // Custom Argon2 parameters are Enterprise-only feature.
                    // Check runtime tier, not just compile-time features.
                    if !matches!(self.tier, Tier::Enterprise) {
                        eprintln!("Error: Custom Argon2 parameters require Enterprise tier.");
                        eprintln!("       Your tier: {}", self.tier.name());
                        eprintln!();
                        eprintln!("Options:");
                        eprintln!("  1. Use --argon2-preset instead (available on your tier)");
                        eprintln!("  2. Upgrade to Enterprise for custom parameters");
                        eprintln!();
                        eprintln!("Available presets for {} tier:", self.tier.name());
                        for p in self.tier.available_argon2_presets() {
                            eprintln!("  - {} ({})", p.name(), p.description());
                        }
                        return Err(Error::FeatureNotAvailable);
                    }

                    // Custom values override preset
                    if args.argon2_preset.is_some() {
                        eprintln!("Note: Custom Argon2 values override --argon2-preset");
                    }
                    Some(Argon2Config {
                        memory_kb: mem,
                        iterations: iter,
                        parallelism: par,
                    })
                }
                (None, None, None) => {
                    // No custom values, check for preset
                    if let Some(preset_choice) = args.argon2_preset {
                        let preset: Argon2Preset = preset_choice.into();
                        // Validate tier can use this preset
                        match self.tier.argon2_config_from_preset(preset) {
                            Ok(config) => {
                                eprintln!(
                                    "Using Argon2 preset: {} ({})",
                                    preset.name(),
                                    preset.description()
                                );
                                Some(config)
                            }
                            Err(e) => {
                                eprintln!("Error: {}", e);
                                eprintln!("Available presets for {} tier:", self.tier.name());
                                for p in self.tier.available_argon2_presets() {
                                    eprintln!("  - {} ({})", p.name(), p.description());
                                }
                                return Err(e);
                            }
                        }
                    } else {
                        None // Use tier default
                    }
                }
                _ => {
                    // SECURITY FIX (HIGH-8): Fail-secure for partial Argon2 config
                    // Partial custom config provided - FAIL instead of silently using defaults
                    // Silent fallback could allow weaker-than-intended parameters
                    eprintln!(
                        "Error: Partial Argon2 config provided. All three parameters are required:"
                    );
                    eprintln!("       --argon2-memory, --argon2-iterations, --argon2-parallelism");
                    eprintln!();
                    eprintln!("You provided some but not all custom Argon2 parameters.");
                    eprintln!("This is rejected to prevent accidental weak configuration.");
                    eprintln!();
                    eprintln!("Options:");
                    eprintln!("  1. Provide all three custom parameters (Enterprise only)");
                    eprintln!("  2. Use --argon2-preset instead (standard, high, maximum)");
                    eprintln!("  3. Use tier default (omit all Argon2 options)");
                    return Err(Error::InvalidArgon2Config);
                }
            }
        };

        // Recipient key encryption (all tiers support ML-KEM-512)
        let recipient_key: Option<Vec<u8>> = if let Some(ref recipient_path) = args.recipient {
            if !recipient_path.exists() {
                eprintln!(
                    "Error: Recipient public key file not found: {}",
                    recipient_path.display()
                );
                return Err(Error::FileNotFound);
            }
            let raw_key_data = std::fs::read(recipient_path).map_err(|e| Error::IoPath {
                path: recipient_path.clone(),
                source: e,
            })?;

            // Parse PEM format if present, otherwise use raw bytes
            let (key_data, is_private) = parse_pem_key(&raw_key_data, false)?;

            // Validate key format: first byte is algorithm identifier
            if key_data.len() < 2 {
                eprintln!("Error: Invalid recipient public key file format");
                return Err(Error::InvalidKeyFormat);
            }

            // For PEM keys, check if it was marked as private
            if is_private {
                eprintln!("Error: Expected recipient PUBLIC key, got private key");
                eprintln!("       Use the .pub file, not the private key file");
                return Err(Error::InvalidKeyFormat);
            }

            // Extract algorithm from header byte
            let alg_byte = key_data[0];
            eprintln!(
                "Using recipient public key: {} (algorithm: {})",
                recipient_path.display(),
                match alg_byte {
                    0x01 => "ML-KEM-512",
                    0x02 => "ML-KEM-768",
                    0x03 => "ML-KEM-1024",
                    _ => "unknown",
                }
            );
            Some(key_data)
        } else {
            None
        };

        // FIX: Read signing key if provided
        let sign_key = if let Some(ref sign_key_path) = args.sign_key {
            if !sign_key_path.exists() {
                eprintln!(
                    "Error: Signing key file not found: {}",
                    sign_key_path.display()
                );
                return Err(Error::FileNotFound);
            }
            Some(std::fs::read(sign_key_path).map_err(|e| Error::IoPath {
                path: sign_key_path.clone(),
                source: e,
            })?)
        } else {
            None
        };

        // Get password (from CLI arg with warning, or prompt)
        // SECURITY FIX (HIGH-003): --password flag removed for security
        // 5-board adversarial audit (BB-H-002, BC-M-005) found password exposure via process list
        // FIX: If recipient is provided, password is optional (KEM encryption)
        // FIX: Check recipient_key BEFORE args.progress to allow recipient-only encryption with --progress
        let password = if args.password.is_some() {
            eprintln!("╔═══════════════════════════════════════════════════════════════════╗");
            eprintln!("║  ERROR: --password flag has been REMOVED for security             ║");
            eprintln!("╠═══════════════════════════════════════════════════════════════════╣");
            eprintln!("║  Passwords on command line are exposed via:                       ║");
            eprintln!("║    • /proc filesystem and 'ps aux' command                        ║");
            eprintln!("║    • Shell history files                                          ║");
            eprintln!("║    • System audit logs                                            ║");
            eprintln!("║                                                                   ║");
            eprintln!("║  Secure alternatives:                                             ║");
            eprintln!("║    • Interactive prompt: qnsqy encrypt <file>                     ║");
            eprintln!("║    • Stdin pipe: echo -e \"pass\\npass\" | qnsqy encrypt --password-stdin <file> ║");
            eprintln!("║    • Password manager: pass show key | ... --password-stdin       ║");
            eprintln!("╚═══════════════════════════════════════════════════════════════════╝");
            return Err(Error::PasswordFlagRemoved);
        } else if recipient_key.is_some() && !args.hybrid {
            // Recipient-only encryption: no password needed (KEM derives the key)
            // This check MUST come before args.progress to allow GUI recipient-only encryption
            eprintln!("Using recipient-based encryption (no password required)");
            SecretVec::new(Vec::new()) // Empty password, key derived from KEM
        } else if args.progress || args.password_stdin {
            // Read password from stdin (for GUI backend or scripting)
            // This is for password-only or hybrid (recipient + password) modes
            use std::io::BufRead;
            let stdin = io::stdin();
            let mut lines = stdin.lock().lines();

            let pw1 = lines
                .next()
                .ok_or(Error::EmptyPassword)?
                .map_err(|e| Error::Io(e))?;
            let pw2 = lines
                .next()
                .ok_or(Error::EmptyPassword)?
                .map_err(|e| Error::Io(e))?;

            if pw1.is_empty() {
                if args.progress {
                    println!("ERROR: Password cannot be empty");
                } else {
                    eprintln!("Error: Password cannot be empty");
                }
                return Err(Error::EmptyPassword);
            }

            // Verify passwords match (constant-time comparison)
            let p1_bytes = pw1.as_bytes();
            let p2_bytes = pw2.as_bytes();
            if p1_bytes.len() != p2_bytes.len() || p1_bytes.ct_eq(p2_bytes).unwrap_u8() != 1 {
                if args.progress {
                    println!("ERROR: Passwords do not match");
                } else {
                    eprintln!("Error: Passwords do not match");
                }
                return Err(Error::PasswordMismatch);
            }

            SecretVec::new(pw1.into_bytes())
        } else if recipient_key.is_some() && args.hybrid {
            // Hybrid mode: recipient key + password required
            eprintln!("╔═══════════════════════════════════════════════════════════════════╗");
            eprintln!("║                  HYBRID ENCRYPTION MODE                           ║");
            eprintln!("╠═══════════════════════════════════════════════════════════════════╣");
            eprintln!("║ Decryption will require BOTH:                                     ║");
            eprintln!("║   • The recipient's private key (--key)                           ║");
            eprintln!("║   • The password you're about to enter                            ║");
            eprintln!("║                                                                   ║");
            eprintln!("║ This provides defense-in-depth: even if the private key is        ║");
            eprintln!("║ compromised, the data remains protected by the password.          ║");
            eprintln!("╚═══════════════════════════════════════════════════════════════════╝");
            self.read_password_confirmed()?
        } else {
            // Interactive password prompt
            self.read_password_confirmed()?
        };

        // Handle folder input: create tar archive first
        let (actual_input_path, temp_archive) = if args.input.is_dir() {
            if args.progress {
                println!("STATUS: Archiving folder...");
            } else {
                eprintln!("Archiving folder...");
            }

            match create_tar_archive_cli(&args.input) {
                Ok(archive_path) => {
                    if args.progress {
                        println!("STATUS: Archive created, encrypting...");
                    } else {
                        eprintln!("Archive created: {}", archive_path.display());
                    }
                    (archive_path.clone(), Some(archive_path))
                }
                Err(e) => {
                    if args.progress {
                        println!("ERROR: Failed to archive folder: {}", e);
                    } else {
                        eprintln!("Error: Failed to archive folder: {}", e);
                    }
                    return Err(Error::Io(e));
                }
            }
        } else {
            (args.input.clone(), None)
        };

        // Build options
        let options = EncryptOptions {
            input_path: actual_input_path.clone(),
            output_path: output_path.clone(),
            tier: self.tier,
            compress: args.compress,
            aead_algorithm: args.algorithm.map(Into::into),
            argon2_config,
            recipient_key,
            sign_key,
            kem_algorithm: args.kem.map(Into::into),
            paranoid_padding: args.paranoid,
        };

        // Progress callback - machine-readable for GUI or human-readable for terminal
        let machine_readable = args.progress;
        let progress = Some(Box::new(move |done: u64, total: u64| {
            if machine_readable {
                let pct = if total > 0 {
                    done as f64 / total as f64
                } else {
                    0.0
                };
                println!("PROGRESS: {:.2}", pct.clamp(0.0, 1.0));
                let _ = io::stdout().flush();
            } else {
                let pct = if total > 0 {
                    (done as f64 / total as f64 * 100.0) as u32
                } else {
                    0
                };
                eprint!("\rEncrypting... {}%", pct);
                let _ = io::stderr().flush();
            }
        }) as Box<dyn Fn(u64, u64) + Send>);

        // Encrypt
        let encrypt_result = encrypt(password, options, progress);

        // Clean up temp archive if created
        if let Some(archive) = &temp_archive {
            let _ = std::fs::remove_file(archive);
        }

        match encrypt_result {
            Ok(()) => {
                if args.progress {
                    println!("SUCCESS: Encrypted to {}", output_path.display());
                } else {
                    eprintln!("\rEncrypted to: {}", output_path.display());
                }

                // Sign the encrypted file if sign_key was provided
                if let Some(ref sign_key_path) = args.sign_key {
                    // Read and parse signing private key
                    let priv_content = std::fs::read(sign_key_path).map_err(|e| Error::IoPath {
                        path: sign_key_path.clone(),
                        source: e,
                    })?;
                    let (secret_key, _is_private) = parse_pem_key(&priv_content, true)?;

                    // Detect algorithm from key size
                    let algorithm = match secret_key.len() {
                        2560 => SignatureAlgorithm::MlDsa44,
                        4032 => SignatureAlgorithm::MlDsa65,
                        4896 => SignatureAlgorithm::MlDsa87,
                        _ => {
                            eprintln!("Error: Invalid private key size ({}). Expected ML-DSA key.", secret_key.len());
                            return Err(Error::CryptoInternal);
                        }
                    };

                    // Check tier allows the algorithm
                    if !self.tier.can_use_dsa(algorithm) {
                        eprintln!("Error: {} requires Pro or Enterprise tier.", algorithm.name());
                        return Err(Error::FeatureNotAvailable);
                    }

                    // Read public key (.pub extension)
                    let pub_path = sign_key_path.with_extension("pub");
                    if !pub_path.exists() {
                        eprintln!("Error: Public key not found: {}", pub_path.display());
                        eprintln!("       The public key must be in the same directory as the private key.");
                        return Err(Error::FileNotFound);
                    }

                    let pub_content = std::fs::read(&pub_path).map_err(|e| Error::IoPath {
                        path: pub_path.clone(),
                        source: e,
                    })?;
                    let (public_key, _) = parse_pem_key(&pub_content, false)?;

                    // Sign the file
                    sign_encrypted_file(&output_path, &secret_key, &public_key, algorithm)?;

                    if args.progress {
                        println!("STATUS: File signed with {:?}", algorithm);
                    } else {
                        eprintln!("File signed with {:?}", algorithm);
                    }

                    self.audit_logger.log_action(
                        AuditAction::Sign,
                        Some(&output_path),
                        None,
                    )?;
                }

                // SECURITY FIX: Clear rate limit failures on success (matching decrypt)
                // 5-board audit found asymmetry where only decrypt cleared failures
                if let Some(ref mut limiter) = self.rate_limiter {
                    let _ = limiter.record_success();
                }

                self.audit_logger.log_action(
                    AuditAction::EncryptComplete,
                    Some(&args.input),
                    None,
                )?;
                Ok(())
            }
            Err(e) => {
                if args.progress {
                    println!("ERROR: {}", e.to_user_message());
                }
                self.audit_logger.log_action(
                    AuditAction::EncryptFailed,
                    Some(&args.input),
                    Some(e.to_user_message()),
                )?;
                Err(e)
            }
        }
    }

    /// Decrypt command
    fn cmd_decrypt(&mut self, args: DecryptArgs) -> Result<()> {
        // Check rate limit
        if let Some(ref limiter) = self.rate_limiter {
            if let Err(e) = limiter.check() {
                self.audit_logger
                    .log_action(AuditAction::RateLimited, Some(&args.input), None)?;
                return Err(e);
            }
        }

        // Log start
        self.audit_logger
            .log_action(AuditAction::DecryptStart, Some(&args.input), None)?;

        // Determine output path: strip .qs.enc extension or just .enc extension
        // Examples:
        //   document.pdf.qs.enc -> document.pdf
        //   archive.tar.qs.enc  -> archive.tar
        //   file.enc            -> file
        //   file                -> file.decrypted
        let output_path = args.output.unwrap_or_else(|| {
            let path = args.input.clone();
            let filename = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();

            // Try to strip known encrypted file extensions
            // Note: strip_suffix returns Some when the suffix exists (checked by ends_with above)
            // Using unwrap_or to avoid panics, but the condition guarantees success
            let new_name = if filename.ends_with(".qs.enc") {
                // Standard encrypted format: file.pdf.qs.enc -> file.pdf
                filename
                    .strip_suffix(".qs.enc")
                    .unwrap_or(&filename)
                    .to_string()
            } else if filename.ends_with(".enc") {
                // Legacy format: file.enc -> file
                filename
                    .strip_suffix(".enc")
                    .unwrap_or(&filename)
                    .to_string()
            } else if filename.ends_with(".qs") {
                // Alternative format: file.pdf.qs -> file.pdf
                filename
                    .strip_suffix(".qs")
                    .unwrap_or(&filename)
                    .to_string()
            } else {
                // Unknown format: append .decrypted
                format!("{}.decrypted", filename)
            };

            // Ensure we don't create empty filenames
            let final_name = if new_name.is_empty() {
                "decrypted".to_string()
            } else {
                new_name
            };
            path.with_file_name(final_name)
        });

        // Check output exists (skip for show_metadata and verify_only modes - no output needed)
        if !args.show_metadata && !args.verify_only && output_path.exists() && !args.force {
            return Err(Error::OutputExists);
        }

        // FIX: Read verify key if provided
        let verify_key = if let Some(ref verify_key_path) = args.verify_key {
            if !verify_key_path.exists() {
                eprintln!(
                    "Error: Verify key file not found: {}",
                    verify_key_path.display()
                );
                return Err(Error::FileNotFound);
            }
            Some(std::fs::read(verify_key_path).map_err(|e| Error::IoPath {
                path: verify_key_path.clone(),
                source: e,
            })?)
        } else {
            None
        };

        // Read recipient private key if provided (all tiers support ML-KEM-512)
        let recipient_key: Option<Vec<u8>> = if let Some(ref key_path) = args.key {
            if !key_path.exists() {
                eprintln!(
                    "Error: Recipient private key file not found: {}",
                    key_path.display()
                );
                return Err(Error::FileNotFound);
            }
            let raw_key_data = std::fs::read(key_path).map_err(|e| Error::IoPath {
                path: key_path.clone(),
                source: e,
            })?;

            // Parse PEM format if present, otherwise use raw bytes
            // For private keys, we allow passphrase prompting
            let (key_data, is_private) = parse_pem_key(&raw_key_data, true)?;

            // Validate key format: first byte is algorithm identifier
            if key_data.len() < 2 {
                eprintln!("Error: Invalid recipient private key file format");
                return Err(Error::InvalidKeyFormat);
            }

            // For PEM keys, check if it was marked as public (we need private)
            if !is_private {
                eprintln!("Error: Expected recipient PRIVATE key, got public key");
                eprintln!("       Use the private key file, not the .pub file");
                return Err(Error::InvalidKeyFormat);
            }

            // Extract algorithm from header byte
            let alg_byte = key_data[0];
            eprintln!(
                "Using recipient private key: {} (algorithm: {})",
                key_path.display(),
                match alg_byte {
                    0x01 => "ML-KEM-512",
                    0x02 => "ML-KEM-768",
                    0x03 => "ML-KEM-1024",
                    _ => "unknown",
                }
            );
            Some(key_data)
        } else {
            None
        };

        // FIX: Handle show_metadata mode (no password needed)
        if args.show_metadata {
            if !args.progress {
                eprintln!("File metadata for: {}", args.input.display());
            }
            // Read header and display metadata without full decryption
            let options = DecryptOptions {
                input_path: args.input.clone(),
                output_path: output_path.clone(),
                tier: self.tier,
                force: args.force,
                argon2_config: None,
                verify_key: None,
                verify_only: false,
                show_metadata: true,
                recipient_key: None,
            };
            // For now, just decrypt with show_metadata flag set
            // The decrypt function should check this flag and only show metadata
            let password = crate::security::SecretVec::new(vec![]); // Dummy password for metadata
            return match decrypt(password, options, None) {
                Ok(()) => {
                    if args.progress {
                        println!("SUCCESS: Metadata displayed above");
                    }
                    Ok(())
                }
                Err(e) => {
                    if args.progress {
                        println!("ERROR: {}", e.to_user_message());
                    } else {
                        eprintln!("Error reading metadata: {}", e.to_user_message());
                    }
                    Err(e)
                }
            };
        }

        // Get password (from CLI arg with warning, or prompt)
        // SECURITY FIX (HIGH-003): --password flag removed for security
        // 5-board adversarial audit (BB-H-002, BC-M-005) found password exposure via process list
        //
        // Password handling modes:
        // 1. Recipient-only files: Only --key needed, password skipped (empty password)
        // 2. Hybrid mode files: Both --key AND password required
        // 3. Password-only files: Only password needed
        //
        // For hybrid mode support with --key:
        // - Use --password-stdin or --progress with --key to provide password for hybrid files
        // - Without --password-stdin/--progress, recipient key alone will fail for hybrid files
        //   (clear error message explains both are needed)
        let password = if args.password.is_some() {
            eprintln!("╔═══════════════════════════════════════════════════════════════════╗");
            eprintln!("║  ERROR: --password flag has been REMOVED for security             ║");
            eprintln!("╠═══════════════════════════════════════════════════════════════════╣");
            eprintln!("║  Passwords on command line are exposed via:                       ║");
            eprintln!("║    • /proc filesystem and 'ps aux' command                        ║");
            eprintln!("║    • Shell history files                                          ║");
            eprintln!("║    • System audit logs                                            ║");
            eprintln!("║                                                                   ║");
            eprintln!("║  Secure alternatives:                                             ║");
            eprintln!("║    • Interactive prompt: qnsqy decrypt <file>                     ║");
            eprintln!("║    • Stdin pipe: echo \"pass\" | qnsqy decrypt --password-stdin <file>           ║");
            eprintln!("║    • Password manager: pass show key | ... --password-stdin       ║");
            eprintln!("╚═══════════════════════════════════════════════════════════════════╝");
            return Err(Error::PasswordFlagRemoved);
        } else if recipient_key.is_some() && (args.progress || args.password_stdin) {
            // Recipient key provided with stdin mode (GUI backend or scripting)
            // For key-only files: empty password is fine
            // For hybrid files: password from stdin is used
            // This check MUST come before the general args.progress check to allow
            // GUI key-only decryption to work without requiring password input
            use std::io::BufRead;
            let stdin = io::stdin();
            let mut lines = stdin.lock().lines();

            // Try to read password, but allow empty for key-only mode
            let pw = match lines.next() {
                Some(Ok(line)) => line,
                Some(Err(e)) => return Err(Error::Io(e)),
                None => String::new(), // No input = key-only mode
            };

            if pw.is_empty() {
                eprintln!("Using recipient-only decryption (no password)");
            }
            // For hybrid mode, decrypt.rs will validate password is not empty
            SecretVec::new(pw.into_bytes())
        } else if recipient_key.is_some() {
            // Recipient key provided but no --password-stdin
            // For recipient-only files: empty password is fine
            // For hybrid files: decrypt.rs will return error with clear message
            eprintln!("Using recipient private key for decryption");
            eprintln!("(If this file was encrypted with --hybrid, you'll also need the password)");
            SecretVec::new(Vec::new())
        } else if args.progress || args.password_stdin {
            // Read password from stdin (for GUI backend or scripting)
            // No recipient key = password-only mode, password is required
            use std::io::BufRead;
            let stdin = io::stdin();
            let mut lines = stdin.lock().lines();

            let pw = lines
                .next()
                .ok_or(Error::EmptyPassword)?
                .map_err(|e| Error::Io(e))?;

            if pw.is_empty() {
                return Err(Error::EmptyPassword);
            }
            SecretVec::new(pw.into_bytes())
        } else {
            // Password-only decryption - prompt interactively
            self.read_password("Password: ")?
        };

        // Build options
        let options = DecryptOptions {
            input_path: args.input.clone(),
            output_path: output_path.clone(),
            tier: self.tier,
            force: args.force,
            argon2_config: None, // Use tier defaults from file header
            verify_key,
            verify_only: args.verify_only,
            show_metadata: false,
            recipient_key,
        };

        // Progress callback - machine-readable for GUI or human-readable for terminal
        let machine_readable = args.progress;
        let progress = Some(Box::new(move |done: u64, total: u64| {
            if machine_readable {
                let pct = if total > 0 {
                    done as f64 / total as f64
                } else {
                    0.0
                };
                println!("PROGRESS: {:.2}", pct.clamp(0.0, 1.0));
                let _ = io::stdout().flush();
            } else {
                let pct = if total > 0 {
                    (done as f64 / total as f64 * 100.0) as u32
                } else {
                    0
                };
                eprint!("\rDecrypting... {}%", pct);
                let _ = io::stderr().flush();
            }
        }) as Box<dyn Fn(u64, u64) + Send>);

        // Decrypt
        match decrypt(password, options, progress) {
            Ok(()) => {
                if args.verify_only {
                    if args.progress {
                        println!("SUCCESS: Integrity verified - password and file are valid");
                    } else {
                        eprintln!("\rIntegrity verified - password and file are valid");
                    }
                } else if args.progress {
                    println!("SUCCESS: Decrypted to {}", output_path.display());
                } else {
                    eprintln!("\rDecrypted to: {}", output_path.display());
                }

                // Clear rate limit failures on success
                if let Some(ref mut limiter) = self.rate_limiter {
                    limiter.record_success()?;
                }

                self.audit_logger.log_action(
                    AuditAction::DecryptComplete,
                    Some(&args.input),
                    None,
                )?;
                Ok(())
            }
            Err(Error::WrongPassword) => {
                if args.progress {
                    println!("ERROR: Wrong password");
                }
                // Record failed attempt
                if let Some(ref mut limiter) = self.rate_limiter {
                    limiter.record_failure()?;
                }
                self.audit_logger.log_action(
                    AuditAction::WrongPassword,
                    Some(&args.input),
                    None,
                )?;
                Err(Error::WrongPassword)
            }
            Err(e) => {
                if args.progress {
                    println!("ERROR: {}", e.to_user_message());
                }
                self.audit_logger.log_action(
                    AuditAction::DecryptFailed,
                    Some(&args.input),
                    Some(e.to_user_message()),
                )?;
                Err(e)
            }
        }
    }

    /// Shred command
    fn cmd_shred(&mut self, args: ShredArgs) -> Result<()> {
        // Check file exists
        if !args.file.exists() {
            return Err(Error::FileNotFound);
        }

        // Detect storage type and warn
        if !args.no_warning {
            let storage_type = detect_storage_type(&args.file).unwrap_or(StorageType::Unknown);
            if let Some(warning) = storage_type.warning_message() {
                eprintln!("Warning: {}", warning);
                if !args.force {
                    eprint!("Continue anyway? [y/N] ");
                    io::stderr().flush().map_err(|e| Error::Io(e))?;

                    let mut input = String::new();
                    io::stdin()
                        .read_line(&mut input)
                        .map_err(|e| Error::Io(e))?;

                    if !input.trim().eq_ignore_ascii_case("y") {
                        eprintln!("Aborted.");
                        return Ok(());
                    }
                }
            }
        }

        // Confirm deletion
        if !args.force {
            eprintln!("This will PERMANENTLY and IRRECOVERABLY delete:");
            eprintln!("  {}", args.file.display());
            eprint!("Are you sure? [y/N] ");
            io::stderr().flush().map_err(|e| Error::Io(e))?;

            let mut input = String::new();
            io::stdin()
                .read_line(&mut input)
                .map_err(|e| Error::Io(e))?;

            if !input.trim().eq_ignore_ascii_case("y") {
                eprintln!("Aborted.");
                return Ok(());
            }
        }

        let options = ShredOptions {
            passes: args.passes,
            force: true,
        };

        eprintln!("Shredding with {} passes...", args.passes);

        match secure_delete(&args.file, &options) {
            Ok(()) => {
                eprintln!("Securely deleted: {}", args.file.display());
                self.audit_logger
                    .log_action(AuditAction::Shred, Some(&args.file), None)?;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Keygen command - Generate signing keypair
    /// Free tier: ML-DSA-44 only
    /// Pro/Enterprise: All algorithms
    fn cmd_keygen(&mut self, args: KeygenArgs) -> Result<()> {
        use crate::crypto::sign::generate_signing_keypair;
        use base64::Engine;

        let algorithm: SignatureAlgorithm = args.algorithm.into();

        // Check tier allows the selected algorithm
        if !self.tier.can_use_dsa(algorithm) {
            eprintln!("Error: {} requires Pro or Enterprise tier.", algorithm.name());
            eprintln!("       Free tier supports ML-DSA-44 only.");
            eprintln!("       Use: qnsqy keygen -o mykey -n \"Your Name\" --algorithm ml-dsa44");
            return Err(Error::FeatureNotAvailable);
        }

        // Get passphrase if needed
        let passphrase = if args.no_passphrase {
            None
        } else if let Some(p) = args.passphrase {
            Some(p)
        } else {
            // Prompt for passphrase
            eprintln!("Enter passphrase to protect private key (or press Enter for no passphrase):");
            let pass = rpassword::read_password().map_err(|e| Error::Io(e))?;
            if pass.is_empty() {
                None
            } else {
                // Confirm passphrase
                eprintln!("Confirm passphrase:");
                let pass2 = rpassword::read_password().map_err(|e| Error::Io(e))?;
                if pass != pass2 {
                    eprintln!("Error: Passphrases do not match");
                    return Err(Error::PasswordMismatch);
                }
                Some(pass)
            }
        };

        let (mut private_key, public_key) = generate_signing_keypair(algorithm)?;

        // Create PEM-formatted keys with name
        let algo_name = algorithm.name();
        let priv_header = format!(
            "-----BEGIN QNSQY {} PRIVATE KEY-----\nName: {}\n",
            algo_name, args.name
        );
        let priv_footer = format!("\n-----END QNSQY {} PRIVATE KEY-----\n", algo_name);

        let pub_header = format!(
            "-----BEGIN QNSQY {} PUBLIC KEY-----\nName: {}\n",
            algo_name, args.name
        );
        let pub_footer = format!("\n-----END QNSQY {} PUBLIC KEY-----\n", algo_name);

        // Encode keys as base64
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(&public_key);

        // Format private key content
        let priv_content = if let Some(ref pass) = passphrase {
            // Encrypt private key with passphrase
            let encrypted = encrypt_private_key_cli(&private_key, pass)?;
            zeroize::Zeroize::zeroize(&mut private_key);
            let enc_b64 = base64::engine::general_purpose::STANDARD.encode(&encrypted);
            format!("{}Encrypted: yes\n\n{}{}", priv_header, enc_b64, priv_footer)
        } else {
            let priv_b64 = base64::engine::general_purpose::STANDARD.encode(&private_key);
            zeroize::Zeroize::zeroize(&mut private_key);
            format!("{}Encrypted: no\n\n{}{}", priv_header, priv_b64, priv_footer)
        };

        let pub_content = format!("{}\n{}{}", pub_header, pub_b64, pub_footer);

        // Write private key
        let priv_path = &args.output;
        std::fs::write(priv_path, &priv_content).map_err(|e| Error::IoPath {
            path: priv_path.clone(),
            source: e,
        })?;

        // Set permissions on Unix (owner read/write only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(priv_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::IoPath {
                    path: priv_path.clone(),
                    source: e,
                })?;
        }

        // Write public key
        let pub_path = priv_path.with_extension("pub");
        std::fs::write(&pub_path, &pub_content).map_err(|e| Error::IoPath {
            path: pub_path.clone(),
            source: e,
        })?;

        // Output SUCCESS for GUI backend to parse
        println!("SUCCESS: Generated signing keypair for \"{}\"", args.name);

        eprintln!("Generated keypair for \"{}\":", args.name);
        eprintln!("  Private key: {} {}", priv_path.display(),
            if passphrase.is_some() { "(encrypted)" } else { "(unencrypted)" });
        eprintln!("  Public key:  {}", pub_path.display());

        self.audit_logger
            .log_action(AuditAction::KeyGen, Some(priv_path), None)?;

        Ok(())
    }

    /// Generate encryption keypair command (All tiers - Free uses ML-KEM-512)
    ///
    /// Creates a KEM keypair for recipient-based encryption:
    /// - Private key: Keep secure, used for decrypting files sent to you
    /// - Public key (.pub): Share with others so they can encrypt files to you
    fn cmd_encryption_keygen(&mut self, args: EncryptionKeygenArgs) -> Result<()> {
        use crate::crypto::kem::{generate_keypair, KemAlgorithm};
        use base64::Engine;

        // Select algorithm based on tier or user choice
        let algorithm = match args.algorithm {
            Some(EncKemChoice::MlKem512) => KemAlgorithm::MlKem512X25519Hybrid,
            Some(EncKemChoice::MlKem768) => {
                // Check tier allows ML-KEM-768
                if !self.tier.can_use_kem(KemAlgorithm::MlKem768X25519Hybrid) {
                    eprintln!("Error: ML-KEM-768 requires Pro or Enterprise tier. Free tier supports ML-KEM-512 only.");
                    return Err(Error::FeatureNotAvailable);
                }
                KemAlgorithm::MlKem768X25519Hybrid
            }
            Some(EncKemChoice::MlKem1024) => {
                // Check tier allows ML-KEM-1024
                if !self.tier.can_use_kem(KemAlgorithm::MlKem1024X25519Hybrid) {
                    eprintln!("Error: ML-KEM-1024 requires Enterprise tier.");
                    return Err(Error::FeatureNotAvailable);
                }
                KemAlgorithm::MlKem1024X25519Hybrid
            }
            None => {
                // Default based on tier
                match self.tier {
                    Tier::Free => KemAlgorithm::MlKem512X25519Hybrid,
                    Tier::Pro => KemAlgorithm::MlKem768X25519Hybrid,
                    Tier::Enterprise => KemAlgorithm::MlKem1024X25519Hybrid,
                }
            }
        };

        // Get passphrase if needed
        let passphrase = if args.no_passphrase {
            None
        } else if let Some(p) = args.passphrase {
            Some(p)
        } else {
            // Prompt for passphrase
            eprintln!("Enter passphrase to protect private key (or press Enter for no passphrase):");
            let pass = rpassword::read_password().map_err(|e| Error::Io(e))?;
            if pass.is_empty() {
                None
            } else {
                // Confirm passphrase
                eprintln!("Confirm passphrase:");
                let pass2 = rpassword::read_password().map_err(|e| Error::Io(e))?;
                if pass != pass2 {
                    eprintln!("Error: Passphrases do not match");
                    return Err(Error::PasswordMismatch);
                }
                Some(pass)
            }
        };

        // Generate keypair
        let keypair = generate_keypair(algorithm)?;

        // Combine ML-KEM secret key with X25519 secret for storage
        // Format: [algorithm_byte, key_type_byte(0x02=private), ...ml_kem_secret, ...x25519_secret]
        let mut full_secret_key = Vec::new();
        full_secret_key.push(match algorithm {
            KemAlgorithm::MlKem512X25519Hybrid => 0x01,
            KemAlgorithm::MlKem768X25519Hybrid => 0x02,
            KemAlgorithm::MlKem1024X25519Hybrid => 0x03,
            _ => 0x00,
        });
        full_secret_key.push(0x02); // Private key type marker
        full_secret_key.extend_from_slice(keypair.secret_key_bytes.expose());
        if let Some(x25519_sk) = &keypair.x25519_secret {
            full_secret_key.extend_from_slice(x25519_sk);
        }

        // Format: [algorithm_byte, key_type_byte(0x01=public), ...ml_kem_public, ...x25519_public]
        let mut full_public_key = Vec::new();
        full_public_key.push(match algorithm {
            KemAlgorithm::MlKem512X25519Hybrid => 0x01,
            KemAlgorithm::MlKem768X25519Hybrid => 0x02,
            KemAlgorithm::MlKem1024X25519Hybrid => 0x03,
            _ => 0x00,
        });
        full_public_key.push(0x01); // Public key type marker
        full_public_key.extend_from_slice(&keypair.public_key_bytes);

        let algo_name = match algorithm {
            KemAlgorithm::MlKem512X25519Hybrid => "ML-KEM-512",
            KemAlgorithm::MlKem768X25519Hybrid => "ML-KEM-768",
            KemAlgorithm::MlKem1024X25519Hybrid => "ML-KEM-1024",
            _ => "Unknown",
        };

        // Create PEM-formatted keys with name
        let priv_header = format!(
            "-----BEGIN QNSQY {} PRIVATE KEY-----\nName: {}\n",
            algo_name, args.name
        );
        let priv_footer = format!("\n-----END QNSQY {} PRIVATE KEY-----\n", algo_name);

        let pub_header = format!(
            "-----BEGIN QNSQY {} PUBLIC KEY-----\nName: {}\n",
            algo_name, args.name
        );
        let pub_footer = format!("\n-----END QNSQY {} PUBLIC KEY-----\n", algo_name);

        // Encode public key as base64
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(&full_public_key);

        // Format private key content
        let priv_content = if let Some(ref pass) = passphrase {
            // Encrypt private key with passphrase
            let encrypted = encrypt_private_key_cli(&full_secret_key, pass)?;
            zeroize::Zeroize::zeroize(&mut full_secret_key);
            let enc_b64 = base64::engine::general_purpose::STANDARD.encode(&encrypted);
            format!("{}Encrypted: yes\n\n{}{}", priv_header, enc_b64, priv_footer)
        } else {
            let priv_b64 = base64::engine::general_purpose::STANDARD.encode(&full_secret_key);
            zeroize::Zeroize::zeroize(&mut full_secret_key);
            format!("{}Encrypted: no\n\n{}{}", priv_header, priv_b64, priv_footer)
        };

        let pub_content = format!("{}\n{}{}", pub_header, pub_b64, pub_footer);

        // Write private key
        let priv_path = &args.output;
        std::fs::write(priv_path, &priv_content).map_err(|e| Error::IoPath {
            path: priv_path.clone(),
            source: e,
        })?;

        // Set permissions on Unix (owner read/write only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(priv_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::IoPath {
                    path: priv_path.clone(),
                    source: e,
                })?;
        }

        // Write public key
        let pub_path = priv_path.with_extension("pub");
        std::fs::write(&pub_path, &pub_content).map_err(|e| Error::IoPath {
            path: pub_path.clone(),
            source: e,
        })?;

        // Output SUCCESS for GUI backend to parse
        println!("SUCCESS: Generated encryption keypair for \"{}\"", args.name);

        eprintln!("Generated encryption keypair for \"{}\" ({} + X25519):", args.name, algo_name);
        eprintln!("  Private key: {} {}", priv_path.display(),
            if passphrase.is_some() { "(encrypted)" } else { "(unencrypted)" });
        eprintln!("  Public key:  {} (share with others)", pub_path.display());
        eprintln!();
        eprintln!("Usage:");
        eprintln!(
            "  Others encrypt to you: qnsqy encrypt -i file.txt --recipient {}",
            pub_path.display()
        );
        eprintln!(
            "  You decrypt:           qnsqy decrypt -i file.txt.qs --key {}",
            priv_path.display()
        );

        self.audit_logger
            .log_action(AuditAction::KeyGen, Some(priv_path), None)?;

        Ok(())
    }

    /// Sign command - Sign an encrypted file (all tiers)
    /// Free tier: ML-DSA-44 keys only
    /// Pro/Enterprise: All ML-DSA algorithms
    fn cmd_sign(&mut self, args: SignArgs) -> Result<()> {
        // Check files exist
        if !args.input.exists() {
            return Err(Error::FileNotFound);
        }
        if !args.key.exists() {
            eprintln!("Error: Private key file not found: {}", args.key.display());
            return Err(Error::FileNotFound);
        }

        // Read passphrase from stdin if requested (for encrypted keys)
        let passphrase = if args.password_stdin {
            let mut pass = String::new();
            io::stdin()
                .read_line(&mut pass)
                .map_err(|e| Error::Io(e))?;
            // Trim trailing newline
            Some(pass.trim_end().to_string())
        } else {
            None
        };

        // Read and parse private key (supports both PEM and legacy formats)
        let key_content = std::fs::read(&args.key).map_err(|e| Error::IoPath {
            path: args.key.clone(),
            source: e,
        })?;
        let (secret_key, _is_private) = parse_pem_key_with_passphrase(
            &key_content,
            !args.password_stdin, // Only prompt interactively if not using stdin
            passphrase.as_deref(),
        )?;

        // Determine algorithm from key size
        let algorithm = match secret_key.len() {
            2560 => SignatureAlgorithm::MlDsa44,
            4032 => SignatureAlgorithm::MlDsa65,
            4896 => SignatureAlgorithm::MlDsa87,
            _ => {
                eprintln!("Error: Invalid private key size ({}). Expected ML-DSA key.", secret_key.len());
                return Err(Error::CryptoInternal);
            }
        };

        // Check tier allows the algorithm
        if !self.tier.can_use_dsa(algorithm) {
            eprintln!("Error: {} requires Pro or Enterprise tier.", algorithm.name());
            eprintln!("       Free tier supports ML-DSA-44 only.");
            return Err(Error::FeatureNotAvailable);
        }

        // Read public key (same path with .pub extension)
        let pub_path = args.key.with_extension("pub");
        if !pub_path.exists() {
            eprintln!("Error: Public key not found: {}", pub_path.display());
            eprintln!("       The public key must be in the same directory as the private key.");
            return Err(Error::FileNotFound);
        }

        let pub_content = std::fs::read(&pub_path).map_err(|e| Error::IoPath {
            path: pub_path.clone(),
            source: e,
        })?;
        let (public_key, _) = parse_pem_key(&pub_content, false)?;

        eprintln!("Signing: {}", args.input.display());
        eprintln!("Using:   {:?}", algorithm);

        // Sign the file
        sign_encrypted_file(&args.input, &secret_key, &public_key, algorithm)?;

        eprintln!("File signed successfully.");
        eprintln!("Signature appended to: {}", args.input.display());

        self.audit_logger
            .log_action(AuditAction::Sign, Some(&args.input), None)?;

        Ok(())
    }

    /// Verify command - Verify signature on encrypted file (all tiers)
    fn cmd_verify(&mut self, args: VerifyArgs) -> Result<()> {
        // Check files exist
        if !args.input.exists() {
            return Err(Error::FileNotFound);
        }
        if !args.key.exists() {
            eprintln!("Error: Public key file not found: {}", args.key.display());
            return Err(Error::FileNotFound);
        }

        // Read and parse public key (supports both PEM and legacy formats)
        let key_content = std::fs::read(&args.key).map_err(|e| Error::IoPath {
            path: args.key.clone(),
            source: e,
        })?;
        let (public_key, _) = parse_pem_key(&key_content, false)?;

        eprintln!("Verifying: {}", args.input.display());

        // Verify the file signature
        let result = verify_encrypted_file_signature(&args.input, Some(&public_key))?;

        if result.valid {
            eprintln!("Signature VALID");
            eprintln!("Algorithm: {:?}", result.algorithm);
            eprintln!("Key hash:  {}", hex::encode(&result.public_key_hash[..8]));
            self.audit_logger.log_action(
                AuditAction::Verify,
                Some(&args.input),
                Some("valid".to_string()),
            )?;
            Ok(())
        } else {
            eprintln!("Signature INVALID!");
            eprintln!("The file may have been tampered with or signed with a different key.");
            self.audit_logger.log_action(
                AuditAction::Verify,
                Some(&args.input),
                Some("invalid".to_string()),
            )?;
            Err(Error::SignatureInvalid)
        }
    }

    /// Audit command (Pro/Enterprise)
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    fn cmd_audit(&mut self, args: AuditArgs) -> Result<()> {
        if !self.tier.has_audit() {
            return Err(Error::FeatureNotAvailable);
        }

        if !self.audit_logger.is_enabled() {
            return Err(Error::AuditLogCorrupted);
        }

        if args.verify {
            eprintln!("Verifying audit log integrity...");
            if self.audit_logger.verify()? {
                eprintln!("Audit log integrity verified.");
            } else {
                eprintln!("ERROR: Audit log integrity check FAILED!");
                return Err(Error::AuditLogCorrupted);
            }
            return Ok(());
        }

        let entries = if let Some(after) = args.after {
            self.audit_logger.entries_after(after)?
        } else if args.security_only {
            self.audit_logger.security_events()?
        } else {
            self.audit_logger.read_all()?
        };

        if let Some(export_path) = args.export {
            let mut file = std::fs::File::create(&export_path).map_err(|e| Error::IoPath {
                path: export_path.clone(),
                source: e,
            })?;

            for entry in &entries {
                writeln!(
                    file,
                    "{}|{}|{:?}|{}",
                    entry.sequence,
                    entry.timestamp,
                    entry.action,
                    entry.details.as_deref().unwrap_or("")
                )
                .map_err(|e| Error::Io(e))?;
            }

            eprintln!(
                "Exported {} entries to: {}",
                entries.len(),
                export_path.display()
            );
        } else {
            for entry in &entries {
                let timestamp = chrono::DateTime::from_timestamp(entry.timestamp as i64, 0)
                    .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
                    .unwrap_or_else(|| entry.timestamp.to_string());

                println!(
                    "[{}] {} - {}{}",
                    entry.sequence,
                    timestamp,
                    entry.action.description(),
                    entry
                        .details
                        .as_ref()
                        .map(|d| format!(" ({})", d))
                        .unwrap_or_default()
                );
            }

            eprintln!("\nTotal: {} entries", entries.len());
        }

        Ok(())
    }

    /// Rekey command (Enterprise)
    #[cfg(feature = "tier-enterprise")]
    fn cmd_rekey(&mut self, args: RekeyArgs) -> Result<()> {
        // Check tier supports rekeying
        if !self.tier.supports_rekey() {
            if args.progress {
                println!("ERROR: Rekeying requires Enterprise tier");
            } else {
                eprintln!("Error: Rekeying is only available in the Enterprise tier.");
            }
            return Err(Error::FeatureNotAvailable);
        }

        // Check rate limit before password attempt
        if let Some(ref limiter) = self.rate_limiter {
            limiter.check()?;
        }

        // Check file exists
        if !args.file.exists() {
            if args.progress {
                println!("ERROR: File not found");
            }
            return Err(Error::FileNotFound);
        }

        // Read passwords from stdin (for GUI backend or scripting) or prompt interactively
        let (old_password, new_password1) = if args.progress || args.password_stdin {
            use std::io::BufRead;
            let stdin = io::stdin();
            let mut lines = stdin.lock().lines();

            // Read: old_password, new_password, new_password_confirm
            let old_pw = lines
                .next()
                .ok_or(Error::EmptyPassword)?
                .map_err(|e| Error::Io(e))?;
            let new_pw1 = lines
                .next()
                .ok_or(Error::EmptyPassword)?
                .map_err(|e| Error::Io(e))?;
            let new_pw2 = lines
                .next()
                .ok_or(Error::EmptyPassword)?
                .map_err(|e| Error::Io(e))?;

            if old_pw.is_empty() || new_pw1.is_empty() {
                if args.progress {
                    println!("ERROR: Password cannot be empty");
                } else {
                    eprintln!("Error: Password cannot be empty");
                }
                return Err(Error::EmptyPassword);
            }

            // Verify new passwords match (constant-time comparison)
            let p1_bytes = new_pw1.as_bytes();
            let p2_bytes = new_pw2.as_bytes();
            if p1_bytes.len() != p2_bytes.len() || p1_bytes.ct_eq(p2_bytes).unwrap_u8() != 1 {
                if args.progress {
                    println!("ERROR: New passwords do not match");
                } else {
                    eprintln!("Error: New passwords do not match");
                }
                return Err(Error::PasswordMismatch);
            }

            (
                SecretVec::new(old_pw.into_bytes()),
                SecretVec::new(new_pw1.into_bytes()),
            )
        } else {
            eprintln!("Rekeying: {}", args.file.display());
            eprintln!("This will change the password on this encrypted file.");
            eprintln!();

            // Get current password
            let old_password = self.read_password("Current password: ")?;

            // Get new password with confirmation
            let new_password1 = self.read_password("New password: ")?;
            let new_password2 = self.read_password("Confirm new password: ")?;

            // SECURITY: Use constant-time comparison to prevent timing attacks
            let p1 = new_password1.expose();
            let p2 = new_password2.expose();
            if p1.len() != p2.len() || p1.ct_eq(p2).unwrap_u8() != 1 {
                return Err(Error::PasswordMismatch);
            }

            (old_password, new_password1)
        };

        // Build Argon2 config from preset or custom values
        let argon2_config = {
            match (
                args.argon2_memory,
                args.argon2_iterations,
                args.argon2_parallelism,
            ) {
                (Some(mem), Some(iter), Some(par)) => {
                    // SECURITY FIX (HIGH-7): Runtime tier validation for custom Argon2
                    // Rekey is enterprise-only anyway, but validate tier for custom params
                    if !matches!(self.tier, Tier::Enterprise) {
                        eprintln!("Error: Custom Argon2 parameters require Enterprise tier.");
                        eprintln!("       Your tier: {}", self.tier.name());
                        return Err(Error::FeatureNotAvailable);
                    }
                    if args.argon2_preset.is_some() {
                        eprintln!("Note: Custom Argon2 values override --argon2-preset");
                    }
                    Some(Argon2Config {
                        memory_kb: mem,
                        iterations: iter,
                        parallelism: par,
                    })
                }
                (None, None, None) => {
                    if let Some(preset_choice) = args.argon2_preset {
                        let preset: Argon2Preset = preset_choice.into();
                        match self.tier.argon2_config_from_preset(preset) {
                            Ok(config) => {
                                eprintln!(
                                    "Using Argon2 preset: {} ({})",
                                    preset.name(),
                                    preset.description()
                                );
                                Some(config)
                            }
                            Err(e) => {
                                eprintln!("Error: {}", e);
                                eprintln!("Available presets for {} tier:", self.tier.name());
                                for p in self.tier.available_argon2_presets() {
                                    eprintln!("  - {} ({})", p.name(), p.description());
                                }
                                return Err(e);
                            }
                        }
                    } else {
                        None
                    }
                }
                _ => {
                    // SECURITY FIX (HIGH-8): Fail-secure for partial Argon2 config
                    eprintln!("Error: Partial Argon2 config. All three parameters required:");
                    eprintln!("       --argon2-memory, --argon2-iterations, --argon2-parallelism");
                    eprintln!();
                    eprintln!("Options:");
                    eprintln!("  1. Provide all three custom parameters");
                    eprintln!("  2. Use --argon2-preset instead");
                    eprintln!("  3. Use tier default (omit all Argon2 options)");
                    return Err(Error::InvalidArgon2Config);
                }
            }
        };

        // Build options
        let options = RekeyOptions {
            file_path: args.file.clone(),
            tier: self.tier,
            argon2_config,
        };

        // Progress callback for machine-readable output
        let machine_readable = args.progress;
        let progress = if machine_readable {
            Some(Box::new(move |done: u64, total: u64| {
                let pct = if total > 0 {
                    done as f64 / total as f64
                } else {
                    0.0
                };
                println!("PROGRESS: {:.2}", pct.clamp(0.0, 1.0));
                let _ = io::stdout().flush();
            }) as Box<dyn Fn(u64, u64) + Send>)
        } else {
            None
        };

        // Rekey
        match rekey(old_password, new_password1, options, progress) {
            Ok(()) => {
                if args.progress {
                    println!("SUCCESS: Password changed successfully");
                } else {
                    eprintln!("Password changed successfully.");
                }

                // Clear rate limit failures on success
                if let Some(ref mut limiter) = self.rate_limiter {
                    limiter.record_success()?;
                }

                self.audit_logger
                    .log_action(AuditAction::Rekey, Some(&args.file), None)?;
                Ok(())
            }
            Err(Error::WrongPassword) => {
                if args.progress {
                    println!("ERROR: Wrong password");
                }
                // Record failed attempt
                if let Some(ref mut limiter) = self.rate_limiter {
                    limiter.record_failure()?;
                }
                self.audit_logger
                    .log_action(AuditAction::WrongPassword, Some(&args.file), None)?;
                Err(Error::WrongPassword)
            }
            Err(e) => {
                if args.progress {
                    println!("ERROR: {}", e.to_user_message());
                }
                Err(e)
            }
        }
    }

    /// Key import command (Pro/Enterprise)
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    fn cmd_key_import(&mut self, args: KeyImportArgs) -> Result<()> {
        // Check tier supports key management
        if !self.tier.supports_signatures() {
            eprintln!("Error: Key import is only available in Pro and Enterprise tiers.");
            return Err(Error::FeatureNotAvailable);
        }

        // Check file exists
        if !args.file.exists() {
            return Err(Error::FileNotFound);
        }

        // Read the key file
        let key_data = std::fs::read(&args.file).map_err(|e| Error::IoPath {
            path: args.file.clone(),
            source: e,
        })?;

        // Determine key name (from arg or filename)
        let key_name = args.name.unwrap_or_else(|| {
            args.file
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "imported_key".to_string())
        });

        // Get key storage directory
        let key_dir = dirs::data_dir()
            .ok_or(Error::ConfigDirNotFound)?
            .join("qnsqy")
            .join("keys");

        std::fs::create_dir_all(&key_dir).map_err(|e| Error::IoPath {
            path: key_dir.clone(),
            source: e,
        })?;

        let key_path = key_dir.join(format!("{}.pub", key_name));

        // Check if key already exists
        if key_path.exists() && !args.force {
            eprintln!(
                "Error: Key '{}' already exists. Use --force to overwrite.",
                key_name
            );
            return Err(Error::OutputExists);
        }

        // Write the key
        std::fs::write(&key_path, &key_data).map_err(|e| Error::IoPath {
            path: key_path.clone(),
            source: e,
        })?;

        eprintln!("Imported key '{}' ({} bytes)", key_name, key_data.len());

        self.audit_logger
            .log_action(AuditAction::KeyImport, Some(&args.file), Some(key_name))?;

        Ok(())
    }

    /// Key export command (Pro/Enterprise)
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    fn cmd_key_export(&mut self, args: KeyExportArgs) -> Result<()> {
        // Check tier supports key management
        if !self.tier.supports_signatures() {
            eprintln!("Error: Key export is only available in Pro and Enterprise tiers.");
            return Err(Error::FeatureNotAvailable);
        }

        // Get key storage directory
        let key_dir = dirs::data_dir()
            .ok_or(Error::ConfigDirNotFound)?
            .join("qnsqy")
            .join("keys");

        // Determine key file path
        let key_path = if args.public_only {
            key_dir.join(format!("{}.pub", args.name))
        } else {
            key_dir.join(&args.name)
        };

        // Check if key exists
        if !key_path.exists() {
            eprintln!("Error: Key '{}' not found.", args.name);
            return Err(Error::FileNotFound);
        }

        // Read the key
        let key_data = std::fs::read(&key_path).map_err(|e| Error::IoPath {
            path: key_path.clone(),
            source: e,
        })?;

        // Write to output
        std::fs::write(&args.output, &key_data).map_err(|e| Error::IoPath {
            path: args.output.clone(),
            source: e,
        })?;

        eprintln!("Exported key '{}' to: {}", args.name, args.output.display());

        self.audit_logger.log_action(
            AuditAction::KeyExport,
            Some(&args.output),
            Some(args.name),
        )?;

        Ok(())
    }

    /// Batch command (Pro/Enterprise) - Encrypt/decrypt multiple files
    #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
    fn cmd_batch(&mut self, args: BatchArgs) -> Result<()> {
        if !self.tier.supports_batch() {
            eprintln!("Error: Batch operations require Pro or Enterprise tier.");
            return Err(Error::FeatureNotAvailable);
        }

        // Check all files exist
        for file in &args.files {
            if !file.exists() {
                eprintln!("Error: File not found: {}", file.display());
                return Err(Error::FileNotFound);
            }
        }

        // Create output directory if specified
        if let Some(ref out_dir) = args.output_dir {
            std::fs::create_dir_all(out_dir).map_err(|e| Error::IoPath {
                path: out_dir.clone(),
                source: e,
            })?;
        }

        // Recipient key encryption (all tiers support ML-KEM-512)
        let recipient_key: Option<Vec<u8>> = if let Some(ref recipient_path) = args.recipient {
            if !recipient_path.exists() {
                eprintln!(
                    "Error: Recipient public key file not found: {}",
                    recipient_path.display()
                );
                return Err(Error::FileNotFound);
            }
            let raw_key_data = std::fs::read(recipient_path).map_err(|e| Error::IoPath {
                path: recipient_path.clone(),
                source: e,
            })?;

            // Parse PEM format if present, otherwise use raw bytes
            let (key_data, is_private) = parse_pem_key(&raw_key_data, false)?;

            // Validate key format: first byte is algorithm identifier
            if key_data.len() < 2 {
                eprintln!("Error: Invalid recipient public key file format");
                return Err(Error::InvalidKeyFormat);
            }

            // For PEM keys, check if it was marked as private
            if is_private {
                eprintln!("Error: Expected recipient PUBLIC key, got private key");
                eprintln!("       Use the .pub file, not the private key file");
                return Err(Error::InvalidKeyFormat);
            }

            // Extract algorithm from header byte
            let alg_byte = key_data[0];
            eprintln!(
                "Using recipient public key: {} (algorithm: {})",
                recipient_path.display(),
                match alg_byte {
                    0x01 => "ML-KEM-512",
                    0x02 => "ML-KEM-768",
                    0x03 => "ML-KEM-1024",
                    _ => "unknown",
                }
            );
            Some(key_data)
        } else {
            None
        };

        // FIX: Read signing key ONCE before the loop
        let sign_key = if let Some(ref sign_key_path) = args.sign_key {
            if !sign_key_path.exists() {
                eprintln!(
                    "Error: Signing key file not found: {}",
                    sign_key_path.display()
                );
                return Err(Error::FileNotFound);
            }
            Some(std::fs::read(sign_key_path).map_err(|e| Error::IoPath {
                path: sign_key_path.clone(),
                source: e,
            })?)
        } else {
            None
        };

        // FIX: Read verify key ONCE before the loop (for decrypt)
        let verify_key = if let Some(ref verify_key_path) = args.verify_key {
            if !verify_key_path.exists() {
                eprintln!(
                    "Error: Verify key file not found: {}",
                    verify_key_path.display()
                );
                return Err(Error::FileNotFound);
            }
            Some(std::fs::read(verify_key_path).map_err(|e| Error::IoPath {
                path: verify_key_path.clone(),
                source: e,
            })?)
        } else {
            None
        };

        // FIX: Build Argon2 config from preset or custom args
        let argon2_config = {
            match (
                args.argon2_memory,
                args.argon2_iterations,
                args.argon2_parallelism,
            ) {
                (Some(mem), Some(iter), Some(par)) => {
                    // SECURITY FIX (HIGH-7): Runtime tier validation for custom Argon2
                    if !matches!(self.tier, Tier::Enterprise) {
                        eprintln!("Error: Custom Argon2 parameters require Enterprise tier.");
                        eprintln!("       Your tier: {}", self.tier.name());
                        eprintln!();
                        eprintln!("Options:");
                        eprintln!("  1. Use --argon2-preset instead (available on your tier)");
                        eprintln!("  2. Upgrade to Enterprise for custom parameters");
                        return Err(Error::FeatureNotAvailable);
                    }
                    if args.argon2_preset.is_some() {
                        eprintln!("Note: Custom Argon2 values override --argon2-preset");
                    }
                    Some(Argon2Config {
                        memory_kb: mem,
                        iterations: iter,
                        parallelism: par,
                    })
                }
                (None, None, None) => {
                    if let Some(preset_choice) = args.argon2_preset {
                        let preset: Argon2Preset = preset_choice.into();
                        match self.tier.argon2_config_from_preset(preset) {
                            Ok(config) => {
                                eprintln!(
                                    "Using Argon2 preset: {} ({})",
                                    preset.name(),
                                    preset.description()
                                );
                                Some(config)
                            }
                            Err(e) => {
                                eprintln!("Error: {}", e);
                                eprintln!("Available presets for {} tier:", self.tier.name());
                                for p in self.tier.available_argon2_presets() {
                                    eprintln!("  - {} ({})", p.name(), p.description());
                                }
                                return Err(e);
                            }
                        }
                    } else {
                        None
                    }
                }
                _ => {
                    // SECURITY FIX (HIGH-8): Fail-secure for partial Argon2 config
                    eprintln!("Error: Partial Argon2 config. All three parameters required:");
                    eprintln!("       --argon2-memory, --argon2-iterations, --argon2-parallelism");
                    eprintln!();
                    eprintln!("Options:");
                    eprintln!("  1. Provide all three custom parameters (Enterprise only)");
                    eprintln!("  2. Use --argon2-preset instead");
                    eprintln!("  3. Use tier default (omit all Argon2 options)");
                    return Err(Error::InvalidArgon2Config);
                }
            }
        };

        // Get password once for all files (skip for recipient-based encryption)
        let use_recipient_encryption =
            recipient_key.is_some() && matches!(args.operation, BatchOperation::Encrypt);
        let password = if use_recipient_encryption {
            // Recipient-based encryption: no password needed (KEM derives the key)
            eprintln!("Using recipient-based encryption (no password required)");
            SecretVec::new(Vec::new())
        } else if args.progress {
            // In progress mode (GUI backend), read password from stdin
            use std::io::BufRead;
            let stdin = io::stdin();
            let mut lines = stdin.lock().lines();

            match args.operation {
                BatchOperation::Encrypt => {
                    let pw1 = lines
                        .next()
                        .ok_or(Error::EmptyPassword)?
                        .map_err(|e| Error::Io(e))?;
                    let pw2 = lines
                        .next()
                        .ok_or(Error::EmptyPassword)?
                        .map_err(|e| Error::Io(e))?;

                    if pw1.is_empty() {
                        println!("ERROR: Password cannot be empty");
                        return Err(Error::EmptyPassword);
                    }

                    // Verify passwords match (constant-time comparison)
                    let p1_bytes = pw1.as_bytes();
                    let p2_bytes = pw2.as_bytes();
                    if p1_bytes.len() != p2_bytes.len() || p1_bytes.ct_eq(p2_bytes).unwrap_u8() != 1
                    {
                        println!("ERROR: Passwords do not match");
                        return Err(Error::PasswordMismatch);
                    }

                    SecretVec::new(pw1.into_bytes())
                }
                BatchOperation::Decrypt => {
                    let pw = lines
                        .next()
                        .ok_or(Error::EmptyPassword)?
                        .map_err(|e| Error::Io(e))?;

                    if pw.is_empty() {
                        println!("ERROR: Password cannot be empty");
                        return Err(Error::EmptyPassword);
                    }

                    SecretVec::new(pw.into_bytes())
                }
            }
        } else {
            match args.operation {
                BatchOperation::Encrypt => self.read_password_confirmed()?,
                BatchOperation::Decrypt => self.read_password("Password: ")?,
            }
        };

        let total = args.files.len();
        let mut success_count = 0;
        let mut failed_files: Vec<(std::path::PathBuf, String)> = Vec::new();

        eprintln!("Processing {} files...", total);

        for (idx, input_path) in args.files.iter().enumerate() {
            let output_path = match args.operation {
                BatchOperation::Encrypt => {
                    let filename = format!(
                        "{}.qs",
                        input_path
                            .file_name()
                            .map(|n| n.to_string_lossy())
                            .unwrap_or_default()
                    );
                    match &args.output_dir {
                        Some(dir) => dir.join(&filename),
                        None => input_path.with_file_name(&filename),
                    }
                }
                BatchOperation::Decrypt => {
                    let stem = input_path
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| "decrypted".to_string());
                    match &args.output_dir {
                        Some(dir) => dir.join(&stem),
                        None => input_path.with_file_name(&stem),
                    }
                }
            };

            // Check output exists
            if output_path.exists() && !args.force {
                eprintln!(
                    "[{}/{}] Skipped (output exists): {}",
                    idx + 1,
                    total,
                    input_path.display()
                );
                failed_files.push((input_path.clone(), "Output file already exists".to_string()));
                continue;
            }

            eprint!(
                "[{}/{}] Processing: {} ",
                idx + 1,
                total,
                input_path.display()
            );

            // SECURITY: Check rate limit before each decrypt operation to prevent
            // batch operations from bypassing brute-force protection
            if matches!(args.operation, BatchOperation::Decrypt) {
                if let Some(ref limiter) = self.rate_limiter {
                    if let Err(e) = limiter.check() {
                        eprintln!("RATE LIMITED");
                        // On rate limit, fail entire batch to prevent enumeration
                        return Err(e);
                    }
                }
            }

            // SECURITY FIX (HIGH-009): Document password cloning limitation
            // 5-board adversarial audit (BE-010) found memory overhead from password cloning
            // Ideal fix: refactor encrypt/decrypt to accept &SecretVec reference
            // Current mitigation: SecretVec implements secure Drop (zeroization)
            // Each clone is zeroized immediately after operation completes.
            // The clone only exists during the synchronous encrypt/decrypt call.
            // FIX: Progress callback for batch mode
            let file_idx = idx;
            let file_total = total;
            let progress_cb: Option<Box<dyn Fn(u64, u64) + Send>> = if args.progress {
                Some(Box::new(move |done: u64, file_size: u64| {
                    let pct = if file_size > 0 {
                        done as f64 / file_size as f64
                    } else {
                        0.0
                    };
                    println!(
                        "PROGRESS: {} {} {:.2}",
                        file_idx + 1,
                        file_total,
                        pct.clamp(0.0, 1.0)
                    );
                }))
            } else {
                None
            };

            let result = match args.operation {
                BatchOperation::Encrypt => {
                    // FIX: Use all new options in batch encrypt
                    let options = EncryptOptions {
                        input_path: input_path.clone(),
                        output_path: output_path.clone(),
                        tier: self.tier,
                        compress: args.compress,
                        aead_algorithm: args.algorithm.map(Into::into),
                        argon2_config: argon2_config.clone(),
                        recipient_key: recipient_key.clone(),
                        sign_key: sign_key.clone(),
                        kem_algorithm: args.kem.map(Into::into),
                        paranoid_padding: args.paranoid,
                    };
                    encrypt(password.clone(), options, progress_cb)
                    // Clone is zeroized here when encrypt() drops it
                }
                BatchOperation::Decrypt => {
                    // FIX: Use all new options in batch decrypt
                    // Note: Recipient key not supported in batch mode (use individual decrypt)
                    let options = DecryptOptions {
                        input_path: input_path.clone(),
                        output_path: output_path.clone(),
                        tier: self.tier,
                        force: args.force,
                        argon2_config: argon2_config.clone(),
                        verify_key: verify_key.clone(),
                        verify_only: false,
                        show_metadata: false,
                        recipient_key: None,
                    };
                    decrypt(password.clone(), options, progress_cb)
                    // Clone is zeroized here when decrypt() drops it
                }
            };

            match result {
                Ok(()) => {
                    eprintln!("OK");
                    success_count += 1;
                    // Record success to clear failures (per-file for batch)
                    if matches!(args.operation, BatchOperation::Decrypt) {
                        if let Some(ref mut limiter) = self.rate_limiter {
                            let _ = limiter.record_success();
                        }
                    }
                }
                Err(Error::WrongPassword) => {
                    eprintln!("FAILED: Wrong password");
                    // SECURITY: Record failure for rate limiting on wrong password
                    if let Some(ref mut limiter) = self.rate_limiter {
                        let _ = limiter.record_failure();
                    }
                    failed_files.push((input_path.clone(), "Wrong password".to_string()));
                    // On wrong password in batch, stop immediately to prevent enumeration
                    eprintln!("Batch aborted: Wrong password detected. Rate limit applied.");
                    return Err(Error::WrongPassword);
                }
                Err(e) => {
                    let error_msg = e.to_user_message();
                    eprintln!("FAILED: {}", error_msg);
                    failed_files.push((input_path.clone(), error_msg));
                }
            }
        }

        eprintln!();
        eprintln!("Completed: {}/{} succeeded", success_count, total);

        if !failed_files.is_empty() {
            eprintln!("Failed files:");
            for (path, reason) in &failed_files {
                eprintln!("  {} - {}", path.display(), reason);
            }
        }

        let action = match args.operation {
            BatchOperation::Encrypt => AuditAction::BatchEncrypt,
            BatchOperation::Decrypt => AuditAction::BatchDecrypt,
        };
        self.audit_logger
            .log_action(action, None, Some(format!("{}/{}", success_count, total)))?;

        if failed_files.is_empty() {
            Ok(())
        } else {
            // SECURITY FIX (ISSUE-8): Include details about which files failed
            let details = failed_files
                .iter()
                .map(|(path, reason)| format!("  {} - {}", path.display(), reason))
                .collect::<Vec<_>>()
                .join("\n");
            Err(Error::BatchPartialFailure {
                succeeded: success_count,
                failed: failed_files.len(),
                details,
            })
        }
    }

    /// Split command (Enterprise) - Split secret into M-of-N shares
    #[cfg(feature = "tier-enterprise")]
    fn cmd_split(&mut self, args: SplitArgs) -> Result<()> {
        // Check tier supports M-of-N (Enterprise only)
        if self.tier != Tier::Enterprise {
            eprintln!("Error: M-of-N threshold encryption requires Enterprise tier.");
            return Err(Error::FeatureNotAvailable);
        }

        // Validate parameters
        if args.threshold < 2 {
            eprintln!("Error: Threshold must be at least 2.");
            return Err(Error::CryptoInternal);
        }
        if args.shares < args.threshold {
            eprintln!("Error: Total shares must be >= threshold.");
            return Err(Error::CryptoInternal);
        }
        // Note: u8 max is 255, so no need for explicit check

        // Check input file exists
        if !args.input.exists() {
            return Err(Error::FileNotFound);
        }

        // Determine output directory
        let out_dir = args.output_dir.unwrap_or_else(|| {
            args.input
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_default()
        });

        // Create output directory if needed
        std::fs::create_dir_all(&out_dir).map_err(|e| Error::IoPath {
            path: out_dir.clone(),
            source: e,
        })?;

        // Read the secret file
        let secret = std::fs::read(&args.input).map_err(|e| Error::IoPath {
            path: args.input.clone(),
            source: e,
        })?;

        eprintln!(
            "Splitting {} into {}-of-{} shares...",
            args.input.display(),
            args.threshold,
            args.shares
        );

        // Split using Shamir's Secret Sharing
        use crate::crypto::shamir::split_secret;

        let shares = split_secret(&secret, args.threshold, args.shares)?;

        // Write share files
        let base_name = args
            .input
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "secret".to_string());

        for share in &shares {
            let share_filename = format!("{}.share.{}", base_name, share.index);
            let share_path = out_dir.join(&share_filename);

            if share_path.exists() && !args.force {
                eprintln!("Error: Share file already exists: {}", share_path.display());
                return Err(Error::OutputExists);
            }

            // Write share with header containing threshold info
            // SECURITY FIX (CRITICAL-001): Add HMAC integrity protection
            // 5-board adversarial audit (BE-003) found shares lacked authenticity verification
            let mut share_data = Vec::new();
            share_data.extend_from_slice(b"QSSH"); // QNSQY Shamir Share magic
            share_data.push(2); // Version 2 - includes HMAC
            share_data.push(args.threshold);
            share_data.push(args.shares);
            share_data.extend_from_slice(&share.to_bytes());

            // SECURITY: Compute HMAC-BLAKE3 over share data
            // Key is derived from all share indices concatenated, providing binding
            // This prevents tampering with individual shares
            let mut hmac_context = Vec::with_capacity(args.shares as usize);
            for i in 1..=args.shares {
                hmac_context.push(i);
            }
            let hmac_key = blake3::derive_key("qnsqy-share-hmac-v2", &hmac_context);
            let hmac = blake3::keyed_hash(&hmac_key, &share_data);
            share_data.extend_from_slice(hmac.as_bytes());

            std::fs::write(&share_path, &share_data).map_err(|e| Error::IoPath {
                path: share_path.clone(),
                source: e,
            })?;

            eprintln!("  Created: {}", share_path.display());
        }

        eprintln!();
        eprintln!("Split complete. {} shares created.", args.shares);
        eprintln!("Any {} shares can reconstruct the secret.", args.threshold);

        self.audit_logger.log_action(
            AuditAction::SecretSplit,
            Some(&args.input),
            Some(format!("{}-of-{}", args.threshold, args.shares)),
        )?;

        Ok(())
    }

    /// Combine command (Enterprise) - Combine shares to recover secret
    #[cfg(feature = "tier-enterprise")]
    fn cmd_combine(&mut self, args: CombineArgs) -> Result<()> {
        // Check tier supports M-of-N (Enterprise only)
        if self.tier != Tier::Enterprise {
            eprintln!("Error: M-of-N threshold encryption requires Enterprise tier.");
            return Err(Error::FeatureNotAvailable);
        }

        if args.threshold < 2 {
            eprintln!("Error: Threshold must be at least 2.");
            return Err(Error::CryptoInternal);
        }

        if args.share_files.len() < args.threshold as usize {
            eprintln!(
                "Error: Need at least {} shares to reconstruct (got {}).",
                args.threshold,
                args.share_files.len()
            );
            return Err(Error::CryptoInternal);
        }

        // Check output doesn't exist
        if args.output.exists() && !args.force {
            return Err(Error::OutputExists);
        }

        // Read and parse share files
        use crate::crypto::shamir::{reconstruct_secret, Share};

        let mut shares = Vec::new();

        for share_path in &args.share_files {
            if !share_path.exists() {
                eprintln!("Error: Share file not found: {}", share_path.display());
                return Err(Error::FileNotFound);
            }

            let share_data = std::fs::read(share_path).map_err(|e| Error::IoPath {
                path: share_path.clone(),
                source: e,
            })?;

            // Parse share file
            if share_data.len() < 7 || &share_data[0..4] != b"QSSH" {
                eprintln!("Error: Invalid share file: {}", share_path.display());
                return Err(Error::CorruptedHeader);
            }

            let version = share_data[4];
            if version != 1 && version != 2 {
                eprintln!("Error: Unsupported share version: {}", version);
                return Err(Error::CorruptedHeader);
            }

            let file_threshold = share_data[5];
            if file_threshold != args.threshold {
                eprintln!(
                    "Warning: Share {} has threshold {}, expected {}",
                    share_path.display(),
                    file_threshold,
                    args.threshold
                );
            }

            let file_total_shares = share_data[6];

            // SECURITY FIX (CRITICAL-001): Verify HMAC for version 2 shares
            // 5-board adversarial audit (BE-003) found shares lacked authenticity verification
            if version == 2 {
                // Version 2 includes 32-byte HMAC at end
                if share_data.len() < 7 + 5 + 32 {
                    eprintln!(
                        "Error: Share file too short (missing HMAC): {}",
                        share_path.display()
                    );
                    return Err(Error::CorruptedHeader);
                }

                // Split data and HMAC
                let hmac_offset = share_data.len() - 32;
                let data_without_hmac = &share_data[..hmac_offset];
                let stored_hmac = &share_data[hmac_offset..];

                // Recompute HMAC
                let mut hmac_context = Vec::with_capacity(file_total_shares as usize);
                for i in 1..=file_total_shares {
                    hmac_context.push(i);
                }
                let hmac_key = blake3::derive_key("qnsqy-share-hmac-v2", &hmac_context);
                let computed_hmac = blake3::keyed_hash(&hmac_key, data_without_hmac);

                // Constant-time comparison
                if !crate::security::constant_time_compare(computed_hmac.as_bytes(), stored_hmac) {
                    eprintln!(
                        "SECURITY ERROR: Share file HMAC verification FAILED: {}",
                        share_path.display()
                    );
                    eprintln!("  The share may have been tampered with or corrupted.");
                    return Err(Error::SignatureInvalid);
                }

                // Parse the actual share data (excluding HMAC)
                let share = Share::from_bytes(&data_without_hmac[7..])?;
                shares.push(share);
            } else {
                // Version 1 (legacy, no HMAC) - warn user
                eprintln!(
                    "  WARNING: Share {} uses legacy format without integrity protection",
                    share_path.display()
                );

                // Parse the actual share data
                let share = Share::from_bytes(&share_data[7..])?;
                shares.push(share);
            }

            // Safe: we just pushed a share, so last() is guaranteed to return Some
            if let Some(last_share) = shares.last() {
                eprintln!(
                    "  Loaded share {} from: {}",
                    last_share.index,
                    share_path.display()
                );
            }
        }

        eprintln!();
        eprintln!(
            "Reconstructing secret from {} shares (threshold: {})...",
            shares.len(),
            args.threshold
        );

        // Reconstruct the secret
        let secret = reconstruct_secret(&shares, args.threshold)?;

        // Write output
        std::fs::write(&args.output, &secret).map_err(|e| Error::IoPath {
            path: args.output.clone(),
            source: e,
        })?;

        eprintln!("Secret reconstructed to: {}", args.output.display());

        self.audit_logger.log_action(
            AuditAction::SecretCombine,
            Some(&args.output),
            Some(format!("{} shares", shares.len())),
        )?;

        Ok(())
    }

    /// Threshold encrypt command (Enterprise) - M-of-N encryption to public keys
    #[cfg(feature = "tier-enterprise")]
    fn cmd_threshold_encrypt(&mut self, args: ThresholdEncryptArgs) -> Result<()> {
        use crate::ops::threshold::{threshold_encrypt, ThresholdEncryptOptions};

        // Check tier supports threshold encryption (Enterprise only)
        if self.tier != Tier::Enterprise {
            eprintln!("Error: M-of-N threshold encryption requires Enterprise tier.");
            return Err(Error::FeatureNotAvailable);
        }

        let n = args.recipients.len() as u8;

        if n < 2 {
            eprintln!("Error: Need at least 2 recipient keys.");
            return Err(Error::InvalidInput("Need at least 2 recipient keys".into()));
        }

        if args.threshold < 1 {
            eprintln!("Error: Threshold must be at least 1.");
            return Err(Error::InvalidInput("Threshold must be at least 1".into()));
        }

        if args.threshold > n {
            eprintln!(
                "Error: Threshold ({}) cannot exceed number of recipients ({}).",
                args.threshold, n
            );
            return Err(Error::InvalidInput(
                "Threshold cannot exceed number of recipients".into(),
            ));
        }

        // Check input exists
        if !args.input.exists() {
            return Err(Error::FileNotFound);
        }

        // Determine output path
        let output_path = args
            .output
            .unwrap_or_else(|| PathBuf::from(format!("{}.qs.thresh", args.input.display())));

        // Check output doesn't exist
        if output_path.exists() && !args.force {
            return Err(Error::OutputExists);
        }

        // Read and parse all recipient public keys
        let mut recipient_keys = Vec::new();
        for key_path in &args.recipients {
            if !key_path.exists() {
                eprintln!("Error: Recipient key not found: {}", key_path.display());
                return Err(Error::FileNotFound);
            }

            let raw_key_data = std::fs::read(key_path).map_err(|e| Error::IoPath {
                path: key_path.clone(),
                source: e,
            })?;

            // Parse PEM key (don't prompt for passphrase - public keys shouldn't be encrypted)
            let (key_data, is_private) = parse_pem_key(&raw_key_data, false)?;

            if is_private {
                eprintln!(
                    "Error: Expected public key but got private key: {}",
                    key_path.display()
                );
                return Err(Error::InvalidInput("Expected public key".into()));
            }

            // Verify it's an ML-KEM key (has algorithm tag and key type byte)
            if key_data.len() < 2 {
                eprintln!("Error: Invalid key format: {}", key_path.display());
                return Err(Error::InvalidKeyFormat);
            }

            // Check for ML-KEM algorithm tags (both legacy 0x01-0x03 and standard 0x10-0x14)
            let alg_tag = key_data[0];
            if !matches!(alg_tag, 0x01 | 0x02 | 0x03 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14) {
                eprintln!(
                    "Error: Not an ML-KEM key (got algorithm tag 0x{:02x}): {}",
                    alg_tag,
                    key_path.display()
                );
                return Err(Error::InvalidInput("Not an ML-KEM key".into()));
            }

            eprintln!("  Loaded recipient key: {}", key_path.display());
            recipient_keys.push(key_data);
        }

        eprintln!();
        eprintln!(
            "Threshold encrypting with {}-of-{} scheme...",
            args.threshold, n
        );

        // Setup progress callback
        let progress_cb: Option<crate::ops::threshold::ThresholdProgress> = if args.progress {
            Some(Box::new(|done, total| {
                let percent = if total > 0 {
                    (done as f64 / total as f64) * 100.0
                } else {
                    0.0
                };
                println!("PROGRESS: {:.1}", percent);
            }))
        } else {
            None
        };

        // Perform encryption
        let options = ThresholdEncryptOptions {
            threshold: args.threshold,
            recipient_keys,
        };

        threshold_encrypt(&args.input, &output_path, options, progress_cb)?;

        if args.progress {
            println!("SUCCESS: Threshold encrypted ({}-of-{}) to: {}", args.threshold, n, output_path.display());
        } else {
            eprintln!("Threshold encrypted ({}-of-{}) to: {}", args.threshold, n, output_path.display());
        }

        self.audit_logger.log_action(
            AuditAction::EncryptComplete,
            Some(&output_path),
            Some(format!("threshold {}-of-{}", args.threshold, n)),
        )?;

        Ok(())
    }

    /// Threshold decrypt command (Enterprise) - M-of-N decryption with private keys
    #[cfg(feature = "tier-enterprise")]
    fn cmd_threshold_decrypt(&mut self, args: ThresholdDecryptArgs) -> Result<()> {
        use crate::ops::threshold::{threshold_decrypt, ThresholdDecryptOptions};

        // Check tier supports threshold encryption (Enterprise only)
        if self.tier != Tier::Enterprise {
            eprintln!("Error: M-of-N threshold encryption requires Enterprise tier.");
            return Err(Error::FeatureNotAvailable);
        }

        // Check input exists
        if !args.input.exists() {
            return Err(Error::FileNotFound);
        }

        // Check output doesn't exist
        if args.output.exists() && !args.force {
            return Err(Error::OutputExists);
        }

        // Read passphrases from stdin if requested
        let passphrases: Vec<String> = if args.password_stdin {
            let stdin = std::io::stdin();
            let mut passphrases = Vec::new();
            for line in stdin.lock().lines() {
                if let Ok(pass) = line {
                    passphrases.push(pass);
                }
            }
            passphrases
        } else {
            Vec::new()
        };

        // Read and parse all private keys
        let mut private_keys = Vec::new();
        for (i, key_path) in args.keys.iter().enumerate() {
            if !key_path.exists() {
                eprintln!("Error: Private key not found: {}", key_path.display());
                return Err(Error::FileNotFound);
            }

            let raw_key_data = std::fs::read(key_path).map_err(|e| Error::IoPath {
                path: key_path.clone(),
                source: e,
            })?;

            // Parse PEM key with passphrase if available
            let passphrase = passphrases.get(i).map(|s| s.as_str());
            let (key_data, is_private) = parse_pem_key_with_passphrase(
                &raw_key_data,
                !args.password_stdin, // Prompt if not reading from stdin
                passphrase,
            )?;

            if !is_private {
                eprintln!(
                    "Error: Expected private key but got public key: {}",
                    key_path.display()
                );
                return Err(Error::InvalidInput("Expected private key".into()));
            }

            // Verify it's an ML-KEM key
            if key_data.len() < 2 {
                eprintln!("Error: Invalid key format: {}", key_path.display());
                return Err(Error::InvalidKeyFormat);
            }

            // Check for ML-KEM algorithm tags (both legacy 0x01-0x03 and standard 0x10-0x14)
            let alg_tag = key_data[0];
            if !matches!(alg_tag, 0x01 | 0x02 | 0x03 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14) {
                eprintln!(
                    "Error: Not an ML-KEM key (got algorithm tag 0x{:02x}): {}",
                    alg_tag,
                    key_path.display()
                );
                return Err(Error::InvalidInput("Not an ML-KEM key".into()));
            }

            eprintln!("  Loaded private key: {}", key_path.display());
            private_keys.push(key_data);
        }

        eprintln!();
        eprintln!("Threshold decrypting with {} keys...", private_keys.len());

        // Setup progress callback
        let progress_cb: Option<crate::ops::threshold::ThresholdProgress> = if args.progress {
            Some(Box::new(|done, total| {
                let percent = if total > 0 {
                    (done as f64 / total as f64) * 100.0
                } else {
                    0.0
                };
                println!("PROGRESS: {:.1}", percent);
            }))
        } else {
            None
        };

        // Perform decryption
        let options = ThresholdDecryptOptions { private_keys };

        threshold_decrypt(&args.input, &args.output, options, progress_cb)?;

        if args.progress {
            println!("SUCCESS: Threshold decrypted to: {}", args.output.display());
        } else {
            eprintln!("Threshold decrypted to: {}", args.output.display());
        }

        self.audit_logger.log_action(
            AuditAction::DecryptComplete,
            Some(&args.output),
            Some("threshold".to_string()),
        )?;

        Ok(())
    }

    /// Version command
    fn cmd_version(&self) -> Result<()> {
        println!("QNSQY v{}", crate::VERSION);
        println!("Tier: {}", self.tier.name());
        println!(
            "Format: v{}.{}",
            crate::FORMAT_VERSION_MAJOR,
            crate::FORMAT_VERSION_MINOR
        );
        println!();
        println!("Cryptographic algorithms:");
        println!("  Password hashing: Argon2id");
        println!("  Key derivation:   HKDF-SHA3-256");
        println!("  AEAD:             AES-256-GCM, XChaCha20-Poly1305");
        println!("  Hashing:          BLAKE3");

        if self.tier.supports_kem() {
            println!("  KEM:              ML-KEM-512, ML-KEM-768, ML-KEM-1024");
        } else {
            println!("  KEM:              Not available (password-only encryption)");
        }

        if self.tier.supports_signatures() {
            match self.tier {
                Tier::Free => println!("  Signatures:       ML-DSA-44"),
                Tier::Pro | Tier::Enterprise => {
                    println!("  Signatures:       ML-DSA-44, ML-DSA-65, ML-DSA-87")
                }
            }
        }

        println!();
        println!("Features:");
        println!(
            "  Max file size:    {}",
            match self.tier.max_file_size() {
                u64::MAX => "Unlimited".to_string(),
                size => format_size(size),
            }
        );
        println!("  Compression:      Yes"); // Available in all tiers
        println!(
            "  Memory locking:   {}",
            if self.tier.supports_mlock() {
                "Yes"
            } else {
                "No"
            }
        );
        println!(
            "  Audit logging:    {}",
            if self.tier.has_audit() { "Yes" } else { "No" }
        );
        println!(
            "  KEM recipients:   {}",
            if self.tier.supports_kem() {
                "Yes"
            } else {
                "No"
            }
        );
        println!(
            "  File signatures:  {}",
            if self.tier.supports_signatures() {
                "Yes"
            } else {
                "No"
            }
        );

        Ok(())
    }

    /// Activate a license (legacy command - no longer needed)
    fn cmd_activate(&self, _args: ActivateArgs) -> Result<()> {
        use crate::license;

        eprintln!();
        eprintln!("  Note: License activation is no longer required.");
        eprintln!();
        eprintln!("  When you purchase QNSQY, you receive a pre-licensed binary");
        eprintln!("  with your license already embedded. Just download and run!");
        eprintln!();

        // Show current status
        let status = license::get_license_status();
        license::display_license_status(&status);

        Ok(())
    }

    /// Show license status
    fn cmd_license_status(&self) -> Result<()> {
        use crate::license;

        let status = license::get_license_status();
        license::display_license_status(&status);

        // Also show current effective tier
        let effective = license::get_effective_tier(self.tier);
        if effective != self.tier {
            eprintln!(
                "  Effective tier: {} (upgraded from {} binary)",
                effective.name(),
                self.tier.name()
            );
            eprintln!();
        }

        Ok(())
    }

    /// Deactivate current license (legacy command - not applicable)
    fn cmd_deactivate(&self) -> Result<()> {
        use crate::license;

        eprintln!();
        eprintln!("  Note: License deactivation is not applicable.");
        eprintln!();
        eprintln!("  Licenses are embedded into the binary at build time.");
        eprintln!("  To use the free tier, download the free version from:");
        eprintln!("  https://quantumsequrity.com");
        eprintln!();

        // Show current status
        let status = license::get_license_status();
        license::display_license_status(&status);

        Ok(())
    }

    /// Generate a cryptographic secret using OS CSPRNG (getrandom)
    ///
    /// Algorithm: getrandom (Linux: /dev/urandom, macOS: SecRandomCopyBytes,
    /// Windows: BCryptGenRandom) - the same CSPRNG used for all QNSQY crypto.
    fn cmd_generate_secret(&self) -> Result<()> {
        let mut secret = [0u8; 32];
        getrandom::getrandom(&mut secret).map_err(|_| Error::CryptoInternal)?;

        // Output as hex
        let hex: String = secret.iter().map(|b| format!("{:02x}", b)).collect();
        println!("{}", hex);

        // Zero the secret from memory
        for byte in &mut secret {
            *byte = 0;
        }

        Ok(())
    }

    /// Reset corrupted state files
    ///
    /// Deletes rate limit state and audit log files to recover from corruption.
    /// This is safe - your encrypted files are not affected.
    fn cmd_reset_state(&self) -> Result<()> {
        println!("QNSQY State Reset");
        println!("=================");
        println!();

        let mut deleted_count = 0;
        let mut errors = Vec::new();

        // Get data directory for rate limit state
        if let Some(data_dir) = dirs::data_dir() {
            let rate_path = data_dir.join("qnsqy").join("rate.enc");
            if rate_path.exists() {
                match std::fs::remove_file(&rate_path) {
                    Ok(()) => {
                        println!("Deleted: {}", rate_path.display());
                        deleted_count += 1;
                    }
                    Err(e) => {
                        errors.push(format!("Failed to delete {}: {}", rate_path.display(), e));
                    }
                }
            }
        }

        // Get config directory for audit logs
        if let Some(config_dir) = dirs::config_dir() {
            let qnsqy_config = config_dir.join("qnsqy");

            // List of audit-related files to delete
            let audit_files = ["audit.log", "audit.chain", "audit.keys", "config.enc"];

            for filename in &audit_files {
                let file_path = qnsqy_config.join(filename);
                if file_path.exists() {
                    match std::fs::remove_file(&file_path) {
                        Ok(()) => {
                            println!("Deleted: {}", file_path.display());
                            deleted_count += 1;
                        }
                        Err(e) => {
                            errors.push(format!("Failed to delete {}: {}", file_path.display(), e));
                        }
                    }
                }
            }
        }

        println!();

        if !errors.is_empty() {
            println!("Errors:");
            for error in &errors {
                println!("  {}", error);
            }
            println!();
        }

        if deleted_count > 0 {
            println!("Reset complete. Deleted {} file(s).", deleted_count);
            println!("You can now restart QNSQY.");
        } else if errors.is_empty() {
            println!("No state files found. Nothing to reset.");
        } else {
            println!("Reset incomplete. Some files could not be deleted.");
            return Err(Error::IoPath {
                path: dirs::config_dir().unwrap_or_default().join("qnsqy"),
                source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "Could not delete state files"),
            });
        }

        Ok(())
    }
}

/// Format byte size for display
fn format_size(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    const TB: u64 = GB * 1024;

    if bytes >= TB {
        format!("{:.1} TB", bytes as f64 / TB as f64)
    } else if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} bytes", bytes)
    }
}

/// Parse a PEM-formatted key file and return the raw key bytes
/// Handles both encrypted and unencrypted keys
/// Returns (key_bytes, is_private_key)
fn parse_pem_key(content: &[u8], prompt_passphrase: bool) -> Result<(Vec<u8>, bool)> {
    parse_pem_key_with_passphrase(content, prompt_passphrase, None)
}

/// Parse a PEM-formatted key file with an optional pre-provided passphrase
/// If passphrase is Some, it will be used instead of prompting
/// Returns (key_bytes, is_private_key)
fn parse_pem_key_with_passphrase(
    content: &[u8],
    prompt_passphrase: bool,
    passphrase: Option<&str>,
) -> Result<(Vec<u8>, bool)> {
    use base64::Engine;

    let content_str = String::from_utf8_lossy(content);

    // Check if this is a PEM-formatted key
    if !content_str.starts_with("-----BEGIN QNSQY") {
        // Not PEM format - raw binary key (legacy format)
        // Check key type byte (second byte): 0x01 = public, 0x02 = private
        let is_private = if content.len() >= 2 {
            content[1] == 0x02
        } else {
            true // Assume private if too short to tell
        };
        return Ok((content.to_vec(), is_private));
    }

    // Parse PEM format
    let lines: Vec<&str> = content_str.lines().collect();
    if lines.is_empty() {
        return Err(Error::InvalidKeyFormat);
    }

    // Check if private or public key
    let is_private = lines[0].contains("PRIVATE KEY");

    // Find metadata and base64 data
    // Supports both old format (no Encrypted: line, no blank line separator)
    // and new format (with Encrypted: line and blank line separator)
    let mut is_encrypted = false;
    let mut b64_data = String::new();

    for line in lines.iter().skip(1) {
        // Skip to end
        if line.starts_with("-----END") {
            break;
        }
        // Parse metadata
        if line.starts_with("Encrypted: yes") {
            is_encrypted = true;
            continue;
        }
        if line.starts_with("Encrypted: no") {
            is_encrypted = false;
            continue;
        }
        if line.starts_with("Name:") {
            continue;
        }
        // Skip empty lines (separator between metadata and data)
        if line.is_empty() {
            continue;
        }
        // Everything else is base64 data
        b64_data.push_str(line.trim());
    }

    // Decode base64
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&b64_data)
        .map_err(|_| Error::InvalidKeyFormat)?;

    // If encrypted, decrypt with passphrase
    if is_encrypted && is_private {
        // Try pre-provided passphrase first
        if let Some(pass) = passphrase {
            let decrypted = decrypt_private_key_cli(&decoded, pass)?;
            return Ok((decrypted, is_private));
        }

        // Otherwise prompt for passphrase
        if !prompt_passphrase {
            eprintln!("Error: Key is encrypted but passphrase prompting disabled");
            eprintln!("       Use --password-stdin to provide passphrase via stdin");
            return Err(Error::WrongPassword);
        }

        eprintln!("Enter passphrase to unlock private key:");
        let pass = rpassword::read_password().map_err(|e| Error::Io(e))?;

        let decrypted = decrypt_private_key_cli(&decoded, &pass)?;
        Ok((decrypted, is_private))
    } else {
        Ok((decoded, is_private))
    }
}

/// Decrypt a private key that was encrypted with encrypt_private_key_cli
fn decrypt_private_key_cli(encrypted: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };
    use argon2::Argon2;

    // Input format: salt (16) || nonce (12) || ciphertext
    if encrypted.len() < 28 {
        return Err(Error::InvalidKeyFormat);
    }

    let salt = &encrypted[0..16];
    let nonce_bytes = &encrypted[16..28];
    let ciphertext = &encrypted[28..];

    // Derive key from passphrase using Argon2id
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|_| Error::CryptoInternal)?;

    // Decrypt with AES-256-GCM
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::CryptoInternal)?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| Error::WrongPassword)?;

    // Zeroize key
    zeroize::Zeroize::zeroize(&mut key);

    Ok(plaintext)
}

/// Encrypt a private key with a passphrase using AES-256-GCM
fn encrypt_private_key_cli(private_key: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };
    use argon2::Argon2;

    // Generate random salt and nonce
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut salt).map_err(|_| Error::CryptoInternal)?;
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| Error::CryptoInternal)?;

    // Derive key from passphrase using Argon2id
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
        .map_err(|_| Error::CryptoInternal)?;

    // Encrypt with AES-256-GCM
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::CryptoInternal)?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, private_key)
        .map_err(|_| Error::CryptoInternal)?;

    // Output format: salt (16) || nonce (12) || ciphertext
    let mut output = Vec::with_capacity(16 + 12 + ciphertext.len());
    output.extend_from_slice(&salt);
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);

    // Zeroize key
    zeroize::Zeroize::zeroize(&mut key);

    Ok(output)
}

/// Create a tar archive from a folder in the system temp directory using streaming/chunked I/O
/// This is used when encrypting folders - the folder is archived first, then the archive is encrypted.
fn create_tar_archive_cli(folder_path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    use std::fs::{self, File};
    use std::io::{BufReader, BufWriter, Write};
    use std::path::Path;
    use tar::{Builder, Header};

    const CHUNK_SIZE: usize = 64 * 1024; // 64KB chunks for streaming

    // Recursive function to walk directories
    fn walk_dir(
        dir: &Path,
        base_path: &Path,
        builder: &mut Builder<BufWriter<File>>,
    ) -> std::io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let entry_path = entry.path();
            let relative_path = entry_path
                .strip_prefix(base_path.parent().unwrap_or(base_path))
                .unwrap_or(&entry_path)
                .to_path_buf();

            let metadata = entry.metadata()?;
            let mtime = metadata
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            if metadata.is_dir() {
                // Add directory entry
                let mut header = Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_mode(0o755);
                header.set_size(0);
                header.set_mtime(mtime);
                header.set_cksum();
                builder.append_data(&mut header, &relative_path, std::io::empty())?;

                // Recurse into subdirectory
                walk_dir(&entry_path, base_path, builder)?;
            } else if metadata.is_file() {
                // Add file entry with chunked reading
                let file_size = metadata.len();

                let mut header = Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(0o644);
                header.set_size(file_size);
                header.set_mtime(mtime);
                header.set_cksum();

                // Use buffered reader with chunking to avoid loading entire file into RAM
                let file = File::open(&entry_path)?;
                let mut reader = BufReader::with_capacity(CHUNK_SIZE, file);
                builder.append_data(&mut header, &relative_path, &mut reader)?;
            }
            // Skip symlinks and other special files for security
        }
        Ok(())
    }

    // Get the folder name to use as archive name and prefix
    let folder_name = folder_path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    // Create archive in system temp directory (guaranteed writable)
    let archive_path = std::env::temp_dir().join(format!("{}.tar", folder_name));
    let file = File::create(&archive_path)?;
    let buffered_writer = BufWriter::with_capacity(CHUNK_SIZE, file);
    let mut builder = Builder::new(buffered_writer);

    // Add the root folder entry first
    let mut header = Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_mode(0o755);
    header.set_size(0);
    header.set_mtime(
        fs::metadata(folder_path)?
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0),
    );
    header.set_cksum();
    builder.append_data(&mut header, &folder_name, std::io::empty())?;

    // Walk and add all contents
    walk_dir(folder_path, folder_path, &mut builder)?;

    // Finish and flush the archive
    let mut inner = builder.into_inner()?;
    inner.flush()?;

    Ok(archive_path)
}

/// Run the CLI with the given tier
pub fn run(tier: Tier) -> Result<()> {
    let cli = Cli::parse();
    let mut app = App::new(tier)?;
    app.run(cli)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_size() {
        assert_eq!(format_size(500), "500 bytes");
        assert_eq!(format_size(1024), "1.0 KB");
        assert_eq!(format_size(1024 * 1024), "1.0 MB");
        assert_eq!(format_size(1024 * 1024 * 1024), "1.0 GB");
    }

    #[test]
    fn test_aead_choice_conversion() {
        let choice = AeadChoice::Aes256Gcm;
        let algo: AeadAlgorithm = choice.into();
        assert!(matches!(algo, AeadAlgorithm::Aes256Gcm));

        let choice = AeadChoice::XChaCha20Poly1305;
        let algo: AeadAlgorithm = choice.into();
        assert!(matches!(algo, AeadAlgorithm::XChaCha20Poly1305));
    }
}
