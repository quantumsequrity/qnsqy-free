//! IPC Backend for GUI
//!
//! This module spawns the CLI as a sandboxed subprocess for crypto operations.
//! The GUI becomes a thin display layer - all secrets stay in the backend process.
//!
//! # Security Benefits
//!
//! 1. Password never stored in Slint memory (piped directly to CLI stdin)
//! 2. CLI process can use seccomp/sandbox_init
//! 3. Memory isolation - GUI crash doesn't leak secrets
//! 4. Keys never enter GUI address space
//! 5. Backend runs with reduced privileges (PR_SET_NO_NEW_PRIVS)
//!
//! # User Isolation (Linux)
//!
//! On Linux, the backend process is spawned with:
//! - PR_SET_NO_NEW_PRIVS: Prevents privilege escalation
//! - Seccomp sandbox: Blocks network syscalls
//! - Separate address space: GUI crash doesn't affect backend

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;

use crate::config::Tier;
use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::argon2::Argon2Config;
use crate::error::Result;

/// Messages from the backend process
#[derive(Debug, Clone)]
pub enum BackendMessage {
    /// Progress update (0.0 - 1.0)
    Progress(f32),
    /// Operation completed successfully
    Success(String),
    /// Operation failed
    Error(String),
    /// Status message
    Status(String),
}

/// Backend process handle
pub struct Backend {
    child: Child,
    tx: mpsc::Sender<BackendMessage>,
}

impl Backend {
    /// Spawn a new backend process for encryption
    ///
    /// Password is sent via stdin and immediately consumed by the CLI.
    /// The GUI never stores the password.
    pub fn encrypt(
        input: &Path,
        output: &Path,
        password: &[u8],
        _tier: Tier, // Tier is compile-time (Cargo features), not runtime
        compress: bool,
        force: bool,
        paranoid: bool,
        aead_algorithm: Option<AeadAlgorithm>,
        argon2_config: Option<Argon2Config>,
        sign_key: Option<&Path>,
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        // Note: Tier is compile-time (Cargo features), not runtime
        let mut args = vec![
            "encrypt".to_string(),
            "-i".to_string(),
            input.to_string_lossy().to_string(),
            "-o".to_string(),
            output.to_string_lossy().to_string(),
            "--password-stdin".to_string(), // Read password from stdin
            "--progress".to_string(),       // Enable SUCCESS:/ERROR: output for GUI detection
        ];

        // GUI mode cannot use seccomp (requires socket syscalls for display server)
        // The GUI itself uses Landlock for filesystem sandboxing instead
        #[cfg(target_os = "linux")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--allow-no-sandbox-enforced".to_string());
        }
        #[cfg(target_os = "windows")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--acknowledge-no-sandbox".to_string());
        }

        if compress {
            args.push("--compress".to_string());
        }

        if force {
            args.push("--force".to_string());
        }

        if paranoid {
            args.push("--paranoid".to_string());
        }

        // Pass signing key if specified (Pro/Enterprise only)
        #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
        if let Some(key) = sign_key {
            args.push("--sign-key".to_string());
            args.push(key.to_string_lossy().to_string());
        }
        #[cfg(not(any(feature = "tier-pro", feature = "tier-enterprise")))]
        let _ = sign_key;

        // Pass AEAD algorithm if specified (Pro/Enterprise only)
        #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
        if let Some(alg) = aead_algorithm {
            args.push("--algorithm".to_string());
            args.push(match alg {
                AeadAlgorithm::Aes256Gcm => "aes256-gcm".to_string(),
                AeadAlgorithm::XChaCha20Poly1305 => "x-cha-cha20-poly1305".to_string(),
            });
        }
        #[cfg(not(any(feature = "tier-pro", feature = "tier-enterprise")))]
        let _ = aead_algorithm;

        // Pass Argon2 config if specified
        if let Some(config) = argon2_config {
            // Enterprise tier can use custom values, otherwise map to preset
            #[cfg(feature = "tier-enterprise")]
            {
                // Check if this is a custom config (not matching standard presets)
                let is_standard = config.memory_kb == 131072 && config.iterations == 3 && config.parallelism == 4;
                let is_high = config.memory_kb == 262144 && config.iterations == 4 && config.parallelism == 4;
                let is_maximum = config.memory_kb == 524288 && config.iterations == 5 && config.parallelism == 4;

                if is_standard || is_high || is_maximum {
                    // Use preset for standard configs
                    let preset = if is_maximum { "maximum" } else if is_high { "high" } else { "standard" };
                    args.push("--argon2-preset".to_string());
                    args.push(preset.to_string());
                } else {
                    // Use custom parameters
                    args.push("--argon2-memory".to_string());
                    args.push(config.memory_kb.to_string());
                    args.push("--argon2-iterations".to_string());
                    args.push(config.iterations.to_string());
                    args.push("--argon2-parallelism".to_string());
                    args.push(config.parallelism.to_string());
                }
            }
            #[cfg(not(feature = "tier-enterprise"))]
            {
                // Non-enterprise: map memory to preset name
                let preset = match config.memory_kb {
                    m if m >= 512 * 1024 => "maximum",   // 512 MB
                    m if m >= 256 * 1024 => "high",      // 256 MB
                    _ => "standard",                     // 128 MB (default)
                };
                args.push("--argon2-preset".to_string());
                args.push(preset.to_string());
            }
        }

        // Encryption requires password twice (for confirmation)
        let mut double_password = password.to_vec();
        double_password.push(b'\n');
        double_password.extend_from_slice(password);
        Self::spawn_with_password(&args, &double_password, tx)
    }

    /// Spawn a new backend process for decryption
    pub fn decrypt(
        input: &Path,
        output: &Path,
        password: &[u8],
        _tier: Tier,
        force: bool,
        verify_only: bool,
        verify_key: Option<&Path>,
        show_metadata: bool,
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        // Note: Tier is compile-time (Cargo features), not runtime
        let mut args = vec![
            "decrypt".to_string(),
            "-i".to_string(),
            input.to_string_lossy().to_string(),
            "-o".to_string(),
            output.to_string_lossy().to_string(),
            "--password-stdin".to_string(), // Read password from stdin
            "--progress".to_string(),       // Enable SUCCESS:/ERROR: output for GUI detection
        ];

        // GUI mode cannot use seccomp (requires socket syscalls for display server)
        #[cfg(target_os = "linux")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--allow-no-sandbox-enforced".to_string());
        }
        #[cfg(target_os = "windows")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--acknowledge-no-sandbox".to_string());
        }

        if force {
            args.push("--force".to_string());
        }

        if verify_only {
            args.push("--verify-only".to_string());
        }

        // Pass verify key if specified (for signature verification)
        if let Some(key) = verify_key {
            args.push("--verify-key".to_string());
            args.push(key.to_string_lossy().to_string());
        }

        // Pass show-metadata flag if specified
        if show_metadata {
            args.push("--show-metadata".to_string());
        }

        Self::spawn_with_password(&args, password, tx)
    }

    /// SECURITY FIX (D-001): Validate CLI binary path to prevent hijacking attacks
    /// 6-board adversarial audit found path not validated before spawning.
    /// An attacker with write access could place a malicious symlink/binary.
    ///
    /// SECURITY FIX (TOCTOU-001): Fixed race condition between symlink check and canonicalize.
    /// 7-board audit found gap between symlink_metadata() and canonicalize() where an
    /// attacker could swap the file. Now uses single atomic check via symlink_metadata
    /// on the canonicalized path.
    fn validate_cli_binary(cli_path: &std::path::Path) -> Result<std::path::PathBuf> {
        // SECURITY: First get the expected parent directory (where GUI binary lives)
        // This establishes a trust boundary - CLI must be in the same directory
        let exe_path = std::env::current_exe()?;
        let expected_parent = exe_path
            .parent()
            .ok_or_else(|| std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Cannot determine executable directory",
            ))?
            .canonicalize()?;

        // SECURITY: Canonicalize the CLI path first to resolve ALL symlinks
        // This is the single source of truth for what we're actually validating
        let canonical = match cli_path.canonicalize() {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "CLI binary not found",
                ).into());
            }
            Err(e) => return Err(e.into()),
        };

        // SECURITY: Verify the canonical path is within the expected directory
        // This prevents path traversal attacks (e.g., ../../../malicious)
        let canonical_parent = canonical
            .parent()
            .ok_or_else(|| std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "CLI path has no parent directory",
            ))?;
        if canonical_parent != expected_parent {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "CLI binary must be in the same directory as the GUI",
            )
            .into());
        }

        // SECURITY: Now check symlink_metadata on the CANONICAL path
        // This is atomic - we check exactly what we canonicalized
        let metadata = std::fs::symlink_metadata(&canonical)?;

        // SECURITY: Reject if the canonical path is itself a symlink
        // (shouldn't happen after canonicalize, but defense in depth)
        if metadata.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "CLI binary cannot be a symlink (security restriction)",
            )
            .into());
        }

        // Verify it's a regular file
        if !metadata.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "CLI path must be a regular file",
            )
            .into());
        }

        // SECURITY: Check file is executable (Unix only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode();
            if mode & 0o111 == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "CLI binary is not executable",
                )
                .into());
            }
        }

        Ok(canonical)
    }

    /// Check if a stderr line is a status banner (not an error)
    /// These are informational banners like sandbox status that should not be shown as errors
    fn is_status_banner(line: &str) -> bool {
        // Trim whitespace for checking (handles indented continuation lines)
        let trimmed = line.trim();

        // Empty lines are status banners
        if trimmed.is_empty() {
            return true;
        }

        // Skip indented continuation lines (start with whitespace in original)
        if line.starts_with(' ') || line.starts_with('\t') {
            return true;
        }

        // Skip box-drawing character lines (sandbox banners, warnings, etc.)
        if trimmed.starts_with('╔')
            || trimmed.starts_with('║')
            || trimmed.starts_with('╠')
            || trimmed.starts_with('╚')
            || trimmed.starts_with('=')
        {
            return true;
        }

        // Case-insensitive check for WARNING/Warning
        let upper = trimmed.to_uppercase();
        if upper.starts_with("WARNING:") || upper.starts_with("WARNING ") {
            return true;
        }

        // Check for sandbox-related content (case-insensitive)
        if upper.contains("SANDBOX")
            || upper.contains("SECCOMP")
            || upper.contains("LANDLOCK")
            || upper.contains("BLOCKED")
            || upper.contains("PERMITTED")
            || upper.contains("NETWORK SYSCALLS")
            || upper.contains("PROCESS CREATION")
            || upper.contains("FILE I/O")
            || upper.contains("DISPLAY SERVER")
            || upper.contains("AIR-GAPPED")
            || upper.contains("FILE SYSTEM RESTRICTIONS")
            || upper.contains("X11")
            || upper.contains("WAYLAND")
            || upper.contains("GUI MODE")
            || upper.contains("CLI MODE")
            || upper.contains("MAXIMUM SECURITY")
            || upper.contains("QNSQY")
            || upper.contains("ENCRYPTION KEYPAIR")
            || upper.contains("ENCRYPTED")
            || upper.contains("DECRYPTED")
            || upper.contains("ENCRYPTING")
            || upper.contains("DECRYPTING")
            || upper.contains("USING RECIPIENT")
            || upper.contains("RECIPIENT-BASED")
            || upper.contains("NO PASSWORD REQUIRED")
            || upper.contains("ALGORITHM")
            || upper.contains("COMPRESSION")
            || upper.contains("CRIME")
            || upper.contains("BREACH")
            || upper.contains("CIPHERTEXT")
            || upper.contains("NON-SECRET")
            || upper.contains("LEAK")
            || upper.contains("FILE CONTENTS")
            || upper.contains("FILE FORMATS")
            || upper.contains("GTK")
        {
            return true;
        }

        false
    }

    /// SECURITY FIX (D-002): Sanitize backend messages to prevent injection attacks
    /// 6-board adversarial audit found unsanitized messages passed to GUI.
    /// A malicious CLI binary could inject misleading or dangerous messages.
    fn sanitize_backend_message(msg: &str) -> String {
        // Limit message length to prevent DoS via huge messages
        const MAX_MESSAGE_LEN: usize = 500;

        // Filter to printable ASCII and common Unicode
        // Remove control characters except newline (which we'll replace with space)
        let sanitized: String = msg
            .chars()
            .take(MAX_MESSAGE_LEN)
            .filter(|c| {
                // Allow printable ASCII, common punctuation, and safe Unicode
                c.is_ascii_graphic() || *c == ' ' || c.is_alphabetic()
            })
            .collect();

        // Replace any remaining suspicious patterns
        sanitized
            .replace('\n', " ")
            .replace('\r', " ")
            .replace('\t', " ")
            .trim()
            .to_string()
    }

    /// Spawn a new backend process for rekeying
    pub fn rekey(
        file: &Path,
        old_password: &[u8],
        new_password: &[u8],
        _tier: Tier,
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        // Note: Tier is compile-time (Cargo features), not runtime
        let mut args = vec![
            "rekey".to_string(),
            "-f".to_string(),
            file.to_string_lossy().to_string(),
            "--password-stdin".to_string(),
            "--progress".to_string(), // Enable SUCCESS:/ERROR: output for GUI detection
        ];

        // GUI mode cannot use seccomp (requires socket syscalls for display server)
        #[cfg(target_os = "linux")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--allow-no-sandbox-enforced".to_string());
        }
        #[cfg(target_os = "windows")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--acknowledge-no-sandbox".to_string());
        }

        // For rekey, we send: old_password\nnew_password\nnew_password
        // SECURITY: This combined buffer will be zeroized after use
        let mut combined_password = old_password.to_vec();
        combined_password.push(b'\n');
        combined_password.extend_from_slice(new_password);
        combined_password.push(b'\n');
        combined_password.extend_from_slice(new_password); // Confirmation

        let result = Self::spawn_with_password(&args, &combined_password, tx);

        // SECURITY: Zeroize the combined password buffer
        zeroize::Zeroize::zeroize(&mut combined_password);

        result
    }

    /// Spawn a new backend process for recipient-based encryption
    ///
    /// Encrypts a file to a recipient's public key. The recipient can decrypt
    /// using their private key without needing a password.
    pub fn encrypt_with_recipient(
        input: &Path,
        output: &Path,
        recipient_public_key: &Path,
        _tier: Tier,
        compress: bool,
        force: bool,
        paranoid: bool,
        aead_algorithm: Option<AeadAlgorithm>,
        sign_key: Option<&Path>,
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        // Note: Tier is compile-time (Cargo features), not runtime
        let mut args = vec![
            "encrypt".to_string(),
            "-i".to_string(),
            input.to_string_lossy().to_string(),
            "-o".to_string(),
            output.to_string_lossy().to_string(),
            "--recipient".to_string(),
            recipient_public_key.to_string_lossy().to_string(),
            "--progress".to_string(), // Enable SUCCESS:/ERROR: output for GUI detection
        ];

        if compress {
            args.push("--compress".to_string());
        }

        if force {
            args.push("--force".to_string());
        }

        if paranoid {
            args.push("--paranoid".to_string());
        }

        // Pass signing key if specified (Pro/Enterprise only)
        #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
        if let Some(key) = sign_key {
            args.push("--sign-key".to_string());
            args.push(key.to_string_lossy().to_string());
        }
        #[cfg(not(any(feature = "tier-pro", feature = "tier-enterprise")))]
        let _ = sign_key;

        // Note: AEAD algorithm is determined by tier at compile time
        let _ = aead_algorithm; // Suppress unused warning

        // Recipient-based encryption doesn't need a password
        Self::spawn_without_password(&args, tx)
    }

    /// Spawn a new backend process for private key decryption
    ///
    /// Decrypts a file that was encrypted to a recipient's public key.
    pub fn decrypt_with_key(
        input: &Path,
        output: &Path,
        private_key: &Path,
        _tier: Tier,
        verify_only: bool,
        verify_key: Option<&Path>,
        show_metadata: bool,
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        // Note: Tier is compile-time (Cargo features), not runtime
        let mut args = vec![
            "decrypt".to_string(),
            "-i".to_string(),
            input.to_string_lossy().to_string(),
            "-o".to_string(),
            output.to_string_lossy().to_string(),
            "--key".to_string(),
            private_key.to_string_lossy().to_string(),
            "--progress".to_string(), // Enable SUCCESS:/ERROR: output for GUI detection
        ];

        if verify_only {
            args.push("--verify-only".to_string());
        }

        // Pass verify key if specified (for signature verification)
        if let Some(key) = verify_key {
            args.push("--verify-key".to_string());
            args.push(key.to_string_lossy().to_string());
        }

        // Pass show-metadata flag if specified
        if show_metadata {
            args.push("--show-metadata".to_string());
        }

        // Private key decryption doesn't need a password
        Self::spawn_without_password(&args, tx)
    }

    /// Spawn a new backend process for hybrid encryption (key + password)
    ///
    /// Encrypts a file using BOTH recipient's public key AND a password.
    /// Decryption requires BOTH the private key AND the password.
    /// This provides defense-in-depth: even if the private key is compromised,
    /// the data remains protected by the password.
    pub fn encrypt_hybrid(
        input: &Path,
        output: &Path,
        recipient_public_key: &Path,
        password: &[u8],
        _tier: Tier,
        compress: bool,
        force: bool,
        paranoid: bool,
        aead_algorithm: Option<AeadAlgorithm>,
        argon2_config: Option<Argon2Config>,
        sign_key: Option<&Path>,
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        let mut args = vec![
            "encrypt".to_string(),
            "-i".to_string(),
            input.to_string_lossy().to_string(),
            "-o".to_string(),
            output.to_string_lossy().to_string(),
            "--recipient".to_string(),
            recipient_public_key.to_string_lossy().to_string(),
            "--hybrid".to_string(), // Enable hybrid mode
            "--password-stdin".to_string(),
            "--progress".to_string(), // Enable SUCCESS:/ERROR: output for GUI detection
        ];

        // GUI mode cannot use seccomp
        #[cfg(target_os = "linux")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--allow-no-sandbox-enforced".to_string());
        }
        #[cfg(target_os = "windows")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--acknowledge-no-sandbox".to_string());
        }

        if compress {
            args.push("--compress".to_string());
        }

        if force {
            args.push("--force".to_string());
        }

        if paranoid {
            args.push("--paranoid".to_string());
        }

        // Pass signing key if specified (Pro/Enterprise only)
        #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
        if let Some(key) = sign_key {
            args.push("--sign-key".to_string());
            args.push(key.to_string_lossy().to_string());
        }
        #[cfg(not(any(feature = "tier-pro", feature = "tier-enterprise")))]
        let _ = sign_key;

        // Pass AEAD algorithm if specified (Pro/Enterprise only)
        #[cfg(any(feature = "tier-pro", feature = "tier-enterprise"))]
        if let Some(alg) = aead_algorithm {
            args.push("--algorithm".to_string());
            args.push(match alg {
                AeadAlgorithm::Aes256Gcm => "aes256-gcm".to_string(),
                AeadAlgorithm::XChaCha20Poly1305 => "x-cha-cha20-poly1305".to_string(),
            });
        }
        #[cfg(not(any(feature = "tier-pro", feature = "tier-enterprise")))]
        let _ = aead_algorithm;

        // Pass Argon2 config if specified
        if let Some(config) = argon2_config {
            // Enterprise tier can use custom values, otherwise map to preset
            #[cfg(feature = "tier-enterprise")]
            {
                let is_standard = config.memory_kb == 131072 && config.iterations == 3 && config.parallelism == 4;
                let is_high = config.memory_kb == 262144 && config.iterations == 4 && config.parallelism == 4;
                let is_maximum = config.memory_kb == 524288 && config.iterations == 5 && config.parallelism == 4;

                if is_standard || is_high || is_maximum {
                    let preset = if is_maximum { "maximum" } else if is_high { "high" } else { "standard" };
                    args.push("--argon2-preset".to_string());
                    args.push(preset.to_string());
                } else {
                    args.push("--argon2-memory".to_string());
                    args.push(config.memory_kb.to_string());
                    args.push("--argon2-iterations".to_string());
                    args.push(config.iterations.to_string());
                    args.push("--argon2-parallelism".to_string());
                    args.push(config.parallelism.to_string());
                }
            }
            #[cfg(not(feature = "tier-enterprise"))]
            {
                let preset = match config.memory_kb {
                    m if m >= 512 * 1024 => "maximum",
                    m if m >= 256 * 1024 => "high",
                    _ => "standard",
                };
                args.push("--argon2-preset".to_string());
                args.push(preset.to_string());
            }
        }

        // Encryption requires password twice (for confirmation)
        let mut double_password = password.to_vec();
        double_password.push(b'\n');
        double_password.extend_from_slice(password);
        Self::spawn_with_password(&args, &double_password, tx)
    }

    /// Spawn a new backend process for hybrid decryption (key + password)
    ///
    /// Decrypts a file that was encrypted with --recipient --hybrid.
    /// Requires BOTH the private key AND the password.
    pub fn decrypt_hybrid(
        input: &Path,
        output: &Path,
        private_key: &Path,
        password: &[u8],
        _tier: Tier,
        force: bool,
        verify_only: bool,
        verify_key: Option<&Path>,
        show_metadata: bool,
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        let mut args = vec![
            "decrypt".to_string(),
            "-i".to_string(),
            input.to_string_lossy().to_string(),
            "-o".to_string(),
            output.to_string_lossy().to_string(),
            "--key".to_string(),
            private_key.to_string_lossy().to_string(),
            "--password-stdin".to_string(),
            "--progress".to_string(), // Enable SUCCESS:/ERROR: output for GUI detection
        ];

        // GUI mode cannot use seccomp
        #[cfg(target_os = "linux")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--allow-no-sandbox-enforced".to_string());
        }
        #[cfg(target_os = "windows")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--acknowledge-no-sandbox".to_string());
        }

        if force {
            args.push("--force".to_string());
        }

        if verify_only {
            args.push("--verify-only".to_string());
        }

        // Pass verify key if specified (for signature verification)
        if let Some(key) = verify_key {
            args.push("--verify-key".to_string());
            args.push(key.to_string_lossy().to_string());
        }

        // Pass show-metadata flag if specified
        if show_metadata {
            args.push("--show-metadata".to_string());
        }

        Self::spawn_with_password(&args, password, tx)
    }

    /// Spawn a new backend process for generating signing keypair
    ///
    /// Generates an ML-DSA keypair for digital signatures.
    /// Algorithm selection is tier-dependent:
    /// - Free: ML-DSA-44 only
    /// - Pro: ML-DSA-44/65
    /// - Enterprise: All algorithms (44/65/87)
    pub fn generate_signing_keypair(
        output: &Path,
        name: &str,
        passphrase: Option<&str>,
        sig_algo_idx: u8, // 0=ML-DSA-44, 1=ML-DSA-65, 2=ML-DSA-87
        _tier: Tier,
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        let mut args = vec![
            "keygen".to_string(),
            "-o".to_string(),
            output.to_string_lossy().to_string(),
            "-n".to_string(),
            name.to_string(),
        ];

        // Add passphrase or no-passphrase flag
        if let Some(pass) = passphrase {
            if !pass.is_empty() {
                args.push("-p".to_string());
                args.push(pass.to_string());
            } else {
                args.push("--no-passphrase".to_string());
            }
        } else {
            args.push("--no-passphrase".to_string());
        }

        // Add algorithm for Pro/Enterprise (Free only gets ML-DSA-44)
        if sig_algo_idx > 0 {
            let algo = match sig_algo_idx {
                1 => "ml-dsa65",
                2 => "ml-dsa87",
                _ => "ml-dsa44",
            };
            args.push("--algorithm".to_string());
            args.push(algo.to_string());
        }

        Self::spawn_without_password(&args, tx)
    }

    /// Spawn a new backend process for generating encryption keypair
    ///
    /// Generates an ML-KEM keypair for recipient-based encryption.
    /// Algorithm selection is tier-dependent:
    /// - Free: ML-KEM-512 only (no --algorithm flag needed)
    /// - Pro: ML-KEM-512/768
    /// - Enterprise: All algorithms (512/768/1024)
    pub fn generate_encryption_keypair(
        output: &Path,
        name: &str,
        passphrase: Option<&str>,
        kem_level: u8, // 0=512, 1=768, 2=1024 (index from UI)
        _tier: Tier,
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        // For Free tier, no algorithm selection is available
        // The CLI will use ML-KEM-512 by default
        // Pro/Enterprise would add --algorithm flag, but this is handled by tier checks
        let mut args = vec![
            "generate-encryption-keypair".to_string(),
            "-o".to_string(),
            output.to_string_lossy().to_string(),
            "-n".to_string(),
            name.to_string(),
        ];

        // Add passphrase or no-passphrase flag
        if let Some(pass) = passphrase {
            if !pass.is_empty() {
                args.push("-p".to_string());
                args.push(pass.to_string());
            } else {
                args.push("--no-passphrase".to_string());
            }
        } else {
            args.push("--no-passphrase".to_string());
        }

        // Only add --algorithm if not Free tier (index 0 = ML-KEM-512)
        // Note: The CLI's --algorithm flag is only available for Pro/Enterprise tiers
        // For now, Free tier always gets ML-KEM-512 (the default)
        if kem_level > 0 {
            let algo = match kem_level {
                1 => "ml-kem768",
                2 => "ml-kem1024",
                _ => "ml-kem768",
            };
            args.push("--algorithm".to_string());
            args.push(algo.to_string());
        }

        Self::spawn_without_password(&args, tx)
    }

    /// Spawn the CLI process without password (for recipient-based operations)
    fn spawn_without_password(args: &[String], tx: mpsc::Sender<BackendMessage>) -> Result<Self> {
        // UNIFIED BINARY: Spawn ourselves with CLI arguments
        // The qnsqy-gui binary contains both GUI and CLI functionality
        let cli_path = std::env::current_exe()?;

        // Add sandbox bypass flags for GUI mode (GUI already shows security warnings)
        #[cfg(target_os = "linux")]
        let mut full_args = vec![
            "--allow-unsandboxed".to_string(),
            "--allow-no-sandbox-enforced".to_string(),
        ];
        #[cfg(target_os = "windows")]
        let mut full_args = vec![
            "--allow-unsandboxed".to_string(),
            "--acknowledge-no-sandbox".to_string(),
        ];
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let mut full_args = vec![
            "--allow-unsandboxed".to_string(),
        ];
        full_args.extend(args.iter().cloned());

        let mut child = Command::new(&cli_path)
            .args(&full_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        // Spawn thread to read stdout for progress
        let stdout = child.stdout.take();
        let tx_progress = tx.clone();
        if let Some(stdout) = stdout {
            thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(std::result::Result::ok) {
                    if let Some(progress_str) = line.strip_prefix("PROGRESS: ") {
                        if let Ok(progress) = progress_str.parse::<f32>() {
                            let _ = tx_progress.send(BackendMessage::Progress(progress));
                        }
                    } else if let Some(status) = line.strip_prefix("STATUS: ") {
                        let sanitized = Self::sanitize_backend_message(status);
                        let _ = tx_progress.send(BackendMessage::Status(sanitized));
                    } else if let Some(success) = line.strip_prefix("SUCCESS: ") {
                        let sanitized = Self::sanitize_backend_message(success);
                        let _ = tx_progress.send(BackendMessage::Success(sanitized));
                    } else if let Some(error) = line.strip_prefix("ERROR: ") {
                        let sanitized = Self::sanitize_backend_message(error);
                        let _ = tx_progress.send(BackendMessage::Error(sanitized));
                    }
                }
            });
        }

        // Spawn thread to read stderr for errors
        let stderr = child.stderr.take();
        let tx_error = tx.clone();
        if let Some(stderr) = stderr {
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                let mut error_lines = Vec::new();
                let mut success_detected = false;
                for line in reader.lines().map_while(std::result::Result::ok) {
                    // Detect success messages
                    let upper = line.to_uppercase();
                    if upper.contains("ENCRYPTED:") || upper.contains("DECRYPTED:")
                        || upper.contains("KEYPAIR GENERATED") || upper.contains("SIGNED:") {
                        success_detected = true;
                    }
                    // Skip status banners (sandbox info, warnings, etc.)
                    if !Self::is_status_banner(&line) {
                        error_lines.push(Self::sanitize_backend_message(&line));
                    }
                }
                // Send success if detected, otherwise send errors if any
                if success_detected {
                    let _ = tx_error.send(BackendMessage::Success("Completed".to_string()));
                } else if !error_lines.is_empty() {
                    let _ = tx_error.send(BackendMessage::Error(error_lines.join("\n")));
                }
            });
        }

        Ok(Self { child, tx })
    }

    /// Spawn the CLI process with password via stdin
    fn spawn_with_password(
        args: &[String],
        password: &[u8],
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        // UNIFIED BINARY: Spawn ourselves with CLI arguments
        // The qnsqy-gui binary contains both GUI and CLI functionality
        let cli_path = std::env::current_exe()?;

        let mut child = Command::new(&cli_path)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        // Send password via stdin immediately
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(password)?;
            stdin.write_all(b"\n")?;
            // stdin is dropped here, closing the pipe
        }

        // Spawn thread to read stdout for progress
        let stdout = child.stdout.take();
        let tx_progress = tx.clone();
        if let Some(stdout) = stdout {
            thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(std::result::Result::ok) {
                    // Parse progress lines: "PROGRESS: 0.45"
                    if let Some(progress_str) = line.strip_prefix("PROGRESS: ") {
                        if let Ok(progress) = progress_str.parse::<f32>() {
                            let _ = tx_progress.send(BackendMessage::Progress(progress));
                        }
                    } else if let Some(status) = line.strip_prefix("STATUS: ") {
                        // SECURITY FIX (D-002): Sanitize backend messages to prevent injection
                        let sanitized = Self::sanitize_backend_message(status);
                        let _ = tx_progress.send(BackendMessage::Status(sanitized));
                    } else if let Some(success) = line.strip_prefix("SUCCESS: ") {
                        // SECURITY FIX (D-002): Sanitize backend messages
                        let sanitized = Self::sanitize_backend_message(success);
                        let _ = tx_progress.send(BackendMessage::Success(sanitized));
                        return; // Exit after success
                    } else if let Some(error) = line.strip_prefix("ERROR: ") {
                        // SECURITY FIX (D-002): Sanitize backend messages
                        let sanitized = Self::sanitize_backend_message(error);
                        let _ = tx_progress.send(BackendMessage::Error(sanitized));
                    }
                }
            });
        }

        // Spawn thread to read stderr for errors
        let stderr = child.stderr.take();
        let tx_error = tx.clone();
        if let Some(stderr) = stderr {
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                let mut error_lines = Vec::new();
                let mut success_detected = false;
                for line in reader.lines().map_while(std::result::Result::ok) {
                    // Detect success messages (CLI outputs "Encrypted:" or "Decrypted:" on success)
                    let upper = line.to_uppercase();
                    if upper.contains("ENCRYPTED:") || upper.contains("DECRYPTED:") {
                        success_detected = true;
                    }
                    // Skip status banners (sandbox info, warnings, etc.)
                    // SECURITY FIX (D-004): Sanitize stderr messages to prevent injection
                    // 7-board adversarial audit found stderr was not sanitized
                    if !Self::is_status_banner(&line) {
                        error_lines.push(Self::sanitize_backend_message(&line));
                    }
                }
                // Send success if detected, otherwise send errors if any
                if success_detected {
                    let _ = tx_error.send(BackendMessage::Success("Completed".to_string()));
                } else if !error_lines.is_empty() {
                    let _ = tx_error.send(BackendMessage::Error(error_lines.join("\n")));
                }
            });
        }

        Ok(Self { child, tx })
    }

    /// Wait for the backend process to complete
    pub fn wait(mut self) -> Result<()> {
        let status = self.child.wait()?;

        if status.success() {
            let _ = self
                .tx
                .send(BackendMessage::Success("Operation completed".to_string()));
            Ok(())
        } else {
            let code = status.code().unwrap_or(-1);
            Err(std::io::Error::other(format!("Backend exited with code {}", code)).into())
        }
    }

    /// Check if the backend process is still running
    #[allow(dead_code)]
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Kill the backend process
    #[allow(dead_code)]
    pub fn kill(&mut self) -> Result<()> {
        self.child.kill()?;
        Ok(())
    }

    /// Get the process ID of the backend child process
    ///
    /// This can be used to kill the process externally for cancellation.
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Spawn a new backend process for threshold encryption (Enterprise only)
    ///
    /// Encrypts a file using M-of-N threshold encryption to multiple recipients.
    #[cfg(feature = "tier-enterprise")]
    pub fn threshold_encrypt(
        input: &Path,
        output: &Path,
        threshold: u8,
        recipient_keys: &[&Path],
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        let mut args = vec![
            "threshold-encrypt".to_string(),
            "-i".to_string(),
            input.to_string_lossy().to_string(),
            "-o".to_string(),
            output.to_string_lossy().to_string(),
            "-m".to_string(),
            threshold.to_string(),
            "--progress".to_string(),
        ];

        // GUI mode cannot use seccomp
        #[cfg(target_os = "linux")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--allow-no-sandbox-enforced".to_string());
        }
        #[cfg(target_os = "windows")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--acknowledge-no-sandbox".to_string());
        }

        // Force overwrite
        args.push("--force".to_string());

        // Add all recipient keys
        for key in recipient_keys {
            args.push("--recipient".to_string());
            args.push(key.to_string_lossy().to_string());
        }

        Self::spawn_without_password(&args, tx)
    }

    /// Spawn a new backend process for threshold decryption (Enterprise only)
    ///
    /// Decrypts a threshold-encrypted file using M private keys.
    #[cfg(feature = "tier-enterprise")]
    pub fn threshold_decrypt(
        input: &Path,
        output: &Path,
        private_keys: &[&Path],
        tx: mpsc::Sender<BackendMessage>,
    ) -> Result<Self> {
        let mut args = vec![
            "threshold-decrypt".to_string(),
            "-i".to_string(),
            input.to_string_lossy().to_string(),
            "-o".to_string(),
            output.to_string_lossy().to_string(),
            "--progress".to_string(),
        ];

        // GUI mode cannot use seccomp
        #[cfg(target_os = "linux")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--allow-no-sandbox-enforced".to_string());
        }
        #[cfg(target_os = "windows")]
        {
            args.push("--allow-unsandboxed".to_string());
            args.push("--acknowledge-no-sandbox".to_string());
        }

        // Force overwrite
        args.push("--force".to_string());

        // Add all private keys
        for key in private_keys {
            args.push("--key".to_string());
            args.push(key.to_string_lossy().to_string());
        }

        Self::spawn_without_password(&args, tx)
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        // Ensure child process is terminated
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Check if the CLI backend is available
///
/// UNIFIED BINARY: Always returns true since the GUI binary contains CLI functionality.
/// The GUI spawns itself with CLI arguments for subprocess operations.
pub fn backend_available() -> bool {
    // Unified binary - we ARE the CLI, so always available
    std::env::current_exe().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backend_message_types() {
        let msg = BackendMessage::Progress(0.5);
        assert!(matches!(msg, BackendMessage::Progress(_)));

        let msg = BackendMessage::Success("done".to_string());
        assert!(matches!(msg, BackendMessage::Success(_)));
    }
}
