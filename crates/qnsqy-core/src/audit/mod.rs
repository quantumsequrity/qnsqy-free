//! Audit logging for Pro and Enterprise tiers
//!
//! # Security Levels
//!
//! - Free: No audit logging
//! - Pro: Append-only encrypted log files
//! - Enterprise: Hash-chained log with signature verification
//!
//! # Usage
//!
//! ```ignore
//! let mut logger = AuditLogger::new(tier, &machine_key)?;
//! logger.log_action(AuditAction::EncryptStart, Some(&file_path), None)?;
//! // ... perform operation ...
//! logger.log_action(AuditAction::EncryptComplete, Some(&file_path), None)?;
//! ```

pub mod chain;
pub mod log;
pub mod siem;

pub use chain::{AuditChain, ChainedEntry};
pub use log::{AuditAction, AuditEntry, AuditLog};
pub use siem::{ExportFormat, ExportOptions, SiemExporter};

use crate::config::Tier;
use crate::crypto::sign::{generate_signing_keypair, SignatureAlgorithm};
use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

/// Get the default audit log path
fn audit_log_path() -> Result<PathBuf> {
    let config_dir = dirs::config_dir().ok_or(Error::ConfigDirNotFound)?;
    Ok(config_dir.join("qnsqy").join("audit.log"))
}

/// Get the default audit chain path
fn audit_chain_path() -> Result<PathBuf> {
    let config_dir = dirs::config_dir().ok_or(Error::ConfigDirNotFound)?;
    Ok(config_dir.join("qnsqy").join("audit.chain"))
}

/// Get the audit keypair path
fn audit_keypair_path() -> Result<PathBuf> {
    let config_dir = dirs::config_dir().ok_or(Error::ConfigDirNotFound)?;
    Ok(config_dir.join("qnsqy").join("audit.keys"))
}

/// Unified audit logger for all tiers
pub enum AuditLogger {
    /// No audit logging (Free tier)
    None,
    /// Pro tier append-only log
    Pro(AuditLog),
    /// Enterprise tier hash chain
    Enterprise(Box<AuditChain>),
}

impl AuditLogger {
    /// Create audit logger for the given tier
    ///
    /// # Arguments
    ///
    /// * `tier` - The product tier
    /// * `machine_key` - Machine-specific key for encryption
    ///
    /// # Errors
    ///
    /// Returns error if the audit log cannot be opened or created
    pub fn new(tier: Tier, machine_key: &[u8; 32]) -> Result<Self> {
        match tier {
            Tier::Free => Ok(Self::None),
            Tier::Pro => {
                let path = audit_log_path()?;
                let log = AuditLog::open(&path, machine_key)?;
                Ok(Self::Pro(log))
            }
            Tier::Enterprise => {
                // For Enterprise, we need signing keys
                let keypair_path = audit_keypair_path()?;
                let (signing_key, public_key) = if keypair_path.exists() {
                    // Load existing keypair
                    load_audit_keypair(&keypair_path, machine_key)?
                } else {
                    // Generate new keypair
                    let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa44)?;
                    save_audit_keypair(&keypair_path, &sk, &pk, machine_key)?;
                    (sk, pk)
                };

                let path = audit_chain_path()?;
                let chain = AuditChain::open(
                    &path,
                    machine_key,
                    signing_key,
                    public_key,
                    SignatureAlgorithm::MlDsa44,
                )?;
                Ok(Self::Enterprise(Box::new(chain)))
            }
        }
    }

    /// Log an action
    ///
    /// # Arguments
    ///
    /// * `action` - The action to log
    /// * `file_path` - Optional file path (will be hashed for privacy)
    /// * `details` - Optional additional details
    pub fn log_action(
        &mut self,
        action: AuditAction,
        file_path: Option<&Path>,
        details: Option<String>,
    ) -> Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Pro(log) => log.log(action, file_path, details),
            Self::Enterprise(chain) => chain.log(action, file_path, details),
        }
    }

    /// Log encryption started
    pub fn log_encrypt_start(&mut self, file_path: &Path) -> Result<()> {
        self.log_action(AuditAction::EncryptStart, Some(file_path), None)
    }

    /// Log encryption completed
    pub fn log_encrypt_complete(&mut self, file_path: &Path) -> Result<()> {
        self.log_action(AuditAction::EncryptComplete, Some(file_path), None)
    }

    /// Log encryption failed
    pub fn log_encrypt_failed(&mut self, file_path: &Path, error: &str) -> Result<()> {
        self.log_action(
            AuditAction::EncryptFailed,
            Some(file_path),
            Some(error.to_string()),
        )
    }

    /// Log decryption started
    pub fn log_decrypt_start(&mut self, file_path: &Path) -> Result<()> {
        self.log_action(AuditAction::DecryptStart, Some(file_path), None)
    }

    /// Log decryption completed
    pub fn log_decrypt_complete(&mut self, file_path: &Path) -> Result<()> {
        self.log_action(AuditAction::DecryptComplete, Some(file_path), None)
    }

    /// Log decryption failed
    pub fn log_decrypt_failed(&mut self, file_path: &Path, error: &str) -> Result<()> {
        self.log_action(
            AuditAction::DecryptFailed,
            Some(file_path),
            Some(error.to_string()),
        )
    }

    /// Log wrong password attempt
    pub fn log_wrong_password(&mut self, file_path: &Path) -> Result<()> {
        self.log_action(AuditAction::WrongPassword, Some(file_path), None)
    }

    /// Log file shredded
    pub fn log_shred(&mut self, file_path: &Path) -> Result<()> {
        self.log_action(AuditAction::Shred, Some(file_path), None)
    }

    /// Log rekey operation
    pub fn log_rekey(&mut self, file_path: &Path) -> Result<()> {
        self.log_action(AuditAction::Rekey, Some(file_path), None)
    }

    /// Log rate limit triggered
    pub fn log_rate_limited(&mut self) -> Result<()> {
        self.log_action(AuditAction::RateLimited, None, None)
    }

    /// Log application started
    pub fn log_app_start(&mut self) -> Result<()> {
        self.log_action(AuditAction::AppStart, None, None)
    }

    /// Log application shutdown
    pub fn log_app_shutdown(&mut self) -> Result<()> {
        self.log_action(AuditAction::AppShutdown, None, None)
    }

    /// Verify audit log integrity
    pub fn verify(&self) -> Result<bool> {
        match self {
            Self::None => Ok(true),
            Self::Pro(log) => log.verify(),
            Self::Enterprise(chain) => {
                let result = chain.verify()?;
                Ok(result.valid)
            }
        }
    }

    /// Read all audit entries
    pub fn read_all(&self) -> Result<Vec<AuditEntry>> {
        match self {
            Self::None => Ok(Vec::new()),
            Self::Pro(log) => log.read_all(),
            Self::Enterprise(chain) => {
                // Convert ChainedEntry to AuditEntry
                let entries = chain.read_all()?;
                Ok(entries
                    .into_iter()
                    .map(|e| AuditEntry {
                        sequence: e.sequence,
                        timestamp: (e.timestamp_ns / 1_000_000_000) as u64, // ns to seconds
                        action: e.action,
                        file_hash: e.file_hash,
                        details: e.details,
                        prev_hash: e.prev_hash,
                    })
                    .collect())
            }
        }
    }

    /// Get entries after a timestamp
    pub fn entries_after(&self, timestamp: u64) -> Result<Vec<AuditEntry>> {
        match self {
            Self::None => Ok(Vec::new()),
            Self::Pro(log) => log.entries_after(timestamp),
            Self::Enterprise(chain) => {
                let entries = chain.read_all()?;
                let timestamp_ns = (timestamp as u128) * 1_000_000_000;
                Ok(entries
                    .into_iter()
                    .filter(|e| e.timestamp_ns > timestamp_ns)
                    .map(|e| AuditEntry {
                        sequence: e.sequence,
                        timestamp: (e.timestamp_ns / 1_000_000_000) as u64,
                        action: e.action,
                        file_hash: e.file_hash,
                        details: e.details,
                        prev_hash: e.prev_hash,
                    })
                    .collect())
            }
        }
    }

    /// Get security-relevant events only
    pub fn security_events(&self) -> Result<Vec<AuditEntry>> {
        match self {
            Self::None => Ok(Vec::new()),
            Self::Pro(log) => log.security_events(),
            Self::Enterprise(chain) => {
                let entries = chain.read_all()?;
                Ok(entries
                    .into_iter()
                    .filter(|e| e.action.is_security_relevant())
                    .map(|e| AuditEntry {
                        sequence: e.sequence,
                        timestamp: (e.timestamp_ns / 1_000_000_000) as u64,
                        action: e.action,
                        file_hash: e.file_hash,
                        details: e.details,
                        prev_hash: e.prev_hash,
                    })
                    .collect())
            }
        }
    }

    /// Check if audit logging is enabled
    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Load audit keypair from encrypted file
fn load_audit_keypair(path: &Path, machine_key: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>)> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };

    let encrypted = std::fs::read(path).map_err(|e| Error::IoPath {
        path: path.to_path_buf(),
        source: e,
    })?;

    if encrypted.len() < 12 + 16 {
        return Err(Error::AuditLogCorrupted);
    }

    let key = blake3::derive_key("qnsqy-audit-keypair-v1", machine_key);
    let (nonce_bytes, ciphertext) = encrypted.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::CryptoInternal)?;
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| Error::AuditLogCorrupted)?;

    // Parse: 4 bytes sk_len, sk, 4 bytes pk_len, pk
    if plaintext.len() < 8 {
        return Err(Error::AuditLogCorrupted);
    }

    let sk_len_bytes: [u8; 4] = plaintext
        .get(0..4)
        .ok_or(Error::AuditLogCorrupted)?
        .try_into()
        .map_err(|_| Error::AuditLogCorrupted)?;
    let sk_len = u32::from_le_bytes(sk_len_bytes) as usize;

    if plaintext.len() < 4 + sk_len + 4 {
        return Err(Error::AuditLogCorrupted);
    }

    let signing_key = plaintext
        .get(4..4 + sk_len)
        .ok_or(Error::AuditLogCorrupted)?
        .to_vec();

    let pk_len_bytes: [u8; 4] = plaintext
        .get(4 + sk_len..8 + sk_len)
        .ok_or(Error::AuditLogCorrupted)?
        .try_into()
        .map_err(|_| Error::AuditLogCorrupted)?;
    let pk_len = u32::from_le_bytes(pk_len_bytes) as usize;

    if plaintext.len() < 8 + sk_len + pk_len {
        return Err(Error::AuditLogCorrupted);
    }

    let public_key = plaintext
        .get(8 + sk_len..8 + sk_len + pk_len)
        .ok_or(Error::AuditLogCorrupted)?
        .to_vec();

    Ok((signing_key, public_key))
}

/// Save audit keypair to encrypted file
fn save_audit_keypair(
    path: &Path,
    signing_key: &[u8],
    public_key: &[u8],
    machine_key: &[u8; 32],
) -> Result<()> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };

    // Ensure parent directory exists
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::IoPath {
            path: parent.to_path_buf(),
            source: e,
        })?;
    }

    // Build plaintext: 4 bytes sk_len, sk, 4 bytes pk_len, pk
    let mut plaintext = Vec::new();
    plaintext.extend_from_slice(&(signing_key.len() as u32).to_le_bytes());
    plaintext.extend_from_slice(signing_key);
    plaintext.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
    plaintext.extend_from_slice(public_key);

    // Encrypt
    let key = blake3::derive_key("qnsqy-audit-keypair-v1", machine_key);
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| Error::CryptoInternal)?;

    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::CryptoInternal)?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_slice())
        .map_err(|_| Error::CryptoInternal)?;

    // Combine and write
    let mut encrypted = Vec::with_capacity(12 + ciphertext.len());
    encrypted.extend_from_slice(&nonce_bytes);
    encrypted.extend_from_slice(&ciphertext);

    // Write atomically
    let temp_path = path.with_extension("tmp");
    std::fs::write(&temp_path, &encrypted).map_err(|e| Error::IoPath {
        path: temp_path.clone(),
        source: e,
    })?;

    std::fs::rename(&temp_path, path).map_err(|e| Error::IoPath {
        path: path.to_path_buf(),
        source: e,
    })?;

    // Set restrictive permissions (owner-only read/write) on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, perms).map_err(|e| Error::IoPath {
            path: path.to_path_buf(),
            source: e,
        })?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_logger_none() {
        let mut logger = AuditLogger::None;
        let path = Path::new("/test/file.txt");
        assert!(logger.log_encrypt_start(path).is_ok());
        assert!(logger.log_encrypt_complete(path).is_ok());
        assert!(logger.verify().unwrap());
    }

    #[test]
    fn test_audit_logger_pro() {
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("audit.log");
        let machine_key = [0x42u8; 32];

        let log = AuditLog::open(&log_path, &machine_key).unwrap();
        let mut logger = AuditLogger::Pro(log);

        let path = Path::new("/test/file.txt");
        assert!(logger.log_encrypt_start(path).is_ok());
        assert!(logger.log_encrypt_complete(path).is_ok());
        assert!(logger.verify().unwrap());
    }
}
