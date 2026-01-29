//! Append-only audit log (Pro tier)
//!
//! # Security
//!
//! - All entries are encrypted with a machine-derived key
//! - Log file is append-only (new entries added to end)
//! - Entries include cryptographic binding to previous entry (hash chain)
//!
//! # Timestamp Limitation (Security Advisory BE-H-001)
//!
//! **WARNING**: Timestamps use wall-clock time (SystemTime), NOT monotonic clock.
//!
//! Wall-clock time CAN be manipulated by attackers with:
//! - Root/Administrator access
//! - Hardware clock access (BIOS/UEFI)
//! - NTP spoofing (if NTP is used without authentication)
//!
//! ## Impact
//!
//! An attacker with elevated privileges could:
//! - Set the clock back to hide the true time of malicious operations
//! - Set the clock forward to make audit entries appear stale
//! - Create false alibi by manipulating timestamps
//!
//! ## Mitigations
//!
//! For **Pro tier**: Accept this limitation; hash chain still detects tampering/deletion.
//!
//! For **Enterprise tier** with compliance requirements (PCI-DSS, HIPAA, SOX):
//! - Use RFC 3161 Timestamp Authority (TSA) for cryptographic timestamps
//! - Configure authenticated NTP (NTS - Network Time Security, RFC 8915)
//! - Use external SIEM with independent timestamps
//! - Store logs on immutable/append-only storage (S3 Object Lock, WORM drives)
//!
//! ## Implementation Note
//!
//! The hash chain DOES provide tamper evidence for:
//! - Entry deletion (chain breaks)
//! - Entry modification (hash mismatch)
//! - Entry reordering (sequence/prev_hash mismatch)
//!
//! It does NOT protect against:
//! - Timestamp manipulation before entry creation
//! - Complete log replacement (if machine key is compromised)

use crate::error::{Error, Result};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};

/// Maximum size for audit entry details field (64 KB)
/// Prevents DoS through unbounded memory allocation
const MAX_DETAILS_SIZE: usize = 64 * 1024;

/// Maximum audit log file size before rotation (100 MB)
const MAX_LOG_SIZE: u64 = 100 * 1024 * 1024;

/// Maximum number of rotated log files to keep
const MAX_ROTATED_LOGS: usize = 5;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Audit action types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditAction {
    /// File encryption started
    EncryptStart,
    /// File encryption completed
    EncryptComplete,
    /// File encryption failed
    EncryptFailed,
    /// File decryption started
    DecryptStart,
    /// File decryption completed
    DecryptComplete,
    /// File decryption failed
    DecryptFailed,
    /// Wrong password attempt
    WrongPassword,
    /// File shredded
    Shred,
    /// Key generation
    KeyGen,
    /// Key import
    KeyImport,
    /// Key export
    KeyExport,
    /// Signature created
    Sign,
    /// Signature verified
    Verify,
    /// Signature verification failed
    VerifyFailed,
    /// Application started
    AppStart,
    /// Application shutdown
    AppShutdown,
    /// Rate limit triggered
    RateLimited,
    /// Legacy: Debugger detection (removed as security theater)
    /// Kept only for backward compatibility when reading old audit logs.
    #[doc(hidden)]
    #[deprecated(
        since = "6.0.0",
        note = "Removed as security theater - not logged in new versions"
    )]
    DebuggerDetected,
    /// Legacy: Integrity check failure (removed as security theater)
    /// Kept only for backward compatibility when reading old audit logs.
    #[doc(hidden)]
    #[deprecated(
        since = "6.0.0",
        note = "Removed as security theater - not logged in new versions"
    )]
    IntegrityFailed,
    /// Password changed (rekey)
    Rekey,
    /// Batch encryption
    BatchEncrypt,
    /// Batch decryption
    BatchDecrypt,
    /// Secret split into shares (M-of-N)
    SecretSplit,
    /// Secret combined from shares (M-of-N)
    SecretCombine,
}

impl AuditAction {
    /// Get human-readable description
    #[must_use]
    #[allow(deprecated)]
    pub const fn description(self) -> &'static str {
        match self {
            Self::EncryptStart => "Encryption started",
            Self::EncryptComplete => "Encryption completed",
            Self::EncryptFailed => "Encryption failed",
            Self::DecryptStart => "Decryption started",
            Self::DecryptComplete => "Decryption completed",
            Self::DecryptFailed => "Decryption failed",
            Self::WrongPassword => "Wrong password attempt",
            Self::Shred => "File securely deleted",
            Self::KeyGen => "Key generated",
            Self::KeyImport => "Key imported",
            Self::KeyExport => "Key exported",
            Self::Sign => "File signed",
            Self::Verify => "Signature verified",
            Self::VerifyFailed => "Signature verification failed",
            Self::AppStart => "Application started",
            Self::AppShutdown => "Application shutdown",
            Self::RateLimited => "Rate limit triggered",
            #[allow(deprecated)]
            Self::DebuggerDetected => "[Legacy] Debugger detected",
            #[allow(deprecated)]
            Self::IntegrityFailed => "[Legacy] Integrity check failed",
            Self::Rekey => "Password changed",
            Self::BatchEncrypt => "Batch encryption",
            Self::BatchDecrypt => "Batch decryption",
            Self::SecretSplit => "Secret split into shares",
            Self::SecretCombine => "Secret combined from shares",
        }
    }

    /// Check if this is a security-relevant action
    #[must_use]
    #[allow(deprecated)]
    pub const fn is_security_relevant(self) -> bool {
        matches!(
            self,
            Self::WrongPassword | Self::RateLimited | Self::VerifyFailed // Note: DebuggerDetected and IntegrityFailed were removed as security theater
        )
    }
}

/// Audit log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Entry sequence number
    pub sequence: u64,
    /// Timestamp (Unix epoch seconds)
    pub timestamp: u64,
    /// Action type
    pub action: AuditAction,
    /// Optional file path (hashed for privacy)
    pub file_hash: Option<[u8; 32]>,
    /// Optional additional details
    pub details: Option<String>,
    /// Previous entry hash (for chain integrity)
    pub prev_hash: [u8; 32],
}

impl AuditEntry {
    /// Create a new entry
    ///
    /// # Panics
    ///
    /// This function does not panic. If system time is before UNIX epoch
    /// (which indicates a severely misconfigured or compromised system),
    /// we log a warning and use timestamp 0.
    pub fn new(
        sequence: u64,
        action: AuditAction,
        file_path: Option<&Path>,
        details: Option<String>,
        prev_hash: [u8; 32],
    ) -> Self {
        // SECURITY FIX (BE-H-002): Log warning instead of silently using 0
        // A timestamp of 0 (1970-01-01) indicates either:
        // - System time before UNIX epoch (misconfigured clock)
        // - Time went backwards (clock manipulation or NTP issue)
        let timestamp = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(e) => {
                // Log warning - this should never happen on a properly configured system
                // If it does, it may indicate clock manipulation by an attacker
                eprintln!(
                    "[SECURITY WARNING] System time is before UNIX epoch ({:?}). \
                     This may indicate clock misconfiguration or manipulation. \
                     Using timestamp 0 for audit entry.",
                    e.duration()
                );
                0
            }
        };

        let file_hash = file_path.map(|p| {
            let path_bytes = p.to_string_lossy();
            *blake3::hash(path_bytes.as_bytes()).as_bytes()
        });

        Self {
            sequence,
            timestamp,
            action,
            file_hash,
            details,
            prev_hash,
        }
    }

    /// Compute hash of this entry
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        let serialized = self.to_bytes();
        *blake3::hash(&serialized).as_bytes()
    }

    /// Serialize to bytes
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        // Simple binary serialization
        let mut bytes = Vec::new();

        bytes.extend_from_slice(&self.sequence.to_le_bytes());
        bytes.extend_from_slice(&self.timestamp.to_le_bytes());
        bytes.push(self.action as u8);

        if let Some(hash) = &self.file_hash {
            bytes.push(1);
            bytes.extend_from_slice(hash);
        } else {
            bytes.push(0);
        }

        if let Some(details) = &self.details {
            let detail_bytes = details.as_bytes();
            bytes.extend_from_slice(&(detail_bytes.len() as u32).to_le_bytes());
            bytes.extend_from_slice(detail_bytes);
        } else {
            bytes.extend_from_slice(&0u32.to_le_bytes());
        }

        bytes.extend_from_slice(&self.prev_hash);

        bytes
    }

    /// Deserialize from bytes
    #[allow(deprecated)]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 + 8 + 1 + 1 + 4 + 32 {
            return Err(Error::AuditLogCorrupted);
        }

        let mut pos = 0;

        let sequence = u64::from_le_bytes(
            bytes[pos..pos + 8]
                .try_into()
                .map_err(|_| Error::AuditLogCorrupted)?,
        );
        pos += 8;

        let timestamp = u64::from_le_bytes(
            bytes[pos..pos + 8]
                .try_into()
                .map_err(|_| Error::AuditLogCorrupted)?,
        );
        pos += 8;

        let action = match bytes[pos] {
            0 => AuditAction::EncryptStart,
            1 => AuditAction::EncryptComplete,
            2 => AuditAction::EncryptFailed,
            3 => AuditAction::DecryptStart,
            4 => AuditAction::DecryptComplete,
            5 => AuditAction::DecryptFailed,
            6 => AuditAction::WrongPassword,
            7 => AuditAction::Shred,
            8 => AuditAction::KeyGen,
            9 => AuditAction::KeyImport,
            10 => AuditAction::KeyExport,
            11 => AuditAction::Sign,
            12 => AuditAction::Verify,
            13 => AuditAction::VerifyFailed,
            14 => AuditAction::AppStart,
            15 => AuditAction::AppShutdown,
            16 => AuditAction::RateLimited,
            17 => AuditAction::DebuggerDetected,
            18 => AuditAction::IntegrityFailed,
            19 => AuditAction::Rekey,
            20 => AuditAction::BatchEncrypt,
            21 => AuditAction::BatchDecrypt,
            22 => AuditAction::SecretSplit,
            23 => AuditAction::SecretCombine,
            _ => return Err(Error::AuditLogCorrupted),
        };
        pos += 1;

        let file_hash = if bytes[pos] == 1 {
            pos += 1;
            let hash: [u8; 32] = bytes[pos..pos + 32]
                .try_into()
                .map_err(|_| Error::AuditLogCorrupted)?;
            pos += 32;
            Some(hash)
        } else {
            pos += 1;
            None
        };

        let details_len = u32::from_le_bytes(
            bytes[pos..pos + 4]
                .try_into()
                .map_err(|_| Error::AuditLogCorrupted)?,
        ) as usize;
        pos += 4;

        let details = if details_len > 0 {
            // Prevent DoS through unbounded memory allocation
            if details_len > MAX_DETAILS_SIZE {
                return Err(Error::AuditLogCorrupted);
            }
            if pos + details_len > bytes.len() {
                return Err(Error::AuditLogCorrupted);
            }
            let detail_str = String::from_utf8(bytes[pos..pos + details_len].to_vec())
                .map_err(|_| Error::AuditLogCorrupted)?;
            pos += details_len;
            Some(detail_str)
        } else {
            None
        };

        if pos + 32 > bytes.len() {
            return Err(Error::AuditLogCorrupted);
        }

        let prev_hash: [u8; 32] = bytes[pos..pos + 32]
            .try_into()
            .map_err(|_| Error::AuditLogCorrupted)?;

        Ok(Self {
            sequence,
            timestamp,
            action,
            file_hash,
            details,
            prev_hash,
        })
    }
}

/// Append-only audit log (Pro tier)
pub struct AuditLog {
    /// Log file path
    path: PathBuf,
    /// Encryption key (derived from machine key)
    key: [u8; 32],
    /// Current sequence number
    sequence: u64,
    /// Hash of last entry (for chaining)
    last_hash: [u8; 32],
}

impl Drop for AuditLog {
    fn drop(&mut self) {
        // SECURITY: Wipe encryption key on drop
        use crate::security::secure_wipe;
        secure_wipe(&mut self.key);
    }
}

impl AuditLog {
    /// Create or open an audit log
    pub fn open(path: &Path, machine_key: &[u8; 32]) -> Result<Self> {
        // Derive log-specific key
        let key = blake3::derive_key("qnsqy-audit-log-v1", machine_key);

        // SECURITY: Use keyed hash anchor instead of zeros for chain integrity
        // This prevents first entry forgery without the machine key
        let anchor_hash = *blake3::keyed_hash(&key, b"qnsqy-audit-log-anchor-v1").as_bytes();

        let mut log = Self {
            path: path.to_path_buf(),
            key,
            sequence: 0,
            last_hash: anchor_hash,
        };

        // Read existing entries to get state
        if path.exists() {
            log.read_last_entry()?;
        } else {
            // Create parent directory
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| Error::IoPath {
                    path: parent.to_path_buf(),
                    source: e,
                })?;
            }

            // Create empty file
            File::create(path).map_err(|e| Error::IoPath {
                path: path.to_path_buf(),
                source: e,
            })?;
        }

        Ok(log)
    }

    /// Read the last entry to get current state
    fn read_last_entry(&mut self) -> Result<()> {
        let file = File::open(&self.path).map_err(|e| Error::IoPath {
            path: self.path.clone(),
            source: e,
        })?;

        let reader = BufReader::new(file);

        for line in reader.lines() {
            let line = line.map_err(|e| Error::Io(e))?;
            if line.is_empty() {
                continue;
            }

            // Decrypt and parse entry
            if let Ok(entry) = self.decrypt_entry(&line) {
                self.sequence = entry.sequence + 1;
                self.last_hash = entry.hash();
            }
        }

        Ok(())
    }

    /// Encrypt an entry for storage
    fn encrypt_entry(&self, entry: &AuditEntry) -> Result<String> {
        let plaintext = entry.to_bytes();

        // Generate random nonce
        let mut nonce_bytes = [0u8; 12];
        getrandom::getrandom(&mut nonce_bytes).map_err(|_| Error::CryptoInternal)?;

        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| Error::CryptoInternal)?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_slice())
            .map_err(|_| Error::CryptoInternal)?;

        // Combine nonce + ciphertext and base64 encode
        let mut combined = Vec::with_capacity(12 + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);

        use base64::{engine::general_purpose::STANDARD, Engine};
        Ok(STANDARD.encode(&combined))
    }

    /// Decrypt an entry from storage
    fn decrypt_entry(&self, encoded: &str) -> Result<AuditEntry> {
        use base64::{engine::general_purpose::STANDARD, Engine};

        let combined = STANDARD
            .decode(encoded)
            .map_err(|_| Error::AuditLogCorrupted)?;

        if combined.len() < 12 + 16 {
            return Err(Error::AuditLogCorrupted);
        }

        let (nonce_bytes, ciphertext) = combined.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);

        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| Error::CryptoInternal)?;

        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| Error::AuditLogCorrupted)?;

        AuditEntry::from_bytes(&plaintext)
    }

    /// Check if log rotation is needed and perform it
    fn rotate_if_needed(&mut self) -> Result<()> {
        // Check current file size
        let metadata = std::fs::metadata(&self.path).map_err(|e| Error::IoPath {
            path: self.path.clone(),
            source: e,
        })?;

        if metadata.len() < MAX_LOG_SIZE {
            return Ok(());
        }

        // Rotate existing logs (audit.log.4 -> audit.log.5, etc.)
        for i in (1..MAX_ROTATED_LOGS).rev() {
            let old_path = self.path.with_extension(format!("log.{}", i));
            let new_path = self.path.with_extension(format!("log.{}", i + 1));
            if old_path.exists() {
                let _ = std::fs::rename(&old_path, &new_path);
            }
        }

        // Rotate current log to .log.1
        let rotated_path = self.path.with_extension("log.1");
        std::fs::rename(&self.path, &rotated_path).map_err(|e| Error::IoPath {
            path: self.path.clone(),
            source: e,
        })?;

        // Create new empty log file
        File::create(&self.path).map_err(|e| Error::IoPath {
            path: self.path.clone(),
            source: e,
        })?;

        // SECURITY FIX (BE-C-001): Preserve last_hash across rotations to maintain
        // cryptographic chain integrity. Previously, chain was reset on rotation,
        // allowing replacement of rotated files without detection.
        //
        // Chain continuity: new_log_entry_1.prev_hash == old_log_last_entry.hash
        // This ensures all rotated log files form a single tamper-evident chain.
        //
        // NOTE: We preserve both sequence and last_hash for cross-file verification.
        // Verification must check: rotated_file.last_entry.hash == current_file.first_entry.prev_hash
        //
        // self.last_hash is NOT reset - chain continues from previous file's last entry

        Ok(())
    }

    /// Log an action
    pub fn log(
        &mut self,
        action: AuditAction,
        file_path: Option<&Path>,
        details: Option<String>,
    ) -> Result<()> {
        // Check if rotation is needed before logging
        self.rotate_if_needed()?;

        let entry = AuditEntry::new(self.sequence, action, file_path, details, self.last_hash);

        // Encrypt entry
        let encrypted = self.encrypt_entry(&entry)?;

        // Append to file
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.path)
            .map_err(|e| Error::IoPath {
                path: self.path.clone(),
                source: e,
            })?;

        let mut writer = BufWriter::new(file);
        writeln!(writer, "{}", encrypted).map_err(|e| Error::Io(e))?;
        writer.flush().map_err(|e| Error::Io(e))?;

        // Sync to disk
        writer.get_ref().sync_all().map_err(|e| Error::Io(e))?;

        // Update state
        self.last_hash = entry.hash();
        self.sequence += 1;

        Ok(())
    }

    /// Verify log integrity
    pub fn verify(&self) -> Result<bool> {
        let file = File::open(&self.path).map_err(|e| Error::IoPath {
            path: self.path.clone(),
            source: e,
        })?;

        let reader = BufReader::new(file);
        // SECURITY: Use keyed anchor hash for chain verification
        let mut expected_prev_hash =
            *blake3::keyed_hash(&self.key, b"qnsqy-audit-log-anchor-v1").as_bytes();
        let mut expected_sequence = 0u64;

        for line in reader.lines() {
            let line = line.map_err(|e| Error::Io(e))?;
            if line.is_empty() {
                continue;
            }

            let entry = self.decrypt_entry(&line)?;

            // Verify sequence
            if entry.sequence != expected_sequence {
                return Ok(false);
            }

            // Verify chain
            if entry.prev_hash != expected_prev_hash {
                return Ok(false);
            }

            expected_prev_hash = entry.hash();
            expected_sequence += 1;
        }

        Ok(true)
    }

    /// Read all entries
    pub fn read_all(&self) -> Result<Vec<AuditEntry>> {
        let file = File::open(&self.path).map_err(|e| Error::IoPath {
            path: self.path.clone(),
            source: e,
        })?;

        let reader = BufReader::new(file);
        let mut entries = Vec::new();

        for line in reader.lines() {
            let line = line.map_err(|e| Error::Io(e))?;
            if line.is_empty() {
                continue;
            }

            let entry = self.decrypt_entry(&line)?;
            entries.push(entry);
        }

        Ok(entries)
    }

    /// Get entries after a timestamp
    pub fn entries_after(&self, timestamp: u64) -> Result<Vec<AuditEntry>> {
        let entries = self.read_all()?;
        Ok(entries
            .into_iter()
            .filter(|e| e.timestamp > timestamp)
            .collect())
    }

    /// Get security-relevant entries
    pub fn security_events(&self) -> Result<Vec<AuditEntry>> {
        let entries = self.read_all()?;
        Ok(entries
            .into_iter()
            .filter(|e| e.action.is_security_relevant())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entry_serialization() {
        let entry = AuditEntry::new(
            42,
            AuditAction::EncryptComplete,
            Some(Path::new("/test/file.txt")),
            Some("Test details".to_string()),
            [0xAB; 32],
        );

        let bytes = entry.to_bytes();
        let restored = AuditEntry::from_bytes(&bytes).unwrap();

        assert_eq!(restored.sequence, 42);
        assert_eq!(restored.action, AuditAction::EncryptComplete);
        assert!(restored.file_hash.is_some());
        assert_eq!(restored.details, Some("Test details".to_string()));
        assert_eq!(restored.prev_hash, [0xAB; 32]);
    }

    #[test]
    fn test_audit_log() {
        let temp_dir = tempfile::tempdir().unwrap();
        let log_path = temp_dir.path().join("audit.log");
        let machine_key = [0x42u8; 32];

        // Create log and add entries
        {
            let mut log = AuditLog::open(&log_path, &machine_key).unwrap();
            log.log(AuditAction::AppStart, None, None).unwrap();
            log.log(
                AuditAction::EncryptComplete,
                Some(Path::new("/test.txt")),
                Some("Success".to_string()),
            )
            .unwrap();
            log.log(AuditAction::AppShutdown, None, None).unwrap();
        }

        // Reopen and verify
        {
            let log = AuditLog::open(&log_path, &machine_key).unwrap();
            assert!(log.verify().unwrap());

            let entries = log.read_all().unwrap();
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[0].action, AuditAction::AppStart);
            assert_eq!(entries[1].action, AuditAction::EncryptComplete);
            assert_eq!(entries[2].action, AuditAction::AppShutdown);
        }
    }

    #[test]
    fn test_action_security_relevant() {
        assert!(AuditAction::WrongPassword.is_security_relevant());
        assert!(AuditAction::RateLimited.is_security_relevant());
        assert!(AuditAction::VerifyFailed.is_security_relevant());
        assert!(!AuditAction::EncryptComplete.is_security_relevant());
        // Note: DebuggerDetected and IntegrityFailed removed as security theater
    }
}
