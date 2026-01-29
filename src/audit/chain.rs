//! Hash-chained audit log with signatures (Enterprise tier)
//!
//! # Security
//!
//! - All entries are cryptographically chained using BLAKE3
//! - Each entry includes a signature for non-repudiation
//! - Periodic checkpoints with aggregate signatures
//! - Tamper detection through hash chain verification

use crate::crypto::sign::{sign_data, verify_signature, SignatureAlgorithm};
use crate::error::{Error, Result};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::log::AuditAction;

/// Maximum size for audit entry details field (64 KB)
/// Prevents DoS through unbounded memory allocation
const MAX_DETAILS_SIZE: usize = 64 * 1024;

/// Maximum audit chain file size before rotation (100 MB)
const MAX_CHAIN_SIZE: u64 = 100 * 1024 * 1024;

/// Maximum number of rotated chain files to keep
const MAX_ROTATED_CHAINS: usize = 5;

/// Chain anchor domain separation string
/// SECURITY: This creates a deterministic anchor from the machine key
/// that prevents forgery of the first entry (can't fake prev_hash without machine key)
const CHAIN_ANCHOR_DOMAIN: &str = "qnsqy-audit-chain-anchor-v1";

/// Compute the chain anchor from machine key
/// SECURITY: This is the "previous hash" for entry 0, preventing forgery of the first entry
fn compute_chain_anchor(machine_key: &[u8; 32]) -> [u8; 32] {
    // SECURITY: Use BLAKE3's keyed hash mode (like HMAC but with BLAKE3)
    // Attacker cannot compute this without knowing machine_key
    // Note: blake3::keyed_hash provides the same security guarantees as HMAC
    *blake3::keyed_hash(machine_key, CHAIN_ANCHOR_DOMAIN.as_bytes()).as_bytes()
}

/// Chained audit entry (Enterprise tier)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainedEntry {
    /// Entry sequence number
    pub sequence: u64,
    /// Timestamp (Unix epoch nanoseconds for high precision)
    pub timestamp_ns: u128,
    /// Action type
    pub action: AuditAction,
    /// Optional file path (hashed for privacy)
    pub file_hash: Option<[u8; 32]>,
    /// Optional additional details
    pub details: Option<String>,
    /// Hash of previous entry (creates chain)
    pub prev_hash: [u8; 32],
    /// Merkle root of all previous entries (periodic checkpoint)
    pub checkpoint_root: Option<[u8; 32]>,
    /// Signature algorithm used
    pub sig_algorithm: u8,
    /// Signature over entry data (before this field)
    pub signature: Vec<u8>,
}

impl ChainedEntry {
    /// Create a new chained entry
    pub fn new(
        sequence: u64,
        action: AuditAction,
        file_path: Option<&Path>,
        details: Option<String>,
        prev_hash: [u8; 32],
        checkpoint_root: Option<[u8; 32]>,
        signing_key: &[u8],
        algorithm: SignatureAlgorithm,
    ) -> Result<Self> {
        let timestamp_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);

        let file_hash = file_path.map(|p| {
            let path_bytes = p.to_string_lossy();
            *blake3::hash(path_bytes.as_bytes()).as_bytes()
        });

        // Create entry without signature first
        let mut entry = Self {
            sequence,
            timestamp_ns,
            action,
            file_hash,
            details,
            prev_hash,
            checkpoint_root,
            sig_algorithm: algorithm.to_tag(),
            signature: Vec::new(),
        };

        // Sign the entry data
        let data_to_sign = entry.data_for_signing();
        let signature = sign_data(signing_key, &data_to_sign, algorithm)?;
        entry.signature = signature;

        Ok(entry)
    }

    /// Get data to be signed (excludes signature field)
    fn data_for_signing(&self) -> Vec<u8> {
        let mut data = Vec::new();

        data.extend_from_slice(&self.sequence.to_le_bytes());
        data.extend_from_slice(&self.timestamp_ns.to_le_bytes());
        data.push(self.action as u8);

        if let Some(hash) = &self.file_hash {
            data.push(1);
            data.extend_from_slice(hash);
        } else {
            data.push(0);
        }

        if let Some(details) = &self.details {
            let detail_bytes = details.as_bytes();
            data.extend_from_slice(&(detail_bytes.len() as u32).to_le_bytes());
            data.extend_from_slice(detail_bytes);
        } else {
            data.extend_from_slice(&0u32.to_le_bytes());
        }

        data.extend_from_slice(&self.prev_hash);

        if let Some(checkpoint) = &self.checkpoint_root {
            data.push(1);
            data.extend_from_slice(checkpoint);
        } else {
            data.push(0);
        }

        data.push(self.sig_algorithm);

        data
    }

    /// Compute hash of this entry (includes signature)
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        let mut data = self.data_for_signing();
        data.extend_from_slice(&(self.signature.len() as u32).to_le_bytes());
        data.extend_from_slice(&self.signature);
        *blake3::hash(&data).as_bytes()
    }

    /// Verify the signature on this entry
    pub fn verify_signature(&self, public_key: &[u8]) -> Result<bool> {
        let algorithm = SignatureAlgorithm::from_tag(self.sig_algorithm)?;
        let data = self.data_for_signing();
        verify_signature(public_key, &data, &self.signature, algorithm)
    }

    /// Serialize to bytes
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.data_for_signing();
        bytes.extend_from_slice(&(self.signature.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    /// Deserialize from bytes
    #[allow(deprecated)]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 + 16 + 1 + 1 + 4 + 32 + 1 + 1 + 4 {
            return Err(Error::AuditLogCorrupted);
        }

        let mut pos = 0;

        let sequence = u64::from_le_bytes(
            bytes[pos..pos + 8]
                .try_into()
                .map_err(|_| Error::AuditLogCorrupted)?,
        );
        pos += 8;

        let timestamp_ns = u128::from_le_bytes(
            bytes[pos..pos + 16]
                .try_into()
                .map_err(|_| Error::AuditLogCorrupted)?,
        );
        pos += 16;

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
        pos += 32;

        let checkpoint_root = if bytes[pos] == 1 {
            pos += 1;
            let root: [u8; 32] = bytes[pos..pos + 32]
                .try_into()
                .map_err(|_| Error::AuditLogCorrupted)?;
            pos += 32;
            Some(root)
        } else {
            pos += 1;
            None
        };

        let sig_algorithm = bytes[pos];
        pos += 1;

        let sig_len_u32 = u32::from_le_bytes(
            bytes[pos..pos + 4]
                .try_into()
                .map_err(|_| Error::AuditLogCorrupted)?,
        );
        pos += 4;

        // SECURITY: Validate signature length to prevent DoS via memory exhaustion
        // Max ML-DSA-87 signature is 4627 bytes, use 10000 as reasonable limit
        // Also check for truncation on 32-bit platforms
        if sig_len_u32 > 10_000 {
            return Err(Error::AuditLogCorrupted);
        }
        let sig_len = sig_len_u32 as usize;

        if pos + sig_len > bytes.len() {
            return Err(Error::AuditLogCorrupted);
        }

        let signature = bytes[pos..pos + sig_len].to_vec();

        Ok(Self {
            sequence,
            timestamp_ns,
            action,
            file_hash,
            details,
            prev_hash,
            checkpoint_root,
            sig_algorithm,
            signature,
        })
    }
}

/// Checkpoint interval (entries between checkpoints)
const CHECKPOINT_INTERVAL: u64 = 100;

/// Hash-chained audit log (Enterprise tier)
pub struct AuditChain {
    /// Log file path
    path: PathBuf,
    /// Encryption key (derived from machine key)
    encryption_key: [u8; 32],
    /// Signing key
    signing_key: Vec<u8>,
    /// Public key for verification
    public_key: Vec<u8>,
    /// Signature algorithm
    algorithm: SignatureAlgorithm,
    /// Current sequence number
    sequence: u64,
    /// Hash of last entry (for chaining)
    last_hash: [u8; 32],
    /// Chain anchor (HMAC of machine key - used as prev_hash for entry 0)
    /// SECURITY: Prevents forgery of the first entry
    chain_anchor: [u8; 32],
    /// Merkle tree for checkpoints
    checkpoint_hashes: Vec<[u8; 32]>,
}

impl Drop for AuditChain {
    fn drop(&mut self) {
        // SECURITY: Wipe sensitive key material on drop
        use crate::security::secure_wipe;
        secure_wipe(&mut self.encryption_key);
        secure_wipe(&mut self.signing_key);
        secure_wipe(&mut self.chain_anchor);
    }
}

impl AuditChain {
    /// Create or open an audit chain
    pub fn open(
        path: &Path,
        machine_key: &[u8; 32],
        signing_key: Vec<u8>,
        public_key: Vec<u8>,
        algorithm: SignatureAlgorithm,
    ) -> Result<Self> {
        // Derive encryption key
        let encryption_key = blake3::derive_key("qnsqy-audit-chain-v1", machine_key);

        // SECURITY: Compute chain anchor - this is the "prev_hash" for entry 0
        // Prevents forgery of the first entry since attacker can't compute this without machine_key
        let chain_anchor = compute_chain_anchor(machine_key);

        let mut chain = Self {
            path: path.to_path_buf(),
            encryption_key,
            signing_key,
            public_key,
            algorithm,
            sequence: 0,
            // SECURITY: Initialize with anchor, not zeros
            last_hash: chain_anchor,
            chain_anchor,
            checkpoint_hashes: Vec::new(),
        };

        // Read existing entries to get state
        if path.exists() {
            chain.read_state()?;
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

        Ok(chain)
    }

    /// Read state from existing log
    fn read_state(&mut self) -> Result<()> {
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

            if let Ok(entry) = self.decrypt_entry(&line) {
                self.checkpoint_hashes.push(entry.hash());
                self.sequence = entry.sequence + 1;
                self.last_hash = entry.hash();
            }
        }

        Ok(())
    }

    /// Encrypt an entry for storage
    fn encrypt_entry(&self, entry: &ChainedEntry) -> Result<String> {
        let plaintext = entry.to_bytes();

        // Generate random nonce
        let mut nonce_bytes = [0u8; 12];
        getrandom::getrandom(&mut nonce_bytes).map_err(|_| Error::CryptoInternal)?;

        let cipher =
            Aes256Gcm::new_from_slice(&self.encryption_key).map_err(|_| Error::CryptoInternal)?;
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
    fn decrypt_entry(&self, encoded: &str) -> Result<ChainedEntry> {
        use base64::{engine::general_purpose::STANDARD, Engine};

        let combined = STANDARD
            .decode(encoded)
            .map_err(|_| Error::AuditLogCorrupted)?;

        if combined.len() < 12 + 16 {
            return Err(Error::AuditLogCorrupted);
        }

        let (nonce_bytes, ciphertext) = combined.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);

        let cipher =
            Aes256Gcm::new_from_slice(&self.encryption_key).map_err(|_| Error::CryptoInternal)?;

        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| Error::AuditLogCorrupted)?;

        ChainedEntry::from_bytes(&plaintext)
    }

    /// Compute Merkle root for checkpoint
    fn compute_checkpoint_root(&mut self) -> Option<[u8; 32]> {
        if self.checkpoint_hashes.is_empty() {
            return None;
        }

        // Simple Merkle root computation - take ownership to avoid clone
        let mut hashes = std::mem::take(&mut self.checkpoint_hashes);

        while hashes.len() > 1 {
            let mut next_level = Vec::with_capacity((hashes.len() + 1) / 2);

            for chunk in hashes.chunks(2) {
                let mut combined = Vec::with_capacity(64);
                combined.extend_from_slice(&chunk[0]);
                if chunk.len() > 1 {
                    combined.extend_from_slice(&chunk[1]);
                } else {
                    combined.extend_from_slice(&chunk[0]);
                }
                next_level.push(*blake3::hash(&combined).as_bytes());
            }

            hashes = next_level;
        }

        Some(hashes[0])
    }

    /// Verify all rotated chain files and return the last entry hash
    /// SECURITY FIX (5-BOARD-AUDIT-004): Cross-file verification for rotated chains
    fn verify_rotated_files(&self) -> Result<Option<[u8; 32]>> {
        // Collect all rotated files in order (oldest to newest)
        let mut rotated_files: Vec<PathBuf> = Vec::new();
        for i in (1..=MAX_ROTATED_CHAINS).rev() {
            let rotated_path = self.path.with_extension(format!("chain.{}", i));
            if rotated_path.exists() {
                rotated_files.push(rotated_path);
            }
        }

        if rotated_files.is_empty() {
            return Ok(None);
        }

        // Verify each rotated file in order, maintaining chain continuity
        let mut expected_prev_hash = self.chain_anchor;

        for rotated_path in &rotated_files {
            let file = File::open(rotated_path).map_err(|e| Error::IoPath {
                path: rotated_path.clone(),
                source: e,
            })?;

            let reader = BufReader::new(file);

            for line in reader.lines() {
                let line = line.map_err(|e| Error::Io(e))?;
                if line.is_empty() {
                    continue;
                }

                let entry = self.decrypt_entry(&line)?;

                // Verify chain continuity (except for the very first entry which uses anchor)
                if entry.sequence == 0 {
                    if entry.prev_hash != self.chain_anchor {
                        return Err(Error::AuditLogCorrupted);
                    }
                } else if entry.prev_hash != expected_prev_hash {
                    return Err(Error::AuditLogCorrupted);
                }

                // Verify signature
                if !entry.verify_signature(&self.public_key)? {
                    return Err(Error::AuditLogCorrupted);
                }

                expected_prev_hash = entry.hash();
            }
        }

        Ok(Some(expected_prev_hash))
    }

    /// Check if chain rotation is needed and perform it
    fn rotate_if_needed(&mut self) -> Result<()> {
        // Check current file size
        let metadata = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(_) => return Ok(()), // File doesn't exist yet, no rotation needed
        };

        if metadata.len() < MAX_CHAIN_SIZE {
            return Ok(());
        }

        // Rotate existing chains (audit.chain.4 -> audit.chain.5, etc.)
        for i in (1..MAX_ROTATED_CHAINS).rev() {
            let old_path = self.path.with_extension(format!("chain.{}", i));
            let new_path = self.path.with_extension(format!("chain.{}", i + 1));
            if old_path.exists() {
                let _ = std::fs::rename(&old_path, &new_path);
            }
        }

        // Rotate current chain to .chain.1
        let rotated_path = self.path.with_extension("chain.1");
        std::fs::rename(&self.path, &rotated_path).map_err(|e| Error::IoPath {
            path: self.path.clone(),
            source: e,
        })?;

        // Create new empty chain file
        File::create(&self.path).map_err(|e| Error::IoPath {
            path: self.path.clone(),
            source: e,
        })?;

        // Reset state for new chain while maintaining chain continuity
        // SECURITY: Do NOT reset last_hash to zeros - this would break the chain
        // and allow an attacker to forge entries after rotation.
        // We preserve:
        // - sequence: maintains global ordering across rotations
        // - last_hash: maintains chain continuity (first entry in new file links to last entry in rotated file)
        // We only clear checkpoint_hashes since we're starting a new checkpoint period
        self.checkpoint_hashes.clear();

        Ok(())
    }

    /// Log an action with signature
    pub fn log(
        &mut self,
        action: AuditAction,
        file_path: Option<&Path>,
        details: Option<String>,
    ) -> Result<()> {
        // Check if rotation is needed before logging
        self.rotate_if_needed()?;

        // Check if this is a checkpoint entry
        let checkpoint_root = if self.sequence > 0 && self.sequence % CHECKPOINT_INTERVAL == 0 {
            self.compute_checkpoint_root()
        } else {
            None
        };

        let entry = ChainedEntry::new(
            self.sequence,
            action,
            file_path,
            details,
            self.last_hash,
            checkpoint_root,
            &self.signing_key,
            self.algorithm,
        )?;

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
        let entry_hash = entry.hash();
        self.checkpoint_hashes.push(entry_hash);
        self.last_hash = entry_hash;
        self.sequence += 1;

        Ok(())
    }

    /// Verify the entire chain including rotated files
    /// SECURITY FIX (5-BOARD-AUDIT-004): Implement cross-file verification for rotated chains
    pub fn verify(&self) -> Result<ChainVerificationResult> {
        // First, verify all rotated files to get the expected prev_hash for the current file
        let rotated_last_hash = self.verify_rotated_files()?;

        let file = File::open(&self.path).map_err(|e| Error::IoPath {
            path: self.path.clone(),
            source: e,
        })?;

        let reader = BufReader::new(file);
        let mut lines = reader.lines().peekable();

        // Read first entry to determine starting sequence (handles post-rotation chains)
        let first_entry = loop {
            match lines.next() {
                Some(Ok(line)) if !line.is_empty() => break self.decrypt_entry(&line)?,
                Some(Ok(_)) => continue, // Skip empty lines
                Some(Err(e)) => return Err(Error::Io(e)),
                None => {
                    // Empty file is valid
                    return Ok(ChainVerificationResult {
                        valid: true,
                        entries_verified: 0,
                        error: None,
                        rotated_files_verified: rotated_last_hash.is_some(),
                    });
                }
            }
        };

        // SECURITY FIX (5-BOARD-AUDIT-004): For rotated chains, verify against the
        // last hash from the rotated file chain, not trusting the prev_hash blindly
        let mut expected_prev_hash = if first_entry.sequence == 0 {
            // Fresh chain - verify against anchor
            self.chain_anchor
        } else if let Some(rotated_hash) = rotated_last_hash {
            // SECURITY: Verify the first entry's prev_hash matches the last entry of rotated files
            if first_entry.prev_hash != rotated_hash {
                return Ok(ChainVerificationResult {
                    valid: false,
                    entries_verified: 0,
                    error: Some(
                        "Chain continuity broken: first entry prev_hash doesn't match rotated file"
                            .to_string(),
                    ),
                    rotated_files_verified: true,
                });
            }
            rotated_hash
        } else {
            // No rotated files found but sequence > 0 - this is suspicious
            // Could be deleted rotated files (potential tampering)
            return Ok(ChainVerificationResult {
                valid: false,
                entries_verified: 0,
                error: Some(
                    "Rotated chain detected but no rotated files found - possible tampering"
                        .to_string(),
                ),
                rotated_files_verified: false,
            });
        };
        let mut expected_sequence = first_entry.sequence;
        let mut entries_verified = 0u64;
        let mut checkpoint_hashes: Vec<[u8; 32]> = Vec::new();

        // Verify the first entry we already read
        if first_entry.sequence == 0 && first_entry.prev_hash != expected_prev_hash {
            return Ok(ChainVerificationResult {
                valid: false,
                entries_verified: 0,
                error: Some("First entry prev_hash doesn't match chain anchor".to_string()),
                rotated_files_verified: true,
            });
        }

        if !first_entry.verify_signature(&self.public_key)? {
            return Ok(ChainVerificationResult {
                valid: false,
                entries_verified: 0,
                error: Some("Invalid signature at first entry".to_string()),
                rotated_files_verified: true,
            });
        }

        checkpoint_hashes.push(first_entry.hash());
        expected_prev_hash = first_entry.hash();
        expected_sequence += 1;
        entries_verified += 1;

        for line in lines {
            let line = line.map_err(|e| Error::Io(e))?;
            if line.is_empty() {
                continue;
            }

            let entry = self.decrypt_entry(&line)?;

            // Verify sequence
            if entry.sequence != expected_sequence {
                return Ok(ChainVerificationResult {
                    valid: false,
                    entries_verified,
                    error: Some(format!(
                        "Sequence mismatch at entry {}: expected {}, got {}",
                        entries_verified, expected_sequence, entry.sequence
                    )),
                    rotated_files_verified: true,
                });
            }

            // Verify chain
            if entry.prev_hash != expected_prev_hash {
                return Ok(ChainVerificationResult {
                    valid: false,
                    entries_verified,
                    error: Some(format!("Chain broken at entry {}", entries_verified)),
                    rotated_files_verified: true,
                });
            }

            // Verify signature
            if !entry.verify_signature(&self.public_key)? {
                return Ok(ChainVerificationResult {
                    valid: false,
                    entries_verified,
                    error: Some(format!("Invalid signature at entry {}", entries_verified)),
                    rotated_files_verified: true,
                });
            }

            // Verify checkpoint if present
            if let Some(checkpoint_root) = entry.checkpoint_root {
                // Compute expected checkpoint root
                let mut hashes = checkpoint_hashes.clone();
                while hashes.len() > 1 {
                    let mut next_level = Vec::new();
                    for chunk in hashes.chunks(2) {
                        let mut combined = Vec::new();
                        combined.extend_from_slice(&chunk[0]);
                        if chunk.len() > 1 {
                            combined.extend_from_slice(&chunk[1]);
                        } else {
                            combined.extend_from_slice(&chunk[0]);
                        }
                        next_level.push(*blake3::hash(&combined).as_bytes());
                    }
                    hashes = next_level;
                }

                if !hashes.is_empty() && hashes[0] != checkpoint_root {
                    return Ok(ChainVerificationResult {
                        valid: false,
                        entries_verified,
                        error: Some(format!("Invalid checkpoint at entry {}", entries_verified)),
                        rotated_files_verified: true,
                    });
                }
            }

            checkpoint_hashes.push(entry.hash());
            expected_prev_hash = entry.hash();
            expected_sequence += 1;
            entries_verified += 1;
        }

        Ok(ChainVerificationResult {
            valid: true,
            entries_verified,
            error: None,
            rotated_files_verified: true,
        })
    }

    /// Read all entries
    pub fn read_all(&self) -> Result<Vec<ChainedEntry>> {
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

    /// Export audit log for external verification
    pub fn export(&self, output_path: &Path) -> Result<()> {
        let entries = self.read_all()?;

        let mut file = File::create(output_path).map_err(|e| Error::IoPath {
            path: output_path.to_path_buf(),
            source: e,
        })?;

        // Write header
        writeln!(file, "# QNSQY Audit Chain Export").map_err(|e| Error::Io(e))?;
        writeln!(file, "# Public Key: {}", hex::encode(&self.public_key))
            .map_err(|e| Error::Io(e))?;
        writeln!(file, "# Algorithm: {:?}", self.algorithm).map_err(|e| Error::Io(e))?;
        writeln!(file, "# Entries: {}", entries.len()).map_err(|e| Error::Io(e))?;
        writeln!(file).map_err(|e| Error::Io(e))?;

        // Write entries in verifiable format
        for entry in entries {
            writeln!(
                file,
                "{}|{}|{:?}|{}|{}|{}",
                entry.sequence,
                entry.timestamp_ns,
                entry.action,
                hex::encode(entry.prev_hash),
                hex::encode(entry.hash()),
                hex::encode(&entry.signature)
            )
            .map_err(|e| Error::Io(e))?;
        }

        file.sync_all().map_err(|e| Error::Io(e))?;

        Ok(())
    }
}

/// Result of chain verification
#[derive(Debug)]
pub struct ChainVerificationResult {
    /// Whether the chain is valid
    pub valid: bool,
    /// Number of entries verified
    pub entries_verified: u64,
    /// Error message if invalid
    pub error: Option<String>,
    /// Whether rotated files were verified
    /// SECURITY FIX (5-BOARD-AUDIT-004): Track cross-file verification
    pub rotated_files_verified: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sign::generate_signing_keypair;

    /// Stack size for ML-DSA operations (8 MB)
    /// ML-DSA uses large internal matrices that can overflow the default 2MB test stack
    const TEST_STACK_SIZE: usize = 8 * 1024 * 1024;

    #[test]
    fn test_chained_entry_serialization() {
        // Run in thread with larger stack to avoid ML-DSA stack overflow
        std::thread::Builder::new()
            .stack_size(TEST_STACK_SIZE)
            .spawn(|| {
                // Generate test keypair
                let (signing_key, public_key) =
                    generate_signing_keypair(SignatureAlgorithm::MlDsa44).unwrap();

                let entry = ChainedEntry::new(
                    42,
                    AuditAction::EncryptComplete,
                    Some(Path::new("/test/file.txt")),
                    Some("Test details".to_string()),
                    [0xAB; 32],
                    None,
                    &signing_key,
                    SignatureAlgorithm::MlDsa44,
                )
                .unwrap();

                let bytes = entry.to_bytes();
                let restored = ChainedEntry::from_bytes(&bytes).unwrap();

                assert_eq!(restored.sequence, 42);
                assert_eq!(restored.action, AuditAction::EncryptComplete);
                assert!(restored.file_hash.is_some());
                assert_eq!(restored.details, Some("Test details".to_string()));
                assert_eq!(restored.prev_hash, [0xAB; 32]);

                // Verify signature
                assert!(restored.verify_signature(&public_key).unwrap());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn test_audit_chain() {
        // Run in thread with larger stack to avoid ML-DSA stack overflow
        std::thread::Builder::new()
            .stack_size(TEST_STACK_SIZE)
            .spawn(|| {
                let temp_dir = tempfile::tempdir().unwrap();
                let chain_path = temp_dir.path().join("audit.chain");
                let machine_key = [0x42u8; 32];

                // Generate keypair
                let (signing_key, public_key) =
                    generate_signing_keypair(SignatureAlgorithm::MlDsa44).unwrap();

                // Create chain and add entries
                {
                    let mut chain = AuditChain::open(
                        &chain_path,
                        &machine_key,
                        signing_key.clone(),
                        public_key.clone(),
                        SignatureAlgorithm::MlDsa44,
                    )
                    .unwrap();

                    chain.log(AuditAction::AppStart, None, None).unwrap();
                    chain
                        .log(
                            AuditAction::EncryptComplete,
                            Some(Path::new("/test.txt")),
                            Some("Success".to_string()),
                        )
                        .unwrap();
                    chain.log(AuditAction::AppShutdown, None, None).unwrap();
                }

                // Reopen and verify
                {
                    let chain = AuditChain::open(
                        &chain_path,
                        &machine_key,
                        signing_key,
                        public_key,
                        SignatureAlgorithm::MlDsa44,
                    )
                    .unwrap();

                    let result = chain.verify().unwrap();
                    assert!(result.valid);
                    assert_eq!(result.entries_verified, 3);

                    let entries = chain.read_all().unwrap();
                    assert_eq!(entries.len(), 3);
                    assert_eq!(entries[0].action, AuditAction::AppStart);
                    assert_eq!(entries[1].action, AuditAction::EncryptComplete);
                    assert_eq!(entries[2].action, AuditAction::AppShutdown);
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
