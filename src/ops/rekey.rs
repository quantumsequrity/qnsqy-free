//! File rekeying operation
//!
//! # Security
//!
//! Rekeying allows changing the password on an encrypted file without
//! fully decrypting and re-encrypting the data. This is achieved through
//! a two-layer key architecture:
//!
//! 1. **Key Encryption Key (KEK)**: Derived from user password via Argon2id + HKDF
//! 2. **Data Encryption Key (DEK)**: Random key used to encrypt actual file data
//!
//! The DEK is "wrapped" (encrypted) with the KEK and stored in the encrypted header.
//! During rekeying:
//!
//! 1. Derive keys from old password (old KEK)
//! 2. Decrypt header with old KEK
//! 3. Unwrap DEK using old KEK
//! 4. Generate new salt and derive new keys (new KEK)
//! 5. Rewrap DEK with new KEK
//! 6. Re-encrypt header with new KEK
//! 7. Update fixed header (salt, key commitment)
//!
//! The encrypted data chunks remain unchanged because they are encrypted
//! with the DEK, not the password-derived KEK.
//!
//! # Availability
//!
//! This feature is available only on the Enterprise tier.

use crate::config::Tier;
use crate::crypto::aead::{AeadAlgorithm, AeadContext};
use crate::crypto::argon2::{check_memory_available, derive_master_secret, Argon2Config};
use crate::crypto::commitment::{compute_key_commitment, ConfirmationBlock};
use crate::crypto::dek::{unwrap_dek, unwrap_kem_sk, wrap_dek, wrap_kem_sk};
use crate::crypto::hkdf::{derive_chunk_nonce, derive_chunk_nonce_xchacha, derive_keys};
use crate::crypto::kem::{decapsulate, KemAlgorithm, KemCiphertext, KemKeyPair};
use crate::crypto::random::generate_salt;
use crate::error::{Error, Result};
use crate::format::chunk::ChunkInfo;
use crate::format::header::{
    EncryptedHeaderContents, FixedHeader, DATA_MARKER, FIXED_HEADER_SIZE, MAX_ENCRYPTED_HEADER_SIZE,
};
use crate::format::merkle::MerkleTree;
use crate::security::cleanup::TempFileGuard;
use crate::security::constant_time::constant_time_compare;
use crate::security::safe_math::checked_add;
use crate::security::safe_math::u64_to_usize;
use crate::security::SecretVec;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

/// Options for the rekey operation
pub struct RekeyOptions {
    /// Path to the encrypted file
    pub file_path: PathBuf,
    /// Tier for the operation
    pub tier: Tier,
    /// Custom Argon2 config (Enterprise only)
    pub argon2_config: Option<Argon2Config>,
}

/// Progress callback type
pub type RekeyProgress = Box<dyn Fn(u64, u64) + Send>;

/// Rekey an encrypted file with a new password
///
/// # Arguments
///
/// * `old_password` - Current password
/// * `new_password` - New password to set
/// * `options` - Rekey options
/// * `progress` - Optional progress callback
///
/// # Errors
///
/// Returns error if:
/// - File cannot be opened
/// - Old password is incorrect
/// - Header is corrupted
/// - Feature not available for tier
///
/// # Security
///
/// This operation is **atomic** and crash-safe:
/// 1. Creates a temporary file with new header + copied data
/// 2. Syncs temp file to disk
/// 3. Atomically renames temp file over original
///
/// If interrupted at any point, the original file remains intact.
/// Chunks are encrypted with DEK, not password-derived key, so only
/// the header needs to be rewritten.
pub fn rekey(
    old_password: SecretVec,
    new_password: SecretVec,
    options: RekeyOptions,
    progress: Option<RekeyProgress>,
) -> Result<()> {
    // Check tier supports rekeying
    if !options.tier.supports_rekey() {
        return Err(Error::FeatureNotAvailable);
    }

    // === Phase 1: Read and validate original file ===

    // Get file size for progress reporting
    let file_metadata = std::fs::metadata(&options.file_path).map_err(|e| Error::IoPath {
        path: options.file_path.clone(),
        source: e,
    })?;
    let total_file_size = file_metadata.len();

    let mut file = File::open(&options.file_path).map_err(|e| Error::IoPath {
        path: options.file_path.clone(),
        source: e,
    })?;

    // Read fixed header
    let mut fixed_header_bytes = [0u8; FIXED_HEADER_SIZE];
    file.read_exact(&mut fixed_header_bytes)
        .map_err(|e| Error::IoPath {
            path: options.file_path.clone(),
            source: e,
        })?;

    let fixed_header = FixedHeader::from_bytes(&fixed_header_bytes)?;

    // Derive keys from old password using params from fixed header
    // This avoids chicken-and-egg: params are in unencrypted fixed header
    let old_argon2_config = Argon2Config {
        memory_kb: fixed_header.argon2_memory_kb,
        iterations: u32::from(fixed_header.argon2_iterations),
        parallelism: u32::from(fixed_header.argon2_parallelism),
    };

    let old_master = derive_master_secret(
        old_password.expose(),
        &fixed_header.salt,
        &old_argon2_config,
    )?;
    // CRITICAL: Use audit_enabled=false here because encryption always derives
    // password_keys with false (line 144 in encrypt.rs), and key_commitment is
    // computed from those password_keys. Using true here would cause mismatch.
    let old_keys = derive_keys(old_master.clone(), &fixed_header.salt, false)?;

    // Verify key commitment (confirms password is correct)
    let old_commitment =
        compute_key_commitment(old_keys.commitment.expose(), old_keys.encryption.expose());

    if !constant_time_compare(&old_commitment, &fixed_header.key_commitment) {
        return Err(Error::WrongPassword);
    }

    // Read encrypted header
    let encrypted_header_len =
        u64_to_usize(fixed_header.encrypted_header_len, "encrypted_header_len")?;
    let mut encrypted_header = vec![0u8; encrypted_header_len];
    file.read_exact(&mut encrypted_header)
        .map_err(|e| Error::IoPath {
            path: options.file_path.clone(),
            source: e,
        })?;

    // Skip padding to MAC position
    let padding = MAX_ENCRYPTED_HEADER_SIZE.saturating_sub(encrypted_header_len);
    if padding > 0 {
        let mut skip = vec![0u8; padding];
        file.read_exact(&mut skip).map_err(|e| Error::IoPath {
            path: options.file_path.clone(),
            source: e,
        })?;
    }

    // Read header MAC
    let mut stored_mac = [0u8; 32];
    file.read_exact(&mut stored_mac)
        .map_err(|e| Error::IoPath {
            path: options.file_path.clone(),
            source: e,
        })?;

    // Verify header MAC
    let mut mac_input = Vec::new();
    mac_input.extend_from_slice(&fixed_header_bytes);
    mac_input.extend_from_slice(&encrypted_header);
    let computed_mac = blake3::keyed_hash(old_keys.header.expose(), &mac_input);

    if !constant_time_compare(computed_mac.as_bytes(), &stored_mac) {
        return Err(Error::HeaderMacInvalid);
    }

    // Remember where the data starts (after header MAC)
    let data_start = file.stream_position().map_err(|e| Error::IoPath {
        path: options.file_path.clone(),
        source: e,
    })?;

    // Decrypt header using KEK (keys.encryption)
    let aead_algo = AeadAlgorithm::from_tag(fixed_header.aead_tag)?;
    let old_aead = AeadContext::new(aead_algo, old_keys.encryption.clone());

    let header_nonce = match aead_algo {
        AeadAlgorithm::Aes256Gcm => derive_chunk_nonce(old_keys.nonce.expose(), u64::MAX)?.to_vec(),
        AeadAlgorithm::XChaCha20Poly1305 => {
            derive_chunk_nonce_xchacha(old_keys.nonce.expose(), u64::MAX)?.to_vec()
        }
    };

    let header_plaintext = old_aead
        .decrypt(&header_nonce, &encrypted_header, &[])
        .map_err(|_| Error::CorruptedHeader)?;

    // Deserialize header contents
    let mut header_contents = EncryptedHeaderContents::deserialize(&header_plaintext)?;

    // === Phase 1.4: Derive keys for DEK operations (with KEM if used) ===
    // The DEK is wrapped with combined keys (password + KEM) for KEM files,
    // or with password-derived keys for non-KEM files. We need to derive
    // the correct keys to unwrap the DEK.
    let kem_algorithm = KemAlgorithm::from_tag(fixed_header.kem_tag)?;

    // This will hold the KEM shared secret for reuse with new password
    let kem_shared_secret = if kem_algorithm != KemAlgorithm::None {
        // Unwrap KEM secret key with password_keys
        let wrapped_kem_sk = header_contents
            .wrapped_kem_sk
            .as_ref()
            .ok_or(Error::CorruptedHeader)?;
        let full_kem_sk = unwrap_kem_sk(wrapped_kem_sk, old_keys.encryption.expose())?;

        // Split ML-KEM secret and X25519 secret for hybrid algorithms
        let (ml_kem_sk, x25519_secret) = if kem_algorithm.is_hybrid() {
            let ml_kem_sk_size = match kem_algorithm {
                KemAlgorithm::MlKem512X25519Hybrid => 1632,
                KemAlgorithm::MlKem768X25519Hybrid => 2400,
                KemAlgorithm::MlKem1024X25519Hybrid => 3168,
                _ => return Err(Error::CryptoInternal),
            };
            if full_kem_sk.len() != ml_kem_sk_size + 32 {
                return Err(Error::CorruptedHeader);
            }
            let ml_sk = full_kem_sk[..ml_kem_sk_size].to_vec();
            let x25519_sk: [u8; 32] = full_kem_sk[ml_kem_sk_size..]
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?;
            (ml_sk, Some(x25519_sk))
        } else {
            (full_kem_sk, None)
        };

        // Reconstruct KEM keypair for decapsulation
        let kem_keypair = KemKeyPair {
            algorithm: kem_algorithm,
            public_key_bytes: Vec::new(), // Not needed for decapsulation
            secret_key_bytes: crate::security::SecretVec::new(ml_kem_sk),
            x25519_secret,
        };

        // Reconstruct KEM ciphertext
        let kem_ct = header_contents
            .kem_ciphertext
            .as_ref()
            .ok_or(Error::CorruptedHeader)?;
        let kem_ciphertext = KemCiphertext {
            algorithm: kem_algorithm,
            ml_kem_ciphertext: kem_ct.clone(),
            x25519_ephemeral: header_contents.x25519_ephemeral,
        };

        // Decapsulate to recover shared secret
        Some(decapsulate(&kem_keypair, &kem_ciphertext)?)
    } else {
        None
    };

    // Derive old_final_keys for DEK unwrapping
    let old_final_keys = if let Some(ref kem_ss) = kem_shared_secret {
        // Combine password secret with KEM shared secret
        let mut hasher = blake3::Hasher::new_derive_key("qnsqy-hybrid-key-v1");
        hasher.update(old_master.expose());
        hasher.update(kem_ss.expose());
        let combined_secret = crate::security::SecretBytes::new(*hasher.finalize().as_bytes());
        derive_keys(
            combined_secret,
            &fixed_header.salt,
            options.tier.has_audit(),
        )?
    } else {
        // No KEM - derive keys directly from password
        derive_keys(old_master, &fixed_header.salt, options.tier.has_audit())?
    };

    // === Phase 1.5: Verify Merkle root before proceeding ===
    // SECURITY: This prevents rekeying a corrupted file, which would
    // "legitimize" corrupt data with a new password. We must verify
    // integrity BEFORE making any changes.

    // Read data marker
    let mut marker = [0u8; 4];
    file.read_exact(&mut marker).map_err(|e| Error::IoPath {
        path: options.file_path.clone(),
        source: e,
    })?;
    if marker != DATA_MARKER {
        return Err(Error::CorruptedHeader);
    }

    // Calculate chunk info
    let chunk_size = header_contents.chunk_size;
    let total_chunks = header_contents.total_chunks;
    let chunk_info = ChunkInfo::calculate(fixed_header.original_file_size, chunk_size)?;
    if chunk_info.total_chunks != total_chunks {
        return Err(Error::CorruptedHeader);
    }

    // Verify all chunks against stored Merkle root
    let merkle_capacity = u64_to_usize(total_chunks, "merkle_capacity")?;
    let mut merkle = MerkleTree::with_capacity(merkle_capacity);

    for chunk_index in 0..total_chunks {
        // Calculate expected ciphertext size
        let ciphertext_size = if let Some(ref sizes) = header_contents.chunk_ciphertext_sizes {
            let chunk_idx = u64_to_usize(chunk_index, "chunk_index")?;
            *sizes
                .get(chunk_idx)
                .ok_or_else(|| Error::CorruptedChunk { index: chunk_index })? as usize
        } else {
            let this_chunk_plaintext_size = chunk_info.size_of_chunk(chunk_index);
            u64_to_usize(
                checked_add(this_chunk_plaintext_size, 16, "ct_size")?,
                "ct_usize",
            )?
        };

        // Read ciphertext + tag
        let mut ciphertext_with_tag = vec![0u8; ciphertext_size];
        file.read_exact(&mut ciphertext_with_tag)
            .map_err(|e| Error::IoPath {
                path: options.file_path.clone(),
                source: e,
            })?;

        // Split for Merkle computation
        let tag_start = ciphertext_with_tag.len().saturating_sub(16);
        let ciphertext = &ciphertext_with_tag[..tag_start];
        let tag: [u8; 16] = ciphertext_with_tag[tag_start..]
            .try_into()
            .map_err(|_| Error::CorruptedChunk { index: chunk_index })?;

        // Add to Merkle tree
        merkle.add_chunk(chunk_index, ciphertext, &tag);
    }

    // Verify Merkle root matches stored value (constant-time)
    if !merkle.verify_root(&header_contents.merkle_root) {
        return Err(Error::MerkleVerificationFailed);
    }

    // Seek back to data start for Phase 3 copying
    file.seek(SeekFrom::Start(data_start))
        .map_err(|e| Error::IoPath {
            path: options.file_path.clone(),
            source: e,
        })?;

    // === Phase 2: Generate new keys and rewrap DEK ===

    // Generate new salt
    let new_salt = generate_salt()?;

    // Derive keys from new password
    let new_argon2_config = options.argon2_config.unwrap_or_else(|| match options.tier {
        Tier::Free => Argon2Config::free(),
        Tier::Pro => Argon2Config::pro(),
        Tier::Enterprise => Argon2Config::enterprise(),
    });

    // Validate Argon2 config and check memory availability
    new_argon2_config.validate()?;
    check_memory_available(&new_argon2_config)?;

    let new_master = derive_master_secret(new_password.expose(), &new_salt, &new_argon2_config)?;

    // Derive new_password_keys with audit=false (for commitment, MAC, header encryption, KEM SK wrapping)
    let new_password_keys = derive_keys(new_master.clone(), &new_salt, false)?;

    // Derive new_final_keys for DEK wrapping (with KEM if used)
    let new_final_keys = if let Some(ref kem_ss) = kem_shared_secret {
        // Combine new password secret with same KEM shared secret
        let mut hasher = blake3::Hasher::new_derive_key("qnsqy-hybrid-key-v1");
        hasher.update(new_master.expose());
        hasher.update(kem_ss.expose());
        let combined_secret = crate::security::SecretBytes::new(*hasher.finalize().as_bytes());
        derive_keys(combined_secret, &new_salt, options.tier.has_audit())?
    } else {
        // No KEM - derive keys directly from password
        derive_keys(new_master, &new_salt, options.tier.has_audit())?
    };

    // Unwrap DEK with old final keys, wrap with new final keys
    let dek = unwrap_dek(
        &header_contents.wrapped_dek,
        old_final_keys.encryption.expose(),
    )?;
    let new_wrapped_dek = wrap_dek(&dek, new_final_keys.encryption.expose())?;
    header_contents.wrapped_dek = new_wrapped_dek;

    // Rewrap KEM secret key if present (for hybrid KEM files)
    // CRITICAL: KEM SK is wrapped with password_keys (not combined keys)
    // Without this, hybrid KEM files become undecryptable after rekey
    if let Some(ref old_wrapped_kem_sk) = header_contents.wrapped_kem_sk {
        // Unwrap with old password keys, wrap with new password keys
        let kem_sk = unwrap_kem_sk(old_wrapped_kem_sk, old_keys.encryption.expose())?;
        let new_wrapped_kem_sk = wrap_kem_sk(&kem_sk, new_password_keys.encryption.expose())?;
        header_contents.wrapped_kem_sk = Some(new_wrapped_kem_sk);
    }

    // Create new confirmation block with final keys (matches decrypt verification)
    let new_confirmation = ConfirmationBlock::create(new_final_keys.confirmation.expose())?;
    header_contents.confirmation_block = new_confirmation.to_bytes();

    // CRITICAL: Do NOT modify header_contents.chunk_aad_commitment!
    // This value was set during initial encryption and is used in chunk AAD.
    // Changing it would make all existing chunks undecryptable.
    // The fixed_header.key_commitment changes for password verification,
    // but chunk_aad_commitment MUST remain unchanged.

    // Serialize updated header
    let new_header_plaintext = header_contents.serialize();

    // Compute new key commitment using password_keys (matches encryption)
    let new_commitment = compute_key_commitment(
        new_password_keys.commitment.expose(),
        new_password_keys.encryption.expose(),
    );

    // Update fixed header
    let mut new_fixed_header = fixed_header;
    new_fixed_header.salt = new_salt;
    new_fixed_header.key_commitment = new_commitment;
    // Update Argon2 params in fixed header (they may differ from old if custom config provided)
    // Use checked conversion to prevent silent truncation
    new_fixed_header.argon2_memory_kb = new_argon2_config.memory_kb;
    new_fixed_header.argon2_iterations =
        u8::try_from(new_argon2_config.iterations).map_err(|_| Error::Argon2ConfigInvalid {
            field: "iterations",
            value: new_argon2_config.iterations,
            max: Argon2Config::MAX_ITERATIONS,
        })?;
    new_fixed_header.argon2_parallelism =
        u8::try_from(new_argon2_config.parallelism).map_err(|_| Error::Argon2ConfigInvalid {
            field: "parallelism",
            value: new_argon2_config.parallelism,
            max: Argon2Config::MAX_PARALLELISM,
        })?;

    // Encrypt header with password_keys (matches encryption and decrypt flow)
    let new_aead = AeadContext::new(aead_algo, new_password_keys.encryption.clone());

    let new_header_nonce = match aead_algo {
        AeadAlgorithm::Aes256Gcm => {
            derive_chunk_nonce(new_password_keys.nonce.expose(), u64::MAX)?.to_vec()
        }
        AeadAlgorithm::XChaCha20Poly1305 => {
            derive_chunk_nonce_xchacha(new_password_keys.nonce.expose(), u64::MAX)?.to_vec()
        }
    };

    let new_encrypted_header = new_aead.encrypt(&new_header_nonce, &new_header_plaintext, &[])?;

    // Update encrypted_header_len in fixed header
    new_fixed_header.encrypted_header_len = new_encrypted_header.len() as u64;
    let new_fixed_header_bytes = new_fixed_header.to_bytes();

    // Compute new header MAC with password_keys (matches encryption)
    let mut new_mac_input = Vec::new();
    new_mac_input.extend_from_slice(&new_fixed_header_bytes);
    new_mac_input.extend_from_slice(&new_encrypted_header);
    let new_header_mac = blake3::keyed_hash(new_password_keys.header.expose(), &new_mac_input);

    // === Phase 3: Write to temporary file (atomic operation) ===

    // Create temp file in same directory (required for atomic rename)
    // Use create_new(true) to prevent symlink attacks (TOCTOU vulnerability).
    // NOTE: We do NOT remove any existing file first - create_new(true) handles
    // atomicity and prevents TOCTOU attacks. If the file exists, it will fail.
    let parent = options
        .file_path
        .parent()
        .unwrap_or(std::path::Path::new("."));
    let temp_path = parent.join(format!(".qs-rekey-{}.tmp", std::process::id()));

    // Register temp file for cleanup on signal (Ctrl+C) and on error
    let mut temp_guard = TempFileGuard::new(temp_path.clone());

    {
        #[cfg(unix)]
        let temp_file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .write(true)
                .create_new(true) // Atomic create - fails if exists (prevents symlink attacks)
                .mode(0o600)
                .open(&temp_path)
                .map_err(|e| Error::IoPath {
                    path: temp_path.clone(),
                    source: e,
                })?
        };

        #[cfg(not(unix))]
        let temp_file = OpenOptions::new()
            .write(true)
            .create_new(true) // Atomic create - fails if exists (prevents symlink attacks)
            .open(&temp_path)
            .map_err(|e| Error::IoPath {
                path: temp_path.clone(),
                source: e,
            })?;

        let mut writer = BufWriter::new(temp_file);

        // Write new fixed header
        writer
            .write_all(&new_fixed_header_bytes)
            .map_err(|e| Error::IoPath {
                path: temp_path.clone(),
                source: e,
            })?;

        // Write new encrypted header
        writer
            .write_all(&new_encrypted_header)
            .map_err(|e| Error::IoPath {
                path: temp_path.clone(),
                source: e,
            })?;

        // Pad to reserved size if needed
        let padding_needed = MAX_ENCRYPTED_HEADER_SIZE.saturating_sub(new_encrypted_header.len());
        if padding_needed > 0 {
            writer
                .write_all(&vec![0u8; padding_needed])
                .map_err(|e| Error::IoPath {
                    path: temp_path.clone(),
                    source: e,
                })?;
        }

        // Write new header MAC
        writer
            .write_all(new_header_mac.as_bytes())
            .map_err(|e| Error::IoPath {
                path: temp_path.clone(),
                source: e,
            })?;

        // Copy the rest of the file (encrypted data chunks)
        // Seek source file to data start
        file.seek(SeekFrom::Start(data_start))
            .map_err(|e| Error::IoPath {
                path: options.file_path.clone(),
                source: e,
            })?;

        // Copy with progress reporting
        let data_size = total_file_size.saturating_sub(data_start);
        let mut bytes_copied: u64 = 0;
        let mut buffer = [0u8; 64 * 1024]; // 64KB buffer

        loop {
            let bytes_read = file.read(&mut buffer).map_err(|e| Error::IoPath {
                path: options.file_path.clone(),
                source: e,
            })?;

            if bytes_read == 0 {
                break;
            }

            writer
                .write_all(&buffer[..bytes_read])
                .map_err(|e| Error::IoPath {
                    path: temp_path.clone(),
                    source: e,
                })?;

            bytes_copied += bytes_read as u64;

            if let Some(ref cb) = progress {
                cb(bytes_copied, data_size);
            }
        }

        // Flush and sync to ensure data is on disk before rename
        writer.flush().map_err(|e| Error::IoPath {
            path: temp_path.clone(),
            source: e,
        })?;

        let temp_file = writer.into_inner().map_err(|e| Error::IoPath {
            path: temp_path.clone(),
            source: e.into_error(),
        })?;

        temp_file.sync_all().map_err(|e| Error::IoPath {
            path: temp_path.clone(),
            source: e,
        })?;
    }

    // === Phase 4: Atomic rename ===
    // This is the commit point - either the old file or new file exists, never neither

    std::fs::rename(&temp_path, &options.file_path).map_err(|e| Error::IoPath {
        path: options.file_path.clone(),
        source: e,
    })?;

    // Sync parent directory to ensure rename is persisted
    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }

    // Temp file successfully renamed - don't clean it up on signal/drop
    temp_guard.commit();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::argon2::Argon2Config;
    use crate::ops::decrypt::{decrypt, DecryptOptions};
    use crate::ops::encrypt::{encrypt, EncryptOptions};
    use tempfile::TempDir;

    fn test_argon2_config() -> Argon2Config {
        Argon2Config {
            memory_kb: 128 * 1024, // Must be >= MIN_MEMORY_KB (128 MB)
            iterations: 3,         // Must be >= MIN_ITERATIONS (3)
            parallelism: 1,
        }
    }

    fn create_encrypted_file(temp_dir: &TempDir, content: &[u8], password: &[u8]) -> PathBuf {
        let input_path = temp_dir.path().join("original.txt");
        let encrypted_path = temp_dir.path().join("encrypted.qs");

        std::fs::write(&input_path, content).unwrap();

        let pw = SecretVec::new(password.to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: encrypted_path.clone(),
            tier: Tier::Enterprise, // Rekey requires Enterprise
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
            paranoid_padding: false,
        };
        encrypt(pw, options, None).unwrap();
        encrypted_path
    }

    #[test]
    fn test_rekey_requires_enterprise() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test.qs");
        std::fs::write(&file_path, b"dummy").unwrap();

        let options = RekeyOptions {
            file_path,
            tier: Tier::Free,
            argon2_config: None,
        };

        let result = rekey(
            SecretVec::new(b"old".to_vec()),
            SecretVec::new(b"new".to_vec()),
            options,
            None,
        );

        assert!(matches!(result, Err(Error::FeatureNotAvailable)));
    }

    #[test]
    fn test_rekey_pro_tier_not_available() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test.qs");
        std::fs::write(&file_path, b"dummy").unwrap();

        let options = RekeyOptions {
            file_path,
            tier: Tier::Pro,
            argon2_config: None,
        };

        let result = rekey(
            SecretVec::new(b"old".to_vec()),
            SecretVec::new(b"new".to_vec()),
            options,
            None,
        );

        assert!(matches!(result, Err(Error::FeatureNotAvailable)));
    }

    #[test]
    fn test_rekey_success() {
        let temp_dir = TempDir::new().unwrap();
        let original_content = b"Secret data to rekey";
        let old_password = b"old-password";
        let new_password = b"new-password";

        let encrypted_path = create_encrypted_file(&temp_dir, original_content, old_password);

        // Rekey with new password
        let options = RekeyOptions {
            file_path: encrypted_path.clone(),
            tier: Tier::Enterprise,
            argon2_config: Some(test_argon2_config()),
        };

        rekey(
            SecretVec::new(old_password.to_vec()),
            SecretVec::new(new_password.to_vec()),
            options,
            None,
        )
        .unwrap();

        // Verify: old password should NOT work
        let decrypted_path = temp_dir.path().join("decrypted.txt");
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path.clone(),
            output_path: decrypted_path.clone(),
            tier: Tier::Enterprise,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        let result = decrypt(SecretVec::new(old_password.to_vec()), decrypt_options, None);
        assert!(result.is_err(), "Old password should not work after rekey");

        // Verify: new password SHOULD work
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Enterprise,
            force: true,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        decrypt(SecretVec::new(new_password.to_vec()), decrypt_options, None).unwrap();

        // Verify content is unchanged
        let decrypted = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted, original_content);
    }

    #[test]
    fn test_rekey_wrong_old_password() {
        let temp_dir = TempDir::new().unwrap();
        let encrypted_path = create_encrypted_file(&temp_dir, b"content", b"correct");

        let options = RekeyOptions {
            file_path: encrypted_path,
            tier: Tier::Enterprise,
            argon2_config: Some(test_argon2_config()),
        };

        let result = rekey(
            SecretVec::new(b"wrong".to_vec()),
            SecretVec::new(b"new".to_vec()),
            options,
            None,
        );

        assert!(matches!(result, Err(Error::WrongPassword)));
    }

    #[test]
    fn test_rekey_nonexistent_file() {
        let temp_dir = TempDir::new().unwrap();
        let nonexistent = temp_dir.path().join("nonexistent.qs");

        let options = RekeyOptions {
            file_path: nonexistent,
            tier: Tier::Enterprise,
            argon2_config: None,
        };

        let result = rekey(
            SecretVec::new(b"old".to_vec()),
            SecretVec::new(b"new".to_vec()),
            options,
            None,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_rekey_corrupted_file() {
        let temp_dir = TempDir::new().unwrap();
        let encrypted_path = create_encrypted_file(&temp_dir, b"content", b"password");

        // Corrupt the file
        let mut data = std::fs::read(&encrypted_path).unwrap();
        if data.len() > 200 {
            data[200] ^= 0xFF;
        }
        std::fs::write(&encrypted_path, &data).unwrap();

        let options = RekeyOptions {
            file_path: encrypted_path,
            tier: Tier::Enterprise,
            argon2_config: Some(test_argon2_config()),
        };

        let result = rekey(
            SecretVec::new(b"password".to_vec()),
            SecretVec::new(b"new".to_vec()),
            options,
            None,
        );

        // Should fail due to MAC verification or Merkle verification
        assert!(result.is_err());
    }

    #[test]
    fn test_rekey_preserves_data_integrity() {
        let temp_dir = TempDir::new().unwrap();
        // Use larger content to ensure multiple chunks
        let original_content = vec![0x42u8; 100 * 1024];
        let encrypted_path = create_encrypted_file(&temp_dir, &original_content, b"old-pw");

        // Rekey
        let options = RekeyOptions {
            file_path: encrypted_path.clone(),
            tier: Tier::Enterprise,
            argon2_config: Some(test_argon2_config()),
        };

        rekey(
            SecretVec::new(b"old-pw".to_vec()),
            SecretVec::new(b"new-pw".to_vec()),
            options,
            None,
        )
        .unwrap();

        // Decrypt and verify
        let decrypted_path = temp_dir.path().join("decrypted.bin");
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Enterprise,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        decrypt(SecretVec::new(b"new-pw".to_vec()), decrypt_options, None).unwrap();

        let decrypted = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted, original_content);
    }

    #[test]
    fn test_rekey_with_progress_callback() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;

        let temp_dir = TempDir::new().unwrap();
        let content = vec![0x42u8; 50 * 1024];
        let encrypted_path = create_encrypted_file(&temp_dir, &content, b"password");

        let progress_called = Arc::new(AtomicU64::new(0));
        let progress_clone = progress_called.clone();

        let options = RekeyOptions {
            file_path: encrypted_path,
            tier: Tier::Enterprise,
            argon2_config: Some(test_argon2_config()),
        };

        let progress: RekeyProgress = Box::new(move |done, _total| {
            progress_clone.store(done, Ordering::SeqCst);
        });

        rekey(
            SecretVec::new(b"password".to_vec()),
            SecretVec::new(b"newpassword".to_vec()),
            options,
            Some(progress),
        )
        .unwrap();

        assert!(progress_called.load(Ordering::SeqCst) > 0);
    }

    #[test]
    fn test_rekey_same_password() {
        let temp_dir = TempDir::new().unwrap();
        let encrypted_path = create_encrypted_file(&temp_dir, b"content", b"password");

        // Rekey with same password (should work)
        let options = RekeyOptions {
            file_path: encrypted_path.clone(),
            tier: Tier::Enterprise,
            argon2_config: Some(test_argon2_config()),
        };

        rekey(
            SecretVec::new(b"password".to_vec()),
            SecretVec::new(b"password".to_vec()),
            options,
            None,
        )
        .unwrap();

        // Should still be decryptable with same password
        let decrypted_path = temp_dir.path().join("decrypted.txt");
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Enterprise,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        decrypt(SecretVec::new(b"password".to_vec()), decrypt_options, None).unwrap();

        let decrypted = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted, b"content");
    }
}
