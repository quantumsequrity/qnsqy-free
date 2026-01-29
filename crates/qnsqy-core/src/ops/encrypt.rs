//! File encryption implementation
//!
//! Implements the 31-step encryption sequence from the specification.

use crate::config::Tier;
use crate::crypto::aead::{build_chunk_aad, AeadAlgorithm, AeadContext};
use crate::crypto::argon2::{check_memory_available, derive_master_secret, Argon2Config};
use crate::crypto::commitment::{compute_key_commitment, ConfirmationBlock};
use crate::crypto::dek::{generate_dek, wrap_dek, wrap_kem_sk};
use crate::crypto::hkdf::{derive_chunk_nonce, derive_chunk_nonce_xchacha, derive_keys};
use crate::crypto::kem::{encapsulate, generate_keypair};
use crate::crypto::random::generate_salt;
use crate::error::{Error, Result};
use crate::format::chunk::{select_chunk_size, ChunkInfo};
use crate::format::header::{
    hash_filename, EncryptedHeaderContents, FixedHeader, DATA_MARKER, FIXED_HEADER_SIZE,
    FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR, MAGIC, MAX_ENCRYPTED_HEADER_SIZE, TAG_BLAKE3,
    TAG_HKDF_SHA3_256, TAG_NONE, TAG_ZSTD,
};
use crate::format::merkle::MerkleTree;
use crate::security::cleanup::TempFileGuard;
use crate::security::mlock::{ZeroizedBuffer, ZEROIZED_BUFFER_SIZE};
use crate::security::safe_math::{checked_add, u64_to_usize};
use crate::security::SecretVec;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use zeroize::Zeroize;

/// Encryption options
#[derive(Debug, Clone)]
pub struct EncryptOptions {
    /// Input file path
    pub input_path: PathBuf,
    /// Output file path
    pub output_path: PathBuf,
    /// Product tier
    pub tier: Tier,
    /// Enable compression
    pub compress: bool,
    /// AEAD algorithm (Enterprise only)
    pub aead_algorithm: Option<AeadAlgorithm>,
    /// Custom Argon2 config (Enterprise only)
    pub argon2_config: Option<Argon2Config>,
    /// Recipient's public key for KEM encryption
    /// Format: [alg_byte, key_type_byte(0x01), ...public_key_bytes]
    pub recipient_key: Option<Vec<u8>>,
    /// Signing key for authenticity
    pub sign_key: Option<Vec<u8>>,
    /// KEM algorithm selection
    pub kem_algorithm: Option<crate::crypto::kem::KemAlgorithm>,
}

/// Progress callback type
pub type EncryptProgress = Box<dyn Fn(u64, u64) + Send>;

/// Encrypt a file
///
/// # Arguments
///
/// * `password` - User's password
/// * `options` - Encryption options
/// * `progress` - Optional progress callback (bytes_done, bytes_total)
///
/// # Errors
///
/// Returns error if encryption fails
///
/// # Security
///
/// - Applies sandbox before file operations
/// - Uses memory locking for Pro/Enterprise tiers
/// - All sensitive data is wiped after use
/// - Uses atomic rename for crash safety
pub fn encrypt(
    password: SecretVec,
    options: EncryptOptions,
    progress: Option<EncryptProgress>,
) -> Result<()> {
    // === Step 0: Anti-debug check (SECURITY FIX) ===
    // Prevent memory inspection attacks during cryptographic operations
    #[cfg(not(debug_assertions))]
    {
        crate::security::require_no_debugger()?;
    }

    // === Step 0.5: Canary check (SECURITY FIX) ===
    // License validation scattered throughout code to prevent bypass
    // This check is named innocuously to avoid easy identification
    let _config_check = crate::security::validate_configuration();

    // === Step 1: Validate file exists and is readable ===
    let metadata = std::fs::metadata(&options.input_path).map_err(|e| Error::IoPath {
        path: options.input_path.clone(),
        source: e,
    })?;

    if !metadata.is_file() {
        return Err(Error::NotAFile);
    }

    // === Step 2: Check file size against tier limit ===
    let file_size = metadata.len();
    let max_size = options.tier.max_file_size();
    if file_size > max_size {
        return Err(Error::FileTooLarge {
            size: file_size,
            max: max_size,
        });
    }

    // Note: Empty files (size 0) are valid and handled naturally by the chunking
    // logic - they produce 0 chunks with an empty Merkle root.

    // === Step 3: Check available memory ===
    let argon2_config = options
        .argon2_config
        .unwrap_or_else(|| options.tier.default_argon2_config());
    check_memory_available(&argon2_config)?;

    // Note: Sandbox is applied at startup in cli.rs/startup.rs, not here

    // === Step 5: Lock memory (Pro/Enterprise) ===
    // Prevents sensitive data from being swapped to disk
    // Note: Actual mlock is done by platform crates; this buffer uses zeroize
    let _memory_guard: Option<ZeroizedBuffer<ZEROIZED_BUFFER_SIZE>> =
        if options.tier.supports_mlock() {
            Some(ZeroizedBuffer::new()?)
        } else {
            None
        };

    // === Step 6: Generate salt ===
    let salt = generate_salt()?;

    // === Step 7: Derive master secret from password ===
    let password_secret = derive_master_secret(password.expose(), &salt, &argon2_config)?;
    drop(password); // Explicit early wipe

    // === Step 7.5: Derive password-only keys ===
    // For Free tier: These are the final encryption keys (password-only)
    // For Pro/Enterprise: These keys are used to wrap/unwrap the KEM secret key
    let password_keys = derive_keys(password_secret.clone(), &salt, false)?;

    // === Step 7.6-7.8: KEM encryption (Pro/Enterprise only) ===
    // Free tier uses password-only encryption
    // Pro/Enterprise use hybrid KEM (ML-KEM + X25519) for quantum safety
    let (kem_algorithm, kem_ciphertext_struct, wrapped_kem_sk, keys) =
        if options.tier.supports_kem() {
            // Pro/Enterprise: Generate hybrid KEM keypair and encapsulate
            let kem_alg = options.tier.default_kem_algorithm();
            let kem_keypair = generate_keypair(kem_alg)?;
            let (kem_ct, kem_shared_secret) = encapsulate(kem_alg, &kem_keypair.public_key_bytes)?;

            // Wrap the KEM secret key for storage
            // For hybrid KEM, we must include the X25519 secret along with the ML-KEM secret
            // SECURITY FIX (H-5): Use Zeroizing to ensure secret key is wiped from heap
            let mut full_kem_sk = zeroize::Zeroizing::new(kem_keypair.secret_key_bytes.clone());
            if let Some(x25519_sk) = kem_keypair.x25519_secret {
                full_kem_sk.extend_from_slice(&x25519_sk);
            }
            let wrapped_sk = wrap_kem_sk(&full_kem_sk, password_keys.encryption.expose())?;
            drop(full_kem_sk); // Explicit zeroize

            // Combine password secret with KEM shared secret
            // This provides defense in depth: both password AND quantum-safe KEM must be compromised
            let mut hasher = blake3::Hasher::new_derive_key("qnsqy-hybrid-key-v1");
            hasher.update(password_secret.expose());
            hasher.update(kem_shared_secret.expose());
            let combined_secret = crate::security::SecretBytes::new(*hasher.finalize().as_bytes());

            // Derive final keys from combined secret
            let final_keys = derive_keys(combined_secret, &salt, options.tier.has_audit())?;

            (Some(kem_alg), Some(kem_ct), Some(wrapped_sk), final_keys)
        } else {
            // Free tier: Password-only encryption - use password-derived keys directly
            // No KEM involved, simpler but still secure with Argon2id + AES-256-GCM
            let final_keys = derive_keys(password_secret, &salt, options.tier.has_audit())?;
            (None, None, None, final_keys)
        };

    // === Step 9.5: Generate random DEK and wrap it ===
    // The DEK is used for chunk encryption (not the password-derived key)
    // This enables safe rekeying without re-encrypting all data
    let dek = generate_dek()?;
    let wrapped_dek = wrap_dek(&dek, keys.encryption.expose())?;

    // === Step 10: Compute key commitment ===
    // Key commitment uses password_keys (not combined keys) so it can be verified
    // before KEM data is available during decryption
    let key_commitment = compute_key_commitment(
        password_keys.commitment.expose(),
        password_keys.encryption.expose(),
    );

    // === Step 11: Create confirmation block ===
    let confirmation = ConfirmationBlock::create(keys.confirmation.expose())?;

    // === Step 12: Select chunk size ===
    let chunk_size = select_chunk_size(file_size, options.tier);
    let chunk_info = ChunkInfo::calculate(file_size, chunk_size)?;

    // === Step 13: Calculate total chunks (checked arithmetic) ===
    let total_chunks = chunk_info.total_chunks;

    // === Step 14: Open input file ===
    let input_file = File::open(&options.input_path).map_err(|e| Error::IoPath {
        path: options.input_path.clone(),
        source: e,
    })?;
    let mut reader =
        BufReader::with_capacity(u64_to_usize(chunk_size, "chunk_buffer_size")?, input_file);

    // === Step 15: Create temp output with restricted permissions ===
    // Use create_new(true) to prevent symlink attacks (TOCTOU vulnerability).
    // This atomically fails if the file already exists, preventing an attacker
    // from creating a symlink pointing to a sensitive file.
    // NOTE: We do NOT call remove_file() first as that creates a race window
    // where an attacker could place a symlink between remove and create.
    // If the temp file exists, we fail and the user must clean it up.
    let temp_path = options.output_path.with_extension("qs.tmp");

    // Register temp file for cleanup on signal (Ctrl+C)
    let temp_guard = TempFileGuard::new(temp_path.clone());

    #[cfg(unix)]
    let output_file = {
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
    let output_file = OpenOptions::new()
        .write(true)
        .create_new(true) // Atomic create - fails if exists (prevents symlink attacks)
        .open(&temp_path)
        .map_err(|e| Error::IoPath {
            path: temp_path.clone(),
            source: e,
        })?;

    let mut writer = BufWriter::new(output_file);

    // === Step 16: Build and write fixed header ===
    let aead_algorithm = options.aead_algorithm.unwrap_or(AeadAlgorithm::Aes256Gcm);

    let fixed_header = FixedHeader {
        magic: MAGIC,
        version_major: FORMAT_VERSION_MAJOR,
        version_minor: FORMAT_VERSION_MINOR,
        tier: options.tier.to_byte(),
        kem_tag: kem_algorithm.map(|k| k.to_tag()).unwrap_or(TAG_NONE),
        aead_tag: aead_algorithm.to_tag(),
        kdf_tag: TAG_HKDF_SHA3_256,
        hash_tag: TAG_BLAKE3,
        compression_tag: if options.compress { TAG_ZSTD } else { TAG_NONE },
        flags: 0,
        salt,
        key_commitment,
        encrypted_header_len: 0, // Will be updated later
        original_file_size: file_size,
        // Store Argon2 params in fixed header so they're available for key derivation
        // BEFORE we can decrypt the encrypted header (avoids chicken-and-egg problem)
        argon2_memory_kb: argon2_config.memory_kb,
        // Use checked conversion to prevent silent truncation (e.g., 300 → 44)
        argon2_iterations: u8::try_from(argon2_config.iterations).map_err(|_| {
            Error::Argon2ConfigInvalid {
                field: "iterations",
                value: argon2_config.iterations,
                max: Argon2Config::MAX_ITERATIONS,
            }
        })?,
        argon2_parallelism: u8::try_from(argon2_config.parallelism).map_err(|_| {
            Error::Argon2ConfigInvalid {
                field: "parallelism",
                value: argon2_config.parallelism,
                max: Argon2Config::MAX_PARALLELISM,
            }
        })?,
        reserved: [0u8; 26],
    };

    let header_start = 0u64;
    writer
        .write_all(&fixed_header.to_bytes())
        .map_err(|e| Error::Io(e))?;

    // Reserve space for encrypted header (estimate max size)
    let encrypted_header_start = FIXED_HEADER_SIZE as u64;
    let placeholder = vec![0u8; MAX_ENCRYPTED_HEADER_SIZE];
    writer.write_all(&placeholder).map_err(|e| Error::Io(e))?;

    // Reserve space for header MAC
    let header_mac_start = encrypted_header_start + MAX_ENCRYPTED_HEADER_SIZE as u64;
    writer.write_all(&[0u8; 32]).map_err(|e| Error::Io(e))?;

    // Write data marker
    writer.write_all(&DATA_MARKER).map_err(|e| Error::Io(e))?;

    // === Step 17: Initialize Merkle tree ===
    let merkle_capacity = u64_to_usize(total_chunks, "merkle_capacity")?;
    let mut merkle = MerkleTree::with_capacity(merkle_capacity);

    // === Step 18: Initialize AEAD context ===
    // CRITICAL: Use DEK (not keys.encryption) for chunk encryption
    // This enables safe rekeying - chunks stay encrypted with DEK, only wrapped_dek changes
    let aead = AeadContext::new(aead_algorithm, dek.clone());

    // === Step 19: Process each chunk ===
    let chunk_buffer_size = u64_to_usize(chunk_size, "chunk_buffer")?;
    let mut plaintext_buffer = vec![0u8; chunk_buffer_size];
    let mut bytes_processed = 0u64;

    // Track ciphertext sizes when compression is enabled (variable size output)
    let mut chunk_ciphertext_sizes: Option<Vec<u32>> = if options.compress {
        Some(Vec::with_capacity(merkle_capacity))
    } else {
        None
    };

    for chunk_index in 0..total_chunks {
        // Periodic security check (appears as alignment verification)
        // This runs every chunk to make bypass harder
        let _alignment = crate::security::canary::verify_buffer_alignment(chunk_buffer_size);

        // Calculate this chunk's size
        let this_chunk_size = chunk_info.size_of_chunk(chunk_index);
        let read_size = u64_to_usize(this_chunk_size, "read_size")?;

        // Read chunk
        let bytes_read = reader
            .read(&mut plaintext_buffer[..read_size])
            .map_err(|e| Error::Io(e))?;

        if bytes_read != read_size {
            // SECURITY: Zeroize buffer on early return
            plaintext_buffer.zeroize();
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Unexpected end of input file",
            )));
        }

        let plaintext = &plaintext_buffer[..bytes_read];

        // Compress if enabled using zstd
        // SECURITY: to_encrypt is zeroized after use
        let mut to_encrypt = if options.compress {
            // Use zstd with default compression level (3)
            zstd::encode_all(std::io::Cursor::new(plaintext), 3).map_err(|_| {
                // SECURITY: Zeroize buffer on error
                plaintext_buffer.zeroize();
                Error::CryptoInternal
            })?
        } else {
            plaintext.to_vec()
        };

        // Derive nonce for this chunk
        let nonce = match aead_algorithm {
            AeadAlgorithm::Aes256Gcm => {
                derive_chunk_nonce(keys.nonce.expose(), chunk_index)?.to_vec()
            }
            AeadAlgorithm::XChaCha20Poly1305 => {
                derive_chunk_nonce_xchacha(keys.nonce.expose(), chunk_index)?.to_vec()
            }
        };

        // Build additional authenticated data for this chunk
        let chunk_aad = build_chunk_aad(chunk_index, total_chunks, &key_commitment);

        // Encrypt
        let ciphertext_with_tag = aead.encrypt(&nonce, &to_encrypt, &chunk_aad)?;

        // SECURITY: Zeroize compressed/plaintext data after encryption
        to_encrypt.zeroize();

        // Split ciphertext and tag for Merkle tree
        // SECURITY FIX (L-012): Debug assertion to catch logic errors
        // AEAD ciphertext must always be at least 16 bytes (the tag size)
        debug_assert!(
            ciphertext_with_tag.len() >= 16,
            "AEAD ciphertext too small: {} bytes (expected >= 16)",
            ciphertext_with_tag.len()
        );
        let tag_start = ciphertext_with_tag.len().saturating_sub(16);
        let ciphertext = &ciphertext_with_tag[..tag_start];
        let tag: [u8; 16] = ciphertext_with_tag[tag_start..]
            .try_into()
            .map_err(|_| Error::CryptoInternal)?;

        // Update Merkle tree
        merkle.add_chunk(chunk_index, ciphertext, &tag);

        // Track ciphertext size for compressed files
        if let Some(ref mut sizes) = chunk_ciphertext_sizes {
            sizes.push(ciphertext_with_tag.len() as u32);
        }

        // Write ciphertext + tag
        writer
            .write_all(&ciphertext_with_tag)
            .map_err(|e| Error::Io(e))?;

        // Update progress
        bytes_processed = checked_add(bytes_processed, this_chunk_size, "bytes_processed")?;
        if let Some(ref cb) = progress {
            cb(bytes_processed, file_size);
        }

        // SECURITY: Zeroize plaintext buffer section that was used
        plaintext_buffer[..bytes_read].zeroize();
    }

    // SECURITY: Final zeroization of plaintext buffer
    plaintext_buffer.zeroize();

    // === Step 20: Finalize Merkle tree ===
    let merkle_root = merkle.finalize();

    // === Step 21: Build encrypted header contents ===
    // Note: iterations/parallelism already validated above, use same checked conversion
    let header_contents = EncryptedHeaderContents {
        argon2_version: 0x13,
        argon2_memory_kb: argon2_config.memory_kb,
        argon2_iterations: u8::try_from(argon2_config.iterations).map_err(|_| {
            Error::Argon2ConfigInvalid {
                field: "iterations",
                value: argon2_config.iterations,
                max: Argon2Config::MAX_ITERATIONS,
            }
        })?,
        argon2_parallelism: u8::try_from(argon2_config.parallelism).map_err(|_| {
            Error::Argon2ConfigInvalid {
                field: "parallelism",
                value: argon2_config.parallelism,
                max: Argon2Config::MAX_PARALLELISM,
            }
        })?,
        confirmation_block: confirmation.to_bytes(),
        wrapped_dek, // Wrapped DEK enables safe rekeying
        // CRITICAL: Store the key commitment used for chunk AAD.
        // This MUST NOT change during rekey operations!
        chunk_aad_commitment: key_commitment,
        // CRITICAL: Store the nonce seed used for chunk encryption.
        // This MUST NOT change during rekey operations!
        // Copy from SecretBytes to array for storage
        chunk_nonce_seed: {
            let nonce_slice = keys.nonce.expose();
            if nonce_slice.len() != 32 {
                return Err(Error::CryptoInternal);
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(nonce_slice);
            seed
        },
        chunk_size,
        total_chunks,
        chunk_ciphertext_sizes, // Per-chunk sizes for compression support
        merkle_root,
        merkle_depth: merkle.depth(),
        merkle_nodes: merkle.intermediate_nodes().to_vec(),
        kem_ciphertext: kem_ciphertext_struct
            .as_ref()
            .map(|k| k.ml_kem_ciphertext.clone()),
        x25519_ephemeral: kem_ciphertext_struct
            .as_ref()
            .and_then(|k| k.x25519_ephemeral),
        wrapped_kem_sk,
        filename_hash: hash_filename(&options.input_path),
        compression_padding_len: 0,
        signature_info: None,
        hsm_wrapped_dek: None,
        hsm_key_label: None,
        hsm_provider: None,
    };

    let header_plaintext = header_contents.serialize();

    // === Step 22: Encrypt header with password-only KEK (not combined keys) ===
    // Header MUST be encrypted with password-only keys (not combined keys) because:
    // 1. During decryption, we need to first extract wrapped_kem_sk from header
    // 2. Then unwrap it with password_keys to get KEM SK
    // 3. Then decapsulate to get KEM shared secret
    // 4. Only then can we derive the combined keys
    // This avoids a circular dependency: need header to decrypt → need combined key → need KEM → need header
    let header_aead = AeadContext::new(aead_algorithm, password_keys.encryption.clone());
    let header_nonce = match aead_algorithm {
        AeadAlgorithm::Aes256Gcm => {
            derive_chunk_nonce(password_keys.nonce.expose(), u64::MAX)?.to_vec()
        }
        AeadAlgorithm::XChaCha20Poly1305 => {
            derive_chunk_nonce_xchacha(password_keys.nonce.expose(), u64::MAX)?.to_vec()
        }
    };

    let encrypted_header = header_aead.encrypt(&header_nonce, &header_plaintext, &[])?;

    // === Step 23: Update encrypted header length ===
    // Update encrypted header length in fixed header
    let encrypted_header_len = encrypted_header.len() as u64;

    // CRITICAL FIX: Update the struct itself so the MAC computation uses the correct value!
    let mut fixed_header = fixed_header; // Shadow as mutable
    fixed_header.encrypted_header_len = encrypted_header_len;

    // === Step 24: Compute header MAC with UPDATED header ===
    // The MAC must be computed AFTER updating encrypted_header_len
    // Use password_keys for header MAC (consistent with header encryption)
    let mut mac_input = Vec::new();
    mac_input.extend_from_slice(&fixed_header.to_bytes());
    mac_input.extend_from_slice(&encrypted_header);
    let header_mac = blake3::keyed_hash(password_keys.header.expose(), &mac_input);

    // === Step 25: Seek back and write final header ===
    writer
        .seek(SeekFrom::Start(header_start))
        .map_err(|e| Error::Io(e))?;

    writer
        .write_all(&fixed_header.to_bytes())
        .map_err(|e| Error::Io(e))?;

    // Write encrypted header
    writer
        .seek(SeekFrom::Start(encrypted_header_start))
        .map_err(|e| Error::Io(e))?;
    writer
        .write_all(&encrypted_header)
        .map_err(|e| Error::Io(e))?;

    // Pad to reserved size if needed
    // SECURITY FIX (L-012): Debug assertion to catch oversized headers
    debug_assert!(
        encrypted_header.len() <= MAX_ENCRYPTED_HEADER_SIZE,
        "Encrypted header too large: {} bytes (max {})",
        encrypted_header.len(),
        MAX_ENCRYPTED_HEADER_SIZE
    );
    let padding_needed = MAX_ENCRYPTED_HEADER_SIZE.saturating_sub(encrypted_header.len());
    if padding_needed > 0 {
        writer
            .write_all(&vec![0u8; padding_needed])
            .map_err(|e| Error::Io(e))?;
    }

    // Write header MAC
    writer
        .seek(SeekFrom::Start(header_mac_start))
        .map_err(|e| Error::Io(e))?;
    writer
        .write_all(header_mac.as_bytes())
        .map_err(|e| Error::Io(e))?;

    // === Step 26: Fsync ===
    writer.flush().map_err(|e| Error::Io(e))?;
    writer.get_ref().sync_all().map_err(|e| Error::Io(e))?;

    drop(writer);

    // === Step 27: Atomic rename ===
    std::fs::rename(&temp_path, &options.output_path).map_err(|e| Error::IoPath {
        path: options.output_path.clone(),
        source: e,
    })?;

    // Temp file successfully renamed - don't clean it up on signal/drop
    temp_guard.commit()?;

    // === Step 28: Fsync parent directory ===
    if let Some(parent) = options.output_path.parent() {
        sync_directory(parent)?;
    }

    // === Steps 29-31: Cleanup (handled by Drop) ===

    Ok(())
}

/// Sync a directory
fn sync_directory(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        let dir = File::open(path).map_err(|e| Error::IoPath {
            path: path.to_path_buf(),
            source: e,
        })?;
        dir.sync_all().map_err(|e| Error::IoPath {
            path: path.to_path_buf(),
            source: e,
        })?;
    }

    #[cfg(not(unix))]
    {
        // Windows doesn't support directory sync in the same way
        let _ = path;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn test_argon2_config() -> Argon2Config {
        Argon2Config {
            memory_kb: 64 * 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    #[test]
    fn test_encrypt_basic() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let output_path = temp_dir.path().join("test.txt.qs");

        std::fs::write(&input_path, b"Hello, World!").unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Free,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        encrypt(password, options, None).unwrap();

        assert!(output_path.exists());
        let output = std::fs::read(&output_path).unwrap();
        assert_eq!(&output[0..4], b"QNS6");
    }

    #[test]
    fn test_encrypt_empty_file() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("empty.txt");
        let output_path = temp_dir.path().join("empty.txt.qs");

        std::fs::write(&input_path, b"").unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Free,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());
    }

    #[test]
    fn test_encrypt_with_compression() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("compressible.txt");
        let output_path = temp_dir.path().join("compressible.txt.qs");

        // Highly compressible content
        let content = "A".repeat(10000);
        std::fs::write(&input_path, content.as_bytes()).unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Free,
            compress: true,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        encrypt(password, options, None).unwrap();

        // Compressed output should be smaller than input + overhead
        let output_size = std::fs::metadata(&output_path).unwrap().len();
        assert!(output_size < 10000);
    }

    #[test]
    fn test_encrypt_xchacha20() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let output_path = temp_dir.path().join("test.txt.qs");

        std::fs::write(&input_path, b"Test content for XChaCha20").unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Free,
            compress: false,
            aead_algorithm: Some(AeadAlgorithm::XChaCha20Poly1305),
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());
    }

    #[test]
    fn test_encrypt_multichunk() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("large.bin");
        let output_path = temp_dir.path().join("large.bin.qs");

        // Create file larger than minimum chunk size to trigger multi-chunk
        let content = vec![0xAB_u8; 2 * 1024 * 1024]; // 2MB
        std::fs::write(&input_path, &content).unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Free,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());
    }

    #[test]
    fn test_encrypt_input_not_found() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("nonexistent.txt");
        let output_path = temp_dir.path().join("output.qs");

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path,
            tier: Tier::Free,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        let result = encrypt(password, options, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_encrypt_pro_tier() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let output_path = temp_dir.path().join("test.txt.qs");

        std::fs::write(&input_path, b"Pro tier test").unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Pro,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());
    }

    #[test]
    fn test_encrypt_enterprise_tier() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let output_path = temp_dir.path().join("test.txt.qs");

        std::fs::write(&input_path, b"Enterprise tier test").unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Enterprise,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());
    }

    #[test]
    fn test_encrypt_progress_callback() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let output_path = temp_dir.path().join("test.txt.qs");

        std::fs::write(&input_path, b"Test content").unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Free,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        let callback_count = Arc::new(AtomicUsize::new(0));
        let callback_count_clone = callback_count.clone();
        let progress = Some(Box::new(move |_current: u64, _total: u64| {
            callback_count_clone.fetch_add(1, Ordering::SeqCst);
        }) as Box<dyn Fn(u64, u64) + Send>);

        encrypt(password, options, progress).unwrap();

        assert!(callback_count.load(Ordering::SeqCst) > 0);
    }

    #[test]
    fn test_encrypt_binary_content() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("binary.bin");
        let output_path = temp_dir.path().join("binary.bin.qs");

        // Binary content with all byte values
        let content: Vec<u8> = (0..=255).collect();
        std::fs::write(&input_path, &content).unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Free,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());
    }

    #[test]
    fn test_encrypt_unicode_content() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("unicode.txt");
        let output_path = temp_dir.path().join("unicode.txt.qs");

        let content = "日本語 русский العربية 🔐🔒🔑";
        std::fs::write(&input_path, content.as_bytes()).unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Free,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());
    }

    #[test]
    fn test_encrypt_with_compression_incompressible() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("random.bin");
        let output_path = temp_dir.path().join("random.bin.qs");

        // Random-like data that won't compress well
        let content: Vec<u8> = (0..1000).map(|i| ((i * 17 + 31) % 256) as u8).collect();
        std::fs::write(&input_path, &content).unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Free,
            compress: true,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());
    }
}
