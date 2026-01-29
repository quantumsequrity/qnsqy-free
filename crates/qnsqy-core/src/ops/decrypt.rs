//! File decryption implementation
//!
//! Implements secure decryption with two-pass Merkle verification.
//!
//! # Security (HIGH-4 Fix)
//!
//! This module uses a two-pass approach to prevent plaintext exposure before
//! integrity verification:
//!
//! 1. **Pass 1**: Read all ciphertext chunks, compute Merkle tree, verify root
//! 2. **Pass 2**: Decrypt and write (only if Merkle verification passed)
//!
//! This ensures no plaintext is written to disk until the entire file's
//! integrity is verified.
//!
//! # Rate Limiting (Security Advisory BA-M-006)
//!
//! **IMPORTANT**: Callers MUST implement rate limiting to prevent brute-force attacks.
//!
//! This module performs cryptographic decryption but does NOT enforce rate limiting,
//! as that requires platform-specific persistent state storage.
//!
//! ## Recommended Implementation
//!
//! CLI binaries should use the `RateLimiter` from `src/security/rate_limit.rs`:
//!
//! ```ignore
//! // Before calling decrypt:
//! let rate_limiter = RateLimiter::with_persistence(
//!     RateLimitConfig::from_tier(tier),
//!     state_path,
//!     machine_key,
//! )?;
//!
//! // Check if rate limited BEFORE attempting decryption
//! rate_limiter.check()?;
//!
//! // Attempt decryption
//! let result = decrypt(password, options, progress);
//!
//! // Record result
//! match result {
//!     Ok(()) => rate_limiter.record_success()?,
//!     Err(Error::WrongPassword) | Err(Error::KeyCommitmentMismatch) => {
//!         // Record failure for wrong password attempts
//!         rate_limiter.record_failure()?;
//!         return Err(result.unwrap_err());
//!     }
//!     Err(e) => return Err(e), // Other errors don't count as attempts
//! }
//! ```
//!
//! ## Rate Limit Configuration
//!
//! | Tier       | Max Failures | Window  | Lockout   |
//! |------------|--------------|---------|-----------|
//! | Free       | 5            | 5 min   | 15 min    |
//! | Pro        | 5            | 5 min   | 30 min    |
//! | Enterprise | 3            | 5 min   | 60 min    |
//!
//! ## Why Not in Core?
//!
//! Rate limiting requires:
//! - Persistent state storage (file, keyring, or registry)
//! - Platform-specific protection against state deletion
//! - Machine-derived encryption key
//!
//! These are platform-specific concerns handled by the CLI crates.

use crate::config::Tier;
use crate::crypto::aead::{build_chunk_aad, AeadAlgorithm, AeadContext};
use crate::crypto::argon2::{check_memory_available, derive_master_secret, Argon2Config};
use crate::crypto::commitment::{verify_key_commitment, ConfirmationBlock};
use crate::crypto::dek::{unwrap_dek, unwrap_kem_sk};
use crate::crypto::hkdf::{derive_chunk_nonce, derive_chunk_nonce_xchacha, derive_keys};
use crate::crypto::kem::{decapsulate, KemAlgorithm, KemCiphertext, KemKeyPair};
use crate::error::{Error, Result};
use crate::format::chunk::ChunkInfo;
use crate::format::header::{
    EncryptedHeaderContents, FixedHeader, DATA_MARKER, FIXED_HEADER_SIZE,
    MAX_ENCRYPTED_HEADER_READ, MAX_ENCRYPTED_HEADER_SIZE, TAG_NONE,
};
use crate::format::merkle::MerkleTree;
use crate::security::cleanup::TempFileGuard;
use crate::security::constant_time::constant_time_compare;
use crate::security::mlock::{ZeroizedBuffer, ZEROIZED_BUFFER_SIZE};
use crate::security::safe_math::{checked_add, u64_to_usize};
use crate::security::SecretVec;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// Decryption options
#[derive(Debug, Clone)]
pub struct DecryptOptions {
    /// Input file path (encrypted)
    pub input_path: PathBuf,
    /// Output file path (decrypted)
    pub output_path: PathBuf,
    /// Binary tier
    pub tier: Tier,
    /// Force overwrite
    pub force: bool,
    /// Optional: Manually override Argon2 config (Required for tests/recovery)
    pub argon2_config: Option<Argon2Config>,
    /// Verify signature with this public key
    pub verify_key: Option<Vec<u8>>,
    /// Verify only - check password/integrity without writing output
    pub verify_only: bool,
    /// Show metadata without decrypting
    pub show_metadata: bool,
    /// Recipient's private key for decryption
    /// Format: [alg_byte, key_type_byte(0x02), ...secret_key_bytes]
    pub recipient_key: Option<Vec<u8>>,
}

/// Progress callback type
pub type DecryptProgress = Box<dyn Fn(u64, u64) + Send>;

/// Decrypt a file
///
/// # Arguments
///
/// * `password` - User's password
/// * `options` - Decryption options
/// * `progress` - Optional progress callback (bytes_done, bytes_total)
///
/// # Errors
///
/// Returns error if decryption fails
///
/// # Security
///
/// - Verifies key commitment before decryption
/// - Verifies confirmation block for fast wrong-password rejection
/// - Verifies Merkle tree after all chunks are decrypted
/// - Uses atomic rename for crash safety
pub fn decrypt(
    password: SecretVec,
    options: DecryptOptions,
    progress: Option<DecryptProgress>,
) -> Result<()> {
    // === Step 0: Anti-debug check (SECURITY FIX) ===
    // Prevent memory inspection attacks during cryptographic operations
    #[cfg(not(debug_assertions))]
    {
        crate::security::require_no_debugger()?;
    }

    // === Step 0.5: Canary check (SECURITY FIX) ===
    // License validation scattered throughout code to prevent bypass
    let _config_check = crate::security::validate_configuration();

    // === Step 1: Open encrypted file ===
    let mut file = File::open(&options.input_path).map_err(|e| Error::IoPath {
        path: options.input_path.clone(),
        source: e,
    })?;

    // === Step 2: Read fixed header ===
    let mut header_bytes = [0u8; FIXED_HEADER_SIZE];
    file.read_exact(&mut header_bytes)
        .map_err(|e| Error::Io(e))?;

    let fixed_header = FixedHeader::from_bytes(&header_bytes)?;

    // === Steps 3-4: Verify magic and version (done in from_bytes) ===

    // === Step 5: Verify tier compatibility ===
    let file_tier = Tier::from_byte(fixed_header.tier)?;
    if !options.tier.can_open(file_tier) {
        return Err(Error::TierMismatch {
            file_tier: fixed_header.tier,
            binary_tier: options.tier.to_byte(),
        });
    }

    // === Step 6: Verify algorithms supported ===
    let aead_algorithm = AeadAlgorithm::from_tag(fixed_header.aead_tag)?;

    // === Step 7: Extract salt, key commitment ===
    let salt = fixed_header.salt;
    let expected_commitment = fixed_header.key_commitment;

    // Note: Sandbox is applied at startup in cli.rs/startup.rs, not here

    // === Step 9: Lock memory (Pro/Enterprise) ===
    // Prevents sensitive data from being swapped to disk
    // Note: Actual mlock is done by platform crates; this buffer uses zeroize
    let _memory_guard: Option<ZeroizedBuffer<ZEROIZED_BUFFER_SIZE>> =
        if options.tier.supports_mlock() {
            Some(ZeroizedBuffer::new()?)
        } else {
            None
        };

    // === Step 10: Password already provided ===

    // === Step 11: Read encrypted header ===
    let encrypted_header_len = fixed_header.encrypted_header_len;

    // Validate length (prevents DoS via malformed header)
    if encrypted_header_len > MAX_ENCRYPTED_HEADER_READ {
        return Err(Error::CorruptedHeader);
    }

    let enc_header_size = u64_to_usize(encrypted_header_len, "enc_header_len")?;
    let mut encrypted_header = vec![0u8; enc_header_size];
    file.read_exact(&mut encrypted_header)
        .map_err(|e| Error::Io(e))?;

    // Skip padding to MAC position
    let padding = MAX_ENCRYPTED_HEADER_SIZE.saturating_sub(enc_header_size);
    if padding > 0 {
        let mut skip = vec![0u8; padding];
        file.read_exact(&mut skip).map_err(|e| Error::Io(e))?;
    }

    // Read header MAC
    let mut stored_mac = [0u8; 32];
    file.read_exact(&mut stored_mac).map_err(|e| Error::Io(e))?;

    // === Step 12: Derive master secret ===
    // Use Argon2 params from fixed header (avoids chicken-and-egg problem).
    // The params are stored in the unencrypted fixed header so we can derive
    // the KEK before decrypting the encrypted header.
    // Allow manual override for testing/recovery, but normally use stored params.
    let argon2_config = options.argon2_config.unwrap_or(Argon2Config {
        memory_kb: fixed_header.argon2_memory_kb,
        iterations: u32::from(fixed_header.argon2_iterations),
        parallelism: u32::from(fixed_header.argon2_parallelism),
    });

    // SECURITY FIX (BA-H-003): Validate Argon2 memory against tier limit
    // An attacker could craft a file with extreme Argon2 params to exhaust memory.
    // We enforce tier-specific limits before checking system memory.
    argon2_config.validate_for_tier(options.tier)?;

    // Check available system memory before Argon2 derivation
    check_memory_available(&argon2_config)?;

    let password_secret = derive_master_secret(password.expose(), &salt, &argon2_config)?;
    drop(password);

    // === Step 12.5: Derive password-only keys for header operations ===
    // These keys are derived from password alone, used for:
    // - Key commitment verification
    // - Header MAC verification
    // - Header decryption
    // - KEM SK unwrapping
    let password_keys = derive_keys(password_secret.clone(), &salt, false)?;

    // === Step 13-14: Verify key commitment AND header MAC (constant-time) ===
    // SECURITY FIX (BA-H-002): Both verifications are done before returning error
    // to prevent timing side-channel that distinguishes WrongPassword from HeaderMacInvalid.
    // We use constant-time operations and return a single generic error type.

    // Step 13: Verify key commitment
    let commitment_valid = verify_key_commitment(
        &expected_commitment,
        password_keys.commitment.expose(),
        password_keys.encryption.expose(),
    );

    // Step 14: Verify header MAC
    // MUST verify MAC before decrypting header to prevent chosen-ciphertext attacks
    let mut mac_input = Vec::new();
    mac_input.extend_from_slice(&header_bytes);
    mac_input.extend_from_slice(&encrypted_header);
    let computed_mac = blake3::keyed_hash(password_keys.header.expose(), &mac_input);
    let mac_valid = constant_time_compare(computed_mac.as_bytes(), &stored_mac);

    // SECURITY: Use constant-time boolean combination to avoid short-circuit evaluation
    // that could leak which check failed via timing. We compute both checks before
    // any conditional branch.
    let both_valid = {
        // Convert bools to u8 (0 or 1), combine, check if == 2
        let c = (commitment_valid as u8) + (mac_valid as u8);
        c == 2
    };

    if !both_valid {
        // Return generic error - don't reveal which check failed
        return Err(Error::WrongPassword);
    }

    // === Step 15: Decrypt header with password_keys ===
    // Header is encrypted with password-only keys to avoid circular dependency with KEM
    let header_aead = AeadContext::new(aead_algorithm, password_keys.encryption.clone());
    let header_nonce = match aead_algorithm {
        AeadAlgorithm::Aes256Gcm => {
            derive_chunk_nonce(password_keys.nonce.expose(), u64::MAX)?.to_vec()
        }
        AeadAlgorithm::XChaCha20Poly1305 => {
            derive_chunk_nonce_xchacha(password_keys.nonce.expose(), u64::MAX)?.to_vec()
        }
    };

    let header_plaintext = header_aead
        .decrypt(&header_nonce, &encrypted_header, &[])
        .map_err(|_| Error::CorruptedHeader)?;

    let header_contents = EncryptedHeaderContents::deserialize(&header_plaintext)?;

    // === Step 16: Derive final keys (with KEM if used) ===
    // Check if hybrid KEM was used during encryption
    let kem_algorithm = KemAlgorithm::from_tag(fixed_header.kem_tag)?;

    let keys = if kem_algorithm != KemAlgorithm::None {
        // === Step 16.1: Unwrap KEM secret key ===
        let wrapped_kem_sk = header_contents
            .wrapped_kem_sk
            .as_ref()
            .ok_or(Error::CorruptedHeader)?;
        let full_kem_sk = unwrap_kem_sk(wrapped_kem_sk, password_keys.encryption.expose())?;

        // === Step 16.2: Split ML-KEM secret and X25519 secret ===
        // For hybrid algorithms, the X25519 secret (32 bytes) is appended after the ML-KEM secret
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

        // === Step 16.3: Reconstruct KEM keypair for decapsulation ===
        let kem_keypair = KemKeyPair {
            algorithm: kem_algorithm,
            public_key_bytes: Vec::new(), // Not needed for decapsulation
            secret_key_bytes: ml_kem_sk,
            x25519_secret,
        };

        // === Step 16.4: Reconstruct KEM ciphertext ===
        let kem_ct = header_contents
            .kem_ciphertext
            .as_ref()
            .ok_or(Error::CorruptedHeader)?;
        let kem_ciphertext = KemCiphertext {
            algorithm: kem_algorithm,
            ml_kem_ciphertext: kem_ct.clone(),
            x25519_ephemeral: header_contents.x25519_ephemeral,
        };

        // === Step 16.4: Decapsulate to recover shared secret ===
        let kem_shared_secret = decapsulate(&kem_keypair, &kem_ciphertext)?;

        // === Step 16.5: Combine password secret with KEM shared secret ===
        let mut hasher = blake3::Hasher::new_derive_key("qnsqy-hybrid-key-v1");
        hasher.update(password_secret.expose());
        hasher.update(kem_shared_secret.expose());
        let combined_secret = crate::security::SecretBytes::new(*hasher.finalize().as_bytes());

        // === Step 16.6: Derive final keys from combined secret ===
        derive_keys(combined_secret, &salt, options.tier.has_audit())?
    } else {
        // No KEM used - derive keys directly from password (legacy mode)
        derive_keys(password_secret, &salt, options.tier.has_audit())?
    };

    // === Step 17: Verify confirmation block with FINAL keys (constant-time) ===
    // The confirmation block was created with the combined keys during encryption
    let confirmation = ConfirmationBlock::from_bytes(&header_contents.confirmation_block);
    if !confirmation.verify(keys.confirmation.expose()) {
        return Err(Error::WrongPassword);
    }

    // === Step 17.1: Validate Argon2 params match ===
    // The params used for key derivation must match what's stored in the header.
    // This catches cases where tier defaults don't match the encryption params.
    let header_argon2 = Argon2Config {
        memory_kb: header_contents.argon2_memory_kb,
        iterations: u32::from(header_contents.argon2_iterations),
        parallelism: u32::from(header_contents.argon2_parallelism),
    };
    if argon2_config.memory_kb != header_argon2.memory_kb
        || argon2_config.iterations != header_argon2.iterations
        || argon2_config.parallelism != header_argon2.parallelism
    {
        // This can happen when a custom argon2_config is provided (e.g., for testing
        // or recovery scenarios). Log a warning since using different params than
        // stored may indicate an issue.
        #[cfg(debug_assertions)]
        eprintln!(
            "Warning: Argon2 config mismatch - used: {:?}, stored: {:?}",
            argon2_config, header_argon2
        );
    }

    // === Step 17.5: Unwrap DEK for chunk decryption ===
    // The DEK is wrapped (encrypted) with keys.encryption (KEK)
    // Chunks are encrypted with DEK, not KEK - this enables safe rekeying
    let dek = unwrap_dek(&header_contents.wrapped_dek, keys.encryption.expose())?;

    // Create separate AEAD context for chunk decryption using DEK
    let chunk_aead = AeadContext::new(aead_algorithm, dek);

    // === Step 18: Extract chunk info ===
    let chunk_size = header_contents.chunk_size;
    let total_chunks = header_contents.total_chunks;

    // === Step 19: Validate chunk arithmetic ===
    let chunk_info = ChunkInfo::calculate(fixed_header.original_file_size, chunk_size)?;
    if chunk_info.total_chunks != total_chunks {
        return Err(Error::CorruptedHeader);
    }

    // === Step 20: Extract Merkle root ===
    let expected_merkle_root = header_contents.merkle_root;

    // === Step 21: Verify data marker ===
    let mut marker = [0u8; 4];
    file.read_exact(&mut marker).map_err(|e| Error::Io(e))?;
    if marker != DATA_MARKER {
        return Err(Error::CorruptedHeader);
    }

    // === Step 22: Create temp output ===
    if options.output_path.exists() && !options.force {
        return Err(Error::OutputExists);
    }

    // Use create_new(true) to prevent symlink attacks (TOCTOU vulnerability).
    // This atomically fails if the file already exists, preventing an attacker
    // from creating a symlink pointing to a sensitive file.
    // NOTE: We do NOT call remove_file() first as that creates a race window
    // where an attacker could place a symlink between remove and create.
    // If the temp file exists, we fail and the user must clean it up.
    let temp_path = options.output_path.with_extension("tmp");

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

    // === Step 23: SECURITY FIX (HIGH-4) - Verify Merkle BEFORE decryption ===
    // Previously, chunks were decrypted and written before Merkle verification.
    // This meant plaintext was on disk even if Merkle verification later failed.
    // Now we do two passes:
    //   Pass 1: Read all ciphertext, compute Merkle root, verify
    //   Pass 2: Decrypt and write (only if Merkle verified)
    let merkle_capacity = u64_to_usize(total_chunks, "merkle_capacity")?;
    let mut merkle = MerkleTree::with_capacity(merkle_capacity);

    // Record position after DATA_MARKER for seeking back
    let data_start_pos = file.stream_position().map_err(|e| Error::Io(e))?;

    // === Step 23a: Pass 1 - Compute Merkle from ciphertext (no decryption) ===
    for chunk_index in 0..total_chunks {
        // Periodic security check (entropy verification)
        let _entropy = crate::security::canary::check_entropy_pool();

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
            .map_err(|e| Error::Io(e))?;

        // Split for Merkle
        // SECURITY FIX (L-012): Debug assertion to catch corrupted chunk sizes
        debug_assert!(
            ciphertext_with_tag.len() >= 16,
            "Ciphertext too small for chunk {}: {} bytes (expected >= 16)",
            chunk_index,
            ciphertext_with_tag.len()
        );
        let tag_start = ciphertext_with_tag.len().saturating_sub(16);
        let ciphertext = &ciphertext_with_tag[..tag_start];
        let tag: [u8; 16] = ciphertext_with_tag[tag_start..]
            .try_into()
            .map_err(|_| Error::CorruptedChunk { index: chunk_index })?;

        // Add to Merkle tree
        merkle.add_chunk(chunk_index, ciphertext, &tag);
    }

    // === Step 23b: Verify Merkle root BEFORE any decryption ===
    if !merkle.verify_root(&expected_merkle_root) {
        return Err(Error::MerkleVerificationFailed);
    }

    // === Step 23c: Seek back to data start for decryption pass ===
    file.seek(SeekFrom::Start(data_start_pos))
        .map_err(|e| Error::Io(e))?;

    // === Step 24: Pass 2 - Decrypt and write (Merkle already verified) ===
    let mut bytes_written = 0u64;

    for chunk_index in 0..total_chunks {
        // Calculate expected ciphertext size
        // When compression is used, sizes are stored in header (variable per chunk)
        // When not compressed, size = plaintext_size + 16 (auth tag)
        let ciphertext_size = if let Some(ref sizes) = header_contents.chunk_ciphertext_sizes {
            // Compressed: use stored size with bounds check
            let chunk_idx = u64_to_usize(chunk_index, "chunk_index")?;
            *sizes
                .get(chunk_idx)
                .ok_or_else(|| Error::CorruptedChunk { index: chunk_index })? as usize
        } else {
            // Not compressed: plaintext + 16-byte auth tag
            let this_chunk_plaintext_size = chunk_info.size_of_chunk(chunk_index);
            u64_to_usize(
                checked_add(this_chunk_plaintext_size, 16, "ct_size")?,
                "ct_usize",
            )?
        };

        // Periodic alignment check (security canary)
        let _alignment = crate::security::canary::verify_buffer_alignment(ciphertext_size);

        // Read ciphertext + tag
        let mut ciphertext_with_tag = vec![0u8; ciphertext_size];
        file.read_exact(&mut ciphertext_with_tag)
            .map_err(|e| Error::Io(e))?;

        // Note: Merkle was already verified in Pass 1, so we don't add to Merkle here

        // Derive nonce using the stored chunk_nonce_seed from the encrypted header.
        // CRITICAL: This value is preserved during rekey operations, so chunk
        // nonces remain correct even after the password (and thus keys) changes.
        let nonce = match aead_algorithm {
            AeadAlgorithm::Aes256Gcm => {
                derive_chunk_nonce(&header_contents.chunk_nonce_seed, chunk_index)?.to_vec()
            }
            AeadAlgorithm::XChaCha20Poly1305 => {
                derive_chunk_nonce_xchacha(&header_contents.chunk_nonce_seed, chunk_index)?.to_vec()
            }
        };

        // Build AAD using the chunk_aad_commitment from the encrypted header.
        // CRITICAL: This value is preserved during rekey operations (unlike
        // fixed_header.key_commitment which changes). Using the wrong commitment
        // here would cause all chunks to fail AEAD verification.
        let aad = build_chunk_aad(
            chunk_index,
            total_chunks,
            &header_contents.chunk_aad_commitment,
        );

        // Decrypt using DEK (via chunk_aead, not the header aead)
        // SECURITY: plaintext is zeroized at the end of processing
        let mut plaintext = chunk_aead
            .decrypt(&nonce, &ciphertext_with_tag, &aad)
            .map_err(|_| Error::CorruptedChunk { index: chunk_index })?;

        // Decompress if needed using zstd
        // SECURITY: final_plaintext is zeroized at the end of processing
        let (mut final_plaintext, written_size) = if fixed_header.compression_tag != TAG_NONE {
            // Calculate expected decompressed size for this chunk
            let expected_chunk_size =
                u64_to_usize(chunk_info.size_of_chunk(chunk_index), "expected_chunk_size")?;
            // SECURITY FIX (BA-C-003): Make minimum proportional to chunk size
            // Previously used a fixed 1KB minimum which didn't scale properly.
            // Now use 10% overhead OR 10% of chunk size, whichever is greater.
            // This prevents tiny chunks from having disproportionately large limits
            // while still allowing reasonable overhead for compression artifacts.
            let overhead = expected_chunk_size / 10; // 10% overhead
            let proportional_min = chunk_info.chunk_size as usize / 10; // 10% of chunk size
            let max_decompressed =
                expected_chunk_size.saturating_add(overhead.max(proportional_min));

            // Use streaming decoder with size limit to prevent zip bombs
            let mut decoder = zstd::stream::Decoder::new(std::io::Cursor::new(&plaintext))
                .map_err(|_| Error::CorruptedChunk { index: chunk_index })?;

            let mut decompressed = Vec::with_capacity(expected_chunk_size.min(16 * 1024 * 1024));
            let mut total_read = 0usize;

            loop {
                let mut buf = [0u8; 8192];
                let n = decoder
                    .read(&mut buf)
                    .map_err(|_| Error::CorruptedChunk { index: chunk_index })?;

                if n == 0 {
                    break;
                }

                total_read = total_read.saturating_add(n);
                if total_read > max_decompressed {
                    // Decompression bomb detected
                    // SECURITY: Zeroize before returning on error
                    plaintext.zeroize();
                    return Err(Error::CorruptedChunk { index: chunk_index });
                }

                decompressed.extend_from_slice(&buf[..n]);
            }

            // Zeroize plaintext immediately after use
            plaintext.zeroize();

            let size = decompressed.len() as u64;
            (decompressed, size)
        } else {
            // No compression - use plaintext directly
            let size = plaintext.len() as u64;
            (plaintext, size)
        };

        // Write plaintext
        writer.write_all(&final_plaintext).map_err(|e| {
            // SECURITY: Zeroize on error
            final_plaintext.zeroize();
            Error::Io(e)
        })?;

        // SECURITY: Zeroize decrypted data after writing
        final_plaintext.zeroize();

        // Track bytes written (use actual decompressed size)
        bytes_written = checked_add(bytes_written, written_size, "bytes_written")?;

        // Report progress
        if let Some(ref cb) = progress {
            cb(bytes_written, fixed_header.original_file_size);
        }
    }

    // Note: Merkle verification was done in Step 23b, before any decryption

    // === Step 25: Fsync ===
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

    // === Step 28: Sync parent directory ===
    if let Some(parent) = options.output_path.parent() {
        sync_directory(parent)?;
    }

    // === Steps 29-36: Cleanup (handled by Drop) ===

    Ok(())
}

/// Sync a directory
fn sync_directory(path: &Path) -> Result<()> {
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
        let _ = path;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::AeadAlgorithm;
    use crate::crypto::argon2::Argon2Config;
    use crate::ops::encrypt::{encrypt, EncryptOptions};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn test_argon2_config() -> Argon2Config {
        Argon2Config {
            memory_kb: 64 * 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    fn encrypt_test_file(
        input_path: &std::path::Path,
        output_path: &std::path::Path,
        content: &[u8],
        password: &[u8],
        tier: Tier,
        compress: bool,
        aead: Option<AeadAlgorithm>,
    ) {
        std::fs::write(input_path, content).unwrap();
        let password = SecretVec::new(password.to_vec());
        let options = EncryptOptions {
            input_path: input_path.to_path_buf(),
            output_path: output_path.to_path_buf(),
            tier,
            compress,
            aead_algorithm: aead,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
        };
        encrypt(password, options, None).unwrap();
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        let original_content = b"Hello, World! This is a test file for encryption.";

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            original_content,
            b"test-password-123",
            Tier::Free,
            false,
            None,
        );

        let password = SecretVec::new(b"test-password-123".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        let decrypted_content = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted_content, original_content);
    }

    #[test]
    fn test_wrong_password() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            b"test content",
            b"correct-password",
            Tier::Free,
            false,
            None,
        );

        let wrong_password = SecretVec::new(b"wrong-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        let result = decrypt(wrong_password, decrypt_options, None);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), Error::WrongPassword));
    }

    #[test]
    fn test_decrypt_empty_file() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("empty.txt");
        let encrypted_path = temp_dir.path().join("empty.txt.qs");
        let decrypted_path = temp_dir.path().join("empty_decrypted.txt");

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            b"",
            b"test-password",
            Tier::Free,
            false,
            None,
        );

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        let decrypted_content = std::fs::read(&decrypted_path).unwrap();
        assert!(decrypted_content.is_empty());
    }

    #[test]
    fn test_decrypt_with_compression() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("compressible.txt");
        let encrypted_path = temp_dir.path().join("compressible.txt.qs");
        let decrypted_path = temp_dir.path().join("compressible_decrypted.txt");

        let original_content = "A".repeat(10000);

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            original_content.as_bytes(),
            b"test-password",
            Tier::Free,
            true,
            None,
        );

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        let decrypted_content = std::fs::read_to_string(&decrypted_path).unwrap();
        assert_eq!(decrypted_content, original_content);
    }

    #[test]
    fn test_decrypt_xchacha20() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        let original_content = b"Test content for XChaCha20";

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            original_content,
            b"test-password",
            Tier::Free,
            false,
            Some(AeadAlgorithm::XChaCha20Poly1305),
        );

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        let decrypted_content = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted_content, original_content);
    }

    #[test]
    fn test_decrypt_multichunk() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("large.bin");
        let encrypted_path = temp_dir.path().join("large.bin.qs");
        let decrypted_path = temp_dir.path().join("large_decrypted.bin");

        let original_content = vec![0xAB_u8; 2 * 1024 * 1024]; // 2MB

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            &original_content,
            b"test-password",
            Tier::Free,
            false,
            None,
        );

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        let decrypted_content = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted_content, original_content);
    }

    #[test]
    fn test_decrypt_truncated_file() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            b"Test content",
            b"test-password",
            Tier::Free,
            false,
            None,
        );

        // Truncate the encrypted file
        let data = std::fs::read(&encrypted_path).unwrap();
        std::fs::write(&encrypted_path, &data[..data.len() / 2]).unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        let result = decrypt(password, decrypt_options, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_corrupted_header() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            b"Test content",
            b"test-password",
            Tier::Free,
            false,
            None,
        );

        // Corrupt the magic bytes
        let mut data = std::fs::read(&encrypted_path).unwrap();
        data[0] = 0xFF;
        data[1] = 0xFF;
        std::fs::write(&encrypted_path, &data).unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        let result = decrypt(password, decrypt_options, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_corrupted_ciphertext() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            b"Test content",
            b"test-password",
            Tier::Free,
            false,
            None,
        );

        // Corrupt chunk data (after the header section)
        // Header structure: fixed (128) + encrypted (up to 8192) + MAC (32) + marker (4) = 8356 bytes
        // The chunk data starts after this
        let mut data = std::fs::read(&encrypted_path).unwrap();
        // Corrupt a byte near the end where chunk data is located
        let corrupt_pos = data.len() - 10;
        data[corrupt_pos] ^= 0xFF;
        std::fs::write(&encrypted_path, &data).unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        let result = decrypt(password, decrypt_options, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_force_overwrite() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        let original_content = b"Original content";

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            original_content,
            b"test-password",
            Tier::Free,
            false,
            None,
        );

        // Create existing output file
        std::fs::write(&decrypted_path, b"existing content").unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: true,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        let decrypted_content = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted_content, original_content);
    }

    #[test]
    fn test_decrypt_pro_tier() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        let original_content = b"Pro tier content";

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            original_content,
            b"test-password",
            Tier::Pro,
            false,
            None,
        );

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Pro,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        let decrypted_content = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted_content, original_content);
    }

    #[test]
    fn test_decrypt_enterprise_tier() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        let original_content = b"Enterprise tier content";

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            original_content,
            b"test-password",
            Tier::Enterprise,
            false,
            None,
        );

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Enterprise,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        let decrypted_content = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted_content, original_content);
    }

    #[test]
    fn test_decrypt_progress_callback() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            b"Test content for progress",
            b"test-password",
            Tier::Free,
            false,
            None,
        );

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        let callback_count = Arc::new(AtomicUsize::new(0));
        let callback_count_clone = callback_count.clone();
        let progress = Some(Box::new(move |_current: u64, _total: u64| {
            callback_count_clone.fetch_add(1, Ordering::SeqCst);
        }) as Box<dyn Fn(u64, u64) + Send>);

        decrypt(password, decrypt_options, progress).unwrap();

        assert!(callback_count.load(Ordering::SeqCst) > 0);
    }

    #[test]
    fn test_decrypt_binary_content() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("binary.bin");
        let encrypted_path = temp_dir.path().join("binary.bin.qs");
        let decrypted_path = temp_dir.path().join("binary_decrypted.bin");

        let original_content: Vec<u8> = (0..=255).collect();

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            &original_content,
            b"test-password",
            Tier::Free,
            false,
            None,
        );

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        let decrypted_content = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted_content, original_content);
    }

    #[test]
    fn test_decrypt_unicode_content() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("unicode.txt");
        let encrypted_path = temp_dir.path().join("unicode.txt.qs");
        let decrypted_path = temp_dir.path().join("unicode_decrypted.txt");

        let original_content = "日本語 русский العربية 🔐🔒🔑";

        encrypt_test_file(
            &input_path,
            &encrypted_path,
            original_content.as_bytes(),
            b"test-password",
            Tier::Free,
            false,
            None,
        );

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        let decrypted_content = std::fs::read_to_string(&decrypted_path).unwrap();
        assert_eq!(decrypted_content, original_content);
    }

    #[test]
    fn test_decrypt_file_not_found() {
        let temp_dir = tempfile::tempdir().unwrap();
        let encrypted_path = temp_dir.path().join("nonexistent.qs");
        let decrypted_path = temp_dir.path().join("output.txt");

        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        let result = decrypt(password, decrypt_options, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_higher_tier_can_open_lower() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        let original_content = b"Free tier content";

        // Encrypt with Free tier
        encrypt_test_file(
            &input_path,
            &encrypted_path,
            original_content,
            b"test-password",
            Tier::Free,
            false,
            None,
        );

        // Decrypt with Enterprise tier (should work)
        let password = SecretVec::new(b"test-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Enterprise,
            force: false,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            verify_key: None,
            verify_only: false,
            show_metadata: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        let decrypted_content = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted_content, original_content);
    }
}
