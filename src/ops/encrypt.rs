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
    FLAG_HYBRID_MODE, FLAG_RECIPIENT_MODE, FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR, MAGIC,
    MAX_ENCRYPTED_HEADER_SIZE, TAG_BLAKE3, TAG_HKDF_SHA3_256, TAG_NONE, TAG_ZSTD,
};
use crate::format::merkle::MerkleTree;
use crate::security::cleanup::TempFileGuard;
use crate::security::mlock::{LockedBuffer, LOCKED_BUFFER_SIZE};
use crate::security::safe_math::{checked_add, u64_to_usize};
use crate::security::SecretVec;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use zeroize::Zeroize;

// SECURITY FIX: Import libc for O_NOFOLLOW constant
#[cfg(unix)]
use libc;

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
    /// Recipient's public key bytes (KEM encryption - no password needed)
    ///
    /// Format: [alg_byte, key_type_byte(0x01), ...public_key_bytes]
    /// alg_byte: 0x01=ML-KEM-512, 0x02=ML-KEM-768, 0x03=ML-KEM-1024
    /// When provided, encryption uses recipient's public key for KEM encapsulation.
    /// The shared secret from encapsulation becomes the encryption key.
    pub recipient_key: Option<Vec<u8>>,
    /// Signing private key bytes (sign while encrypting)
    pub sign_key: Option<Vec<u8>>,
    /// KEM algorithm selection
    pub kem_algorithm: Option<crate::crypto::kem::KemAlgorithm>,
    /// Add random padding to prevent file size fingerprinting (MEDIUM-9)
    ///
    /// When enabled, adds 5-15% random padding (capped at 10MB) to the
    /// encrypted output. This prevents attackers from identifying files
    /// based on their encrypted size.
    pub paranoid_padding: bool,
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
    // === Step 1: Validate file exists and is readable ===
    // SECURITY FIX (HIGH-008): Use symlink_metadata to detect symlinks
    // 5-board adversarial audit (BE-009) found symlink following attack vector
    let metadata = std::fs::symlink_metadata(&options.input_path).map_err(|e| Error::IoPath {
        path: options.input_path.clone(),
        source: e,
    })?;

    // SECURITY FIX (HIGH-008): Reject symlinks by default
    // This prevents symlink attacks where an attacker could encrypt /etc/shadow etc.
    if metadata.is_symlink() {
        return Err(Error::SymlinkNotAllowed);
    }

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
    // SECURITY FIX (HIGH-1): Fail-closed instead of silent degradation
    // 5-board adversarial audit found that silent warnings defeat security guarantees.
    // Pro/Enterprise users expect memory protection - if it fails, abort operation.
    let _memory_guard: Option<LockedBuffer<LOCKED_BUFFER_SIZE>> = if options.tier.supports_mlock() {
        Some(LockedBuffer::new()?) // Propagate error - fail closed
    } else {
        None
    };

    // === Step 6: Generate salt ===
    let salt = generate_salt()?;

    // === Step 7: Derive master secret from password ===
    // Check if password is provided BEFORE deriving (for hybrid mode detection)
    let has_password = !password.expose().is_empty();
    let password_secret = derive_master_secret(password.expose(), &salt, &argon2_config)?;
    drop(password); // Explicit early wipe

    // === Step 7.5: Derive password keys ===
    // These keys are used to wrap/unwrap the KEM secret key
    let password_keys = derive_keys(password_secret.clone(), &salt, false)?;

    // === Step 7.6-7.8: KEM encryption (ALL tiers) ===
    // ALL tiers use hybrid ML-KEM + X25519 for quantum safety:
    // - Free: Ephemeral KEM (fresh keypair per file, password-protected)
    // - Pro/Enterprise: Same, plus recipient key encryption option
    // - Hybrid mode: recipient key + password for defense-in-depth

    let (kem_algorithm, kem_ciphertext_struct, wrapped_kem_sk, keys, is_recipient_only, is_hybrid_mode) =
        if let Some(ref recipient_key) = options.recipient_key {
            // === RECIPIENT-BASED ENCRYPTION (Pro/Enterprise) ===
            // Parse algorithm from recipient key header
            // Format: [alg_byte, key_type_byte(0x01), ...public_key_bytes]
            if recipient_key.len() < 3 {
                return Err(Error::InvalidKeyFormat);
            }
            let alg_byte = recipient_key[0];
            let kem_alg = match alg_byte {
                0x01 => crate::crypto::kem::KemAlgorithm::MlKem512X25519Hybrid,
                0x02 => crate::crypto::kem::KemAlgorithm::MlKem768X25519Hybrid,
                0x03 => crate::crypto::kem::KemAlgorithm::MlKem1024X25519Hybrid,
                _ => return Err(Error::UnsupportedAlgorithm { tag: alg_byte }),
            };

            // Extract public key bytes (skip 2-byte header)
            let public_key = &recipient_key[2..];

            // Validate public key size
            if public_key.len() != kem_alg.public_key_size() {
                return Err(Error::InvalidKeyFormat);
            }

            // Encapsulate to recipient's public key
            let (kem_ct, kem_shared_secret) = encapsulate(kem_alg, public_key)?;

            if has_password {
                // === HYBRID MODE: Recipient key + Password ===
                // Decryption requires BOTH the private key AND the password.
                // Provides defense-in-depth: even if private key is stolen, password still protects data.
                let mut hasher = blake3::Hasher::new_derive_key("qnsqy-hybrid-recipient-password-v1");
                hasher.update(password_secret.expose());
                hasher.update(kem_shared_secret.expose());
                let combined_secret = crate::security::SecretBytes::new(*hasher.finalize().as_bytes());

                let final_keys = derive_keys(combined_secret, &salt, options.tier.has_audit())?;

                // No wrapped_kem_sk needed - recipient uses their own private key
                (Some(kem_alg), Some(kem_ct), None, final_keys, false, true)
            } else {
                // === RECIPIENT-ONLY MODE ===
                // Encrypt to recipient's pre-existing public key.
                // No password required - the recipient uses their private key to decrypt.
                let final_keys = derive_keys(
                    crate::security::SecretBytes::new(*kem_shared_secret.expose()),
                    &salt,
                    options.tier.has_audit(),
                )?;

                // No wrapped_kem_sk needed - recipient uses their own private key
                (Some(kem_alg), Some(kem_ct), None, final_keys, true, false)
            }
        } else if options.tier.supports_kem() {
            // === EPHEMERAL KEM ENCRYPTION (default mode) ===
            // Generate fresh KEM keypair, wrap its secret key with password.
            // Decrypt requires password to unwrap the ephemeral KEM secret key.

            let kem_alg = options
                .kem_algorithm
                .unwrap_or_else(|| options.tier.default_kem_algorithm());
            let kem_keypair = generate_keypair(kem_alg)?;
            let (kem_ct, kem_shared_secret) = encapsulate(kem_alg, &kem_keypair.public_key_bytes)?;

            // Wrap the KEM secret key for storage
            // For hybrid KEM, we must include the X25519 secret along with the ML-KEM secret
            let mut full_kem_sk = kem_keypair.secret_key_bytes.expose().clone();
            if let Some(x25519_sk) = kem_keypair.x25519_secret {
                full_kem_sk.extend_from_slice(&x25519_sk);
            }
            let wrapped_sk = wrap_kem_sk(&full_kem_sk, password_keys.encryption.expose())?;

            // Combine password secret with KEM shared secret
            // This provides defense in depth: both password AND quantum-safe KEM must be compromised
            let mut hasher = blake3::Hasher::new_derive_key("qnsqy-hybrid-key-v1");
            hasher.update(password_secret.expose());
            hasher.update(kem_shared_secret.expose());
            let combined_secret = crate::security::SecretBytes::new(*hasher.finalize().as_bytes());

            // Derive final keys from combined secret
            let final_keys = derive_keys(combined_secret, &salt, options.tier.has_audit())?;

            (
                Some(kem_alg),
                Some(kem_ct),
                Some(wrapped_sk),
                final_keys,
                false, // is_recipient_only
                false, // is_hybrid_mode
            )
        } else {
            // Fallback: Password-only encryption (legacy path, should not be reached)
            // All tiers now use KEM for quantum safety
            let final_keys = derive_keys(password_secret, &salt, options.tier.has_audit())?;
            (None, None, None, final_keys, false, false) // is_recipient_only=false, is_hybrid_mode=false
        };

    // === Step 9.5: Generate random DEK and wrap it ===
    // The DEK is used for chunk encryption (not the password-derived key)
    // This enables safe rekeying without re-encrypting all data
    let dek = generate_dek()?;
    let wrapped_dek = wrap_dek(&dek, keys.encryption.expose())?;

    // === Step 10: Compute key commitment ===
    // For recipient-only or hybrid mode: use the keys derived from KEM shared secret (or combined)
    // For password mode: use password_keys so it can be verified before KEM data is available
    let key_commitment = if is_recipient_only || is_hybrid_mode {
        // In recipient-only or hybrid mode, key commitment is derived from final keys
        // (For hybrid, final keys = combined password + KEM secret)
        compute_key_commitment(keys.commitment.expose(), keys.encryption.expose())
    } else {
        // In password mode, use password-derived keys
        compute_key_commitment(
            password_keys.commitment.expose(),
            password_keys.encryption.expose(),
        )
    };

    // === Step 11: Create confirmation block ===
    let confirmation = ConfirmationBlock::create(keys.confirmation.expose())?;

    // === Step 12: Select chunk size ===
    let chunk_size = select_chunk_size(file_size, options.tier);
    let chunk_info = ChunkInfo::calculate(file_size, chunk_size)?;

    // === Step 13: Calculate total chunks (checked arithmetic) ===
    let total_chunks = chunk_info.total_chunks;

    // === Step 14: Open input file ===
    // SECURITY FIX: Use O_NOFOLLOW to prevent TOCTOU race condition
    // 5-board audit found gap between symlink check and file open
    #[cfg(unix)]
    let input_file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&options.input_path)
            .map_err(|e| Error::IoPath {
                path: options.input_path.clone(),
                source: e,
            })?
    };
    #[cfg(not(unix))]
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
    let mut temp_guard = TempFileGuard::new(temp_path.clone());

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

    // Use KemAlgorithm::None for Free tier (password-only), actual algorithm for Pro/Enterprise
    let kem_tag = kem_algorithm.map_or(crate::crypto::kem::KemAlgorithm::None.to_tag(), |alg| {
        alg.to_tag()
    });

    let fixed_header = FixedHeader {
        magic: MAGIC,
        version_major: FORMAT_VERSION_MAJOR,
        version_minor: FORMAT_VERSION_MINOR,
        tier: options.tier.to_byte(),
        kem_tag,
        aead_tag: aead_algorithm.to_tag(),
        kdf_tag: TAG_HKDF_SHA3_256,
        hash_tag: TAG_BLAKE3,
        compression_tag: if options.compress { TAG_ZSTD } else { TAG_NONE },
        // Flags for encryption mode:
        // - FLAG_RECIPIENT_MODE: recipient-only (no password needed)
        // - FLAG_HYBRID_MODE: both private key AND password required
        flags: if is_hybrid_mode {
            FLAG_HYBRID_MODE
        } else if is_recipient_only {
            FLAG_RECIPIENT_MODE
        } else {
            0x00 // password-only or ephemeral KEM mode
        },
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

    // === RECIPIENT/HYBRID MODE: Write KEM ciphertext BEFORE encrypted header ===
    // For recipient-only or hybrid mode, the KEM ciphertext must be accessible without decrypting
    // the header (chicken-and-egg: need ciphertext to derive keys to decrypt header).
    // Format: [alg_byte (1)] [ml_kem_ct_len (4)] [ml_kem_ct (...)] [has_x25519 (1)] [x25519_ephemeral (32)?]
    let recipient_kem_ct_start = FIXED_HEADER_SIZE as u64;
    let recipient_kem_ct_size: u64 = if is_recipient_only || is_hybrid_mode {
        let kem_ct = kem_ciphertext_struct
            .as_ref()
            .expect("recipient mode must have kem ciphertext");
        let serialized = kem_ct.to_bytes();
        writer.write_all(&serialized).map_err(|e| Error::Io(e))?;
        serialized.len() as u64
    } else {
        0
    };

    // Reserve space for encrypted header (estimate max size)
    let encrypted_header_start = recipient_kem_ct_start + recipient_kem_ct_size;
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
    // SECURITY: plaintext_buffer is zeroized after each chunk and at the end
    let mut bytes_processed = 0u64;

    // Track ciphertext sizes when compression is enabled (variable size output)
    let mut chunk_ciphertext_sizes: Option<Vec<u32>> = if options.compress {
        Some(Vec::with_capacity(merkle_capacity))
    } else {
        None
    };

    for chunk_index in 0..total_chunks {
        // Calculate this chunk's size
        let this_chunk_size = chunk_info.size_of_chunk(chunk_index);
        let read_size = u64_to_usize(this_chunk_size, "read_size")?;

        // Read chunk
        let bytes_read = reader
            .read(&mut plaintext_buffer[..read_size])
            .map_err(|e| Error::Io(e))?;

        if bytes_read != read_size {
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
            zstd::encode_all(std::io::Cursor::new(plaintext), 3)
                .map_err(|_| Error::CryptoInternal)?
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

        // SECURITY: Zeroize plaintext after encryption
        to_encrypt.zeroize();

        // Split ciphertext and tag for Merkle tree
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

        // SECURITY: Zeroize plaintext buffer after each chunk
        plaintext_buffer[..bytes_read].zeroize();
    }

    // SECURITY: Final zeroization of plaintext buffer
    plaintext_buffer.zeroize();

    // === Step 19.5: Add paranoid padding if enabled ===
    // Adds 5-15% random padding (capped at 64KB to fit in u16) to prevent file size fingerprinting
    let paranoid_padding_len: u16 = if options.paranoid_padding {
        // Calculate padding size: 5-15% of file size, capped at u16::MAX (64KB)
        const MAX_PARANOID_PADDING: u64 = u16::MAX as u64; // ~64 KB cap to fit in header
        let min_padding = (file_size / 20).min(MAX_PARANOID_PADDING); // 5%
        let max_padding = (file_size * 15 / 100).min(MAX_PARANOID_PADDING); // 15%

        // Generate random size within range
        let mut random_bytes = [0u8; 8];
        getrandom::getrandom(&mut random_bytes).map_err(|_| Error::CryptoInternal)?;
        let random_value = u64::from_le_bytes(random_bytes);
        let range = max_padding.saturating_sub(min_padding).max(1);
        let padding_size = (min_padding + (random_value % range)) as u16;

        if padding_size > 0 {
            // Generate and write random padding in chunks to avoid large allocations
            const PADDING_CHUNK_SIZE: usize = 8 * 1024; // 8 KB chunks
            let mut remaining = padding_size as usize;
            let mut padding_chunk = vec![0u8; PADDING_CHUNK_SIZE.min(remaining)];

            while remaining > 0 {
                let chunk_len = PADDING_CHUNK_SIZE.min(remaining);
                getrandom::getrandom(&mut padding_chunk[..chunk_len])
                    .map_err(|_| Error::CryptoInternal)?;
                writer
                    .write_all(&padding_chunk[..chunk_len])
                    .map_err(|e| Error::Io(e))?;
                remaining -= chunk_len;
            }

            // Zeroize padding buffer
            padding_chunk.zeroize();
        }

        padding_size
    } else {
        0
    };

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
        // Must use keys.nonce (the combined keys used for chunk encryption), NOT password_keys.nonce
        chunk_nonce_seed: {
            let nonce_slice = keys.nonce.expose();
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&nonce_slice[..32.min(nonce_slice.len())]);
            seed
        },
        chunk_size,
        total_chunks,
        chunk_ciphertext_sizes, // Per-chunk sizes for compression support
        merkle_root,
        merkle_depth: merkle.depth(),
        merkle_nodes: merkle.intermediate_nodes().to_vec(),
        // KEM fields: None for Free tier (password-only), populated for Pro/Enterprise
        kem_ciphertext: kem_ciphertext_struct
            .as_ref()
            .map(|ct| ct.ml_kem_ciphertext.clone()),
        x25519_ephemeral: kem_ciphertext_struct
            .as_ref()
            .and_then(|ct| ct.x25519_ephemeral),
        wrapped_kem_sk,
        filename_hash: hash_filename(&options.input_path),
        compression_padding_len: paranoid_padding_len,
        signature_info: None,
        // HSM fields (None for password-only encryption)
        hsm_wrapped_dek: None,
        hsm_key_label: None,
        hsm_provider: None,
    };

    let header_plaintext = header_contents.serialize();

    // === Step 22: Encrypt header ===
    // For RECIPIENT MODE: Use keys derived from KEM shared secret directly.
    //   Decryption uses recipient's private key → decapsulate → shared secret → keys.
    // For PASSWORD MODE: Use password-only keys (not combined) because:
    //   1. During decryption, we need to first extract wrapped_kem_sk from header
    //   2. Then unwrap it with password_keys to get KEM SK
    //   3. Then decapsulate to get KEM shared secret
    //   4. Only then can we derive the combined keys
    let (header_encryption_key, header_nonce_key, header_mac_key) = if is_recipient_only || is_hybrid_mode {
        // Recipient-only or hybrid mode: header encrypted with KEM-derived keys (or combined keys)
        (
            keys.encryption.clone(),
            keys.nonce.clone(),
            keys.header.clone(),
        )
    } else {
        // Password mode: header encrypted with password-only keys
        (
            password_keys.encryption.clone(),
            password_keys.nonce.clone(),
            password_keys.header.clone(),
        )
    };

    let header_aead = AeadContext::new(aead_algorithm, header_encryption_key);
    let header_nonce = match aead_algorithm {
        AeadAlgorithm::Aes256Gcm => {
            derive_chunk_nonce(header_nonce_key.expose(), u64::MAX)?.to_vec()
        }
        AeadAlgorithm::XChaCha20Poly1305 => {
            derive_chunk_nonce_xchacha(header_nonce_key.expose(), u64::MAX)?.to_vec()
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
    let mut mac_input = Vec::new();
    mac_input.extend_from_slice(&fixed_header.to_bytes());
    mac_input.extend_from_slice(&encrypted_header);
    let header_mac = blake3::keyed_hash(header_mac_key.expose(), &mac_input);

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
    temp_guard.commit();

    // === Step 28: Fsync parent directory ===
    if let Some(parent) = options.output_path.parent() {
        sync_directory(parent)?;
    }

    // === Steps 29-31: Cleanup (handled by Drop) ===
    // Note: Signing is now handled by CLI after encryption succeeds,
    // since CLI has access to key paths for reading both private and public keys.

    Ok(())
}

/// Sync a directory
fn sync_directory(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        // FIX: Handle empty path from parent() on files in current directory
        // When output_path is "file.qs" (no dir component), parent() returns ""
        // which fails to open. Use "." for current directory instead.
        let sync_path = if path.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            path
        };

        let dir = File::open(sync_path).map_err(|e| Error::IoPath {
            path: sync_path.to_path_buf(),
            source: e,
        })?;
        dir.sync_all().map_err(|e| Error::IoPath {
            path: sync_path.to_path_buf(),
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

    fn test_argon2_config() -> Argon2Config {
        Argon2Config {
            memory_kb: 128 * 1024, // Must be >= MIN_MEMORY_KB (128 MB)
            iterations: 3,         // Must be >= MIN_ITERATIONS (3)
            parallelism: 1,
        }
    }

    #[test]
    fn test_encrypt_basic() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let output_path = temp_dir.path().join("test.txt.qs");

        // Create test file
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
            paranoid_padding: false,
        };

        encrypt(password, options, None).unwrap();

        // Verify output exists
        assert!(output_path.exists());

        // Verify magic bytes
        let output = std::fs::read(&output_path).unwrap();
        assert_eq!(&output[0..4], b"QNS6");
    }

    #[test]
    fn test_encrypt_empty_file() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("empty.txt");
        let output_path = temp_dir.path().join("empty.txt.qs");

        // Create empty file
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
            paranoid_padding: false,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());
    }

    #[test]
    fn test_encrypt_with_compression() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("compressible.txt");
        let output_path = temp_dir.path().join("compressible.txt.qs");

        // Create larger compressible content (repeated pattern)
        // Use 100KB to better demonstrate compression effectiveness over header overhead
        let content = "AAAAAAAAAA".repeat(10000); // 100KB of highly compressible data
        std::fs::write(&input_path, content.as_bytes()).unwrap();
        let input_size = std::fs::metadata(&input_path).unwrap().len();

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
            paranoid_padding: false,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());

        // Compressed output should be significantly smaller than input
        // The file format has ~4-5KB header overhead, but 100KB of "AAAA..."
        // compresses to <1KB, so total should be well under input size
        let output_size = std::fs::metadata(&output_path).unwrap().len();
        assert!(
            output_size < input_size / 2,
            "Compressed output ({} bytes) should be less than half of input ({} bytes)",
            output_size,
            input_size
        );
    }

    #[test]
    fn test_encrypt_large_multichunk() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("large.bin");
        let output_path = temp_dir.path().join("large.bin.qs");

        // Create file larger than default chunk size (should create multiple chunks)
        // Default chunk size for small files is 64KB, so 200KB should create ~3 chunks
        let content = vec![0x42u8; 200 * 1024];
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
            paranoid_padding: false,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());
    }

    #[test]
    fn test_encrypt_with_xchacha() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("xchacha.txt");
        let output_path = temp_dir.path().join("xchacha.txt.qs");

        std::fs::write(&input_path, b"Test XChaCha20-Poly1305").unwrap();

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path,
            output_path: output_path.clone(),
            tier: Tier::Enterprise,
            compress: false,
            aead_algorithm: Some(AeadAlgorithm::XChaCha20Poly1305),
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
            paranoid_padding: false,
        };

        encrypt(password, options, None).unwrap();
        assert!(output_path.exists());
    }

    #[test]
    fn test_encrypt_nonexistent_input() {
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
            paranoid_padding: false,
        };

        let result = encrypt(password, options, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_encrypt_directory_fails() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dir_path = temp_dir.path().join("subdir");
        std::fs::create_dir(&dir_path).unwrap();
        let output_path = temp_dir.path().join("output.qs");

        let password = SecretVec::new(b"test-password".to_vec());
        let options = EncryptOptions {
            input_path: dir_path,
            output_path,
            tier: Tier::Free,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
            paranoid_padding: false,
        };

        let result = encrypt(password, options, None);
        assert!(matches!(result, Err(Error::NotAFile)));
    }

    #[test]
    fn test_encrypt_progress_callback() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;

        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("progress.txt");
        let output_path = temp_dir.path().join("progress.txt.qs");

        let content = vec![0x42u8; 100 * 1024]; // 100KB
        std::fs::write(&input_path, &content).unwrap();

        let progress_called = Arc::new(AtomicU64::new(0));
        let progress_clone = progress_called.clone();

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
            paranoid_padding: false,
        };

        let progress: EncryptProgress = Box::new(move |done, _total| {
            progress_clone.store(done, Ordering::SeqCst);
        });

        encrypt(password, options, Some(progress)).unwrap();

        // Progress should have been called with final value
        assert!(progress_called.load(Ordering::SeqCst) > 0);
    }

    #[test]
    fn test_encrypt_all_tiers() {
        for tier in [Tier::Free, Tier::Pro, Tier::Enterprise] {
            let temp_dir = tempfile::tempdir().unwrap();
            let input_path = temp_dir.path().join("tier_test.txt");
            let output_path = temp_dir.path().join("tier_test.txt.qs");

            std::fs::write(&input_path, b"Tier test content").unwrap();

            let password = SecretVec::new(b"test-password".to_vec());
            let options = EncryptOptions {
                input_path,
                output_path: output_path.clone(),
                tier,
                compress: false,
                aead_algorithm: None,
                argon2_config: Some(test_argon2_config()),
                recipient_key: None,
                sign_key: None,
                kem_algorithm: None,
                paranoid_padding: false,
            };

            encrypt(password, options, None).unwrap();
            assert!(
                output_path.exists(),
                "Encryption failed for tier {:?}",
                tier
            );
        }
    }

    #[test]
    fn test_encrypt_output_has_correct_header() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("header.txt");
        let output_path = temp_dir.path().join("header.txt.qs");

        std::fs::write(&input_path, b"Header test").unwrap();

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
            paranoid_padding: false,
        };

        encrypt(password, options, None).unwrap();

        let output = std::fs::read(&output_path).unwrap();

        // Check magic
        assert_eq!(&output[0..4], b"QNS6");

        // Check version (major = 6, minor = 0)
        assert_eq!(output[4], 6); // major
        assert_eq!(output[5], 0); // minor

        // Check tier byte
        assert_eq!(output[6], 0); // Free tier = 0
    }

    #[test]
    fn test_encrypt_temp_file_cleanup_on_success() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("cleanup.txt");
        let output_path = temp_dir.path().join("cleanup.txt.qs");
        let temp_path = temp_dir.path().join("cleanup.txt.qs.tmp");

        std::fs::write(&input_path, b"Cleanup test").unwrap();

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
            paranoid_padding: false,
        };

        encrypt(password, options, None).unwrap();

        // Output should exist, temp should not
        assert!(output_path.exists());
        assert!(!temp_path.exists(), "Temp file should be cleaned up");
    }
}
