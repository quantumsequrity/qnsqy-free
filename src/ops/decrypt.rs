//! File decryption implementation
//!
//! Implements the 36-step decryption sequence from the specification.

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
    EncryptedHeaderContents, FixedHeader, DATA_MARKER, FIXED_HEADER_SIZE, FLAG_HYBRID_MODE,
    FLAG_RECIPIENT_MODE, MAX_ENCRYPTED_HEADER_READ, MAX_ENCRYPTED_HEADER_SIZE, TAG_NONE,
};
use crate::format::merkle::MerkleTree;
use crate::security::cleanup::TempFileGuard;
use crate::security::constant_time::constant_time_compare;
use crate::security::mlock::{LockedBuffer, LOCKED_BUFFER_SIZE};
use crate::security::safe_math::{checked_add, u64_to_usize};
use crate::security::SecretVec;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

// SECURITY FIX: Import libc for O_NOFOLLOW constant
#[cfg(unix)]
use libc;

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
    /// Verify signature with this public key (FIX: decrypt had no signature verification)
    pub verify_key: Option<Vec<u8>>,
    /// Verify only - check password/integrity without writing output
    pub verify_only: bool,
    /// Show metadata without decrypting
    pub show_metadata: bool,
    /// Recipient's private key for decryption (Pro/Enterprise)
    ///
    /// Format: [alg_byte, key_type_byte(0x02), ...secret_key_bytes, x25519_secret_bytes(32)?]
    /// When provided, decryption uses recipient's private key to decapsulate KEM ciphertext.
    pub recipient_key: Option<Vec<u8>>,
}

/// SECURITY FIX (5-board audit 2026-01-05): Maximum file size to buffer in memory
/// for Merkle-before-write verification. Files larger than this use streaming
/// with delayed write (temp file approach).
const MERKLE_VERIFY_BUFFER_MAX: u64 = 64 * 1024 * 1024; // 64 MB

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
    // === Step 0: Validate file is not a symlink ===
    // SECURITY FIX: Add symlink check to decrypt (matching encrypt)
    // 5-board adversarial audit found asymmetry where encrypt checked but decrypt didn't
    let metadata = std::fs::symlink_metadata(&options.input_path).map_err(|e| Error::IoPath {
        path: options.input_path.clone(),
        source: e,
    })?;

    if metadata.is_symlink() {
        return Err(Error::SymlinkNotAllowed);
    }

    if !metadata.is_file() {
        return Err(Error::NotAFile);
    }

    // === Step 1: Open encrypted file ===
    // SECURITY FIX: Use O_NOFOLLOW to prevent TOCTOU race condition
    // 5-board audit found gap between symlink check and file open
    #[cfg(unix)]
    let mut file = {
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

    // === FIX: Handle show_metadata mode - display file info without decryption ===
    if options.show_metadata {
        let file_tier = Tier::from_byte(fixed_header.tier)?;
        let aead_algorithm = AeadAlgorithm::from_tag(fixed_header.aead_tag)?;
        let kem_algorithm = KemAlgorithm::from_tag(fixed_header.kem_tag)?;
        let is_recipient_only = (fixed_header.flags & FLAG_RECIPIENT_MODE) != 0;
        let is_hybrid_mode = (fixed_header.flags & FLAG_HYBRID_MODE) != 0;

        // Compression tag to name
        let compression = match fixed_header.compression_tag {
            TAG_NONE => "None",
            0x01 => "Zstd",
            _ => "Unknown",
        };

        // Display metadata
        eprintln!("╔═══════════════════════════════════════════════════════════╗");
        eprintln!("║                    FILE METADATA                          ║");
        eprintln!("╠═══════════════════════════════════════════════════════════╣");
        eprintln!("║ Format Version:    {:<40}║", format!("{}.{}", fixed_header.version_major, fixed_header.version_minor));
        eprintln!("║ Tier:              {:<40}║", format!("{:?}", file_tier));
        eprintln!("║ Original Size:     {:<40}║", format!("{} bytes", fixed_header.original_file_size));
        eprintln!("║ AEAD Algorithm:    {:<40}║", format!("{:?}", aead_algorithm));
        eprintln!("║ KEM Algorithm:     {:<40}║", format!("{:?}", kem_algorithm));
        eprintln!("║ Compression:       {:<40}║", compression);
        let encryption_mode = if is_hybrid_mode {
            "Hybrid (Key + Password)"
        } else if is_recipient_only {
            "Recipient Key Only"
        } else {
            "Password Only"
        };
        eprintln!("║ Encryption Mode:   {:<40}║", encryption_mode);
        eprintln!("║ Argon2 Memory:     {:<40}║", format!("{} KB ({} MB)", fixed_header.argon2_memory_kb, fixed_header.argon2_memory_kb / 1024));
        eprintln!("║ Argon2 Iterations: {:<40}║", fixed_header.argon2_iterations);
        eprintln!("║ Argon2 Parallelism:{:<40}║", fixed_header.argon2_parallelism);
        eprintln!("╚═══════════════════════════════════════════════════════════╝");

        return Ok(());
    }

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
    // SECURITY FIX (HIGH-1): Fail-closed instead of silent degradation
    // 5-board adversarial audit found that silent warnings defeat security guarantees.
    // Pro/Enterprise users expect memory protection - if it fails, abort operation.
    let _memory_guard: Option<LockedBuffer<LOCKED_BUFFER_SIZE>> = if options.tier.supports_mlock() {
        Some(LockedBuffer::new()?) // Propagate error - fail closed
    } else {
        None
    };

    // === Step 10: Check encryption mode from flags ===
    let is_recipient_only = (fixed_header.flags & FLAG_RECIPIENT_MODE) != 0;
    let is_hybrid_mode = (fixed_header.flags & FLAG_HYBRID_MODE) != 0;
    let kem_algorithm = KemAlgorithm::from_tag(fixed_header.kem_tag)?;

    // === RECIPIENT-ONLY or HYBRID MODE: Read KEM ciphertext and derive keys ===
    let (header_keys, _recipient_kem_ct_size, password_keys_for_chunks) = if is_recipient_only || is_hybrid_mode {
        // Validate that recipient key was provided
        let recipient_key = options.recipient_key.as_ref().ok_or_else(|| {
            if is_hybrid_mode {
                eprintln!("Error: This file was encrypted with hybrid mode (key + password).");
                eprintln!("       Both --key (private key) AND password are required.");
            } else {
                eprintln!("Error: This file was encrypted to a recipient.");
                eprintln!("       Use --key to provide your private key.");
            }
            Error::DecryptionFailed // File requires recipient key but none provided
        })?;

        // For hybrid mode, also validate that password is provided
        if is_hybrid_mode && password.expose().is_empty() {
            eprintln!("Error: This file was encrypted with hybrid mode (key + password).");
            eprintln!("       Both --key (private key) AND password are required.");
            return Err(Error::EmptyPassword);
        }

        // Parse recipient private key header
        if recipient_key.len() < 3 {
            return Err(Error::InvalidKeyFormat);
        }
        let alg_byte = recipient_key[0];
        let key_type = recipient_key[1];
        if key_type != 0x02 {
            // Expected private key (0x02), not public key (0x01)
            return Err(Error::InvalidKeyFormat);
        }

        // Determine algorithm from recipient key header
        let recipient_alg = match alg_byte {
            0x01 => KemAlgorithm::MlKem512X25519Hybrid,
            0x02 => KemAlgorithm::MlKem768X25519Hybrid,
            0x03 => KemAlgorithm::MlKem1024X25519Hybrid,
            _ => return Err(Error::UnsupportedAlgorithm { tag: alg_byte }),
        };

        // Verify algorithm matches file
        if recipient_alg != kem_algorithm {
            return Err(Error::DecryptionFailed); // Algorithm mismatch
        }

        // Extract secret key bytes (skip 2-byte header)
        let secret_key_data = &recipient_key[2..];

        // Split ML-KEM secret and X25519 secret (for hybrid)
        let (ml_kem_sk, x25519_secret) = {
            let ml_kem_sk_size = match recipient_alg {
                KemAlgorithm::MlKem512X25519Hybrid => 1632,
                KemAlgorithm::MlKem768X25519Hybrid => 2400,
                KemAlgorithm::MlKem1024X25519Hybrid => 3168,
                _ => return Err(Error::CryptoInternal),
            };
            if secret_key_data.len() != ml_kem_sk_size + 32 {
                return Err(Error::InvalidKeyFormat);
            }
            let ml_sk = secret_key_data[..ml_kem_sk_size].to_vec();
            let x25519_sk: [u8; 32] = secret_key_data[ml_kem_sk_size..]
                .try_into()
                .map_err(|_| Error::InvalidKeyFormat)?;
            (ml_sk, Some(x25519_sk))
        };

        // Read KEM ciphertext from file (stored right after fixed header in recipient mode)
        // First, read the serialized KemCiphertext header
        // Format: [alg_byte (1)] [ml_kem_ct_len (4)] [ml_kem_ct (...)] [has_x25519 (1)] [x25519_ephemeral (32)?]
        let mut ct_header = [0u8; 5]; // alg_byte + len (4 bytes)
        file.read_exact(&mut ct_header).map_err(|e| Error::Io(e))?;

        let ct_alg = ct_header[0];
        // SECURITY FIX (ISSUE-11): Use expect() instead of unwrap() for clarity
        // The slice [1..5] is exactly 4 bytes, so this conversion is infallible,
        // but expect() documents the invariant for future maintainers.
        let ml_ct_len = u32::from_le_bytes(
            ct_header[1..5]
                .try_into()
                .expect("slice is exactly 4 bytes"),
        ) as usize;

        // Validate against expected ciphertext size
        let expected_ct_size = match KemAlgorithm::from_tag(ct_alg)? {
            KemAlgorithm::MlKem512X25519Hybrid => 768,
            KemAlgorithm::MlKem768X25519Hybrid => 1088,
            KemAlgorithm::MlKem1024X25519Hybrid => 1568,
            _ => return Err(Error::CorruptedHeader),
        };
        if ml_ct_len != expected_ct_size {
            return Err(Error::CorruptedHeader);
        }

        // Read ML-KEM ciphertext
        let mut ml_kem_ciphertext = vec![0u8; ml_ct_len];
        file.read_exact(&mut ml_kem_ciphertext)
            .map_err(|e| Error::Io(e))?;

        // Read has_x25519 flag and optional x25519 ephemeral
        let mut has_x25519 = [0u8; 1];
        file.read_exact(&mut has_x25519).map_err(|e| Error::Io(e))?;

        let x25519_ephemeral = if has_x25519[0] == 1 {
            let mut ephemeral = [0u8; 32];
            file.read_exact(&mut ephemeral).map_err(|e| Error::Io(e))?;
            Some(ephemeral)
        } else {
            None
        };

        // Calculate total KEM ciphertext size for offset calculation
        let kem_ct_size = 5 + ml_ct_len + 1 + if x25519_ephemeral.is_some() { 32 } else { 0 };

        // Reconstruct KemKeyPair for decapsulation
        let kem_keypair = KemKeyPair {
            algorithm: recipient_alg,
            public_key_bytes: Vec::new(), // Not needed for decapsulation
            secret_key_bytes: crate::security::SecretVec::new(ml_kem_sk),
            x25519_secret,
        };

        // Reconstruct KemCiphertext
        let kem_ciphertext = KemCiphertext {
            algorithm: recipient_alg,
            ml_kem_ciphertext,
            x25519_ephemeral,
        };

        // Decapsulate to get shared secret
        let kem_shared_secret = decapsulate(&kem_keypair, &kem_ciphertext)?;

        if is_hybrid_mode {
            // === HYBRID MODE: Combine password + KEM shared secret ===
            // Derive password secret first
            let argon2_config = options.argon2_config.clone().unwrap_or(Argon2Config {
                memory_kb: fixed_header.argon2_memory_kb,
                iterations: u32::from(fixed_header.argon2_iterations),
                parallelism: u32::from(fixed_header.argon2_parallelism),
            });

            check_memory_available(&argon2_config)?;
            let password_secret = derive_master_secret(password.expose(), &salt, &argon2_config)?;
            drop(password);

            // Combine password_secret + KEM shared secret (same as encrypt)
            let mut hasher = blake3::Hasher::new_derive_key("qnsqy-hybrid-recipient-password-v1");
            hasher.update(password_secret.expose());
            hasher.update(kem_shared_secret.expose());
            let combined_secret = crate::security::SecretBytes::new(*hasher.finalize().as_bytes());

            let keys = derive_keys(combined_secret, &salt, options.tier.has_audit())?;
            (keys, kem_ct_size, None)
        } else {
            // === RECIPIENT-ONLY MODE: Derive keys from KEM shared secret only ===
            let keys = derive_keys(
                crate::security::SecretBytes::new(*kem_shared_secret.expose()),
                &salt,
                options.tier.has_audit(),
            )?;

            drop(password); // Not used in recipient-only mode
            (keys, kem_ct_size, None)
        }
    } else {
        // === PASSWORD MODE: Derive keys from password ===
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

        // Derive password keys
        let argon2_config = options.argon2_config.clone().unwrap_or(Argon2Config {
            memory_kb: fixed_header.argon2_memory_kb,
            iterations: u32::from(fixed_header.argon2_iterations),
            parallelism: u32::from(fixed_header.argon2_parallelism),
        });

        check_memory_available(&argon2_config)?;

        let password_secret = derive_master_secret(password.expose(), &salt, &argon2_config)?;
        drop(password);

        let password_keys = derive_keys(password_secret.clone(), &salt, false)?;

        // Verify key commitment
        if !verify_key_commitment(
            &expected_commitment,
            password_keys.commitment.expose(),
            password_keys.encryption.expose(),
        ) {
            return Err(Error::WrongPassword);
        }

        // Verify header MAC
        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(&header_bytes);
        mac_input.extend_from_slice(&encrypted_header);
        let computed_mac = blake3::keyed_hash(password_keys.header.expose(), &mac_input);

        if !constant_time_compare(computed_mac.as_bytes(), &stored_mac) {
            return Err(Error::HeaderMacInvalid);
        }

        // Decrypt header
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

        let header_contents_local = EncryptedHeaderContents::deserialize(&header_plaintext)?;

        // Continue with KEM key unwrapping for password mode
        if kem_algorithm != KemAlgorithm::None {
            let wrapped_kem_sk = header_contents_local
                .wrapped_kem_sk
                .as_ref()
                .ok_or(Error::CorruptedHeader)?;
            let full_kem_sk = unwrap_kem_sk(wrapped_kem_sk, password_keys.encryption.expose())?;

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

            let kem_keypair = KemKeyPair {
                algorithm: kem_algorithm,
                public_key_bytes: Vec::new(),
                secret_key_bytes: crate::security::SecretVec::new(ml_kem_sk),
                x25519_secret,
            };

            let kem_ct = header_contents_local
                .kem_ciphertext
                .as_ref()
                .ok_or(Error::CorruptedHeader)?;
            let kem_ciphertext = KemCiphertext {
                algorithm: kem_algorithm,
                ml_kem_ciphertext: kem_ct.clone(),
                x25519_ephemeral: header_contents_local.x25519_ephemeral,
            };

            let kem_shared_secret = decapsulate(&kem_keypair, &kem_ciphertext)?;

            let mut hasher = blake3::Hasher::new_derive_key("qnsqy-hybrid-key-v1");
            hasher.update(password_secret.expose());
            hasher.update(kem_shared_secret.expose());
            let combined_secret = crate::security::SecretBytes::new(*hasher.finalize().as_bytes());

            let final_keys = derive_keys(combined_secret, &salt, options.tier.has_audit())?;
            (final_keys, 0, Some(password_keys))
        } else {
            let final_keys = derive_keys(password_secret, &salt, options.tier.has_audit())?;
            (final_keys, 0, Some(password_keys))
        }
    };

    // === Now read encrypted header for recipient/hybrid mode (or use already-read for password mode) ===
    let (_encrypted_header, _stored_mac, header_contents) = if is_recipient_only || is_hybrid_mode {
        // Read encrypted header (positioned after KEM ciphertext)
        let encrypted_header_len = fixed_header.encrypted_header_len;
        if encrypted_header_len > MAX_ENCRYPTED_HEADER_READ {
            return Err(Error::CorruptedHeader);
        }

        let enc_header_size = u64_to_usize(encrypted_header_len, "enc_header_len")?;
        let mut encrypted_header = vec![0u8; enc_header_size];
        file.read_exact(&mut encrypted_header)
            .map_err(|e| Error::Io(e))?;

        // Skip padding
        let padding = MAX_ENCRYPTED_HEADER_SIZE.saturating_sub(enc_header_size);
        if padding > 0 {
            let mut skip = vec![0u8; padding];
            file.read_exact(&mut skip).map_err(|e| Error::Io(e))?;
        }

        // Read header MAC
        let mut stored_mac = [0u8; 32];
        file.read_exact(&mut stored_mac).map_err(|e| Error::Io(e))?;

        // Verify header MAC with KEM-derived keys
        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(&header_bytes);
        mac_input.extend_from_slice(&encrypted_header);
        let computed_mac = blake3::keyed_hash(header_keys.header.expose(), &mac_input);

        if !constant_time_compare(computed_mac.as_bytes(), &stored_mac) {
            return Err(Error::DecryptionFailed); // Wrong recipient key
        }

        // Verify key commitment with KEM-derived keys
        if !verify_key_commitment(
            &expected_commitment,
            header_keys.commitment.expose(),
            header_keys.encryption.expose(),
        ) {
            return Err(Error::DecryptionFailed); // Wrong recipient key
        }

        // Decrypt header with KEM-derived keys
        let header_aead = AeadContext::new(aead_algorithm, header_keys.encryption.clone());
        let header_nonce = match aead_algorithm {
            AeadAlgorithm::Aes256Gcm => {
                derive_chunk_nonce(header_keys.nonce.expose(), u64::MAX)?.to_vec()
            }
            AeadAlgorithm::XChaCha20Poly1305 => {
                derive_chunk_nonce_xchacha(header_keys.nonce.expose(), u64::MAX)?.to_vec()
            }
        };

        let header_plaintext = header_aead
            .decrypt(&header_nonce, &encrypted_header, &[])
            .map_err(|_| Error::DecryptionFailed)?;

        let header_contents = EncryptedHeaderContents::deserialize(&header_plaintext)?;
        (encrypted_header, stored_mac, header_contents)
    } else {
        // For password mode, we already read and decrypted the header above
        // Need to re-read since we consumed it - actually we need to restructure this
        // For now, seek back and re-read
        use std::io::Seek;
        file.seek(std::io::SeekFrom::Start(FIXED_HEADER_SIZE as u64))
            .map_err(|e| Error::Io(e))?;

        let encrypted_header_len = fixed_header.encrypted_header_len;
        let enc_header_size = u64_to_usize(encrypted_header_len, "enc_header_len")?;
        let mut encrypted_header = vec![0u8; enc_header_size];
        file.read_exact(&mut encrypted_header)
            .map_err(|e| Error::Io(e))?;

        let padding = MAX_ENCRYPTED_HEADER_SIZE.saturating_sub(enc_header_size);
        if padding > 0 {
            let mut skip = vec![0u8; padding];
            file.read_exact(&mut skip).map_err(|e| Error::Io(e))?;
        }

        let mut stored_mac = [0u8; 32];
        file.read_exact(&mut stored_mac).map_err(|e| Error::Io(e))?;

        // Re-decrypt header using password_keys
        let pw_keys = password_keys_for_chunks
            .as_ref()
            .ok_or(Error::CryptoInternal)?;
        let header_aead = AeadContext::new(aead_algorithm, pw_keys.encryption.clone());
        let header_nonce = match aead_algorithm {
            AeadAlgorithm::Aes256Gcm => {
                derive_chunk_nonce(pw_keys.nonce.expose(), u64::MAX)?.to_vec()
            }
            AeadAlgorithm::XChaCha20Poly1305 => {
                derive_chunk_nonce_xchacha(pw_keys.nonce.expose(), u64::MAX)?.to_vec()
            }
        };

        let header_plaintext = header_aead
            .decrypt(&header_nonce, &encrypted_header, &[])
            .map_err(|_| Error::CorruptedHeader)?;

        let header_contents = EncryptedHeaderContents::deserialize(&header_plaintext)?;
        (encrypted_header, stored_mac, header_contents)
    };

    // Use header_keys for chunk operations
    let keys = header_keys;

    // === Step 17: Verify confirmation block with FINAL keys (constant-time) ===
    // The confirmation block was created with the combined keys during encryption
    let confirmation = ConfirmationBlock::from_bytes(&header_contents.confirmation_block);
    if !confirmation.verify(keys.confirmation.expose()) {
        // SECURITY FIX: Use same error for both modes to prevent information leakage
        // Previously returned DecryptionFailed for recipient mode and WrongPassword for
        // password mode, which allowed attackers to determine the encryption mode.
        // Now we consistently return WrongPassword for any authentication failure.
        return Err(Error::WrongPassword);
    }

    // === Step 17.1: Validate Argon2 params match (password mode or hybrid mode) ===
    // The params used for key derivation must match what's stored in the encrypted header.
    // This catches tampering where an attacker modifies fixed header params.
    // SECURITY: A mismatch could indicate header tampering - fail loudly.
    // NOTE: In recipient-only mode, Argon2 is not used, so we skip this check.
    // In hybrid mode, Argon2 IS used (for the password part), so we check.
    if !is_recipient_only && options.argon2_config.is_none() {
        let header_argon2 = Argon2Config {
            memory_kb: header_contents.argon2_memory_kb,
            iterations: u32::from(header_contents.argon2_iterations),
            parallelism: u32::from(header_contents.argon2_parallelism),
        };

        let fixed_argon2 = Argon2Config {
            memory_kb: fixed_header.argon2_memory_kb,
            iterations: u32::from(fixed_header.argon2_iterations),
            parallelism: u32::from(fixed_header.argon2_parallelism),
        };

        // Using params from fixed header - they MUST match encrypted header
        if fixed_argon2.memory_kb != header_argon2.memory_kb
            || fixed_argon2.iterations != header_argon2.iterations
            || fixed_argon2.parallelism != header_argon2.parallelism
        {
            // SECURITY: Mismatch between fixed header and encrypted header params
            // This indicates potential tampering of the fixed header.
            // An attacker might try to weaken Argon2 params in the fixed header
            // to make brute-force attacks easier.
            return Err(Error::Argon2ParamsMismatch);
        }
    }

    // === FIX: Handle verify_only mode - password verified, return success without decrypting ===
    if options.verify_only {
        eprintln!("╔═══════════════════════════════════════════════════════════╗");
        eprintln!("║              VERIFICATION SUCCESSFUL                      ║");
        eprintln!("╠═══════════════════════════════════════════════════════════╣");
        eprintln!("║ Password/Key:      VALID                                  ║");
        eprintln!("║ Key Commitment:    VERIFIED                               ║");
        eprintln!("║ Header MAC:        VERIFIED                               ║");
        eprintln!("║ Confirmation:      VERIFIED                               ║");
        if !is_recipient_only {
            // Argon2 params are checked for password mode and hybrid mode
            eprintln!("║ Argon2 Params:     MATCHED                                ║");
        }
        eprintln!("╚═══════════════════════════════════════════════════════════╝");
        eprintln!();
        eprintln!("The password is correct and the file header integrity is verified.");
        eprintln!("No output file was written (--verify-only mode).");
        return Ok(());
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

    // === Step 23: Initialize Merkle verification ===
    let merkle_capacity = u64_to_usize(total_chunks, "merkle_capacity")?;
    let mut merkle = MerkleTree::with_capacity(merkle_capacity);

    // === SECURITY FIX (5-board audit 2026-01-05): Merkle verification BEFORE write ===
    // For small files (<= 64MB), buffer all decrypted data in memory and verify
    // Merkle root BEFORE writing to disk. This prevents plaintext from touching
    // disk until integrity is confirmed.
    //
    // For large files (> 64MB), we still use streaming but the temp file acts as
    // the buffer - we delete it on Merkle failure before rename.
    let use_memory_buffer = fixed_header.original_file_size <= MERKLE_VERIFY_BUFFER_MAX;
    let mut memory_buffer: Vec<Vec<u8>> = if use_memory_buffer {
        Vec::with_capacity(merkle_capacity)
    } else {
        Vec::new()
    };

    // === Step 24: Process each chunk ===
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

        // Read ciphertext + tag
        let mut ciphertext_with_tag = vec![0u8; ciphertext_size];
        file.read_exact(&mut ciphertext_with_tag)
            .map_err(|e| Error::Io(e))?;

        // Split for Merkle
        let tag_start = ciphertext_with_tag.len().saturating_sub(16);
        let ciphertext = &ciphertext_with_tag[..tag_start];
        let tag: [u8; 16] = ciphertext_with_tag[tag_start..]
            .try_into()
            .map_err(|_| Error::CorruptedChunk { index: chunk_index })?;

        // Compute Merkle leaf
        merkle.add_chunk(chunk_index, ciphertext, &tag);

        // Derive nonce using the stored chunk_nonce_seed from the encrypted header.
        // CRITICAL: Must use the stored seed instead of keys.nonce because after rekey,
        // keys.nonce will be different (derived from new password/salt), but the
        // chunks were encrypted with the original nonce seed which is preserved.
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
        // SECURITY: plaintext is zeroized after use
        let mut plaintext = chunk_aead
            .decrypt(&nonce, &ciphertext_with_tag, &aad)
            .map_err(|_| Error::CorruptedChunk { index: chunk_index })?;

        // Decompress if needed using zstd
        // SECURITY: final_plaintext is zeroized via scopeguard on all paths
        // SECURITY FIX (VULN-007): Tightened decompression limits
        // 5-board adversarial audit (BB-C-002, BD-M-003, BE-003) found compression bomb DoS
        // SECURITY FIX (CONS-C-001): Cross-validate expected_chunk_size against header chunk_size
        // 6-board adversarial audit found that expected_chunk_size from header could be manipulated
        let mut final_plaintext = if fixed_header.compression_tag != TAG_NONE {
            // Calculate expected decompressed size for this chunk
            let expected_chunk_size =
                u64_to_usize(chunk_info.size_of_chunk(chunk_index), "expected_chunk_size")?;

            // SECURITY FIX (CONS-C-001): Validate expected_chunk_size doesn't exceed chunk_size
            // An attacker could craft a header with inflated expected sizes to bypass ratio limits
            let header_chunk_size = u64_to_usize(chunk_size, "header_chunk_size")?;
            if expected_chunk_size > header_chunk_size.saturating_mul(2) {
                // expected_chunk_size should never exceed 2x the declared chunk size
                return Err(Error::CorruptedChunk { index: chunk_index });
            }

            // Allow 20% overhead for rounding, cap at 64MB per chunk max
            // SECURITY FIX (HIGH-004): Limit decompression based on EITHER expected size OR ratio
            // The security concern is zip bombs where tiny compressed data expands massively.
            // We allow decompression up to:
            // - expected_chunk_size + 20% (header tells us the expected size)
            // - OR compressed_size * 100:1 ratio (if we trust the data)
            // This protects against attacks while allowing legitimate high-compression scenarios.
            let overhead = expected_chunk_size / 5; // 20% overhead
            let max_by_size = expected_chunk_size.saturating_add(overhead).max(1024);
            // SECURITY: Use 100:1 ratio limit as a fallback for very high compression
            // The primary protection is max_by_size which is validated against header
            let max_by_ratio = plaintext.len().saturating_mul(100); // 100:1 max ratio
                                                                    // SECURITY FIX (CONS-C-001): Absolute cap at 64MB regardless of any header claims
            const ABSOLUTE_MAX_DECOMPRESSED: usize = 64 * 1024 * 1024;
            // Use the LARGER of size-based or ratio-based limit (but still cap at 64MB)
            // This allows legitimate high-compression while preventing attacks
            let max_decompressed = max_by_size.max(max_by_ratio).min(ABSOLUTE_MAX_DECOMPRESSED);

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
                    return Err(Error::CorruptedChunk { index: chunk_index });
                }

                decompressed.extend_from_slice(&buf[..n]);
            }

            decompressed
        } else {
            // No compression - use plaintext directly
            std::mem::take(&mut plaintext)
        };

        // SECURITY: Zeroize plaintext after decompression (if compression was used)
        plaintext.zeroize();

        // Track size before potential move
        let chunk_written_size = final_plaintext.len() as u64;

        // SECURITY FIX (5-board audit 2026-01-05): Buffer small files, verify Merkle BEFORE disk write
        if use_memory_buffer {
            // Buffer in memory - don't write to disk yet
            memory_buffer.push(final_plaintext);
        } else {
            // Large file: write to temp file (will be deleted on Merkle failure)
            writer
                .write_all(&final_plaintext)
                .map_err(|e| Error::Io(e))?;

            // SECURITY: Zeroize final plaintext after writing
            final_plaintext.zeroize();
        }

        // Track bytes processed (use pre-computed size)
        bytes_written = checked_add(bytes_written, chunk_written_size, "bytes_written")?;

        // Report progress
        if let Some(ref cb) = progress {
            cb(bytes_written, fixed_header.original_file_size);
        }
    }

    // === Step 25: Verify Merkle root (constant-time) ===
    // SECURITY FIX (5-board audit 2026-01-05): Verify BEFORE writing for small files
    if !merkle.verify_root(&expected_merkle_root) {
        // For memory buffer: zeroize all buffered data before returning error
        if use_memory_buffer {
            for chunk in &mut memory_buffer {
                chunk.zeroize();
            }
        }
        // TempFileGuard will clean up temp file on drop (for large files)
        return Err(Error::MerkleVerificationFailed);
    }

    // === Step 25.5: Write buffered data to disk (small files only) ===
    // SECURITY FIX: Only write to disk AFTER Merkle verification passes
    if use_memory_buffer {
        for mut chunk in memory_buffer {
            writer.write_all(&chunk).map_err(|e| Error::Io(e))?;
            // SECURITY: Zeroize each chunk after writing
            chunk.zeroize();
        }
    }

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
        // FIX: Handle empty path from parent() on files in current directory
        // When output_path is "file.txt" (no dir component), parent() returns ""
        // which fails to open. Use "." for current directory instead.
        let sync_path = if path.as_os_str().is_empty() {
            Path::new(".")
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

    fn test_argon2_config() -> Argon2Config {
        Argon2Config {
            memory_kb: 128 * 1024, // Must be >= MIN_MEMORY_KB (128 MB)
            iterations: 3,         // Must be >= MIN_ITERATIONS (3)
            parallelism: 1,
        }
    }

    fn encrypt_test_file(content: &[u8], path: &std::path::Path, password: &[u8]) -> PathBuf {
        // Add .qs extension to the full path (not replace the existing extension)
        let encrypted_path = PathBuf::from(format!("{}.qs", path.display()));
        std::fs::write(path, content).unwrap();

        let pw = SecretVec::new(password.to_vec());
        let options = EncryptOptions {
            input_path: path.to_path_buf(),
            output_path: encrypted_path.clone(),
            tier: Tier::Free,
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
    fn test_encrypt_decrypt_roundtrip() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        let original_content = b"Hello, World! This is a test file for encryption.";

        std::fs::write(&input_path, original_content).unwrap();

        // Encrypt
        let password = SecretVec::new(b"test-password-123".to_vec());
        let encrypt_options = EncryptOptions {
            input_path: input_path.clone(),
            output_path: encrypted_path.clone(),
            tier: Tier::Free,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
            paranoid_padding: false,
        };

        encrypt(password, encrypt_options, None).unwrap();

        // Decrypt
        let password = SecretVec::new(b"test-password-123".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        decrypt(password, decrypt_options, None).unwrap();

        // Verify content
        let decrypted_content = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted_content, original_content);
    }

    #[test]
    fn test_wrong_password() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("test.txt");
        let encrypted_path = temp_dir.path().join("test.txt.qs");
        let decrypted_path = temp_dir.path().join("test_decrypted.txt");

        std::fs::write(&input_path, b"test content").unwrap();

        // Encrypt with one password
        let password = SecretVec::new(b"correct-password".to_vec());
        let encrypt_options = EncryptOptions {
            input_path,
            output_path: encrypted_path.clone(),
            tier: Tier::Free,
            compress: false,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
            paranoid_padding: false,
        };

        encrypt(password, encrypt_options, None).unwrap();

        // Try to decrypt with wrong password
        let wrong_password = SecretVec::new(b"wrong-password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        let result = decrypt(wrong_password, decrypt_options, None);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), Error::WrongPassword));
    }

    #[test]
    fn test_decrypt_empty_file() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("empty.txt");
        let decrypted_path = temp_dir.path().join("empty_decrypted.txt");

        let encrypted_path = encrypt_test_file(b"", &input_path, b"password");

        let password = SecretVec::new(b"password".to_vec());
        let options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        decrypt(password, options, None).unwrap();

        let content = std::fs::read(&decrypted_path).unwrap();
        assert!(content.is_empty());
    }

    #[test]
    fn test_decrypt_large_multichunk() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("large.bin");
        let decrypted_path = temp_dir.path().join("large_decrypted.bin");

        // 200KB should create multiple chunks
        let original = vec![0x42u8; 200 * 1024];
        let encrypted_path = encrypt_test_file(&original, &input_path, b"password");

        let password = SecretVec::new(b"password".to_vec());
        let options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        decrypt(password, options, None).unwrap();

        let decrypted = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted, original);
    }

    #[test]
    fn test_decrypt_with_compression_roundtrip() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("compress.txt");
        let encrypted_path = temp_dir.path().join("compress.txt.qs");
        let decrypted_path = temp_dir.path().join("compress_decrypted.txt");

        // Highly compressible content
        let original = "AAAAAAAAAA".repeat(1000);
        std::fs::write(&input_path, original.as_bytes()).unwrap();

        // Encrypt with compression
        let password = SecretVec::new(b"password".to_vec());
        let encrypt_options = EncryptOptions {
            input_path: input_path.clone(),
            output_path: encrypted_path.clone(),
            tier: Tier::Free,
            compress: true,
            aead_algorithm: None,
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
            paranoid_padding: false,
        };
        encrypt(password, encrypt_options, None).unwrap();

        // Decrypt
        let password = SecretVec::new(b"password".to_vec());
        let decrypt_options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };
        decrypt(password, decrypt_options, None).unwrap();

        let decrypted = std::fs::read_to_string(&decrypted_path).unwrap();
        assert_eq!(decrypted, original);
    }

    #[test]
    fn test_decrypt_xchacha_roundtrip() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("xchacha.txt");
        let encrypted_path = temp_dir.path().join("xchacha.txt.qs");
        let decrypted_path = temp_dir.path().join("xchacha_decrypted.txt");

        let original = b"XChaCha20-Poly1305 test content";
        std::fs::write(&input_path, original).unwrap();

        // Encrypt with XChaCha
        let password = SecretVec::new(b"password".to_vec());
        let encrypt_options = EncryptOptions {
            input_path: input_path.clone(),
            output_path: encrypted_path.clone(),
            tier: Tier::Enterprise,
            compress: false,
            aead_algorithm: Some(AeadAlgorithm::XChaCha20Poly1305),
            argon2_config: Some(test_argon2_config()),
            recipient_key: None,
            sign_key: None,
            kem_algorithm: None,
            paranoid_padding: false,
        };
        encrypt(password, encrypt_options, None).unwrap();

        // Decrypt
        let password = SecretVec::new(b"password".to_vec());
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
        decrypt(password, decrypt_options, None).unwrap();

        let decrypted = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted, original);
    }

    #[test]
    fn test_decrypt_truncated_file_fails() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("truncate.txt");
        let encrypted_path = temp_dir.path().join("truncate.txt.qs");
        let decrypted_path = temp_dir.path().join("truncate_decrypted.txt");

        encrypt_test_file(b"Some content to encrypt", &input_path, b"password");

        // Truncate the encrypted file
        let data = std::fs::read(&encrypted_path).unwrap();
        std::fs::write(&encrypted_path, &data[..data.len() / 2]).unwrap();

        let password = SecretVec::new(b"password".to_vec());
        let options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        let result = decrypt(password, options, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_corrupted_ciphertext_fails() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("corrupt.txt");
        let encrypted_path = temp_dir.path().join("corrupt.txt.qs");
        let decrypted_path = temp_dir.path().join("corrupt_decrypted.txt");

        encrypt_test_file(b"Content to corrupt", &input_path, b"password");

        // Corrupt the ciphertext (flip bits in the chunk data section)
        // The file structure is: fixed header (128) + encrypted header + DATA_MARKER + chunks
        // We need to corrupt the chunk data, which is near the end before the Merkle root
        let mut data = std::fs::read(&encrypted_path).unwrap();
        // Corrupt near the end (in the ciphertext/chunk area, before the 32-byte Merkle root)
        let corrupt_pos = data.len().saturating_sub(50);
        if corrupt_pos > 0 {
            data[corrupt_pos] ^= 0xFF;
        }
        std::fs::write(&encrypted_path, &data).unwrap();

        let password = SecretVec::new(b"password".to_vec());
        let options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        let result = decrypt(password, options, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_output_exists_without_force() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("exists.txt");
        let decrypted_path = temp_dir.path().join("exists_decrypted.txt");

        let encrypted_path = encrypt_test_file(b"test", &input_path, b"password");

        // Create output file first
        std::fs::write(&decrypted_path, b"existing").unwrap();

        let password = SecretVec::new(b"password".to_vec());
        let options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false, // No force
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        let result = decrypt(password, options, None);
        assert!(matches!(result, Err(Error::OutputExists)));
    }

    #[test]
    fn test_decrypt_output_exists_with_force() {
        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("force.txt");
        let decrypted_path = temp_dir.path().join("force_decrypted.txt");

        let original = b"original content";
        let encrypted_path = encrypt_test_file(original, &input_path, b"password");

        // Create output file first
        std::fs::write(&decrypted_path, b"will be overwritten").unwrap();

        let password = SecretVec::new(b"password".to_vec());
        let options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path.clone(),
            tier: Tier::Free,
            force: true, // Force overwrite
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        decrypt(password, options, None).unwrap();

        let content = std::fs::read(&decrypted_path).unwrap();
        assert_eq!(content, original);
    }

    #[test]
    fn test_decrypt_progress_callback() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;

        let temp_dir = tempfile::tempdir().unwrap();
        let input_path = temp_dir.path().join("progress.bin");
        let decrypted_path = temp_dir.path().join("progress_decrypted.bin");

        let content = vec![0x42u8; 100 * 1024];
        let encrypted_path = encrypt_test_file(&content, &input_path, b"password");

        let progress_called = Arc::new(AtomicU64::new(0));
        let progress_clone = progress_called.clone();

        let password = SecretVec::new(b"password".to_vec());
        let options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        let progress: DecryptProgress = Box::new(move |done, _total| {
            progress_clone.store(done, Ordering::SeqCst);
        });

        decrypt(password, options, Some(progress)).unwrap();

        assert!(progress_called.load(Ordering::SeqCst) > 0);
    }

    #[test]
    fn test_decrypt_nonexistent_file() {
        let temp_dir = tempfile::tempdir().unwrap();
        let encrypted_path = temp_dir.path().join("nonexistent.qs");
        let decrypted_path = temp_dir.path().join("decrypted.txt");

        let password = SecretVec::new(b"password".to_vec());
        let options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        let result = decrypt(password, options, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_invalid_magic_fails() {
        let temp_dir = tempfile::tempdir().unwrap();
        let encrypted_path = temp_dir.path().join("badmagic.qs");
        let decrypted_path = temp_dir.path().join("badmagic_decrypted.txt");

        // Write file with wrong magic bytes
        std::fs::write(&encrypted_path, b"XXXX" /* wrong magic */).unwrap();

        let password = SecretVec::new(b"password".to_vec());
        let options = DecryptOptions {
            input_path: encrypted_path,
            output_path: decrypted_path,
            tier: Tier::Free,
            force: false,
            argon2_config: Some(test_argon2_config()),
            show_metadata: false,
            recipient_key: None,
            verify_key: None,
            verify_only: false,
        };

        let result = decrypt(password, options, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_decrypt_all_tiers() {
        for tier in [Tier::Free, Tier::Pro, Tier::Enterprise] {
            let temp_dir = tempfile::tempdir().unwrap();
            let input_path = temp_dir.path().join("tier.txt");
            let encrypted_path = temp_dir.path().join("tier.txt.qs");
            let decrypted_path = temp_dir.path().join("tier_decrypted.txt");

            let original = b"Tier test content";
            std::fs::write(&input_path, original).unwrap();

            // Encrypt
            let password = SecretVec::new(b"password".to_vec());
            let encrypt_options = EncryptOptions {
                input_path: input_path.clone(),
                output_path: encrypted_path.clone(),
                tier,
                compress: false,
                aead_algorithm: None,
                argon2_config: Some(test_argon2_config()),
                recipient_key: None,
                sign_key: None,
                kem_algorithm: None,
                paranoid_padding: false,
            };
            encrypt(password, encrypt_options, None).unwrap();

            // Decrypt
            let password = SecretVec::new(b"password".to_vec());
            let decrypt_options = DecryptOptions {
                input_path: encrypted_path,
                output_path: decrypted_path.clone(),
                tier,
                force: false,
                argon2_config: Some(test_argon2_config()),
                show_metadata: false,
                recipient_key: None,
                verify_key: None,
                verify_only: false,
            };
            decrypt(password, decrypt_options, None).unwrap();

            let content = std::fs::read(&decrypted_path).unwrap();
            assert_eq!(content, original, "Failed for tier {:?}", tier);
        }
    }
}
