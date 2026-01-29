//! HKDF key derivation using SHA3-256
//!
//! # Security
//!
//! - Uses HKDF-SHA3-256 for key derivation
//! - Each derived key has a unique domain-separated context
//! - Nonces are derived deterministically (never random per chunk)
//! - All derived keys are wrapped in SecretBytes for secure handling
//! - Output length is validated per RFC 5869 (max 255 * HashLen)

use crate::error::{Error, Result};
use crate::security::{secure_wipe, SecretBytes};
use hkdf::Hkdf;
use sha3::Sha3_256;

/// SHA3-256 hash output length in bytes
const HASH_LEN: usize = 32;

/// Maximum HKDF output length per RFC 5869: 255 * HashLen
/// For SHA3-256: 255 * 32 = 8160 bytes
pub const MAX_HKDF_OUTPUT_LEN: usize = 255 * HASH_LEN;

/// Validate that the requested HKDF output length is within bounds
///
/// # Arguments
///
/// * `len` - Requested output length in bytes
///
/// # Errors
///
/// Returns `Error::HkdfFailed` if length exceeds RFC 5869 limit
#[inline]
fn validate_output_length(len: usize) -> Result<()> {
    if len > MAX_HKDF_OUTPUT_LEN {
        return Err(Error::HkdfFailed);
    }
    Ok(())
}

/// Domain separation contexts for key derivation
pub mod contexts {
    /// Context for encryption key derivation (used as KEK for DEK wrapping)
    pub const ENCRYPTION: &[u8] = b"qnsqy-v6-enc";
    /// Context for nonce derivation
    pub const NONCE: &[u8] = b"qnsqy-v6-nonce";
    /// Context for header key derivation
    pub const HEADER: &[u8] = b"qnsqy-v6-header";
    /// Context for confirmation key derivation
    pub const CONFIRMATION: &[u8] = b"qnsqy-v6-confirm";
    /// Context for commitment key derivation
    pub const COMMITMENT: &[u8] = b"qnsqy-v6-commit";
    /// Context for audit key derivation
    pub const AUDIT: &[u8] = b"qnsqy-v6-audit";
    /// Context for hybrid KEM key derivation
    pub const HYBRID_KEM: &[u8] = b"qnsqy-hybrid-kem";
    /// Context for DEK wrapping (encrypting DEK with KEK)
    pub const DEK_WRAP: &[u8] = b"qnsqy-v6-dek-wrap";
    /// Context for KEM secret key wrapping
    pub const KEM_WRAP: &[u8] = b"qnsqy-v6-kem-wrap";
}

/// Collection of derived keys
#[derive(Clone)]
pub struct DerivedKeys {
    /// Key for AEAD encryption
    pub encryption: SecretBytes<32>,
    /// Key for deriving chunk nonces
    pub nonce: SecretBytes<32>,
    /// Key for header MAC
    pub header: SecretBytes<32>,
    /// Key for password confirmation
    pub confirmation: SecretBytes<32>,
    /// Key for key commitment
    pub commitment: SecretBytes<32>,
    /// Key for audit log (Pro/Enterprise only)
    pub audit: Option<SecretBytes<32>>,
}

impl DerivedKeys {
    /// Wipe all keys
    pub fn wipe(&mut self) {
        secure_wipe(self.encryption.expose_mut());
        secure_wipe(self.nonce.expose_mut());
        secure_wipe(self.header.expose_mut());
        secure_wipe(self.confirmation.expose_mut());
        secure_wipe(self.commitment.expose_mut());
        if let Some(ref mut audit) = self.audit {
            secure_wipe(audit.expose_mut());
        }
    }
}

impl Drop for DerivedKeys {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Derive all keys from master secret
///
/// # Arguments
///
/// * `master_secret` - 32-byte master secret from Argon2id
/// * `salt` - 32-byte salt (same as used for Argon2)
/// * `include_audit` - Whether to derive audit key (Pro/Enterprise)
///
/// # Returns
///
/// A `DerivedKeys` struct containing all derived keys
///
/// # Errors
///
/// Returns `Error::HkdfFailed` if key derivation fails
///
/// # Security
///
/// - Each key is derived with a unique context string
/// - The master secret is consumed and wiped after use
pub fn derive_keys(
    master_secret: SecretBytes<32>,
    salt: &[u8; 32],
    include_audit: bool,
) -> Result<DerivedKeys> {
    // Extract PRK (Pseudo-Random Key)
    let hkdf = Hkdf::<Sha3_256>::new(Some(salt), master_secret.expose());

    // Master secret will be wiped when dropped

    // Derive encryption key
    let mut encryption = SecretBytes::<32>::zero();
    hkdf.expand(contexts::ENCRYPTION, encryption.expose_mut())
        .map_err(|_| Error::HkdfFailed)?;

    // Derive nonce key
    let mut nonce = SecretBytes::<32>::zero();
    hkdf.expand(contexts::NONCE, nonce.expose_mut())
        .map_err(|_| Error::HkdfFailed)?;

    // Derive header MAC key
    let mut header = SecretBytes::<32>::zero();
    hkdf.expand(contexts::HEADER, header.expose_mut())
        .map_err(|_| Error::HkdfFailed)?;

    // Derive confirmation key
    let mut confirmation = SecretBytes::<32>::zero();
    hkdf.expand(contexts::CONFIRMATION, confirmation.expose_mut())
        .map_err(|_| Error::HkdfFailed)?;

    // Derive commitment key
    let mut commitment = SecretBytes::<32>::zero();
    hkdf.expand(contexts::COMMITMENT, commitment.expose_mut())
        .map_err(|_| Error::HkdfFailed)?;

    // Derive audit key if requested
    let audit = if include_audit {
        let mut audit_key = SecretBytes::<32>::zero();
        hkdf.expand(contexts::AUDIT, audit_key.expose_mut())
            .map_err(|_| Error::HkdfFailed)?;
        Some(audit_key)
    } else {
        None
    };

    Ok(DerivedKeys {
        encryption,
        nonce,
        header,
        confirmation,
        commitment,
        audit,
    })
}

/// Derive a nonce for a specific chunk
///
/// # Arguments
///
/// * `nonce_key` - 32-byte nonce derivation key
/// * `chunk_index` - Index of the chunk (0-based)
///
/// # Returns
///
/// A 12-byte nonce for use with AES-GCM
///
/// # Errors
///
/// Returns `Error::HkdfFailed` if key derivation fails
///
/// # Security (BC-C-004 Analysis)
///
/// The nonce derivation context only includes `chunk_index`, not `total_chunks`.
/// This is SAFE because:
///
/// 1. **Unique nonce_key per file**: The nonce_key is derived via HKDF from:
///    - Password (user secret)
///    - Random salt (32 bytes, unique per file)
///    This ensures different files have different nonce_keys.
///
/// 2. **Unique nonce per chunk**: Within a file, each chunk has a unique index,
///    so derive_chunk_nonce produces unique nonces for each chunk.
///
/// 3. **Chunk count bound via AAD**: The total_chunks IS cryptographically bound
///    to each chunk via the AEAD AAD (Additional Authenticated Data) in
///    `build_chunk_aad(chunk_index, total_chunks, key_commitment)`.
///    Any truncation or reordering attack would fail AEAD verification.
///
/// 4. **No nonce reuse across files**: Even if two files have the same content
///    and password, they have different random salts, so different nonce_keys.
///
/// Therefore, NOT including total_chunks in the nonce context is safe.
pub fn derive_chunk_nonce(nonce_key: &[u8; 32], chunk_index: u64) -> Result<[u8; 12]> {
    // Validate output length (compile-time guarantee, but checked for safety)
    validate_output_length(12)?;

    let hkdf = Hkdf::<Sha3_256>::from_prk(nonce_key).map_err(|_| Error::HkdfFailed)?;

    // NOTE: chunk_index is sufficient for uniqueness - see Security section above
    let context = chunk_index.to_le_bytes();
    let mut nonce = [0u8; 12];

    hkdf.expand(&context, &mut nonce)
        .map_err(|_| Error::HkdfFailed)?;

    Ok(nonce)
}

/// Derive a nonce for a specific chunk with file context (v2)
///
/// # Arguments
///
/// * `nonce_key` - 32-byte nonce derivation key
/// * `file_id` - 32-byte unique file identifier (typically the salt)
/// * `chunk_index` - Index of the chunk (0-based)
///
/// # Returns
///
/// A 12-byte nonce for use with AES-GCM
///
/// # Errors
///
/// Returns `Error::HkdfFailed` if key derivation fails
///
/// # Security (M-007)
///
/// This version adds explicit file_id binding to the nonce derivation context.
/// While the original derive_chunk_nonce is theoretically safe (nonce_key is
/// already derived from per-file salt), this provides defense-in-depth:
///
/// 1. **Explicit file binding**: Even if nonce_key were somehow reused across
///    files (implementation bug), nonces would still be unique per file.
///
/// 2. **Context includes**: file_id (32 bytes) + chunk_index (8 bytes) = 40 bytes
///
/// 3. **Backward compatibility**: v1 format uses derive_chunk_nonce, v2+ uses this.
pub fn derive_chunk_nonce_v2(
    nonce_key: &[u8; 32],
    file_id: &[u8; 32],
    chunk_index: u64,
) -> Result<[u8; 12]> {
    validate_output_length(12)?;

    let hkdf = Hkdf::<Sha3_256>::from_prk(nonce_key).map_err(|_| Error::HkdfFailed)?;

    // SECURITY FIX (M-007): Context includes file_id and chunk_index
    // for explicit per-file nonce uniqueness
    let mut context = [0u8; 40];
    context[..32].copy_from_slice(file_id);
    context[32..].copy_from_slice(&chunk_index.to_le_bytes());

    let mut nonce = [0u8; 12];
    hkdf.expand(&context, &mut nonce)
        .map_err(|_| Error::HkdfFailed)?;

    Ok(nonce)
}

/// Derive a 24-byte nonce for XChaCha20-Poly1305
///
/// # Arguments
///
/// * `nonce_key` - 32-byte nonce derivation key
/// * `chunk_index` - Index of the chunk (0-based)
///
/// # Returns
///
/// A 24-byte nonce for use with XChaCha20-Poly1305
///
/// # Errors
///
/// Returns `Error::HkdfFailed` if key derivation fails
///
/// # Security
///
/// - Output length (24 bytes) is validated against RFC 5869 limit
pub fn derive_chunk_nonce_xchacha(nonce_key: &[u8; 32], chunk_index: u64) -> Result<[u8; 24]> {
    // Validate output length (compile-time guarantee, but checked for safety)
    validate_output_length(24)?;

    let hkdf = Hkdf::<Sha3_256>::from_prk(nonce_key).map_err(|_| Error::HkdfFailed)?;

    let context = chunk_index.to_le_bytes();
    let mut nonce = [0u8; 24];

    hkdf.expand(&context, &mut nonce)
        .map_err(|_| Error::HkdfFailed)?;

    Ok(nonce)
}

/// Derive a 24-byte nonce for XChaCha20-Poly1305 with file context (v2)
///
/// # Arguments
///
/// * `nonce_key` - 32-byte nonce derivation key
/// * `file_id` - 32-byte unique file identifier (typically the salt)
/// * `chunk_index` - Index of the chunk (0-based)
///
/// # Returns
///
/// A 24-byte nonce for use with XChaCha20-Poly1305
///
/// # Errors
///
/// Returns `Error::HkdfFailed` if key derivation fails
///
/// # Security (M-007)
///
/// This version adds explicit file_id binding to the nonce derivation context.
/// See derive_chunk_nonce_v2 for full security rationale.
pub fn derive_chunk_nonce_xchacha_v2(
    nonce_key: &[u8; 32],
    file_id: &[u8; 32],
    chunk_index: u64,
) -> Result<[u8; 24]> {
    validate_output_length(24)?;

    let hkdf = Hkdf::<Sha3_256>::from_prk(nonce_key).map_err(|_| Error::HkdfFailed)?;

    // SECURITY FIX (M-007): Context includes file_id and chunk_index
    let mut context = [0u8; 40];
    context[..32].copy_from_slice(file_id);
    context[32..].copy_from_slice(&chunk_index.to_le_bytes());

    let mut nonce = [0u8; 24];
    hkdf.expand(&context, &mut nonce)
        .map_err(|_| Error::HkdfFailed)?;

    Ok(nonce)
}

/// Derive a key for hybrid KEM combination
///
/// # Arguments
///
/// * `ml_kem_shared` - 32-byte shared secret from ML-KEM
/// * `x25519_shared` - 32-byte shared secret from X25519
///
/// # Returns
///
/// A 32-byte combined shared secret
///
/// # Security
///
/// Uses HKDF to combine both shared secrets, providing security
/// as long as at least one of the KEMs is not broken.
pub fn derive_hybrid_kem_secret(
    ml_kem_shared: &[u8; 32],
    x25519_shared: &[u8; 32],
) -> Result<SecretBytes<32>> {
    // Concatenate shared secrets
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(ml_kem_shared);
    combined[32..].copy_from_slice(x25519_shared);

    // Derive final secret
    let hkdf = Hkdf::<Sha3_256>::new(None, &combined);

    let mut final_secret = SecretBytes::<32>::zero();
    hkdf.expand(contexts::HYBRID_KEM, final_secret.expose_mut())
        .map_err(|_| Error::HkdfFailed)?;

    // Wipe combined
    secure_wipe(&mut combined);

    Ok(final_secret)
}

/// Derive a subkey for a specific purpose
///
/// # Arguments
///
/// * `master` - Master key to derive from
/// * `context` - Context string for domain separation
///
/// # Returns
///
/// A 32-byte derived key
pub fn derive_subkey(master: &[u8; 32], context: &[u8]) -> Result<SecretBytes<32>> {
    let hkdf = Hkdf::<Sha3_256>::from_prk(master).map_err(|_| Error::HkdfFailed)?;

    let mut subkey = SecretBytes::<32>::zero();
    hkdf.expand(context, subkey.expose_mut())
        .map_err(|_| Error::HkdfFailed)?;

    Ok(subkey)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_keys() {
        let master = SecretBytes::new([0x42u8; 32]);
        let salt = [0x43u8; 32];

        let keys = derive_keys(master, &salt, true).unwrap();

        // All keys should be derived and non-zero
        assert!(!keys.encryption.expose().iter().all(|&b| b == 0));
        assert!(!keys.nonce.expose().iter().all(|&b| b == 0));
        assert!(!keys.header.expose().iter().all(|&b| b == 0));
        assert!(!keys.confirmation.expose().iter().all(|&b| b == 0));
        assert!(!keys.commitment.expose().iter().all(|&b| b == 0));
        assert!(keys.audit.is_some());
        assert!(!keys
            .audit
            .as_ref()
            .unwrap()
            .expose()
            .iter()
            .all(|&b| b == 0));

        // All keys should be different
        assert_ne!(keys.encryption.expose(), keys.nonce.expose());
        assert_ne!(keys.nonce.expose(), keys.header.expose());
        assert_ne!(keys.header.expose(), keys.confirmation.expose());
        assert_ne!(keys.confirmation.expose(), keys.commitment.expose());
    }

    #[test]
    fn test_derive_keys_deterministic() {
        let master = SecretBytes::new([0x42u8; 32]);
        let salt = [0x43u8; 32];

        let keys1 = derive_keys(master.clone(), &salt, false).unwrap();
        let keys2 = derive_keys(master, &salt, false).unwrap();

        assert_eq!(keys1.encryption.expose(), keys2.encryption.expose());
        assert_eq!(keys1.nonce.expose(), keys2.nonce.expose());
    }

    #[test]
    fn test_derive_keys_different_salt() {
        let master = SecretBytes::new([0x42u8; 32]);
        let salt1 = [0x43u8; 32];
        let salt2 = [0x44u8; 32];

        let keys1 = derive_keys(master.clone(), &salt1, false).unwrap();
        let keys2 = derive_keys(master, &salt2, false).unwrap();

        assert_ne!(keys1.encryption.expose(), keys2.encryption.expose());
    }

    #[test]
    fn test_derive_chunk_nonce() {
        let nonce_key = [0x42u8; 32];

        let nonce0 = derive_chunk_nonce(&nonce_key, 0).unwrap();
        let nonce1 = derive_chunk_nonce(&nonce_key, 1).unwrap();
        let nonce_max = derive_chunk_nonce(&nonce_key, u64::MAX).unwrap();

        // Different indices should produce different nonces
        assert_ne!(nonce0, nonce1);
        assert_ne!(nonce1, nonce_max);

        // Same index should produce same nonce
        let nonce0_again = derive_chunk_nonce(&nonce_key, 0).unwrap();
        assert_eq!(nonce0, nonce0_again);

        // Nonce should be 12 bytes
        assert_eq!(nonce0.len(), 12);
    }

    #[test]
    fn test_derive_chunk_nonce_xchacha() {
        let nonce_key = [0x42u8; 32];

        let nonce = derive_chunk_nonce_xchacha(&nonce_key, 0).unwrap();

        // Should be 24 bytes
        assert_eq!(nonce.len(), 24);

        // Should not be all zeros
        assert!(!nonce.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_max_hkdf_output_length() {
        // Verify the constant is correct per RFC 5869
        assert_eq!(MAX_HKDF_OUTPUT_LEN, 255 * 32);
        assert_eq!(MAX_HKDF_OUTPUT_LEN, 8160);
    }

    #[test]
    fn test_derive_hybrid_kem_secret() {
        let ml_kem = [0x42u8; 32];
        let x25519 = [0x43u8; 32];

        let secret = derive_hybrid_kem_secret(&ml_kem, &x25519).unwrap();

        // Should produce 32 bytes
        assert_eq!(secret.expose().len(), 32);

        // Should not be all zeros
        assert!(!secret.expose().iter().all(|&b| b == 0));

        // Should be different from inputs
        assert_ne!(secret.expose(), &ml_kem);
        assert_ne!(secret.expose(), &x25519);
    }

    #[test]
    fn test_derive_subkey() {
        let master = [0x42u8; 32];

        let subkey1 = derive_subkey(&master, b"context1").unwrap();
        let subkey2 = derive_subkey(&master, b"context2").unwrap();

        // Different contexts should produce different keys
        assert_ne!(subkey1.expose(), subkey2.expose());

        // Same context should produce same key
        let subkey1_again = derive_subkey(&master, b"context1").unwrap();
        assert_eq!(subkey1.expose(), subkey1_again.expose());
    }

    #[test]
    fn test_derive_chunk_nonce_v2() {
        let nonce_key = [0x42u8; 32];
        let file_id1 = [0x01u8; 32];
        let file_id2 = [0x02u8; 32];

        // Same file, different chunks should produce different nonces
        let nonce0 = derive_chunk_nonce_v2(&nonce_key, &file_id1, 0).unwrap();
        let nonce1 = derive_chunk_nonce_v2(&nonce_key, &file_id1, 1).unwrap();
        assert_ne!(nonce0, nonce1);

        // Different files, same chunk should produce different nonces
        let nonce_f1 = derive_chunk_nonce_v2(&nonce_key, &file_id1, 0).unwrap();
        let nonce_f2 = derive_chunk_nonce_v2(&nonce_key, &file_id2, 0).unwrap();
        assert_ne!(nonce_f1, nonce_f2);

        // Same inputs should be deterministic
        let nonce0_again = derive_chunk_nonce_v2(&nonce_key, &file_id1, 0).unwrap();
        assert_eq!(nonce0, nonce0_again);

        // v2 should differ from v1 (different context derivation)
        let nonce_v1 = derive_chunk_nonce(&nonce_key, 0).unwrap();
        assert_ne!(nonce0, nonce_v1);

        // Nonce should be 12 bytes
        assert_eq!(nonce0.len(), 12);
    }

    #[test]
    fn test_derive_chunk_nonce_xchacha_v2() {
        let nonce_key = [0x42u8; 32];
        let file_id1 = [0x01u8; 32];
        let file_id2 = [0x02u8; 32];

        // Different files should produce different nonces
        let nonce_f1 = derive_chunk_nonce_xchacha_v2(&nonce_key, &file_id1, 0).unwrap();
        let nonce_f2 = derive_chunk_nonce_xchacha_v2(&nonce_key, &file_id2, 0).unwrap();
        assert_ne!(nonce_f1, nonce_f2);

        // Should be 24 bytes
        assert_eq!(nonce_f1.len(), 24);

        // Should not be all zeros
        assert!(!nonce_f1.iter().all(|&b| b == 0));
    }
}
