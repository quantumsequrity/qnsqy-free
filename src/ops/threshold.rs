//! M-of-N Threshold Encryption
//!
//! Encrypts a file so that M out of N recipients must cooperate to decrypt it.
//! Each recipient's share is encrypted with their ML-KEM public key, ensuring
//! only the private key holder can recover their share.
//!
//! # Security Model
//!
//! 1. A random 32-byte file key is generated
//! 2. The file is encrypted with AES-256-GCM using this key
//! 3. The file key is split into N shares using Shamir's Secret Sharing
//! 4. Each share is encrypted using KEM encapsulation to the recipient's public key
//! 5. To decrypt, M recipients must provide their private keys
//! 6. Each private key decapsulates its share via KEM
//! 7. M decrypted shares are combined to recover the file key
//! 8. The file is decrypted with the recovered key
//!
//! # File Format
//!
//! ```text
//! Magic: "QSTHRESH" (8 bytes)
//! Version: 1 (1 byte)
//! M: threshold (1 byte)
//! N: total shares (1 byte)
//! File nonce: 12 bytes
//! Ciphertext length: u64 LE (8 bytes)
//! Ciphertext: encrypted file data
//! For each share:
//!   Share length: u32 LE (4 bytes)
//!   Key hash: 32 bytes (blake3 hash of public key for identification)
//!   KEM ciphertext length: u32 LE (4 bytes)
//!   KEM ciphertext: variable (encrypted shared secret)
//!   Share nonce: 12 bytes
//!   Encrypted share: variable (Shamir share encrypted with KEM shared secret)
//! ```

use crate::crypto::kem::{decapsulate, encapsulate, KemAlgorithm, KemCiphertext, KemKeyPair};
use crate::crypto::shamir::{reconstruct_secret, split_secret, Share};
use crate::error::{Error, Result};
use crate::security::SecretVec;
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use std::fs;
use std::path::Path;

/// Magic bytes for threshold encrypted files
pub const THRESHOLD_MAGIC: &[u8; 8] = b"QSTHRESH";

/// Current format version
pub const THRESHOLD_VERSION: u8 = 1;

/// Options for threshold encryption
#[derive(Debug, Clone)]
pub struct ThresholdEncryptOptions {
    /// Minimum number of keys needed to decrypt (M)
    pub threshold: u8,
    /// Public keys of all recipients (N)
    /// Format: [alg_byte, key_type_byte(0x01), ...public_key_bytes]
    pub recipient_keys: Vec<Vec<u8>>,
}

/// Options for threshold decryption
#[derive(Debug, Clone)]
pub struct ThresholdDecryptOptions {
    /// Private keys to use for decryption
    /// Format: [alg_byte, key_type_byte(0x02), ...secret_key_bytes]
    pub private_keys: Vec<Vec<u8>>,
}

/// Progress callback type
pub type ThresholdProgress = Box<dyn Fn(u64, u64) + Send>;

/// Parse a public key from QNSQY format
/// Returns (algorithm, raw_public_key_bytes)
///
/// Supports both formats:
/// - Legacy (from encryption keygen): 0x01 = ML-KEM-512, 0x02 = ML-KEM-768, 0x03 = ML-KEM-1024
/// - Standard (KemAlgorithm tags): 0x10-0x14
fn parse_public_key(key_data: &[u8]) -> Result<(KemAlgorithm, Vec<u8>)> {
    if key_data.len() < 3 {
        return Err(Error::InvalidKeyFormat);
    }

    // First byte is algorithm tag - handle both legacy and standard formats
    let alg = match key_data[0] {
        // Legacy format from encryption keygen (used by GUI and CLI generate-encryption-keypair)
        0x01 => KemAlgorithm::MlKem512X25519Hybrid,
        0x02 => KemAlgorithm::MlKem768X25519Hybrid,
        0x03 => KemAlgorithm::MlKem1024X25519Hybrid,
        // Standard KemAlgorithm tags
        tag => KemAlgorithm::from_tag(tag)?,
    };

    // Second byte should be 0x01 for public key
    if key_data[1] != 0x01 {
        return Err(Error::InvalidInput("Not a public key".into()));
    }

    // Rest is the actual public key
    let public_key = key_data[2..].to_vec();

    // Validate key size
    if public_key.len() != alg.public_key_size() {
        return Err(Error::InvalidInput(format!(
            "Invalid public key size: expected {}, got {}",
            alg.public_key_size(),
            public_key.len()
        )));
    }

    Ok((alg, public_key))
}

/// Parse a private key from QNSQY format
/// Returns (algorithm, raw_secret_key_bytes, x25519_secret_if_hybrid)
///
/// Supports both formats:
/// - Legacy (from encryption keygen): 0x01 = ML-KEM-512, 0x02 = ML-KEM-768, 0x03 = ML-KEM-1024
/// - Standard (KemAlgorithm tags): 0x10-0x14
fn parse_private_key(key_data: &[u8]) -> Result<(KemAlgorithm, Vec<u8>, Option<[u8; 32]>)> {
    if key_data.len() < 3 {
        return Err(Error::InvalidKeyFormat);
    }

    // First byte is algorithm tag - handle both legacy and standard formats
    let alg = match key_data[0] {
        // Legacy format from encryption keygen (used by GUI and CLI generate-encryption-keypair)
        0x01 => KemAlgorithm::MlKem512X25519Hybrid,
        0x02 => KemAlgorithm::MlKem768X25519Hybrid,
        0x03 => KemAlgorithm::MlKem1024X25519Hybrid,
        // Standard KemAlgorithm tags
        tag => KemAlgorithm::from_tag(tag)?,
    };

    // Second byte should be 0x02 for private key
    if key_data[1] != 0x02 {
        return Err(Error::InvalidInput("Not a private key".into()));
    }

    let key_bytes = &key_data[2..];

    // For hybrid algorithms, the last 32 bytes are the X25519 secret
    if alg.is_hybrid() {
        let expected_size = alg.secret_key_size();
        if key_bytes.len() != expected_size {
            return Err(Error::InvalidInput(format!(
                "Invalid private key size: expected {}, got {}",
                expected_size,
                key_bytes.len()
            )));
        }

        // Split ML-KEM secret and X25519 secret
        let ml_kem_sk_size = expected_size - 32;
        let ml_kem_sk = key_bytes[..ml_kem_sk_size].to_vec();
        let x25519_secret: [u8; 32] = key_bytes[ml_kem_sk_size..]
            .try_into()
            .map_err(|_| Error::InvalidKeyFormat)?;

        Ok((alg, ml_kem_sk, Some(x25519_secret)))
    } else {
        // Legacy algorithm, no X25519
        let expected_size = alg.secret_key_size();
        if key_bytes.len() != expected_size {
            return Err(Error::InvalidInput(format!(
                "Invalid private key size: expected {}, got {}",
                expected_size,
                key_bytes.len()
            )));
        }
        Ok((alg, key_bytes.to_vec(), None))
    }
}

/// Compute the identifying hash for a public key
fn compute_key_hash(key_data: &[u8]) -> [u8; 32] {
    *blake3::hash(key_data).as_bytes()
}

/// Encrypt a file using M-of-N threshold encryption
///
/// # Arguments
///
/// * `input_path` - Path to the file to encrypt
/// * `output_path` - Path for the encrypted output
/// * `options` - Threshold encryption options
/// * `progress` - Optional progress callback
///
/// # Security
///
/// - Each share is encrypted using KEM encapsulation to the recipient's public key
/// - Only the holder of the corresponding private key can decrypt their share
/// - M shares must be combined to recover the file encryption key
pub fn threshold_encrypt(
    input_path: &Path,
    output_path: &Path,
    options: ThresholdEncryptOptions,
    progress: Option<ThresholdProgress>,
) -> Result<()> {
    let n = options.recipient_keys.len() as u8;
    let m = options.threshold;

    // Validate parameters
    if n < 2 {
        return Err(Error::InvalidInput("Need at least 2 recipients".into()));
    }
    if m < 1 {
        return Err(Error::InvalidInput("Threshold must be at least 1".into()));
    }
    if m > n {
        return Err(Error::InvalidInput(
            "Threshold cannot exceed number of recipients".into(),
        ));
    }

    // Read input file
    let plaintext = fs::read(input_path).map_err(|e| Error::IoPath {
        path: input_path.to_path_buf(),
        source: e,
    })?;

    let total_bytes = plaintext.len() as u64;
    if let Some(ref cb) = progress {
        cb(0, total_bytes);
    }

    // Generate random 32-byte file encryption key
    let mut file_key = [0u8; 32];
    getrandom::getrandom(&mut file_key).map_err(|_| Error::CryptoInternal)?;

    // Generate random nonce for file encryption
    let mut file_nonce = [0u8; 12];
    getrandom::getrandom(&mut file_nonce).map_err(|_| Error::CryptoInternal)?;

    // Encrypt the file with AES-256-GCM
    let cipher = Aes256Gcm::new_from_slice(&file_key).map_err(|_| Error::CryptoInternal)?;
    let nonce = Nonce::from_slice(&file_nonce);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|_| Error::CryptoInternal)?;

    if let Some(ref cb) = progress {
        cb(total_bytes / 3, total_bytes);
    }

    // Split the file key using Shamir's Secret Sharing
    let shares = split_secret(&file_key, m, n)?;

    // Zeroize the file key now that we've split it
    zeroize::Zeroize::zeroize(&mut file_key);

    // Parse all public keys and compute their hashes
    let mut parsed_keys: Vec<(KemAlgorithm, Vec<u8>, [u8; 32])> = Vec::new();
    for key_data in &options.recipient_keys {
        let (alg, public_key) = parse_public_key(key_data)?;
        let key_hash = compute_key_hash(key_data);
        parsed_keys.push((alg, public_key, key_hash));
    }

    // Encrypt each share using KEM encapsulation
    let mut encrypted_shares: Vec<Vec<u8>> = Vec::new();
    for (i, (alg, public_key, key_hash)) in parsed_keys.iter().enumerate() {
        // KEM encapsulate to get (ciphertext, shared_secret)
        let (kem_ct, shared_secret) = encapsulate(*alg, public_key)?;

        // Use the shared secret to encrypt the Shamir share
        let share_cipher =
            Aes256Gcm::new_from_slice(shared_secret.expose()).map_err(|_| Error::CryptoInternal)?;

        let mut share_nonce = [0u8; 12];
        getrandom::getrandom(&mut share_nonce).map_err(|_| Error::CryptoInternal)?;

        let share_bytes = shares[i].to_bytes();
        let encrypted_share = share_cipher
            .encrypt(Nonce::from_slice(&share_nonce), share_bytes.as_ref())
            .map_err(|_| Error::CryptoInternal)?;

        // Serialize KEM ciphertext
        let kem_ct_bytes = kem_ct.to_bytes();

        // Build share data:
        // key_hash(32) + kem_ct_len(4) + kem_ct + share_nonce(12) + encrypted_share
        let mut share_data = Vec::new();
        share_data.extend_from_slice(key_hash); // 32 bytes
        share_data.extend_from_slice(&(kem_ct_bytes.len() as u32).to_le_bytes()); // 4 bytes
        share_data.extend_from_slice(&kem_ct_bytes);
        share_data.extend_from_slice(&share_nonce); // 12 bytes
        share_data.extend_from_slice(&encrypted_share);

        encrypted_shares.push(share_data);
    }

    if let Some(ref cb) = progress {
        cb(2 * total_bytes / 3, total_bytes);
    }

    // Build output file
    let mut output_data = Vec::new();
    output_data.extend_from_slice(THRESHOLD_MAGIC); // 8 bytes
    output_data.push(THRESHOLD_VERSION); // 1 byte
    output_data.push(m); // 1 byte
    output_data.push(n); // 1 byte
    output_data.extend_from_slice(&file_nonce); // 12 bytes
    output_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes()); // 8 bytes
    output_data.extend_from_slice(&ciphertext);

    // Write shares with length prefix
    for share in &encrypted_shares {
        output_data.extend_from_slice(&(share.len() as u32).to_le_bytes());
        output_data.extend_from_slice(share);
    }

    // Write output file
    fs::write(output_path, &output_data).map_err(|e| Error::IoPath {
        path: output_path.to_path_buf(),
        source: e,
    })?;

    if let Some(ref cb) = progress {
        cb(total_bytes, total_bytes);
    }

    Ok(())
}

/// Decrypt a file using M-of-N threshold decryption
///
/// # Arguments
///
/// * `input_path` - Path to the threshold-encrypted file
/// * `output_path` - Path for the decrypted output
/// * `options` - Threshold decryption options (with M or more private keys)
/// * `progress` - Optional progress callback
///
/// # Security
///
/// - Each private key decapsulates its corresponding KEM ciphertext
/// - M decrypted shares are combined using Shamir's Secret Sharing
/// - The recovered key decrypts the file
pub fn threshold_decrypt(
    input_path: &Path,
    output_path: &Path,
    options: ThresholdDecryptOptions,
    progress: Option<ThresholdProgress>,
) -> Result<()> {
    // Read encrypted file
    let data = fs::read(input_path).map_err(|e| Error::IoPath {
        path: input_path.to_path_buf(),
        source: e,
    })?;

    let total_bytes = data.len() as u64;
    if let Some(ref cb) = progress {
        cb(0, total_bytes);
    }

    // Parse header
    if data.len() < 31 {
        return Err(Error::CorruptedHeader);
    }

    // Verify magic
    if &data[0..8] != THRESHOLD_MAGIC {
        return Err(Error::InvalidInput(
            "Not a threshold-encrypted file".into(),
        ));
    }

    // Parse header fields
    let version = data[8];
    if version != THRESHOLD_VERSION {
        return Err(Error::InvalidInput(format!(
            "Unsupported threshold format version: {}",
            version
        )));
    }

    let m = data[9];
    let n = data[10];
    let file_nonce: [u8; 12] = data[11..23]
        .try_into()
        .map_err(|_| Error::CorruptedHeader)?;
    let ciphertext_len =
        u64::from_le_bytes(data[23..31].try_into().map_err(|_| Error::CorruptedHeader)?);

    // Validate ciphertext length
    let ciphertext_end = 31 + ciphertext_len as usize;
    if data.len() < ciphertext_end {
        return Err(Error::CorruptedHeader);
    }

    let ciphertext = &data[31..ciphertext_end];

    // Parse encrypted shares
    let mut pos = ciphertext_end;
    let mut encrypted_shares: Vec<(
        [u8; 32],    // key_hash
        Vec<u8>,     // kem_ciphertext
        [u8; 12],    // share_nonce
        Vec<u8>,     // encrypted_share
    )> = Vec::new();

    for _ in 0..n {
        if pos + 4 > data.len() {
            return Err(Error::CorruptedHeader);
        }
        let share_len =
            u32::from_le_bytes(data[pos..pos + 4].try_into().map_err(|_| Error::CorruptedHeader)?)
                as usize;
        pos += 4;

        if pos + share_len > data.len() {
            return Err(Error::CorruptedHeader);
        }

        let share_data = &data[pos..pos + share_len];
        pos += share_len;

        // Parse share: key_hash(32) + kem_ct_len(4) + kem_ct + share_nonce(12) + encrypted_share
        if share_data.len() < 48 {
            return Err(Error::CorruptedHeader);
        }

        let key_hash: [u8; 32] = share_data[0..32]
            .try_into()
            .map_err(|_| Error::CorruptedHeader)?;

        let kem_ct_len = u32::from_le_bytes(
            share_data[32..36]
                .try_into()
                .map_err(|_| Error::CorruptedHeader)?,
        ) as usize;

        if share_data.len() < 36 + kem_ct_len + 12 {
            return Err(Error::CorruptedHeader);
        }

        let kem_ct_bytes = share_data[36..36 + kem_ct_len].to_vec();
        let share_nonce: [u8; 12] = share_data[36 + kem_ct_len..36 + kem_ct_len + 12]
            .try_into()
            .map_err(|_| Error::CorruptedHeader)?;
        let encrypted_share = share_data[36 + kem_ct_len + 12..].to_vec();

        encrypted_shares.push((key_hash, kem_ct_bytes, share_nonce, encrypted_share));
    }

    if let Some(ref cb) = progress {
        cb(total_bytes / 4, total_bytes);
    }

    // Parse private keys and compute their corresponding public key hashes
    let mut parsed_private_keys: Vec<(KemKeyPair, [u8; 32])> = Vec::new();
    for key_data in &options.private_keys {
        let (alg, secret_key, x25519_secret) = parse_private_key(key_data)?;

        // Reconstruct corresponding public key hash
        // We need to compute the hash of what the public key file would contain
        // The public key is derived from the algorithm's public key extraction
        // For now, we'll compute hash from the raw private key file data
        // and try to match against shares
        let key_hash = compute_key_hash(key_data);

        // Build KemKeyPair for decapsulation
        // Note: We need the public key for validation, but for decryption
        // we mainly need the secret key. The encapsulate doesn't need public key.
        let keypair = KemKeyPair {
            algorithm: alg,
            public_key_bytes: Vec::new(), // Not needed for decapsulation
            secret_key_bytes: SecretVec::new(secret_key),
            x25519_secret,
        };

        parsed_private_keys.push((keypair, key_hash));
    }

    // Match private keys to encrypted shares and decrypt
    let mut decrypted_shares: Vec<Share> = Vec::new();

    for (_key_hash, kem_ct_bytes, share_nonce, encrypted_share) in &encrypted_shares {
        // Try to find a matching private key
        // Since private key hash != public key hash, we need to try all keys
        // and see which one successfully decapsulates
        for (keypair, _priv_key_hash) in &parsed_private_keys {
            // Parse KEM ciphertext
            let kem_ct = match KemCiphertext::from_bytes(kem_ct_bytes) {
                Ok(ct) => ct,
                Err(_) => continue, // Try next key
            };

            // Skip if algorithm doesn't match
            if kem_ct.algorithm != keypair.algorithm {
                continue;
            }

            // Try to decapsulate
            let shared_secret = match decapsulate(keypair, &kem_ct) {
                Ok(ss) => ss,
                Err(_) => continue, // Try next key
            };

            // Try to decrypt the share
            let share_cipher = match Aes256Gcm::new_from_slice(shared_secret.expose()) {
                Ok(c) => c,
                Err(_) => continue,
            };

            let decrypted = match share_cipher.decrypt(
                Nonce::from_slice(share_nonce),
                encrypted_share.as_ref(),
            ) {
                Ok(d) => d,
                Err(_) => continue, // Wrong key, authentication failed
            };

            // Parse the Shamir share
            let share = match Share::from_bytes(&decrypted) {
                Ok(s) => s,
                Err(_) => continue,
            };

            decrypted_shares.push(share);
            break; // Found the right key for this share
        }
    }

    if let Some(ref cb) = progress {
        cb(total_bytes / 2, total_bytes);
    }

    // Check if we have enough shares
    if decrypted_shares.len() < m as usize {
        return Err(Error::InvalidInput(format!(
            "Not enough valid keys: have {} shares, need {} (M={})",
            decrypted_shares.len(),
            m,
            m
        )));
    }

    // Reconstruct the file key from M shares
    let file_key_vec = reconstruct_secret(&decrypted_shares[..m as usize], m)?;
    if file_key_vec.len() != 32 {
        return Err(Error::CryptoInternal);
    }

    let mut file_key = [0u8; 32];
    file_key.copy_from_slice(&file_key_vec);

    if let Some(ref cb) = progress {
        cb(3 * total_bytes / 4, total_bytes);
    }

    // Decrypt the file
    let cipher = Aes256Gcm::new_from_slice(&file_key).map_err(|_| Error::CryptoInternal)?;

    // Zeroize the file key
    zeroize::Zeroize::zeroize(&mut file_key);

    let plaintext = cipher
        .decrypt(Nonce::from_slice(&file_nonce), ciphertext)
        .map_err(|_| Error::WrongPassword)?; // Wrong password error indicates decryption failure

    // Write output file
    fs::write(output_path, &plaintext).map_err(|e| Error::IoPath {
        path: output_path.to_path_buf(),
        source: e,
    })?;

    if let Some(ref cb) = progress {
        cb(total_bytes, total_bytes);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kem::generate_keypair;
    use tempfile::tempdir;

    #[test]
    fn test_threshold_3_of_5() {
        let dir = tempdir().unwrap();
        let input_path = dir.path().join("test.txt");
        let output_path = dir.path().join("test.txt.thresh");
        let decrypted_path = dir.path().join("decrypted.txt");

        // Create test file
        let test_data = b"Hello, threshold encryption!";
        fs::write(&input_path, test_data).unwrap();

        // Generate 5 keypairs
        let alg = KemAlgorithm::MlKem768X25519Hybrid;
        let mut keypairs = Vec::new();
        let mut public_keys = Vec::new();
        let mut private_keys = Vec::new();

        for _ in 0..5 {
            let kp = generate_keypair(alg).unwrap();

            // Build public key in QNSQY format
            let mut pub_key = Vec::new();
            pub_key.push(alg.to_tag());
            pub_key.push(0x01); // Public key marker
            pub_key.extend_from_slice(&kp.public_key_bytes);
            public_keys.push(pub_key);

            // Build private key in QNSQY format
            let mut priv_key = Vec::new();
            priv_key.push(alg.to_tag());
            priv_key.push(0x02); // Private key marker
            priv_key.extend_from_slice(kp.secret_key_bytes.expose());
            if let Some(x25519) = kp.x25519_secret {
                priv_key.extend_from_slice(&x25519);
            }
            private_keys.push(priv_key);

            keypairs.push(kp);
        }

        // Encrypt with 3-of-5
        let encrypt_opts = ThresholdEncryptOptions {
            threshold: 3,
            recipient_keys: public_keys,
        };
        threshold_encrypt(&input_path, &output_path, encrypt_opts, None).unwrap();

        // Decrypt with exactly 3 keys
        let decrypt_opts = ThresholdDecryptOptions {
            private_keys: private_keys[0..3].to_vec(),
        };
        threshold_decrypt(&output_path, &decrypted_path, decrypt_opts, None).unwrap();

        // Verify
        let decrypted = fs::read(&decrypted_path).unwrap();
        assert_eq!(decrypted, test_data);
    }

    #[test]
    fn test_threshold_insufficient_keys() {
        let dir = tempdir().unwrap();
        let input_path = dir.path().join("test.txt");
        let output_path = dir.path().join("test.txt.thresh");
        let decrypted_path = dir.path().join("decrypted.txt");

        // Create test file
        fs::write(&input_path, b"Secret data").unwrap();

        // Generate 3 keypairs
        let alg = KemAlgorithm::MlKem768X25519Hybrid;
        let mut public_keys = Vec::new();
        let mut private_keys = Vec::new();

        for _ in 0..3 {
            let kp = generate_keypair(alg).unwrap();

            let mut pub_key = Vec::new();
            pub_key.push(alg.to_tag());
            pub_key.push(0x01);
            pub_key.extend_from_slice(&kp.public_key_bytes);
            public_keys.push(pub_key);

            let mut priv_key = Vec::new();
            priv_key.push(alg.to_tag());
            priv_key.push(0x02);
            priv_key.extend_from_slice(kp.secret_key_bytes.expose());
            if let Some(x25519) = kp.x25519_secret {
                priv_key.extend_from_slice(&x25519);
            }
            private_keys.push(priv_key);
        }

        // Encrypt with 2-of-3
        let encrypt_opts = ThresholdEncryptOptions {
            threshold: 2,
            recipient_keys: public_keys,
        };
        threshold_encrypt(&input_path, &output_path, encrypt_opts, None).unwrap();

        // Try to decrypt with only 1 key - should fail
        let decrypt_opts = ThresholdDecryptOptions {
            private_keys: private_keys[0..1].to_vec(),
        };
        let result = threshold_decrypt(&output_path, &decrypted_path, decrypt_opts, None);
        assert!(result.is_err());
    }
}
