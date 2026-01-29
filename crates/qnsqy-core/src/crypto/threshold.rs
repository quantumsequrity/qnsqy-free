//! Threshold ML-DSA signing (Enterprise tier)
//!
//! Provides M-of-N threshold signing using Shamir's Secret Sharing.
//! This allows distributing the signing key among N parties where
//! M parties must cooperate to sign.
//!
//! # Security Model
//!
//! - Private key is split using Shamir's SSS
//! - Each share reveals nothing about the key (information-theoretic security)
//! - M-1 colluding parties learn nothing about the key
//! - Key reconstruction happens in secure memory and is immediately wiped
//!
//! # Usage
//!
//! ```ignore
//! use qnsqy_core::crypto::threshold::{ThresholdSigner, KeyShareHolder};
//!
//! // Generate threshold key (3-of-5)
//! let signer = ThresholdSigner::generate(SignatureAlgorithm::MlDsa65, 3, 5)?;
//!
//! // Distribute shares to holders
//! let shares = signer.export_shares()?;
//!
//! // Later: collect M shares and sign
//! let signature = ThresholdSigner::sign_with_shares(&shares[0..3], message)?;
//! ```
//!
//! # Limitations
//!
//! This is a "split key" threshold scheme, not a full threshold signature scheme
//! like FROST. The key is reconstructed for signing, which requires secure memory.
//! For maximum security, key reconstruction should happen in an HSM or secure enclave.

use crate::crypto::shamir::{reconstruct_secret, split_secret, Share};
use crate::crypto::sign::{
    generate_signing_keypair, sign_data, verify_signature, SignatureAlgorithm,
};
use crate::error::{Error, Result};
use crate::security::secure_wipe;
use serde::{Deserialize, Serialize};

/// Threshold signing configuration
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ThresholdConfig {
    /// Minimum shares needed to sign (M)
    pub threshold: u8,
    /// Total number of shares (N)
    pub total_shares: u8,
    /// Signature algorithm
    pub algorithm: SignatureAlgorithm,
}

impl ThresholdConfig {
    /// Create a new threshold configuration
    ///
    /// # Arguments
    ///
    /// * `threshold` - Minimum shares needed to sign (M)
    /// * `total_shares` - Total number of shares (N)
    /// * `algorithm` - Signature algorithm to use
    pub fn new(threshold: u8, total_shares: u8, algorithm: SignatureAlgorithm) -> Result<Self> {
        if threshold < 2 {
            return Err(Error::CryptoInternal);
        }
        if total_shares < threshold {
            return Err(Error::CryptoInternal);
        }
        // Note: total_shares is u8, max value is 255 - no need to check upper bound

        Ok(Self {
            threshold,
            total_shares,
            algorithm,
        })
    }

    /// Create 2-of-3 configuration (common for small teams)
    pub fn two_of_three(algorithm: SignatureAlgorithm) -> Self {
        Self {
            threshold: 2,
            total_shares: 3,
            algorithm,
        }
    }

    /// Create 3-of-5 configuration (recommended for most use cases)
    pub fn three_of_five(algorithm: SignatureAlgorithm) -> Self {
        Self {
            threshold: 3,
            total_shares: 5,
            algorithm,
        }
    }

    /// Create 5-of-7 configuration (high security)
    pub fn five_of_seven(algorithm: SignatureAlgorithm) -> Self {
        Self {
            threshold: 5,
            total_shares: 7,
            algorithm,
        }
    }
}

/// A key share for threshold signing
#[derive(Clone)]
pub struct KeyShare {
    /// Share index (1-255)
    pub index: u8,
    /// The share data (private key share - sensitive!)
    share: Vec<u8>,
    /// Configuration for this threshold scheme
    pub config: ThresholdConfig,
    /// Public key (same for all shares)
    pub public_key: Vec<u8>,
    /// Share metadata hash (for verification)
    pub metadata_hash: [u8; 32],
}

impl KeyShare {
    /// Serialize share for storage/transmission
    ///
    /// Format: version (1) + config (5) + index (1) + share_len (4) + share + pk_len (4) + pk + hash (32)
    pub fn to_bytes(&self) -> Vec<u8> {
        // Version (1) + Config (5) + Index (1) = 7 bytes header
        let mut bytes = vec![
            0x01, // Version
            self.config.threshold,
            self.config.total_shares,
            self.config.algorithm as u8,
            0x00, // Reserved
            0x00, // Reserved
            self.index,
        ];

        // Share (length-prefixed)
        let share_len = self.share.len();
        bytes.extend_from_slice(&(share_len as u32).to_le_bytes());
        bytes.extend_from_slice(&self.share);

        // Public key (length-prefixed)
        bytes.extend_from_slice(&(self.public_key.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&self.public_key);

        // Metadata hash
        bytes.extend_from_slice(&self.metadata_hash);

        bytes
    }

    /// Deserialize share from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 48 {
            return Err(Error::CorruptedHeader);
        }

        let mut pos = 0;

        // Version
        let version = bytes[pos];
        if version != 0x01 {
            return Err(Error::CorruptedHeader);
        }
        pos += 1;

        // Config
        let threshold = bytes[pos];
        pos += 1;
        let total_shares = bytes[pos];
        pos += 1;
        let algorithm_byte = bytes[pos];
        pos += 1;
        pos += 2; // Reserved

        let algorithm = match algorithm_byte {
            0 => SignatureAlgorithm::MlDsa44,
            1 => SignatureAlgorithm::MlDsa65,
            2 => SignatureAlgorithm::MlDsa87,
            _ => return Err(Error::CorruptedHeader),
        };

        let config = ThresholdConfig {
            threshold,
            total_shares,
            algorithm,
        };

        // Index
        let index = bytes[pos];
        if index == 0 {
            return Err(Error::CorruptedHeader);
        }
        pos += 1;

        // Share
        if pos + 4 > bytes.len() {
            return Err(Error::CorruptedHeader);
        }
        let share_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;

        // Validate share length to prevent DoS
        if share_len > 10_000_000 {
            return Err(Error::CorruptedHeader);
        }
        if pos + share_len > bytes.len() {
            return Err(Error::CorruptedHeader);
        }
        let share = bytes[pos..pos + share_len].to_vec();
        pos += share_len;

        // Public key
        if pos + 4 > bytes.len() {
            return Err(Error::CorruptedHeader);
        }
        let pk_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;

        // Validate public key length
        if pk_len > 10_000 {
            return Err(Error::CorruptedHeader);
        }
        if pos + pk_len > bytes.len() {
            return Err(Error::CorruptedHeader);
        }
        let public_key = bytes[pos..pos + pk_len].to_vec();
        pos += pk_len;

        // Metadata hash
        if pos + 32 > bytes.len() {
            return Err(Error::CorruptedHeader);
        }
        let metadata_hash: [u8; 32] = bytes[pos..pos + 32].try_into().unwrap();

        Ok(Self {
            index,
            share,
            config,
            public_key,
            metadata_hash,
        })
    }

    /// Get share data for reconstruction
    fn get_share(&self) -> Share {
        Share {
            index: self.index,
            data: self.share.clone(),
        }
    }
}

impl Drop for KeyShare {
    fn drop(&mut self) {
        // Securely wipe the share data
        secure_wipe(&mut self.share);
    }
}

/// Threshold signing key generator
pub struct ThresholdKeyGenerator {
    config: ThresholdConfig,
}

impl ThresholdKeyGenerator {
    /// Create a new threshold key generator
    pub fn new(config: ThresholdConfig) -> Self {
        Self { config }
    }

    /// Generate a new threshold signing key
    ///
    /// Returns a vector of key shares that can be distributed to holders.
    pub fn generate(&self) -> Result<Vec<KeyShare>> {
        // Generate the master signing keypair
        let (mut private_key, public_key) = generate_signing_keypair(self.config.algorithm)?;

        // Split the private key using Shamir's SSS
        let shares = split_secret(
            &private_key,
            self.config.threshold,
            self.config.total_shares,
        )?;

        // Securely wipe the master private key
        secure_wipe(&mut private_key);

        // Compute metadata hash for verification
        let metadata_hash = self.compute_metadata_hash(&public_key);

        // Create KeyShare objects
        let key_shares: Vec<KeyShare> = shares
            .iter()
            .map(|share| KeyShare {
                index: share.index,
                share: share.data.clone(),
                config: self.config,
                public_key: public_key.clone(),
                metadata_hash,
            })
            .collect();

        Ok(key_shares)
    }

    /// Compute metadata hash for share verification
    fn compute_metadata_hash(&self, public_key: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"qnsqy-threshold-v1");
        hasher.update(&[self.config.threshold]);
        hasher.update(&[self.config.total_shares]);
        hasher.update(&[self.config.algorithm as u8]);
        hasher.update(public_key);
        *hasher.finalize().as_bytes()
    }
}

/// Sign data using threshold shares
///
/// # Arguments
///
/// * `shares` - At least M key shares
/// * `data` - Data to sign
///
/// # Returns
///
/// The signature
///
/// # Security
///
/// The private key is reconstructed in memory and immediately wiped after signing.
/// For maximum security, this should be done in a secure enclave or HSM.
pub fn threshold_sign(shares: &[KeyShare], data: &[u8]) -> Result<Vec<u8>> {
    if shares.is_empty() {
        return Err(Error::CryptoInternal);
    }

    let config = shares[0].config;

    // Verify all shares have matching config
    for share in shares {
        if share.config.threshold != config.threshold
            || share.config.total_shares != config.total_shares
            || share.config.algorithm as u8 != config.algorithm as u8
            || share.public_key != shares[0].public_key
            || share.metadata_hash != shares[0].metadata_hash
        {
            return Err(Error::CryptoInternal);
        }
    }

    // Check we have enough shares
    if shares.len() < config.threshold as usize {
        return Err(Error::CryptoInternal);
    }

    // Convert to Shamir shares
    let shamir_shares: Vec<Share> = shares.iter().map(|s| s.get_share()).collect();

    // Reconstruct the private key
    let mut private_key = reconstruct_secret(&shamir_shares, config.threshold)?;

    // Sign the data
    let result = sign_data(&private_key, data, config.algorithm);

    // Immediately wipe the private key
    secure_wipe(&mut private_key);

    result
}

/// Verify a threshold signature
///
/// This is the same as regular signature verification since the signature
/// is indistinguishable from a non-threshold signature.
pub fn threshold_verify(
    public_key: &[u8],
    data: &[u8],
    signature: &[u8],
    algorithm: SignatureAlgorithm,
) -> Result<bool> {
    verify_signature(public_key, data, signature, algorithm)
}

/// Verify that a set of shares are consistent
///
/// Checks that:
/// - All shares have matching configuration
/// - All shares have matching public key
/// - All shares have matching metadata hash
pub fn verify_shares_consistent(shares: &[KeyShare]) -> bool {
    if shares.is_empty() {
        return false;
    }

    let first = &shares[0];
    for share in &shares[1..] {
        if share.config.threshold != first.config.threshold
            || share.config.total_shares != first.config.total_shares
            || share.config.algorithm as u8 != first.config.algorithm as u8
            || share.public_key != first.public_key
            || share.metadata_hash != first.metadata_hash
        {
            return false;
        }
    }

    true
}

/// Get public key from any share
pub fn get_public_key(share: &KeyShare) -> &[u8] {
    &share.public_key
}

/// Information about a threshold key (without revealing the key)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThresholdKeyInfo {
    /// Threshold (M)
    pub threshold: u8,
    /// Total shares (N)
    pub total_shares: u8,
    /// Algorithm
    pub algorithm: SignatureAlgorithm,
    /// Public key (hex)
    pub public_key_hex: String,
    /// Metadata hash (hex)
    pub metadata_hash_hex: String,
}

impl From<&KeyShare> for ThresholdKeyInfo {
    #[allow(clippy::needless_borrows_for_generic_args)]
    fn from(share: &KeyShare) -> Self {
        Self {
            threshold: share.config.threshold,
            total_shares: share.config.total_shares,
            algorithm: share.config.algorithm,
            public_key_hex: hex::encode(&share.public_key),
            metadata_hash_hex: hex::encode(&share.metadata_hash),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threshold_2_of_3() {
        let config = ThresholdConfig::two_of_three(SignatureAlgorithm::MlDsa44);
        let generator = ThresholdKeyGenerator::new(config);

        let shares = generator.generate().unwrap();
        assert_eq!(shares.len(), 3);

        // Test signing with any 2 shares
        let message = b"Hello, threshold signing!";

        let sig1 = threshold_sign(&[shares[0].clone(), shares[1].clone()], message).unwrap();
        let sig2 = threshold_sign(&[shares[0].clone(), shares[2].clone()], message).unwrap();
        let sig3 = threshold_sign(&[shares[1].clone(), shares[2].clone()], message).unwrap();

        // All signatures should verify with the same public key
        let public_key = &shares[0].public_key;
        assert!(threshold_verify(public_key, message, &sig1, config.algorithm).unwrap());
        assert!(threshold_verify(public_key, message, &sig2, config.algorithm).unwrap());
        assert!(threshold_verify(public_key, message, &sig3, config.algorithm).unwrap());
    }

    #[test]
    fn test_threshold_3_of_5() {
        let config = ThresholdConfig::three_of_five(SignatureAlgorithm::MlDsa44);
        let generator = ThresholdKeyGenerator::new(config);

        let shares = generator.generate().unwrap();
        assert_eq!(shares.len(), 5);

        let message = b"Test message";

        // 3 shares should work
        let sig = threshold_sign(
            &[shares[0].clone(), shares[2].clone(), shares[4].clone()],
            message,
        )
        .unwrap();
        assert!(threshold_verify(&shares[0].public_key, message, &sig, config.algorithm).unwrap());

        // 2 shares should fail
        assert!(threshold_sign(&[shares[0].clone(), shares[1].clone()], message).is_err());
    }

    #[test]
    fn test_share_serialization() {
        let config = ThresholdConfig::two_of_three(SignatureAlgorithm::MlDsa44);
        let generator = ThresholdKeyGenerator::new(config);

        let shares = generator.generate().unwrap();
        let original = &shares[0];

        let bytes = original.to_bytes();
        let restored = KeyShare::from_bytes(&bytes).unwrap();

        assert_eq!(original.index, restored.index);
        assert_eq!(original.public_key, restored.public_key);
        assert_eq!(original.metadata_hash, restored.metadata_hash);
        assert_eq!(original.config.threshold, restored.config.threshold);
    }

    #[test]
    fn test_verify_shares_consistent() {
        let config = ThresholdConfig::two_of_three(SignatureAlgorithm::MlDsa44);
        let generator = ThresholdKeyGenerator::new(config);

        let shares = generator.generate().unwrap();
        assert!(verify_shares_consistent(&shares));

        // Different key should fail
        let shares2 = generator.generate().unwrap();
        let mut mixed = vec![shares[0].clone(), shares2[1].clone()];
        assert!(!verify_shares_consistent(&mixed));
    }
}
