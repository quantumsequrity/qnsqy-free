//! Key Encapsulation Mechanisms (KEM)
//!
//! # Security
//!
//! - ML-KEM-512/768/1024 provides post-quantum security (NIST FIPS 203)
//! - X25519 provides classical security (used in hybrid mode)
//! - ALL tiers use hybrid mode (ML-KEM + X25519) for defense in depth
//!
//! # Tier Algorithms
//!
//! - Free: ML-KEM-512 + X25519 Hybrid (NIST Level 1)
//! - Pro: ML-KEM-512/768 + X25519 Hybrid (NIST Level 1-3)
//! - Enterprise: ML-KEM-512/768/1024 + X25519 Hybrid (NIST Level 1-5)

use crate::crypto::random::OsRng;
use crate::error::{Error, Result};
use crate::security::{SecretBytes, SecretVec};
use kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem1024, MlKem512, MlKem768};

/// KEM algorithm selection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemAlgorithm {
    /// No KEM (password-only mode) - DEPRECATED: Only for legacy file decryption
    /// SECURITY WARNING: This bypasses quantum-resistant encryption entirely.
    /// New files should ALWAYS use a hybrid KEM algorithm.
    #[deprecated(
        since = "7.0.0",
        note = "Use MlKem512X25519Hybrid or stronger for new files"
    )]
    None,
    /// ML-KEM-512 + X25519 Hybrid (Free tier, NIST Level 1)
    MlKem512X25519Hybrid,
    /// ML-KEM-768 + X25519 Hybrid (Pro tier, NIST Level 3)
    MlKem768X25519Hybrid,
    /// ML-KEM-1024 + X25519 Hybrid (Enterprise tier, NIST Level 5)
    MlKem1024X25519Hybrid,
    /// ML-KEM-768 standalone (legacy, no hybrid)
    MlKem768,
    /// ML-KEM-1024 standalone (legacy, no hybrid)
    MlKem1024,
}

/// ML-KEM size constants for each variant
mod sizes {
    // ML-KEM-512
    pub const ML_KEM_512_PK: usize = 800;
    pub const ML_KEM_512_SK: usize = 1632;
    pub const ML_KEM_512_CT: usize = 768;

    // ML-KEM-768
    pub const ML_KEM_768_PK: usize = 1184;
    pub const ML_KEM_768_SK: usize = 2400;
    pub const ML_KEM_768_CT: usize = 1088;

    // ML-KEM-1024
    pub const ML_KEM_1024_PK: usize = 1568;
    pub const ML_KEM_1024_SK: usize = 3168;
    pub const ML_KEM_1024_CT: usize = 1568;

    // X25519
    pub const X25519_KEY: usize = 32;
}

use sizes::*;

impl KemAlgorithm {
    /// Convert to algorithm tag for file format
    #[must_use]
    #[allow(deprecated)]
    pub const fn to_tag(self) -> u8 {
        match self {
            Self::None => 0x00,
            Self::MlKem512X25519Hybrid => 0x13,
            Self::MlKem768X25519Hybrid => 0x14,
            Self::MlKem1024X25519Hybrid => 0x12,
            Self::MlKem768 => 0x10,
            Self::MlKem1024 => 0x11,
        }
    }

    /// Parse from algorithm tag
    #[allow(deprecated)]
    pub fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            0x00 => Ok(Self::None),
            0x10 => Ok(Self::MlKem768),
            0x11 => Ok(Self::MlKem1024),
            0x12 => Ok(Self::MlKem1024X25519Hybrid),
            0x13 => Ok(Self::MlKem512X25519Hybrid),
            0x14 => Ok(Self::MlKem768X25519Hybrid),
            _ => Err(Error::UnsupportedAlgorithm { tag }),
        }
    }

    /// Get the public key size for this algorithm
    #[must_use]
    #[allow(deprecated)]
    pub const fn public_key_size(self) -> usize {
        match self {
            Self::None => 0,
            Self::MlKem512X25519Hybrid => ML_KEM_512_PK + X25519_KEY,
            Self::MlKem768X25519Hybrid => ML_KEM_768_PK + X25519_KEY,
            Self::MlKem1024X25519Hybrid => ML_KEM_1024_PK + X25519_KEY,
            Self::MlKem768 => ML_KEM_768_PK,
            Self::MlKem1024 => ML_KEM_1024_PK,
        }
    }

    /// Get the ciphertext size for this algorithm
    #[must_use]
    #[allow(deprecated)]
    pub const fn ciphertext_size(self) -> usize {
        match self {
            Self::None => 0,
            Self::MlKem512X25519Hybrid => ML_KEM_512_CT + X25519_KEY,
            Self::MlKem768X25519Hybrid => ML_KEM_768_CT + X25519_KEY,
            Self::MlKem1024X25519Hybrid => ML_KEM_1024_CT + X25519_KEY,
            Self::MlKem768 => ML_KEM_768_CT,
            Self::MlKem1024 => ML_KEM_1024_CT,
        }
    }

    /// Get the secret key size for this algorithm
    #[must_use]
    #[allow(deprecated)]
    pub const fn secret_key_size(self) -> usize {
        match self {
            Self::None => 0,
            Self::MlKem512X25519Hybrid => ML_KEM_512_SK + X25519_KEY,
            Self::MlKem768X25519Hybrid => ML_KEM_768_SK + X25519_KEY,
            Self::MlKem1024X25519Hybrid => ML_KEM_1024_SK + X25519_KEY,
            Self::MlKem768 => ML_KEM_768_SK,
            Self::MlKem1024 => ML_KEM_1024_SK,
        }
    }

    /// Check if this algorithm uses hybrid mode
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        matches!(
            self,
            Self::MlKem512X25519Hybrid | Self::MlKem768X25519Hybrid | Self::MlKem1024X25519Hybrid
        )
    }

    /// Get human-readable algorithm name
    #[must_use]
    #[allow(deprecated)]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::MlKem512X25519Hybrid => "ML-KEM-512 + X25519",
            Self::MlKem768X25519Hybrid => "ML-KEM-768 + X25519",
            Self::MlKem1024X25519Hybrid => "ML-KEM-1024 + X25519",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }
}

impl Default for KemAlgorithm {
    fn default() -> Self {
        Self::MlKem768X25519Hybrid // Default to NIST Level 3
    }
}

/// KEM key pair
pub struct KemKeyPair {
    /// Algorithm
    pub algorithm: KemAlgorithm,
    /// Public key (for encapsulation)
    pub public_key_bytes: Vec<u8>,
    /// Secret key (for decapsulation)
    /// SECURITY FIX: Uses SecretVec to ensure automatic zeroization on drop
    /// and type-level protection for sensitive key material.
    pub secret_key_bytes: SecretVec,
    /// X25519 secret (for hybrid mode)
    pub x25519_secret: Option<[u8; 32]>,
}

impl Drop for KemKeyPair {
    fn drop(&mut self) {
        // SECURITY: secret_key_bytes is now SecretVec which auto-zeroizes on drop.
        // Only x25519_secret needs manual secure_wipe here.
        use crate::security::secure_wipe;

        if let Some(ref mut x) = self.x25519_secret {
            secure_wipe(x);
        }
        // Public key doesn't need wiping (not secret)
    }
}

/// KEM ciphertext
#[derive(Debug, Clone)]
pub struct KemCiphertext {
    /// Algorithm used
    pub algorithm: KemAlgorithm,
    /// ML-KEM ciphertext
    pub ml_kem_ciphertext: Vec<u8>,
    /// X25519 ephemeral public key (for hybrid mode)
    pub x25519_ephemeral: Option<[u8; 32]>,
}

impl KemCiphertext {
    /// Serialize to bytes
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.push(self.algorithm.to_tag());
        bytes.extend_from_slice(&(self.ml_kem_ciphertext.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&self.ml_kem_ciphertext);

        if let Some(ephemeral) = self.x25519_ephemeral {
            bytes.push(1);
            bytes.extend_from_slice(&ephemeral);
        } else {
            bytes.push(0);
        }

        bytes
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 6 {
            return Err(Error::CorruptedHeader);
        }

        let algorithm = KemAlgorithm::from_tag(bytes[0])?;

        let ct_len = u32::from_le_bytes(bytes[1..5].try_into().map_err(|_| Error::CorruptedHeader)?)
            as usize;

        if bytes.len() < 5 + ct_len + 1 {
            return Err(Error::CorruptedHeader);
        }

        let ml_kem_ciphertext = bytes[5..5 + ct_len].to_vec();

        let has_x25519 = bytes[5 + ct_len] == 1;
        let x25519_ephemeral = if has_x25519 {
            if bytes.len() < 5 + ct_len + 1 + 32 {
                return Err(Error::CorruptedHeader);
            }
            Some(
                bytes[5 + ct_len + 1..5 + ct_len + 33]
                    .try_into()
                    .map_err(|_| Error::CorruptedHeader)?,
            )
        } else {
            None
        };

        Ok(Self {
            algorithm,
            ml_kem_ciphertext,
            x25519_ephemeral,
        })
    }
}

/// Macro to implement hybrid KEM operations for a specific ML-KEM variant
macro_rules! impl_hybrid_kem {
    ($ml_kem_type:ty, $pk_size:expr, $sk_size:expr, $ct_size:expr, $validate_fn:expr) => {
        /// Generate hybrid keypair
        fn generate_hybrid_keypair(algorithm: KemAlgorithm, rng: &mut OsRng) -> Result<KemKeyPair> {
            use x25519_dalek::{PublicKey, StaticSecret};

            let (dk, ek) = <$ml_kem_type>::generate(rng);
            let ml_public = ek.as_bytes().to_vec();
            let ml_secret = dk.as_bytes().to_vec();

            let x25519_secret = StaticSecret::random_from_rng(rng);
            let x25519_public = PublicKey::from(&x25519_secret);

            let mut public_key_bytes = ml_public;
            public_key_bytes.extend_from_slice(x25519_public.as_bytes());

            Ok(KemKeyPair {
                algorithm,
                public_key_bytes,
                secret_key_bytes: SecretVec::new(ml_secret),
                x25519_secret: Some(x25519_secret.to_bytes()),
            })
        }

        /// Encapsulate to hybrid public key
        fn encapsulate_hybrid(
            algorithm: KemAlgorithm,
            public_key: &[u8],
            rng: &mut OsRng,
        ) -> Result<(KemCiphertext, SecretBytes<32>)> {
            use x25519_dalek::{EphemeralSecret, PublicKey};

            if public_key.len() != $pk_size + X25519_KEY {
                return Err(Error::CryptoInternal);
            }

            let ml_pk_bytes: &[u8; $pk_size] = public_key[..$pk_size]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let x25519_pk_bytes: [u8; 32] = public_key[$pk_size..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;

            // SECURITY: Validate ML-KEM public key before use (addresses ml-kem #172)
            $validate_fn(ml_pk_bytes)?;

            let ml_ek = <$ml_kem_type as KemCore>::EncapsulationKey::from_bytes(ml_pk_bytes.into());
            let (ml_ct, ml_ss) = ml_ek.encapsulate(rng).map_err(|_| Error::CryptoInternal)?;

            let x25519_ephemeral = EphemeralSecret::random_from_rng(rng);
            let x25519_public = PublicKey::from(&x25519_ephemeral);
            let x25519_recipient = PublicKey::from(x25519_pk_bytes);
            let x25519_ss = x25519_ephemeral.diffie_hellman(&x25519_recipient);

            // SECURITY: Check for low-order point attack
            // A malicious recipient public key could be a low-order point,
            // resulting in an all-zero shared secret that weakens hybrid security.
            if !x25519_ss.was_contributory() {
                return Err(Error::CryptoInternal);
            }

            let combined = combine_shared_secrets(&ml_ss, x25519_ss.as_bytes());

            Ok((
                KemCiphertext {
                    algorithm,
                    ml_kem_ciphertext: ml_ct.to_vec(),
                    x25519_ephemeral: Some(*x25519_public.as_bytes()),
                },
                SecretBytes::new(combined),
            ))
        }

        /// Decapsulate hybrid ciphertext
        fn decapsulate_hybrid(
            keypair: &KemKeyPair,
            ciphertext: &KemCiphertext,
        ) -> Result<SecretBytes<32>> {
            use x25519_dalek::{PublicKey, StaticSecret};

            if keypair.secret_key_bytes.expose().len() != $sk_size {
                return Err(Error::CryptoInternal);
            }

            let dk_bytes: &[u8; $sk_size] = keypair
                .secret_key_bytes
                .expose()
                .as_slice()
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ml_dk = <$ml_kem_type as KemCore>::DecapsulationKey::from_bytes(dk_bytes.into());

            if ciphertext.ml_kem_ciphertext.len() != $ct_size {
                return Err(Error::CryptoInternal);
            }
            let ml_ct_bytes: &[u8; $ct_size] = ciphertext
                .ml_kem_ciphertext
                .as_slice()
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;

            let ml_ss = ml_dk
                .decapsulate(ml_ct_bytes.into())
                .map_err(|_| Error::DecryptionFailed)?;

            let x25519_ephemeral_pk = ciphertext.x25519_ephemeral.ok_or(Error::CorruptedHeader)?;
            let x25519_sk_bytes = keypair.x25519_secret.ok_or(Error::CryptoInternal)?;
            let x25519_secret = StaticSecret::from(x25519_sk_bytes);
            let x25519_ephemeral = PublicKey::from(x25519_ephemeral_pk);
            let x25519_ss = x25519_secret.diffie_hellman(&x25519_ephemeral);

            // SECURITY: Check for low-order point attack
            // A malicious ephemeral public key in the ciphertext could be
            // a low-order point, resulting in an all-zero shared secret.
            if !x25519_ss.was_contributory() {
                return Err(Error::DecryptionFailed);
            }

            let combined = combine_shared_secrets(&ml_ss, x25519_ss.as_bytes());

            Ok(SecretBytes::new(combined))
        }
    };
}

/// Macro to implement legacy (non-hybrid) KEM operations
macro_rules! impl_legacy_kem {
    ($ml_kem_type:ty, $pk_size:expr, $sk_size:expr, $ct_size:expr, $validate_fn:expr) => {
        /// Generate legacy keypair (no hybrid)
        fn generate_legacy_keypair(algorithm: KemAlgorithm, rng: &mut OsRng) -> Result<KemKeyPair> {
            let (dk, ek) = <$ml_kem_type>::generate(rng);

            Ok(KemKeyPair {
                algorithm,
                public_key_bytes: ek.as_bytes().to_vec(),
                secret_key_bytes: SecretVec::new(dk.as_bytes().to_vec()),
                x25519_secret: None,
            })
        }

        /// Encapsulate to legacy public key (no hybrid)
        fn encapsulate_legacy(
            algorithm: KemAlgorithm,
            public_key: &[u8],
            rng: &mut OsRng,
        ) -> Result<(KemCiphertext, SecretBytes<32>)> {
            if public_key.len() != $pk_size {
                return Err(Error::CryptoInternal);
            }

            let ek_bytes: &[u8; $pk_size] =
                public_key.try_into().map_err(|_| Error::CryptoInternal)?;

            // SECURITY: Validate ML-KEM public key before use (addresses ml-kem #172)
            $validate_fn(ek_bytes)?;

            let ek = <$ml_kem_type as KemCore>::EncapsulationKey::from_bytes(ek_bytes.into());

            let (ct, ss) = ek.encapsulate(rng).map_err(|_| Error::CryptoInternal)?;

            let mut shared_secret = [0u8; 32];
            shared_secret.copy_from_slice(&ss);

            Ok((
                KemCiphertext {
                    algorithm,
                    ml_kem_ciphertext: ct.to_vec(),
                    x25519_ephemeral: None,
                },
                SecretBytes::new(shared_secret),
            ))
        }

        /// Decapsulate legacy ciphertext (no hybrid)
        fn decapsulate_legacy(
            keypair: &KemKeyPair,
            ciphertext: &KemCiphertext,
        ) -> Result<SecretBytes<32>> {
            if keypair.secret_key_bytes.expose().len() != $sk_size {
                return Err(Error::CryptoInternal);
            }

            let dk_bytes: &[u8; $sk_size] = keypair
                .secret_key_bytes
                .expose()
                .as_slice()
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let dk = <$ml_kem_type as KemCore>::DecapsulationKey::from_bytes(dk_bytes.into());

            if ciphertext.ml_kem_ciphertext.len() != $ct_size {
                return Err(Error::CryptoInternal);
            }
            let ct_bytes: &[u8; $ct_size] = ciphertext
                .ml_kem_ciphertext
                .as_slice()
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;

            let ss = dk
                .decapsulate(ct_bytes.into())
                .map_err(|_| Error::DecryptionFailed)?;

            let mut shared_secret = [0u8; 32];
            shared_secret.copy_from_slice(&ss);

            Ok(SecretBytes::new(shared_secret))
        }
    };
}

/// Combine ML-KEM and X25519 shared secrets using BLAKE3
#[inline]
fn combine_shared_secrets(ml_ss: &[u8], x25519_ss: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("qnsqy-hybrid-kem-v1");
    hasher.update(ml_ss);
    hasher.update(x25519_ss);
    *hasher.finalize().as_bytes()
}

// =============================================================================
// INPUT VALIDATION SAFEGUARDS
// =============================================================================
// These functions provide defense-in-depth validation against known issues
// in upstream libraries (ml-kem #172: encapsulation keys not validated).

/// Validate ML-KEM-512 encapsulation key encoding
///
/// # Security
///
/// FIPS 203 Section 7.2 specifies that encapsulation keys must be validated
/// before use. This function checks that:
/// 1. The key has correct length
/// 2. The key bytes can be decoded without panic (via catch_unwind)
/// 3. The re-encoded key matches the input (canonicity check)
///
/// This addresses ml-kem issue #172 where keys are not validated.
fn validate_ml_kem_512_ek(pk_bytes: &[u8; ML_KEM_512_PK]) -> Result<()> {
    use std::panic::catch_unwind;

    // Wrap in catch_unwind to handle potential panics in the library
    let result = catch_unwind(|| {
        let ek = <MlKem512 as KemCore>::EncapsulationKey::from_bytes(pk_bytes.into());
        // Re-encode and check for canonicity
        let re_encoded = ek.as_bytes();
        re_encoded.as_slice() == pk_bytes
    });

    match result {
        Ok(true) => Ok(()),
        Ok(false) => Err(Error::CryptoInternal), // Non-canonical encoding
        Err(_) => Err(Error::CryptoInternal),    // Library panicked
    }
}

/// Validate ML-KEM-768 encapsulation key encoding
fn validate_ml_kem_768_ek(pk_bytes: &[u8; ML_KEM_768_PK]) -> Result<()> {
    use std::panic::catch_unwind;

    let result = catch_unwind(|| {
        let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(pk_bytes.into());
        let re_encoded = ek.as_bytes();
        re_encoded.as_slice() == pk_bytes
    });

    match result {
        Ok(true) => Ok(()),
        Ok(false) => Err(Error::CryptoInternal),
        Err(_) => Err(Error::CryptoInternal),
    }
}

/// Validate ML-KEM-1024 encapsulation key encoding
fn validate_ml_kem_1024_ek(pk_bytes: &[u8; ML_KEM_1024_PK]) -> Result<()> {
    use std::panic::catch_unwind;

    let result = catch_unwind(|| {
        let ek = <MlKem1024 as KemCore>::EncapsulationKey::from_bytes(pk_bytes.into());
        let re_encoded = ek.as_bytes();
        re_encoded.as_slice() == pk_bytes
    });

    match result {
        Ok(true) => Ok(()),
        Ok(false) => Err(Error::CryptoInternal),
        Err(_) => Err(Error::CryptoInternal),
    }
}

// Implementation modules for each ML-KEM variant
mod ml_kem_512_hybrid {
    use super::*;
    impl_hybrid_kem!(
        MlKem512,
        ML_KEM_512_PK,
        ML_KEM_512_SK,
        ML_KEM_512_CT,
        super::validate_ml_kem_512_ek
    );

    pub fn generate(algorithm: KemAlgorithm, rng: &mut OsRng) -> Result<KemKeyPair> {
        generate_hybrid_keypair(algorithm, rng)
    }

    pub fn encapsulate(
        algorithm: KemAlgorithm,
        public_key: &[u8],
        rng: &mut OsRng,
    ) -> Result<(KemCiphertext, SecretBytes<32>)> {
        encapsulate_hybrid(algorithm, public_key, rng)
    }

    pub fn decapsulate(
        keypair: &KemKeyPair,
        ciphertext: &KemCiphertext,
    ) -> Result<SecretBytes<32>> {
        decapsulate_hybrid(keypair, ciphertext)
    }
}

mod ml_kem_768_hybrid {
    use super::*;
    impl_hybrid_kem!(
        MlKem768,
        ML_KEM_768_PK,
        ML_KEM_768_SK,
        ML_KEM_768_CT,
        super::validate_ml_kem_768_ek
    );

    pub fn generate(algorithm: KemAlgorithm, rng: &mut OsRng) -> Result<KemKeyPair> {
        generate_hybrid_keypair(algorithm, rng)
    }

    pub fn encapsulate(
        algorithm: KemAlgorithm,
        public_key: &[u8],
        rng: &mut OsRng,
    ) -> Result<(KemCiphertext, SecretBytes<32>)> {
        encapsulate_hybrid(algorithm, public_key, rng)
    }

    pub fn decapsulate(
        keypair: &KemKeyPair,
        ciphertext: &KemCiphertext,
    ) -> Result<SecretBytes<32>> {
        decapsulate_hybrid(keypair, ciphertext)
    }
}

mod ml_kem_1024_hybrid {
    use super::*;
    impl_hybrid_kem!(
        MlKem1024,
        ML_KEM_1024_PK,
        ML_KEM_1024_SK,
        ML_KEM_1024_CT,
        super::validate_ml_kem_1024_ek
    );

    pub fn generate(algorithm: KemAlgorithm, rng: &mut OsRng) -> Result<KemKeyPair> {
        generate_hybrid_keypair(algorithm, rng)
    }

    pub fn encapsulate(
        algorithm: KemAlgorithm,
        public_key: &[u8],
        rng: &mut OsRng,
    ) -> Result<(KemCiphertext, SecretBytes<32>)> {
        encapsulate_hybrid(algorithm, public_key, rng)
    }

    pub fn decapsulate(
        keypair: &KemKeyPair,
        ciphertext: &KemCiphertext,
    ) -> Result<SecretBytes<32>> {
        decapsulate_hybrid(keypair, ciphertext)
    }
}

mod ml_kem_768_legacy {
    use super::*;
    impl_legacy_kem!(
        MlKem768,
        ML_KEM_768_PK,
        ML_KEM_768_SK,
        ML_KEM_768_CT,
        super::validate_ml_kem_768_ek
    );

    pub fn generate(algorithm: KemAlgorithm, rng: &mut OsRng) -> Result<KemKeyPair> {
        generate_legacy_keypair(algorithm, rng)
    }

    pub fn encapsulate(
        algorithm: KemAlgorithm,
        public_key: &[u8],
        rng: &mut OsRng,
    ) -> Result<(KemCiphertext, SecretBytes<32>)> {
        encapsulate_legacy(algorithm, public_key, rng)
    }

    pub fn decapsulate(
        keypair: &KemKeyPair,
        ciphertext: &KemCiphertext,
    ) -> Result<SecretBytes<32>> {
        decapsulate_legacy(keypair, ciphertext)
    }
}

mod ml_kem_1024_legacy {
    use super::*;
    impl_legacy_kem!(
        MlKem1024,
        ML_KEM_1024_PK,
        ML_KEM_1024_SK,
        ML_KEM_1024_CT,
        super::validate_ml_kem_1024_ek
    );

    pub fn generate(algorithm: KemAlgorithm, rng: &mut OsRng) -> Result<KemKeyPair> {
        generate_legacy_keypair(algorithm, rng)
    }

    pub fn encapsulate(
        algorithm: KemAlgorithm,
        public_key: &[u8],
        rng: &mut OsRng,
    ) -> Result<(KemCiphertext, SecretBytes<32>)> {
        encapsulate_legacy(algorithm, public_key, rng)
    }

    pub fn decapsulate(
        keypair: &KemKeyPair,
        ciphertext: &KemCiphertext,
    ) -> Result<SecretBytes<32>> {
        decapsulate_legacy(keypair, ciphertext)
    }
}

/// Generate a KEM key pair
///
/// # Security
///
/// Uses OS-level CSPRNG via getrandom for all entropy.
pub fn generate_keypair(algorithm: KemAlgorithm) -> Result<KemKeyPair> {
    let mut rng = OsRng;

    match algorithm {
        #[allow(deprecated)]
        KemAlgorithm::None => {
            // SECURITY WARNING: KemAlgorithm::None bypasses quantum-resistant encryption.
            // This path should only be reached when decrypting legacy files.
            // Production builds should log this for security audit purposes.
            #[cfg(debug_assertions)]
            eprintln!("SECURITY WARNING: Using KemAlgorithm::None bypasses quantum protection!");
            Ok(KemKeyPair {
                algorithm,
                public_key_bytes: Vec::new(),
                secret_key_bytes: SecretVec::new(Vec::new()),
                x25519_secret: None,
            })
        }
        KemAlgorithm::MlKem512X25519Hybrid => ml_kem_512_hybrid::generate(algorithm, &mut rng),
        KemAlgorithm::MlKem768X25519Hybrid => ml_kem_768_hybrid::generate(algorithm, &mut rng),
        KemAlgorithm::MlKem1024X25519Hybrid => ml_kem_1024_hybrid::generate(algorithm, &mut rng),
        KemAlgorithm::MlKem768 => ml_kem_768_legacy::generate(algorithm, &mut rng),
        KemAlgorithm::MlKem1024 => ml_kem_1024_legacy::generate(algorithm, &mut rng),
    }
}

/// Encapsulate to a public key
///
/// Returns (ciphertext, shared_secret)
///
/// # Security
///
/// Uses OS-level CSPRNG via getrandom for all entropy.
/// Hybrid modes combine ML-KEM + X25519 for defense in depth.
pub fn encapsulate(
    algorithm: KemAlgorithm,
    public_key: &[u8],
) -> Result<(KemCiphertext, SecretBytes<32>)> {
    let mut rng = OsRng;

    match algorithm {
        #[allow(deprecated)]
        KemAlgorithm::None => Err(Error::CryptoInternal),
        KemAlgorithm::MlKem512X25519Hybrid => {
            ml_kem_512_hybrid::encapsulate(algorithm, public_key, &mut rng)
        }
        KemAlgorithm::MlKem768X25519Hybrid => {
            ml_kem_768_hybrid::encapsulate(algorithm, public_key, &mut rng)
        }
        KemAlgorithm::MlKem1024X25519Hybrid => {
            ml_kem_1024_hybrid::encapsulate(algorithm, public_key, &mut rng)
        }
        KemAlgorithm::MlKem768 => ml_kem_768_legacy::encapsulate(algorithm, public_key, &mut rng),
        KemAlgorithm::MlKem1024 => ml_kem_1024_legacy::encapsulate(algorithm, public_key, &mut rng),
    }
}

/// Decapsulate a ciphertext
///
/// Returns the shared secret
///
/// # Security
///
/// Validates that the ciphertext algorithm matches the keypair algorithm
/// to prevent cryptographic confusion attacks where mismatched algorithm
/// parameters could lead to incorrect shared secrets or security bypass.
pub fn decapsulate(keypair: &KemKeyPair, ciphertext: &KemCiphertext) -> Result<SecretBytes<32>> {
    // SECURITY: Validate algorithm match to prevent cryptographic confusion
    if ciphertext.algorithm != keypair.algorithm {
        return Err(Error::CryptoInternal);
    }

    // SECURITY: Validate structural consistency with algorithm type
    // Hybrid algorithms MUST have x25519_ephemeral present
    // Legacy algorithms MUST NOT have x25519_ephemeral present
    #[allow(deprecated)]
    if keypair.algorithm.is_hybrid() {
        if ciphertext.x25519_ephemeral.is_none() {
            return Err(Error::CryptoInternal);
        }
    } else if keypair.algorithm != KemAlgorithm::None {
        // Legacy non-None algorithm should not have x25519_ephemeral
        if ciphertext.x25519_ephemeral.is_some() {
            return Err(Error::CryptoInternal);
        }
    }

    match keypair.algorithm {
        #[allow(deprecated)]
        KemAlgorithm::None => Err(Error::CryptoInternal),
        KemAlgorithm::MlKem512X25519Hybrid => ml_kem_512_hybrid::decapsulate(keypair, ciphertext),
        KemAlgorithm::MlKem768X25519Hybrid => ml_kem_768_hybrid::decapsulate(keypair, ciphertext),
        KemAlgorithm::MlKem1024X25519Hybrid => ml_kem_1024_hybrid::decapsulate(keypair, ciphertext),
        KemAlgorithm::MlKem768 => ml_kem_768_legacy::decapsulate(keypair, ciphertext),
        KemAlgorithm::MlKem1024 => ml_kem_1024_legacy::decapsulate(keypair, ciphertext),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(deprecated)]
    fn test_kem_algorithm_tags() {
        assert_eq!(KemAlgorithm::None.to_tag(), 0x00);
        assert_eq!(KemAlgorithm::MlKem768.to_tag(), 0x10);
        assert_eq!(KemAlgorithm::MlKem1024.to_tag(), 0x11);
        assert_eq!(KemAlgorithm::MlKem1024X25519Hybrid.to_tag(), 0x12);
        assert_eq!(KemAlgorithm::MlKem512X25519Hybrid.to_tag(), 0x13);
        assert_eq!(KemAlgorithm::MlKem768X25519Hybrid.to_tag(), 0x14);

        assert_eq!(KemAlgorithm::from_tag(0x00).unwrap(), KemAlgorithm::None);
        assert_eq!(
            KemAlgorithm::from_tag(0x10).unwrap(),
            KemAlgorithm::MlKem768
        );
        assert!(KemAlgorithm::from_tag(0xFF).is_err());
    }

    #[test]
    fn test_ciphertext_serialization() {
        let ct = KemCiphertext {
            algorithm: KemAlgorithm::MlKem768,
            ml_kem_ciphertext: vec![0x42; 100],
            x25519_ephemeral: None,
        };

        let bytes = ct.to_bytes();
        let restored = KemCiphertext::from_bytes(&bytes).unwrap();

        assert_eq!(ct.algorithm, restored.algorithm);
        assert_eq!(ct.ml_kem_ciphertext, restored.ml_kem_ciphertext);
        assert_eq!(ct.x25519_ephemeral, restored.x25519_ephemeral);
    }

    #[test]
    fn test_ml_kem_512_hybrid_roundtrip() {
        let kp = generate_keypair(KemAlgorithm::MlKem512X25519Hybrid).unwrap();
        assert_eq!(kp.algorithm, KemAlgorithm::MlKem512X25519Hybrid);
        assert_eq!(kp.public_key_bytes.len(), ML_KEM_512_PK + X25519_KEY);
        assert!(kp.x25519_secret.is_some());

        let (ct, ss1) =
            encapsulate(KemAlgorithm::MlKem512X25519Hybrid, &kp.public_key_bytes).unwrap();
        assert_eq!(ct.ml_kem_ciphertext.len(), ML_KEM_512_CT);
        assert!(ct.x25519_ephemeral.is_some());

        let ss2 = decapsulate(&kp, &ct).unwrap();
        assert_eq!(ss1.expose(), ss2.expose());
    }

    #[test]
    fn test_ml_kem_768_roundtrip() {
        let kp = generate_keypair(KemAlgorithm::MlKem768).unwrap();
        assert_eq!(kp.algorithm, KemAlgorithm::MlKem768);
        assert_eq!(kp.public_key_bytes.len(), ML_KEM_768_PK);
        assert_eq!(kp.secret_key_bytes.expose().len(), ML_KEM_768_SK);

        let (ct, ss1) = encapsulate(KemAlgorithm::MlKem768, &kp.public_key_bytes).unwrap();
        assert_eq!(ct.ml_kem_ciphertext.len(), ML_KEM_768_CT);

        let ss2 = decapsulate(&kp, &ct).unwrap();
        assert_eq!(ss1.expose(), ss2.expose());
    }

    #[test]
    fn test_ml_kem_768_hybrid_roundtrip() {
        let kp = generate_keypair(KemAlgorithm::MlKem768X25519Hybrid).unwrap();
        assert_eq!(kp.algorithm, KemAlgorithm::MlKem768X25519Hybrid);
        assert_eq!(kp.public_key_bytes.len(), ML_KEM_768_PK + X25519_KEY);
        assert!(kp.x25519_secret.is_some());

        let (ct, ss1) =
            encapsulate(KemAlgorithm::MlKem768X25519Hybrid, &kp.public_key_bytes).unwrap();
        assert_eq!(ct.ml_kem_ciphertext.len(), ML_KEM_768_CT);
        assert!(ct.x25519_ephemeral.is_some());

        let ss2 = decapsulate(&kp, &ct).unwrap();
        assert_eq!(ss1.expose(), ss2.expose());
    }

    #[test]
    fn test_ml_kem_1024_roundtrip() {
        let kp = generate_keypair(KemAlgorithm::MlKem1024).unwrap();
        assert_eq!(kp.algorithm, KemAlgorithm::MlKem1024);
        assert_eq!(kp.public_key_bytes.len(), ML_KEM_1024_PK);
        assert_eq!(kp.secret_key_bytes.expose().len(), ML_KEM_1024_SK);

        let (ct, ss1) = encapsulate(KemAlgorithm::MlKem1024, &kp.public_key_bytes).unwrap();
        assert_eq!(ct.ml_kem_ciphertext.len(), ML_KEM_1024_CT);

        let ss2 = decapsulate(&kp, &ct).unwrap();
        assert_eq!(ss1.expose(), ss2.expose());
    }

    #[test]
    fn test_ml_kem_1024_hybrid_roundtrip() {
        let kp = generate_keypair(KemAlgorithm::MlKem1024X25519Hybrid).unwrap();
        assert_eq!(kp.algorithm, KemAlgorithm::MlKem1024X25519Hybrid);
        assert_eq!(kp.public_key_bytes.len(), ML_KEM_1024_PK + X25519_KEY);
        assert!(kp.x25519_secret.is_some());

        let (ct, ss1) =
            encapsulate(KemAlgorithm::MlKem1024X25519Hybrid, &kp.public_key_bytes).unwrap();
        assert_eq!(ct.ml_kem_ciphertext.len(), ML_KEM_1024_CT);
        assert!(ct.x25519_ephemeral.is_some());

        let ss2 = decapsulate(&kp, &ct).unwrap();
        assert_eq!(ss1.expose(), ss2.expose());
    }

    #[test]
    fn test_algorithm_sizes() {
        // Verify size constants match actual type sizes
        assert_eq!(
            KemAlgorithm::MlKem512X25519Hybrid.public_key_size(),
            ML_KEM_512_PK + X25519_KEY
        );
        assert_eq!(
            KemAlgorithm::MlKem768X25519Hybrid.public_key_size(),
            ML_KEM_768_PK + X25519_KEY
        );
        assert_eq!(
            KemAlgorithm::MlKem1024X25519Hybrid.public_key_size(),
            ML_KEM_1024_PK + X25519_KEY
        );

        assert_eq!(KemAlgorithm::MlKem768.public_key_size(), ML_KEM_768_PK);
        assert_eq!(KemAlgorithm::MlKem1024.public_key_size(), ML_KEM_1024_PK);
    }
}
