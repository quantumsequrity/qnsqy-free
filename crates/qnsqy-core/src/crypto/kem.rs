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
//! - Free: ML-KEM-512/768 + X25519 Hybrid (NIST Level 1-3)
//! - Pro/Enterprise: ML-KEM-512/768/1024 + X25519 Hybrid (NIST Level 1-5)

use crate::crypto::random::OsRng;
use crate::error::{Error, Result};
use crate::security::SecretBytes;
use kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem1024, MlKem512, MlKem768};
use zeroize::Zeroize;

/// KEM algorithm selection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemAlgorithm {
    /// No KEM (password-only mode) - NOT RECOMMENDED, legacy only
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
    pub secret_key_bytes: Vec<u8>,
    /// X25519 secret (for hybrid mode)
    pub x25519_secret: Option<[u8; 32]>,
}

impl Drop for KemKeyPair {
    fn drop(&mut self) {
        self.secret_key_bytes.zeroize();
        if let Some(ref mut x) = self.x25519_secret {
            x.zeroize();
        }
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
        // Use bounds-checked access throughout
        let algorithm_byte = *bytes.get(0).ok_or(Error::CorruptedHeader)?;
        let algorithm = KemAlgorithm::from_tag(algorithm_byte)?;

        let ct_len_bytes: [u8; 4] = bytes
            .get(1..5)
            .ok_or(Error::CorruptedHeader)?
            .try_into()
            .map_err(|_| Error::CorruptedHeader)?;
        let ct_len = u32::from_le_bytes(ct_len_bytes) as usize;

        // SECURITY FIX (BB-H-002 + L-011): Validate ciphertext length against algorithm's expected size
        // before allocation. This prevents DoS via memory exhaustion attacks where
        // ct_len claims to be very large (e.g., u32::MAX = 4GB allocation).
        //
        // L-011 enhancement: Use algorithm-aware validation instead of a single maximum.
        // This catches mismatched algorithm/ciphertext size combinations earlier.
        let expected_ml_kem_ct_size = match algorithm {
            KemAlgorithm::None => 0,
            KemAlgorithm::MlKem512X25519Hybrid => ML_KEM_512_CT,
            KemAlgorithm::MlKem768X25519Hybrid | KemAlgorithm::MlKem768 => ML_KEM_768_CT,
            KemAlgorithm::MlKem1024X25519Hybrid | KemAlgorithm::MlKem1024 => ML_KEM_1024_CT,
        };
        // SECURITY FIX (M-002): Reduced tolerance from 32 to 16 bytes.
        // 32 bytes was excessive (nearly the size of an X25519 key).
        // 16 bytes (one AES block) is sufficient for format versioning while
        // preventing size confusion between algorithm variants.
        const SIZE_TOLERANCE: usize = 16;
        if ct_len > expected_ml_kem_ct_size + SIZE_TOLERANCE {
            return Err(Error::CorruptedHeader);
        }

        let ml_kem_ciphertext = bytes
            .get(5..5 + ct_len)
            .ok_or(Error::CorruptedHeader)?
            .to_vec();

        let has_x25519_byte = *bytes.get(5 + ct_len).ok_or(Error::CorruptedHeader)?;
        let has_x25519 = has_x25519_byte == 1;
        let x25519_ephemeral = if has_x25519 {
            Some(
                bytes
                    .get(5 + ct_len + 1..5 + ct_len + 33)
                    .ok_or(Error::CorruptedHeader)?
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
    ($ml_kem_type:ty, $pk_size:expr, $sk_size:expr, $ct_size:expr) => {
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
                secret_key_bytes: ml_secret,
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

            // Use bounds-checked access
            let ml_pk_bytes: &[u8; $pk_size] = public_key
                .get(..$pk_size)
                .ok_or(Error::CryptoInternal)?
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let x25519_pk_bytes: [u8; 32] = public_key
                .get($pk_size..$pk_size + X25519_KEY)
                .ok_or(Error::CryptoInternal)?
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;

            let ml_ek = <$ml_kem_type as KemCore>::EncapsulationKey::from_bytes(ml_pk_bytes.into());
            let (ml_ct, ml_ss) = ml_ek.encapsulate(rng).map_err(|_| Error::CryptoInternal)?;

            let x25519_ephemeral = EphemeralSecret::random_from_rng(rng);
            let x25519_public = PublicKey::from(&x25519_ephemeral);
            let x25519_recipient = PublicKey::from(x25519_pk_bytes);
            let x25519_ss = x25519_ephemeral.diffie_hellman(&x25519_recipient);

            // SECURITY: Check for low-order point attack
            // If the recipient's public key is a low-order point, the shared secret
            // would be all zeros, defeating the classical security layer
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

            if keypair.secret_key_bytes.len() != $sk_size {
                return Err(Error::CryptoInternal);
            }

            let dk_bytes: &[u8; $sk_size] = keypair
                .secret_key_bytes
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
            // If the ephemeral public key is a low-order point, the shared secret
            // would be all zeros, defeating the classical security layer
            if !x25519_ss.was_contributory() {
                return Err(Error::CryptoInternal);
            }

            let combined = combine_shared_secrets(&ml_ss, x25519_ss.as_bytes());

            Ok(SecretBytes::new(combined))
        }
    };
}

/// Macro to implement legacy (non-hybrid) KEM operations
macro_rules! impl_legacy_kem {
    ($ml_kem_type:ty, $pk_size:expr, $sk_size:expr, $ct_size:expr) => {
        /// Generate legacy keypair (no hybrid)
        fn generate_legacy_keypair(algorithm: KemAlgorithm, rng: &mut OsRng) -> Result<KemKeyPair> {
            let (dk, ek) = <$ml_kem_type>::generate(rng);

            Ok(KemKeyPair {
                algorithm,
                public_key_bytes: ek.as_bytes().to_vec(),
                secret_key_bytes: dk.as_bytes().to_vec(),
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
            if keypair.secret_key_bytes.len() != $sk_size {
                return Err(Error::CryptoInternal);
            }

            let dk_bytes: &[u8; $sk_size] = keypair
                .secret_key_bytes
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

// Implementation modules for each ML-KEM variant
mod ml_kem_512_hybrid {
    use super::*;
    impl_hybrid_kem!(MlKem512, ML_KEM_512_PK, ML_KEM_512_SK, ML_KEM_512_CT);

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
    impl_hybrid_kem!(MlKem768, ML_KEM_768_PK, ML_KEM_768_SK, ML_KEM_768_CT);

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
    impl_hybrid_kem!(MlKem1024, ML_KEM_1024_PK, ML_KEM_1024_SK, ML_KEM_1024_CT);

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
    impl_legacy_kem!(MlKem768, ML_KEM_768_PK, ML_KEM_768_SK, ML_KEM_768_CT);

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
    impl_legacy_kem!(MlKem1024, ML_KEM_1024_PK, ML_KEM_1024_SK, ML_KEM_1024_CT);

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
        KemAlgorithm::None => Ok(KemKeyPair {
            algorithm,
            public_key_bytes: Vec::new(),
            secret_key_bytes: Vec::new(),
            x25519_secret: None,
        }),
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
        assert_eq!(kp.secret_key_bytes.len(), ML_KEM_768_SK);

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
        assert_eq!(kp.secret_key_bytes.len(), ML_KEM_1024_SK);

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
