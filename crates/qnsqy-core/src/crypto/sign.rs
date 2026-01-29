//! Post-quantum digital signatures (FIPS 204 & FIPS 205) with hybrid support
//!
//! # Security
//!
//! - ML-DSA-44/65/87 (FIPS 204): Lattice-based post-quantum signatures
//! - SLH-DSA-128s/192s/256s (FIPS 205): Hash-based post-quantum signatures
//! - **Hybrid ML-DSA + Ed25519**: Defense-in-depth combining PQ and classical
//! - Signatures are computed over BLAKE3 hash of the file
//! - Verification is done before any decryption
//!
//! # Algorithm Selection
//!
//! - **ML-DSA**: Faster, smaller signatures, based on lattice math
//! - **SLH-DSA**: Backup algorithm, based on hash functions (different math)
//!   Use SLH-DSA if concerned about potential lattice cryptanalysis
//! - **Hybrid (ML-DSA + Ed25519)**: Best of both worlds - attacker must break
//!   BOTH algorithms to forge a signature (AND construction)
//!
//! # Availability
//!
//! - ML-DSA-44, SLH-DSA-128s: Enterprise tier (NIST security level 2)
//! - ML-DSA-65, SLH-DSA-192s: Enterprise tier (NIST security level 3)
//! - ML-DSA-87, SLH-DSA-256s: Enterprise tier (NIST security level 5)
//! - Hybrid variants: All tiers (recommended for defense-in-depth)

use crate::error::{Error, Result};
use crate::security::secure_wipe;
use hybrid_array::Array;
#[cfg(feature = "slh-dsa")]
use ml_dsa::signature::Keypair;
use ml_dsa::signature::{Signer as MlDsaSigner, Verifier as MlDsaVerifier};
use ml_dsa::{KeyGen as MlDsaKeyGen, MlDsa44, MlDsa65, MlDsa87};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

// Ed25519 for hybrid signatures (classical defense-in-depth)
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as Ed25519Signer, SigningKey as Ed25519SigningKey,
    Verifier as Ed25519Verifier, VerifyingKey as Ed25519VerifyingKey,
    PUBLIC_KEY_LENGTH as ED25519_PK_LEN, SECRET_KEY_LENGTH as ED25519_SK_LEN,
    SIGNATURE_LENGTH as ED25519_SIG_LEN,
};

// SLH-DSA (FIPS 205) - Optional, Pro/Enterprise tier only
#[cfg(feature = "slh-dsa")]
use slh_dsa::{Shake128s, Shake192s, Shake256s};

/// A simple RNG wrapper for getrandom to work with slh-dsa's newer rand_core (0.10)
/// This is needed because slh-dsa uses a different rand_core version than the rest of the crate.
///
/// rand_core 0.10 uses a new trait hierarchy:
/// - TryRng: base fallible trait
/// - TryCryptoRng: marker for crypto quality (extends TryRng)
/// - CryptoRng: blanket impl for TryCryptoRng<Error = Infallible>
#[cfg(feature = "slh-dsa")]
struct SlhDsaRng;

#[cfg(feature = "slh-dsa")]
impl slh_dsa::signature::rand_core::TryRng for SlhDsaRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        getrandom::getrandom(&mut buf).expect("getrandom failed");
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        getrandom::getrandom(&mut buf).expect("getrandom failed");
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), Self::Error> {
        getrandom::getrandom(dest).expect("getrandom failed");
        Ok(())
    }
}

#[cfg(feature = "slh-dsa")]
impl slh_dsa::signature::rand_core::TryCryptoRng for SlhDsaRng {}

/// Signature algorithm selection
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// No signature
    None,
    // === FIPS 204: ML-DSA (Lattice-based) ===
    /// ML-DSA-44 (NIST level 2, lattice-based)
    MlDsa44,
    /// ML-DSA-65 (NIST level 3, lattice-based)
    MlDsa65,
    /// ML-DSA-87 (NIST level 5, lattice-based)
    MlDsa87,
    // === FIPS 205: SLH-DSA (Hash-based) - Pro/Enterprise only ===
    /// SLH-DSA-SHAKE-128s (NIST level 1, hash-based, small signatures)
    #[cfg(feature = "slh-dsa")]
    SlhDsa128s,
    /// SLH-DSA-SHAKE-192s (NIST level 3, hash-based, small signatures)
    #[cfg(feature = "slh-dsa")]
    SlhDsa192s,
    /// SLH-DSA-SHAKE-256s (NIST level 5, hash-based, small signatures)
    #[cfg(feature = "slh-dsa")]
    SlhDsa256s,
    // === Hybrid: ML-DSA + Ed25519 (Defense-in-depth) ===
    /// ML-DSA-44 + Ed25519 hybrid (NIST level 2, AND construction)
    MlDsa44Ed25519Hybrid,
    /// ML-DSA-65 + Ed25519 hybrid (NIST level 3, AND construction)
    MlDsa65Ed25519Hybrid,
    /// ML-DSA-87 + Ed25519 hybrid (NIST level 5, AND construction)
    MlDsa87Ed25519Hybrid,
}

impl SignatureAlgorithm {
    /// Convert to algorithm tag for file format
    #[must_use]
    pub const fn to_tag(self) -> u8 {
        match self {
            Self::None => 0x00,
            // FIPS 204: ML-DSA (0x30-0x3F range)
            Self::MlDsa44 => 0x30,
            Self::MlDsa65 => 0x31,
            Self::MlDsa87 => 0x32,
            // FIPS 205: SLH-DSA (0x40-0x4F range) - Pro/Enterprise only
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa128s => 0x40,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa192s => 0x41,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa256s => 0x42,
            // Hybrid: ML-DSA + Ed25519 (0x50-0x5F range)
            Self::MlDsa44Ed25519Hybrid => 0x50,
            Self::MlDsa65Ed25519Hybrid => 0x51,
            Self::MlDsa87Ed25519Hybrid => 0x52,
        }
    }

    /// Parse from algorithm tag
    pub fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            0x00 => Ok(Self::None),
            // FIPS 204: ML-DSA
            0x30 => Ok(Self::MlDsa44),
            0x31 => Ok(Self::MlDsa65),
            0x32 => Ok(Self::MlDsa87),
            // FIPS 205: SLH-DSA - Pro/Enterprise only
            #[cfg(feature = "slh-dsa")]
            0x40 => Ok(Self::SlhDsa128s),
            #[cfg(feature = "slh-dsa")]
            0x41 => Ok(Self::SlhDsa192s),
            #[cfg(feature = "slh-dsa")]
            0x42 => Ok(Self::SlhDsa256s),
            // Hybrid: ML-DSA + Ed25519
            0x50 => Ok(Self::MlDsa44Ed25519Hybrid),
            0x51 => Ok(Self::MlDsa65Ed25519Hybrid),
            0x52 => Ok(Self::MlDsa87Ed25519Hybrid),
            _ => Err(Error::UnsupportedAlgorithm { tag }),
        }
    }

    /// Get the public key size for this algorithm
    #[must_use]
    pub const fn public_key_size(self) -> usize {
        match self {
            Self::None => 0,
            // FIPS 204: ML-DSA
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            // FIPS 205: SLH-DSA (public key = 2*n bytes) - Pro/Enterprise only
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa128s => 32, // n=16
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa192s => 48, // n=24
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa256s => 64, // n=32
            // Hybrid: ML-DSA + Ed25519 (concatenated public keys)
            Self::MlDsa44Ed25519Hybrid => 1312 + ED25519_PK_LEN, // ML-DSA-44 + Ed25519
            Self::MlDsa65Ed25519Hybrid => 1952 + ED25519_PK_LEN, // ML-DSA-65 + Ed25519
            Self::MlDsa87Ed25519Hybrid => 2592 + ED25519_PK_LEN, // ML-DSA-87 + Ed25519
        }
    }

    /// Get the signature size for this algorithm
    #[must_use]
    pub const fn signature_size(self) -> usize {
        match self {
            Self::None => 0,
            // FIPS 204: ML-DSA
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            // FIPS 205: SLH-DSA (larger signatures, but hash-based security) - Pro/Enterprise only
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa128s => 7856,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa192s => 16224,
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa256s => 29792,
            // Hybrid: ML-DSA + Ed25519 (concatenated signatures)
            Self::MlDsa44Ed25519Hybrid => 2420 + ED25519_SIG_LEN, // ML-DSA-44 + Ed25519
            Self::MlDsa65Ed25519Hybrid => 3309 + ED25519_SIG_LEN, // ML-DSA-65 + Ed25519
            Self::MlDsa87Ed25519Hybrid => 4627 + ED25519_SIG_LEN, // ML-DSA-87 + Ed25519
        }
    }

    /// Get the secret key size for this algorithm
    #[must_use]
    pub const fn secret_key_size(self) -> usize {
        match self {
            Self::None => 0,
            // FIPS 204: ML-DSA
            Self::MlDsa44 => 2560,
            Self::MlDsa65 => 4032,
            Self::MlDsa87 => 4896,
            // FIPS 205: SLH-DSA (secret key = 4*n bytes) - Pro/Enterprise only
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa128s => 64, // n=16
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa192s => 96, // n=24
            #[cfg(feature = "slh-dsa")]
            Self::SlhDsa256s => 128, // n=32
            // Hybrid: ML-DSA + Ed25519 (concatenated secret keys)
            Self::MlDsa44Ed25519Hybrid => 2560 + ED25519_SK_LEN, // ML-DSA-44 + Ed25519
            Self::MlDsa65Ed25519Hybrid => 4032 + ED25519_SK_LEN, // ML-DSA-65 + Ed25519
            Self::MlDsa87Ed25519Hybrid => 4896 + ED25519_SK_LEN, // ML-DSA-87 + Ed25519
        }
    }

    /// Detect algorithm from secret key size
    ///
    /// Returns None if the size doesn't match any known algorithm
    /// Note: SLH-DSA keys are much smaller than ML-DSA keys
    /// Note: Hybrid keys are larger (ML-DSA + Ed25519)
    #[must_use]
    pub const fn from_secret_key_size(size: usize) -> Option<Self> {
        // Check hybrid sizes first (they're larger and more specific)
        // ML-DSA-44 + Ed25519 = 2560 + 32 = 2592
        // ML-DSA-65 + Ed25519 = 4032 + 32 = 4064
        // ML-DSA-87 + Ed25519 = 4896 + 32 = 4928
        match size {
            // Hybrid: ML-DSA + Ed25519
            2592 => Some(Self::MlDsa44Ed25519Hybrid),
            4064 => Some(Self::MlDsa65Ed25519Hybrid),
            4928 => Some(Self::MlDsa87Ed25519Hybrid),
            // FIPS 204: ML-DSA
            2560 => Some(Self::MlDsa44),
            4032 => Some(Self::MlDsa65),
            4896 => Some(Self::MlDsa87),
            // FIPS 205: SLH-DSA - Pro/Enterprise only
            #[cfg(feature = "slh-dsa")]
            64 => Some(Self::SlhDsa128s),
            #[cfg(feature = "slh-dsa")]
            96 => Some(Self::SlhDsa192s),
            #[cfg(feature = "slh-dsa")]
            128 => Some(Self::SlhDsa256s),
            _ => None,
        }
    }

    /// Check if this algorithm is hash-based (SLH-DSA)
    ///
    /// Hash-based signatures don't rely on lattice assumptions,
    /// providing alternative security if lattice cryptography is broken.
    #[must_use]
    pub const fn is_hash_based(self) -> bool {
        #[cfg(feature = "slh-dsa")]
        {
            matches!(self, Self::SlhDsa128s | Self::SlhDsa192s | Self::SlhDsa256s)
        }
        #[cfg(not(feature = "slh-dsa"))]
        {
            false
        }
    }

    /// Check if this algorithm is lattice-based (ML-DSA)
    #[must_use]
    pub const fn is_lattice_based(self) -> bool {
        matches!(
            self,
            Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::MlDsa44Ed25519Hybrid
                | Self::MlDsa65Ed25519Hybrid
                | Self::MlDsa87Ed25519Hybrid
        )
    }

    /// Check if this algorithm is hybrid (ML-DSA + Ed25519)
    ///
    /// Hybrid signatures provide defense-in-depth: attacker must break
    /// BOTH ML-DSA (post-quantum) AND Ed25519 (classical) to forge.
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        matches!(
            self,
            Self::MlDsa44Ed25519Hybrid | Self::MlDsa65Ed25519Hybrid | Self::MlDsa87Ed25519Hybrid
        )
    }
}

impl Default for SignatureAlgorithm {
    fn default() -> Self {
        Self::None
    }
}

/// Signature key pair
pub struct SignatureKeyPair {
    /// Algorithm
    pub algorithm: SignatureAlgorithm,
    /// Public key (for verification)
    pub public_key: Vec<u8>,
    /// Secret key (for signing) - stored securely
    secret_key: Vec<u8>,
}

impl Drop for SignatureKeyPair {
    fn drop(&mut self) {
        // Wipe secret key
        secure_wipe(&mut self.secret_key);
    }
}

impl SignatureKeyPair {
    /// Get a reference to the secret key
    pub fn secret_key(&self) -> &[u8] {
        &self.secret_key
    }
}

/// Signature information stored in file
#[derive(Debug, Clone)]
pub struct SignatureInfo {
    /// Algorithm tag
    pub algorithm_tag: u8,
    /// Hash of the public key (for key identification)
    pub public_key_hash: [u8; 32],
}

impl SignatureInfo {
    /// Create new signature info
    pub fn new(algorithm: SignatureAlgorithm, public_key: &[u8]) -> Self {
        let public_key_hash = *blake3::hash(public_key).as_bytes();
        Self {
            algorithm_tag: algorithm.to_tag(),
            public_key_hash,
        }
    }

    /// Serialize to bytes
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 33] {
        let mut bytes = [0u8; 33];
        bytes[0] = self.algorithm_tag;
        bytes[1..33].copy_from_slice(&self.public_key_hash);
        bytes
    }

    /// Deserialize from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 33 {
            return Err(Error::CorruptedHeader);
        }

        let algorithm_tag = bytes[0];
        let mut public_key_hash = [0u8; 32];
        public_key_hash.copy_from_slice(&bytes[1..33]);

        Ok(Self {
            algorithm_tag,
            public_key_hash,
        })
    }
}

/// Hash a file for signing using BLAKE3
///
/// # Security
///
/// This function acquires an exclusive lock on the file to prevent TOCTOU
/// (time-of-check-to-time-of-use) attacks. Without locking, an attacker could
/// modify the file between when we hash it and when we sign the hash, resulting
/// in a valid signature for corrupted/malicious content.
///
/// # Platform Notes
///
/// - Unix: Uses flock() for advisory locking
/// - Windows: Uses LockFile() for mandatory locking
///
/// # Errors
///
/// Returns error if the file cannot be opened, locked, or read.
pub fn hash_file_for_signing(path: &Path) -> Result<[u8; 32]> {
    let file = File::open(path).map_err(|e| Error::IoPath {
        path: path.to_path_buf(),
        source: e,
    })?;

    // Acquire exclusive lock to prevent TOCTOU attacks
    // This ensures the file cannot be modified while we're hashing it
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        // LOCK_EX = exclusive lock, LOCK_NB would be non-blocking
        // We use blocking lock to wait if file is in use
        let result = unsafe { libc::flock(fd, libc::LOCK_EX) };
        if result != 0 {
            return Err(Error::IoPath {
                path: path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::LockFile;

        let handle = file.as_raw_handle() as HANDLE;

        // Use simpler LockFile API (exclusive lock on entire file)
        let result = unsafe { LockFile(handle, 0, 0, u32::MAX, u32::MAX) };
        if result == 0 {
            return Err(Error::IoPath {
                path: path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
    }

    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = blake3::Hasher::new();

    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let bytes_read = reader.read(&mut buffer).map_err(|e| Error::IoPath {
            path: path.to_path_buf(),
            source: e,
        })?;

        if bytes_read == 0 {
            break;
        }

        hasher.update(&buffer[..bytes_read]);
    }

    // Lock is automatically released when file is dropped
    // (flock on Unix, file handle close on Windows)

    Ok(*hasher.finalize().as_bytes())
}

/// Hash a file for signing with explicit lock guard
///
/// Returns the hash and a guard that holds the lock until dropped.
/// Use this when you need to ensure the file isn't modified between
/// hashing and signing.
pub struct FileHashGuard {
    _file: File,
    hash: [u8; 32],
}

impl FileHashGuard {
    /// Get the hash value
    #[must_use]
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
}

/// Hash a file and return a guard that keeps the file locked
///
/// The file remains locked until the returned guard is dropped.
/// This allows you to:
/// 1. Hash the file
/// 2. Sign the hash
/// 3. Store the signature
/// 4. Drop the guard to release the lock
///
/// This ensures atomicity of the entire sign operation.
pub fn hash_file_locked(path: &Path) -> Result<FileHashGuard> {
    let file = File::open(path).map_err(|e| Error::IoPath {
        path: path.to_path_buf(),
        source: e,
    })?;

    // Acquire exclusive lock
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let result = unsafe { libc::flock(fd, libc::LOCK_EX) };
        if result != 0 {
            return Err(Error::IoPath {
                path: path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::LockFile;

        let handle = file.as_raw_handle() as HANDLE;

        // Use simpler LockFile API (exclusive lock on entire file)
        let result = unsafe { LockFile(handle, 0, 0, u32::MAX, u32::MAX) };
        if result == 0 {
            return Err(Error::IoPath {
                path: path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
    }

    let mut reader = BufReader::with_capacity(64 * 1024, &file);
    let mut hasher = blake3::Hasher::new();

    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let bytes_read = reader.read(&mut buffer).map_err(|e| Error::IoPath {
            path: path.to_path_buf(),
            source: e,
        })?;

        if bytes_read == 0 {
            break;
        }

        hasher.update(&buffer[..bytes_read]);
    }

    let hash = *hasher.finalize().as_bytes();

    Ok(FileHashGuard { _file: file, hash })
}

/// Generate a signing keypair, returning (secret_key, public_key) as byte vectors
///
/// Supports both ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) algorithms.
pub fn generate_signing_keypair(algorithm: SignatureAlgorithm) -> Result<(Vec<u8>, Vec<u8>)> {
    // Generate a random 32-byte seed
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|_| Error::CryptoInternal)?;

    match algorithm {
        SignatureAlgorithm::None => Ok((Vec::new(), Vec::new())),

        // === FIPS 204: ML-DSA (Lattice-based) ===
        SignatureAlgorithm::MlDsa44 => {
            let seed_array = Array::from(seed);
            let keypair = MlDsa44::from_seed(&seed_array);
            let sk_bytes = keypair.signing_key().to_expanded();
            let pk_bytes = keypair.verifying_key().encode();
            secure_wipe(&mut seed);
            Ok((sk_bytes.to_vec(), pk_bytes.to_vec()))
        }
        SignatureAlgorithm::MlDsa65 => {
            let seed_array = Array::from(seed);
            let keypair = MlDsa65::from_seed(&seed_array);
            let sk_bytes = keypair.signing_key().to_expanded();
            let pk_bytes = keypair.verifying_key().encode();
            secure_wipe(&mut seed);
            Ok((sk_bytes.to_vec(), pk_bytes.to_vec()))
        }
        SignatureAlgorithm::MlDsa87 => {
            let seed_array = Array::from(seed);
            let keypair = MlDsa87::from_seed(&seed_array);
            let sk_bytes = keypair.signing_key().to_expanded();
            let pk_bytes = keypair.verifying_key().encode();
            secure_wipe(&mut seed);
            Ok((sk_bytes.to_vec(), pk_bytes.to_vec()))
        }

        // === FIPS 205: SLH-DSA (Hash-based) - Pro/Enterprise only ===
        #[cfg(feature = "slh-dsa")]
        SignatureAlgorithm::SlhDsa128s => {
            let mut rng = SlhDsaRng;
            let sk = slh_dsa::SigningKey::<Shake128s>::new(&mut rng);
            let pk = Keypair::verifying_key(&sk);
            let sk_bytes = sk.to_bytes();
            let pk_bytes = pk.to_bytes();
            secure_wipe(&mut seed);
            Ok((sk_bytes.to_vec(), pk_bytes.to_vec()))
        }
        #[cfg(feature = "slh-dsa")]
        SignatureAlgorithm::SlhDsa192s => {
            let mut rng = SlhDsaRng;
            let sk = slh_dsa::SigningKey::<Shake192s>::new(&mut rng);
            let pk = Keypair::verifying_key(&sk);
            let sk_bytes = sk.to_bytes();
            let pk_bytes = pk.to_bytes();
            secure_wipe(&mut seed);
            Ok((sk_bytes.to_vec(), pk_bytes.to_vec()))
        }
        #[cfg(feature = "slh-dsa")]
        SignatureAlgorithm::SlhDsa256s => {
            let mut rng = SlhDsaRng;
            let sk = slh_dsa::SigningKey::<Shake256s>::new(&mut rng);
            let pk = Keypair::verifying_key(&sk);
            let sk_bytes = sk.to_bytes();
            let pk_bytes = pk.to_bytes();
            secure_wipe(&mut seed);
            Ok((sk_bytes.to_vec(), pk_bytes.to_vec()))
        }

        // === Hybrid: ML-DSA + Ed25519 (Defense-in-depth) ===
        SignatureAlgorithm::MlDsa44Ed25519Hybrid => {
            // Generate ML-DSA-44 keypair
            let seed_array = Array::from(seed);
            let ml_keypair = MlDsa44::from_seed(&seed_array);
            let ml_sk = ml_keypair.signing_key().to_expanded();
            let ml_pk = ml_keypair.verifying_key().encode();

            // Generate Ed25519 keypair from fresh randomness
            let mut ed_seed = [0u8; 32];
            getrandom::getrandom(&mut ed_seed).map_err(|_| Error::CryptoInternal)?;
            let ed_sk = Ed25519SigningKey::from_bytes(&ed_seed);
            let ed_pk = ed_sk.verifying_key();

            // Concatenate: secret_key = ml_dsa_sk || ed25519_sk
            let mut combined_sk = ml_sk.to_vec();
            combined_sk.extend_from_slice(ed_sk.as_bytes());

            // Concatenate: public_key = ml_dsa_pk || ed25519_pk
            let mut combined_pk = ml_pk.to_vec();
            combined_pk.extend_from_slice(ed_pk.as_bytes());

            secure_wipe(&mut seed);
            secure_wipe(&mut ed_seed);
            Ok((combined_sk, combined_pk))
        }
        SignatureAlgorithm::MlDsa65Ed25519Hybrid => {
            // Generate ML-DSA-65 keypair
            let seed_array = Array::from(seed);
            let ml_keypair = MlDsa65::from_seed(&seed_array);
            let ml_sk = ml_keypair.signing_key().to_expanded();
            let ml_pk = ml_keypair.verifying_key().encode();

            // Generate Ed25519 keypair from fresh randomness
            let mut ed_seed = [0u8; 32];
            getrandom::getrandom(&mut ed_seed).map_err(|_| Error::CryptoInternal)?;
            let ed_sk = Ed25519SigningKey::from_bytes(&ed_seed);
            let ed_pk = ed_sk.verifying_key();

            // Concatenate keys
            let mut combined_sk = ml_sk.to_vec();
            combined_sk.extend_from_slice(ed_sk.as_bytes());

            let mut combined_pk = ml_pk.to_vec();
            combined_pk.extend_from_slice(ed_pk.as_bytes());

            secure_wipe(&mut seed);
            secure_wipe(&mut ed_seed);
            Ok((combined_sk, combined_pk))
        }
        SignatureAlgorithm::MlDsa87Ed25519Hybrid => {
            // Generate ML-DSA-87 keypair
            let seed_array = Array::from(seed);
            let ml_keypair = MlDsa87::from_seed(&seed_array);
            let ml_sk = ml_keypair.signing_key().to_expanded();
            let ml_pk = ml_keypair.verifying_key().encode();

            // Generate Ed25519 keypair from fresh randomness
            let mut ed_seed = [0u8; 32];
            getrandom::getrandom(&mut ed_seed).map_err(|_| Error::CryptoInternal)?;
            let ed_sk = Ed25519SigningKey::from_bytes(&ed_seed);
            let ed_pk = ed_sk.verifying_key();

            // Concatenate keys
            let mut combined_sk = ml_sk.to_vec();
            combined_sk.extend_from_slice(ed_sk.as_bytes());

            let mut combined_pk = ml_pk.to_vec();
            combined_pk.extend_from_slice(ed_pk.as_bytes());

            secure_wipe(&mut seed);
            secure_wipe(&mut ed_seed);
            Ok((combined_sk, combined_pk))
        }
    }
}

/// Sign a file using ML-DSA
pub fn sign_file(keypair: &SignatureKeyPair, file_hash: &[u8; 32]) -> Result<Vec<u8>> {
    sign_data(&keypair.secret_key, file_hash, keypair.algorithm)
}

/// Verify a file signature using ML-DSA
pub fn verify_file(
    algorithm: SignatureAlgorithm,
    public_key: &[u8],
    file_hash: &[u8; 32],
    signature: &[u8],
) -> Result<bool> {
    verify_signature(public_key, file_hash, signature, algorithm)
}

/// Sign arbitrary data using ML-DSA or SLH-DSA
///
/// This is used by the audit chain to sign individual entries
pub fn sign_data(secret_key: &[u8], data: &[u8], algorithm: SignatureAlgorithm) -> Result<Vec<u8>> {
    match algorithm {
        SignatureAlgorithm::None => Err(Error::CryptoInternal),

        // === FIPS 204: ML-DSA (Lattice-based) ===
        SignatureAlgorithm::MlDsa44 => {
            let sk_bytes: &[u8; 2560] = secret_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let sk_encoded = Array::from(*sk_bytes);
            let signing_key = ml_dsa::SigningKey::<MlDsa44>::from_expanded(&sk_encoded);
            let signature = signing_key.sign(data);
            Ok(signature.encode().to_vec())
        }
        SignatureAlgorithm::MlDsa65 => {
            let sk_bytes: &[u8; 4032] = secret_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let sk_encoded = Array::from(*sk_bytes);
            let signing_key = ml_dsa::SigningKey::<MlDsa65>::from_expanded(&sk_encoded);
            let signature = signing_key.sign(data);
            Ok(signature.encode().to_vec())
        }
        SignatureAlgorithm::MlDsa87 => {
            let sk_bytes: &[u8; 4896] = secret_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let sk_encoded = Array::from(*sk_bytes);
            let signing_key = ml_dsa::SigningKey::<MlDsa87>::from_expanded(&sk_encoded);
            let signature = signing_key.sign(data);
            Ok(signature.encode().to_vec())
        }

        // === FIPS 205: SLH-DSA (Hash-based) - Pro/Enterprise only ===
        #[cfg(feature = "slh-dsa")]
        SignatureAlgorithm::SlhDsa128s => {
            let sk_bytes: &[u8; 64] = secret_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let signing_key = slh_dsa::SigningKey::<Shake128s>::try_from(sk_bytes.as_slice())
                .map_err(|_| Error::CryptoInternal)?;
            let signature = signing_key.sign(data);
            Ok(signature.to_bytes().to_vec())
        }
        #[cfg(feature = "slh-dsa")]
        SignatureAlgorithm::SlhDsa192s => {
            let sk_bytes: &[u8; 96] = secret_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let signing_key = slh_dsa::SigningKey::<Shake192s>::try_from(sk_bytes.as_slice())
                .map_err(|_| Error::CryptoInternal)?;
            let signature = signing_key.sign(data);
            Ok(signature.to_bytes().to_vec())
        }
        #[cfg(feature = "slh-dsa")]
        SignatureAlgorithm::SlhDsa256s => {
            let sk_bytes: &[u8; 128] = secret_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let signing_key = slh_dsa::SigningKey::<Shake256s>::try_from(sk_bytes.as_slice())
                .map_err(|_| Error::CryptoInternal)?;
            let signature = signing_key.sign(data);
            Ok(signature.to_bytes().to_vec())
        }

        // === Hybrid: ML-DSA + Ed25519 (Defense-in-depth) ===
        // Both signatures are computed and concatenated: ml_dsa_sig || ed25519_sig
        // Verification requires BOTH to be valid (AND construction)
        SignatureAlgorithm::MlDsa44Ed25519Hybrid => {
            // Split secret key: ml_dsa_sk (2560 bytes) || ed25519_sk (32 bytes)
            if secret_key.len() != 2560 + ED25519_SK_LEN {
                return Err(Error::CryptoInternal);
            }
            let ml_sk_bytes: &[u8; 2560] = secret_key[..2560]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_sk_bytes: &[u8; ED25519_SK_LEN] = secret_key[2560..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;

            // Sign with ML-DSA-44
            let ml_sk_encoded = Array::from(*ml_sk_bytes);
            let ml_signing_key = ml_dsa::SigningKey::<MlDsa44>::from_expanded(&ml_sk_encoded);
            let ml_sig = ml_signing_key.sign(data);

            // Sign with Ed25519
            let ed_signing_key = Ed25519SigningKey::from_bytes(ed_sk_bytes);
            let ed_sig = ed_signing_key.sign(data);

            // Concatenate signatures
            let mut combined_sig = ml_sig.encode().to_vec();
            combined_sig.extend_from_slice(&ed_sig.to_bytes());
            Ok(combined_sig)
        }
        SignatureAlgorithm::MlDsa65Ed25519Hybrid => {
            if secret_key.len() != 4032 + ED25519_SK_LEN {
                return Err(Error::CryptoInternal);
            }
            let ml_sk_bytes: &[u8; 4032] = secret_key[..4032]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_sk_bytes: &[u8; ED25519_SK_LEN] = secret_key[4032..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;

            let ml_sk_encoded = Array::from(*ml_sk_bytes);
            let ml_signing_key = ml_dsa::SigningKey::<MlDsa65>::from_expanded(&ml_sk_encoded);
            let ml_sig = ml_signing_key.sign(data);

            let ed_signing_key = Ed25519SigningKey::from_bytes(ed_sk_bytes);
            let ed_sig = ed_signing_key.sign(data);

            let mut combined_sig = ml_sig.encode().to_vec();
            combined_sig.extend_from_slice(&ed_sig.to_bytes());
            Ok(combined_sig)
        }
        SignatureAlgorithm::MlDsa87Ed25519Hybrid => {
            if secret_key.len() != 4896 + ED25519_SK_LEN {
                return Err(Error::CryptoInternal);
            }
            let ml_sk_bytes: &[u8; 4896] = secret_key[..4896]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_sk_bytes: &[u8; ED25519_SK_LEN] = secret_key[4896..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;

            let ml_sk_encoded = Array::from(*ml_sk_bytes);
            let ml_signing_key = ml_dsa::SigningKey::<MlDsa87>::from_expanded(&ml_sk_encoded);
            let ml_sig = ml_signing_key.sign(data);

            let ed_signing_key = Ed25519SigningKey::from_bytes(ed_sk_bytes);
            let ed_sig = ed_signing_key.sign(data);

            let mut combined_sig = ml_sig.encode().to_vec();
            combined_sig.extend_from_slice(&ed_sig.to_bytes());
            Ok(combined_sig)
        }
    }
}

/// Verify a signature on arbitrary data using ML-DSA or SLH-DSA
///
/// This is used by the audit chain to verify entry signatures
pub fn verify_signature(
    public_key: &[u8],
    data: &[u8],
    signature: &[u8],
    algorithm: SignatureAlgorithm,
) -> Result<bool> {
    match algorithm {
        // SECURITY: SignatureAlgorithm::None must return error, not Ok(true)
        // Returning Ok(true) would allow attackers to bypass signature verification
        // by using None algorithm tag
        SignatureAlgorithm::None => Err(Error::SignatureInvalid),

        // === FIPS 204: ML-DSA (Lattice-based) ===
        SignatureAlgorithm::MlDsa44 => {
            let pk_bytes: &[u8; 1312] = public_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let pk_encoded = Array::from(*pk_bytes);
            let verifying_key = ml_dsa::VerifyingKey::<MlDsa44>::decode(&pk_encoded);

            let sig = ml_dsa::Signature::<MlDsa44>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;

            Ok(verifying_key.verify(data, &sig).is_ok())
        }
        SignatureAlgorithm::MlDsa65 => {
            let pk_bytes: &[u8; 1952] = public_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let pk_encoded = Array::from(*pk_bytes);
            let verifying_key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&pk_encoded);

            let sig = ml_dsa::Signature::<MlDsa65>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;

            Ok(verifying_key.verify(data, &sig).is_ok())
        }
        SignatureAlgorithm::MlDsa87 => {
            let pk_bytes: &[u8; 2592] = public_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let pk_encoded = Array::from(*pk_bytes);
            let verifying_key = ml_dsa::VerifyingKey::<MlDsa87>::decode(&pk_encoded);

            let sig = ml_dsa::Signature::<MlDsa87>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;

            Ok(verifying_key.verify(data, &sig).is_ok())
        }

        // === FIPS 205: SLH-DSA (Hash-based) - Pro/Enterprise only ===
        #[cfg(feature = "slh-dsa")]
        SignatureAlgorithm::SlhDsa128s => {
            let pk_bytes: &[u8; 32] = public_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let verifying_key = slh_dsa::VerifyingKey::<Shake128s>::try_from(pk_bytes.as_slice())
                .map_err(|_| Error::CryptoInternal)?;

            let sig = slh_dsa::Signature::<Shake128s>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;

            Ok(verifying_key.verify(data, &sig).is_ok())
        }
        #[cfg(feature = "slh-dsa")]
        SignatureAlgorithm::SlhDsa192s => {
            let pk_bytes: &[u8; 48] = public_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let verifying_key = slh_dsa::VerifyingKey::<Shake192s>::try_from(pk_bytes.as_slice())
                .map_err(|_| Error::CryptoInternal)?;

            let sig = slh_dsa::Signature::<Shake192s>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;

            Ok(verifying_key.verify(data, &sig).is_ok())
        }
        #[cfg(feature = "slh-dsa")]
        SignatureAlgorithm::SlhDsa256s => {
            let pk_bytes: &[u8; 64] = public_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let verifying_key = slh_dsa::VerifyingKey::<Shake256s>::try_from(pk_bytes.as_slice())
                .map_err(|_| Error::CryptoInternal)?;

            let sig = slh_dsa::Signature::<Shake256s>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;

            Ok(verifying_key.verify(data, &sig).is_ok())
        }

        // === Hybrid: ML-DSA + Ed25519 (Defense-in-depth) ===
        // BOTH signatures must be valid for verification to succeed (AND construction)
        SignatureAlgorithm::MlDsa44Ed25519Hybrid => {
            // Split public key: ml_dsa_pk (1312 bytes) || ed25519_pk (32 bytes)
            if public_key.len() != 1312 + ED25519_PK_LEN {
                return Err(Error::CryptoInternal);
            }
            // Split signature: ml_dsa_sig (2420 bytes) || ed25519_sig (64 bytes)
            if signature.len() != 2420 + ED25519_SIG_LEN {
                return Err(Error::SignatureInvalid);
            }

            // Verify ML-DSA-44
            let ml_pk_bytes: &[u8; 1312] = public_key[..1312]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ml_pk_encoded = Array::from(*ml_pk_bytes);
            let ml_verifying_key = ml_dsa::VerifyingKey::<MlDsa44>::decode(&ml_pk_encoded);
            let ml_sig = ml_dsa::Signature::<MlDsa44>::try_from(&signature[..2420])
                .map_err(|_| Error::SignatureInvalid)?;
            let ml_valid = ml_verifying_key.verify(data, &ml_sig).is_ok();

            // Verify Ed25519
            let ed_pk_bytes: &[u8; ED25519_PK_LEN] = public_key[1312..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_verifying_key =
                Ed25519VerifyingKey::from_bytes(ed_pk_bytes).map_err(|_| Error::CryptoInternal)?;
            let ed_sig_bytes: &[u8; ED25519_SIG_LEN] = signature[2420..]
                .try_into()
                .map_err(|_| Error::SignatureInvalid)?;
            let ed_sig = Ed25519Signature::from_bytes(ed_sig_bytes);
            let ed_valid = ed_verifying_key.verify(data, &ed_sig).is_ok();

            // AND construction: BOTH must be valid
            Ok(ml_valid && ed_valid)
        }
        SignatureAlgorithm::MlDsa65Ed25519Hybrid => {
            if public_key.len() != 1952 + ED25519_PK_LEN {
                return Err(Error::CryptoInternal);
            }
            if signature.len() != 3309 + ED25519_SIG_LEN {
                return Err(Error::SignatureInvalid);
            }

            // Verify ML-DSA-65
            let ml_pk_bytes: &[u8; 1952] = public_key[..1952]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ml_pk_encoded = Array::from(*ml_pk_bytes);
            let ml_verifying_key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&ml_pk_encoded);
            let ml_sig = ml_dsa::Signature::<MlDsa65>::try_from(&signature[..3309])
                .map_err(|_| Error::SignatureInvalid)?;
            let ml_valid = ml_verifying_key.verify(data, &ml_sig).is_ok();

            // Verify Ed25519
            let ed_pk_bytes: &[u8; ED25519_PK_LEN] = public_key[1952..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_verifying_key =
                Ed25519VerifyingKey::from_bytes(ed_pk_bytes).map_err(|_| Error::CryptoInternal)?;
            let ed_sig_bytes: &[u8; ED25519_SIG_LEN] = signature[3309..]
                .try_into()
                .map_err(|_| Error::SignatureInvalid)?;
            let ed_sig = Ed25519Signature::from_bytes(ed_sig_bytes);
            let ed_valid = ed_verifying_key.verify(data, &ed_sig).is_ok();

            Ok(ml_valid && ed_valid)
        }
        SignatureAlgorithm::MlDsa87Ed25519Hybrid => {
            if public_key.len() != 2592 + ED25519_PK_LEN {
                return Err(Error::CryptoInternal);
            }
            if signature.len() != 4627 + ED25519_SIG_LEN {
                return Err(Error::SignatureInvalid);
            }

            // Verify ML-DSA-87
            let ml_pk_bytes: &[u8; 2592] = public_key[..2592]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ml_pk_encoded = Array::from(*ml_pk_bytes);
            let ml_verifying_key = ml_dsa::VerifyingKey::<MlDsa87>::decode(&ml_pk_encoded);
            let ml_sig = ml_dsa::Signature::<MlDsa87>::try_from(&signature[..4627])
                .map_err(|_| Error::SignatureInvalid)?;
            let ml_valid = ml_verifying_key.verify(data, &ml_sig).is_ok();

            // Verify Ed25519
            let ed_pk_bytes: &[u8; ED25519_PK_LEN] = public_key[2592..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_verifying_key =
                Ed25519VerifyingKey::from_bytes(ed_pk_bytes).map_err(|_| Error::CryptoInternal)?;
            let ed_sig_bytes: &[u8; ED25519_SIG_LEN] = signature[4627..]
                .try_into()
                .map_err(|_| Error::SignatureInvalid)?;
            let ed_sig = Ed25519Signature::from_bytes(ed_sig_bytes);
            let ed_valid = ed_verifying_key.verify(data, &ed_sig).is_ok();

            Ok(ml_valid && ed_valid)
        }
    }
}

// =============================================================================
// ENCRYPTED FILE SIGNING
// =============================================================================

/// Signature trailer magic bytes
const SIGNATURE_MAGIC: [u8; 4] = *b"QSIG";

/// Sign an encrypted QNSQY file and append the signature
///
/// This function:
/// 1. Reads the encrypted file
/// 2. Hashes it (with file locking to prevent TOCTOU)
/// 3. Signs the hash
/// 4. Appends a signature trailer to the file
///
/// # File Format
///
/// After signing, the file has this structure:
/// ```text
/// [original encrypted data]
/// [QSIG magic (4 bytes)]
/// [algorithm tag (1 byte)]
/// [signature length (4 bytes LE)]
/// [signature (variable)]
/// [public key length (4 bytes LE)]
/// [public key (variable)]
/// ```
///
/// # Security
///
/// - File is locked with exclusive lock throughout entire operation
/// - Lock is held from hashing through writing to prevent TOCTOU attacks
/// - Original file is not modified until signature is ready
/// - Atomic append operation
pub fn sign_encrypted_file(
    encrypted_path: &Path,
    secret_key: &[u8],
    public_key: &[u8],
    algorithm: SignatureAlgorithm,
) -> Result<()> {
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};

    if algorithm == SignatureAlgorithm::None {
        return Err(Error::CryptoInternal);
    }

    // Open file with read+write to maintain lock throughout operation
    // SECURITY: Single file handle prevents TOCTOU between hash and write
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(encrypted_path)
        .map_err(|e| Error::IoPath {
            path: encrypted_path.to_path_buf(),
            source: e,
        })?;

    // Acquire exclusive lock for the entire operation (hash + write)
    // SECURITY: Lock is held from read through write, preventing TOCTOU
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let result = unsafe { libc::flock(fd, libc::LOCK_EX) };
        if result != 0 {
            return Err(Error::IoPath {
                path: encrypted_path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::LockFile;

        let handle = file.as_raw_handle() as HANDLE;

        // Use simpler LockFile API (exclusive lock on entire file)
        let result = unsafe { LockFile(handle, 0, 0, u32::MAX, u32::MAX) };
        if result == 0 {
            return Err(Error::IoPath {
                path: encrypted_path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
    }

    // Hash the file content while holding the lock
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let bytes_read = file.read(&mut buffer).map_err(|e| Error::IoPath {
            path: encrypted_path.to_path_buf(),
            source: e,
        })?;

        if bytes_read == 0 {
            break;
        }

        hasher.update(&buffer[..bytes_read]);
    }
    let file_hash = *hasher.finalize().as_bytes();

    // Sign the hash
    let signature = sign_data(secret_key, &file_hash, algorithm)?;

    // Build signature trailer
    let mut trailer = Vec::with_capacity(4 + 1 + 4 + signature.len() + 4 + public_key.len());
    trailer.extend_from_slice(&SIGNATURE_MAGIC);
    trailer.push(algorithm.to_tag());
    trailer.extend_from_slice(&(signature.len() as u32).to_le_bytes());
    trailer.extend_from_slice(&signature);
    trailer.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
    trailer.extend_from_slice(public_key);

    // Seek to end and write (still holding lock)
    file.seek(SeekFrom::End(0)).map_err(|e| Error::IoPath {
        path: encrypted_path.to_path_buf(),
        source: e,
    })?;

    file.write_all(&trailer).map_err(|e| Error::IoPath {
        path: encrypted_path.to_path_buf(),
        source: e,
    })?;

    file.sync_all().map_err(|e| Error::IoPath {
        path: encrypted_path.to_path_buf(),
        source: e,
    })?;

    // Lock is automatically released when file is dropped
    Ok(())
}

/// Signature verification result
pub struct SignatureVerification {
    /// Whether the signature is valid
    pub valid: bool,
    /// The algorithm used
    pub algorithm: SignatureAlgorithm,
    /// The public key that was used (for identification)
    pub public_key_hash: [u8; 32],
}

/// Verify the signature on an encrypted QNSQY file
///
/// Reads the signature trailer from the end of the file, verifies the signature,
/// and returns the verification result.
///
/// # Errors
///
/// Returns error if:
/// - File has no signature trailer
/// - Signature is malformed
/// - Public key doesn't match the one used to sign
pub fn verify_encrypted_file_signature(
    encrypted_path: &Path,
    expected_public_key: Option<&[u8]>,
) -> Result<SignatureVerification> {
    use std::io::{Seek, SeekFrom};

    let mut file = File::open(encrypted_path).map_err(|e| Error::IoPath {
        path: encrypted_path.to_path_buf(),
        source: e,
    })?;

    // Acquire shared lock for reading
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let result = unsafe { libc::flock(fd, libc::LOCK_SH) };
        if result != 0 {
            return Err(Error::IoPath {
                path: encrypted_path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
    }

    let file_len = file
        .metadata()
        .map_err(|e| Error::IoPath {
            path: encrypted_path.to_path_buf(),
            source: e,
        })?
        .len();

    // Minimum trailer size: magic(4) + tag(1) + sig_len(4) + min_sig(2420) + pk_len(4) + min_pk(1312)
    if file_len < 4 + 1 + 4 + 2420 + 4 + 1312 {
        return Err(Error::SignatureInvalid);
    }

    // Read from end to find signature trailer
    // We need to scan backwards to find QSIG magic
    // For simplicity, read the last chunk and search
    let read_size = std::cmp::min(file_len as usize, 10 * 1024); // 10KB should be enough
    let mut buffer = vec![0u8; read_size];

    file.seek(SeekFrom::End(-(read_size as i64)))
        .map_err(|e| Error::IoPath {
            path: encrypted_path.to_path_buf(),
            source: e,
        })?;

    file.read_exact(&mut buffer).map_err(|e| Error::IoPath {
        path: encrypted_path.to_path_buf(),
        source: e,
    })?;

    // Find QSIG magic (search from end)
    let mut trailer_start = None;
    for i in (0..buffer.len().saturating_sub(4)).rev() {
        if &buffer[i..i + 4] == &SIGNATURE_MAGIC {
            trailer_start = Some(i);
            break;
        }
    }

    let trailer_start = trailer_start.ok_or(Error::SignatureInvalid)?;
    let trailer = &buffer[trailer_start..];

    // Parse trailer
    if trailer.len() < 9 {
        return Err(Error::SignatureInvalid);
    }

    let algorithm = SignatureAlgorithm::from_tag(trailer[4])?;
    let sig_len_u32 = u32::from_le_bytes(
        trailer[5..9]
            .try_into()
            .map_err(|_| Error::SignatureInvalid)?,
    );

    // SECURITY: Validate signature length to prevent DoS and overflow
    // Max ML-DSA-87 signature is 4627 bytes, use 10000 as reasonable limit
    if sig_len_u32 > 10_000 {
        return Err(Error::SignatureInvalid);
    }
    let sig_len = sig_len_u32 as usize;

    // Use checked arithmetic to prevent overflow
    let sig_end = 9usize.checked_add(sig_len).ok_or(Error::SignatureInvalid)?;
    let pk_len_offset = sig_end;
    let pk_len_end = pk_len_offset
        .checked_add(4)
        .ok_or(Error::SignatureInvalid)?;

    if trailer.len() < pk_len_end {
        return Err(Error::SignatureInvalid);
    }

    let signature = &trailer[9..sig_end];
    let pk_len_u32 = u32::from_le_bytes(
        trailer[pk_len_offset..pk_len_end]
            .try_into()
            .map_err(|_| Error::SignatureInvalid)?,
    );

    // SECURITY: Validate public key length to prevent DoS and overflow
    // Max ML-DSA-87 public key is 2592 bytes, use 5000 as reasonable limit
    if pk_len_u32 > 5_000 {
        return Err(Error::SignatureInvalid);
    }
    let pk_len = pk_len_u32 as usize;

    let pk_start = pk_len_end;
    let pk_end = pk_start
        .checked_add(pk_len)
        .ok_or(Error::SignatureInvalid)?;

    if trailer.len() < pk_end {
        return Err(Error::SignatureInvalid);
    }

    let public_key = &trailer[pk_start..pk_end];

    // Verify public key matches if expected
    if let Some(expected) = expected_public_key {
        if public_key != expected {
            return Ok(SignatureVerification {
                valid: false,
                algorithm,
                public_key_hash: *blake3::hash(public_key).as_bytes(),
            });
        }
    }

    // Calculate the original file content (before signature trailer)
    let original_len = file_len - (buffer.len() - trailer_start) as u64;

    // Hash the original content
    file.seek(SeekFrom::Start(0)).map_err(|e| Error::IoPath {
        path: encrypted_path.to_path_buf(),
        source: e,
    })?;

    let mut hasher = blake3::Hasher::new();
    let mut read_buffer = vec![0u8; 64 * 1024];
    let mut remaining = original_len;

    while remaining > 0 {
        let to_read = std::cmp::min(remaining as usize, read_buffer.len());
        let bytes_read = file
            .read(&mut read_buffer[..to_read])
            .map_err(|e| Error::IoPath {
                path: encrypted_path.to_path_buf(),
                source: e,
            })?;

        if bytes_read == 0 {
            break;
        }

        hasher.update(&read_buffer[..bytes_read]);
        remaining = remaining.saturating_sub(bytes_read as u64);
    }

    let file_hash = hasher.finalize();

    // Verify signature
    let valid = verify_signature(public_key, file_hash.as_bytes(), signature, algorithm)?;

    Ok(SignatureVerification {
        valid,
        algorithm,
        public_key_hash: *blake3::hash(public_key).as_bytes(),
    })
}

/// Check if an encrypted file has a signature
pub fn has_signature(encrypted_path: &Path) -> Result<bool> {
    use std::io::{Seek, SeekFrom};

    let mut file = File::open(encrypted_path).map_err(|e| Error::IoPath {
        path: encrypted_path.to_path_buf(),
        source: e,
    })?;

    let file_len = file
        .metadata()
        .map_err(|e| Error::IoPath {
            path: encrypted_path.to_path_buf(),
            source: e,
        })?
        .len();

    if file_len < 1000 {
        return Ok(false);
    }

    // Read last 10KB to find signature magic
    let read_size = std::cmp::min(file_len as usize, 10 * 1024);
    let mut buffer = vec![0u8; read_size];

    file.seek(SeekFrom::End(-(read_size as i64)))
        .map_err(|e| Error::IoPath {
            path: encrypted_path.to_path_buf(),
            source: e,
        })?;

    file.read_exact(&mut buffer).map_err(|e| Error::IoPath {
        path: encrypted_path.to_path_buf(),
        source: e,
    })?;

    // Search for QSIG magic
    for i in 0..buffer.len().saturating_sub(4) {
        if &buffer[i..i + 4] == &SIGNATURE_MAGIC {
            return Ok(true);
        }
    }

    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_algorithm_tags() {
        // ML-DSA (FIPS 204)
        assert_eq!(SignatureAlgorithm::None.to_tag(), 0x00);
        assert_eq!(SignatureAlgorithm::MlDsa44.to_tag(), 0x30);
        assert_eq!(SignatureAlgorithm::MlDsa65.to_tag(), 0x31);
        assert_eq!(SignatureAlgorithm::MlDsa87.to_tag(), 0x32);
        // SLH-DSA (FIPS 205) - Pro/Enterprise only
        #[cfg(feature = "slh-dsa")]
        {
            assert_eq!(SignatureAlgorithm::SlhDsa128s.to_tag(), 0x40);
            assert_eq!(SignatureAlgorithm::SlhDsa192s.to_tag(), 0x41);
            assert_eq!(SignatureAlgorithm::SlhDsa256s.to_tag(), 0x42);
        }

        assert_eq!(
            SignatureAlgorithm::from_tag(0x00).unwrap(),
            SignatureAlgorithm::None
        );
        assert_eq!(
            SignatureAlgorithm::from_tag(0x30).unwrap(),
            SignatureAlgorithm::MlDsa44
        );
        #[cfg(feature = "slh-dsa")]
        assert_eq!(
            SignatureAlgorithm::from_tag(0x40).unwrap(),
            SignatureAlgorithm::SlhDsa128s
        );
        assert!(SignatureAlgorithm::from_tag(0xFF).is_err());
    }

    #[test]
    fn test_signature_info_serialization() {
        let info = SignatureInfo::new(SignatureAlgorithm::MlDsa65, &[0x42; 100]);

        let bytes = info.to_bytes();
        assert_eq!(bytes.len(), 33);

        let restored = SignatureInfo::from_bytes(&bytes).unwrap();
        assert_eq!(info.algorithm_tag, restored.algorithm_tag);
        assert_eq!(info.public_key_hash, restored.public_key_hash);
    }

    #[test]
    fn test_hash_file_for_signing() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("test.txt");

        std::fs::write(&path, b"Hello, World!").unwrap();

        let hash = hash_file_for_signing(&path).unwrap();

        // Should produce 32 bytes
        assert_eq!(hash.len(), 32);

        // Should be deterministic
        let hash2 = hash_file_for_signing(&path).unwrap();
        assert_eq!(hash, hash2);
    }

    #[test]
    fn test_signature_sizes() {
        // ML-DSA (FIPS 204) - lattice-based
        assert_eq!(SignatureAlgorithm::MlDsa44.public_key_size(), 1312);
        assert_eq!(SignatureAlgorithm::MlDsa44.signature_size(), 2420);
        assert_eq!(SignatureAlgorithm::MlDsa65.public_key_size(), 1952);
        assert_eq!(SignatureAlgorithm::MlDsa65.signature_size(), 3309);
        assert_eq!(SignatureAlgorithm::MlDsa87.public_key_size(), 2592);
        assert_eq!(SignatureAlgorithm::MlDsa87.signature_size(), 4627);

        // SLH-DSA (FIPS 205) - hash-based - Pro/Enterprise only
        #[cfg(feature = "slh-dsa")]
        {
            assert_eq!(SignatureAlgorithm::SlhDsa128s.public_key_size(), 32);
            assert_eq!(SignatureAlgorithm::SlhDsa128s.signature_size(), 7856);
            assert_eq!(SignatureAlgorithm::SlhDsa128s.secret_key_size(), 64);
            assert_eq!(SignatureAlgorithm::SlhDsa192s.public_key_size(), 48);
            assert_eq!(SignatureAlgorithm::SlhDsa192s.signature_size(), 16224);
            assert_eq!(SignatureAlgorithm::SlhDsa192s.secret_key_size(), 96);
            assert_eq!(SignatureAlgorithm::SlhDsa256s.public_key_size(), 64);
            assert_eq!(SignatureAlgorithm::SlhDsa256s.signature_size(), 29792);
            assert_eq!(SignatureAlgorithm::SlhDsa256s.secret_key_size(), 128);
        }
    }

    #[test]
    fn test_algorithm_classification() {
        // ML-DSA is lattice-based
        assert!(SignatureAlgorithm::MlDsa44.is_lattice_based());
        assert!(SignatureAlgorithm::MlDsa65.is_lattice_based());
        assert!(SignatureAlgorithm::MlDsa87.is_lattice_based());
        assert!(!SignatureAlgorithm::MlDsa44.is_hash_based());

        // SLH-DSA is hash-based - Pro/Enterprise only
        #[cfg(feature = "slh-dsa")]
        {
            assert!(SignatureAlgorithm::SlhDsa128s.is_hash_based());
            assert!(SignatureAlgorithm::SlhDsa192s.is_hash_based());
            assert!(SignatureAlgorithm::SlhDsa256s.is_hash_based());
            assert!(!SignatureAlgorithm::SlhDsa128s.is_lattice_based());
        }
    }

    #[test]
    fn test_keypair_generation_mldsa44() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa44).unwrap();
        assert_eq!(sk.len(), SignatureAlgorithm::MlDsa44.secret_key_size());
        assert_eq!(pk.len(), SignatureAlgorithm::MlDsa44.public_key_size());
    }

    #[test]
    fn test_keypair_generation_mldsa65() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa65).unwrap();
        assert_eq!(sk.len(), SignatureAlgorithm::MlDsa65.secret_key_size());
        assert_eq!(pk.len(), SignatureAlgorithm::MlDsa65.public_key_size());
    }

    #[test]
    fn test_keypair_generation_mldsa87() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa87).unwrap();
        assert_eq!(sk.len(), SignatureAlgorithm::MlDsa87.secret_key_size());
        assert_eq!(pk.len(), SignatureAlgorithm::MlDsa87.public_key_size());
    }

    #[test]
    fn test_sign_verify_mldsa44() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa44).unwrap();
        let message = b"Test message for signing";

        let signature = sign_data(&sk, message, SignatureAlgorithm::MlDsa44).unwrap();
        assert_eq!(
            signature.len(),
            SignatureAlgorithm::MlDsa44.signature_size()
        );

        let valid =
            verify_signature(&pk, message, &signature, SignatureAlgorithm::MlDsa44).unwrap();
        assert!(valid);

        // Test with wrong message
        let wrong_message = b"Wrong message";
        let invalid =
            verify_signature(&pk, wrong_message, &signature, SignatureAlgorithm::MlDsa44).unwrap();
        assert!(!invalid);
    }

    #[test]
    fn test_sign_verify_mldsa65() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa65).unwrap();
        let message = b"Test message for signing";

        let signature = sign_data(&sk, message, SignatureAlgorithm::MlDsa65).unwrap();
        assert_eq!(
            signature.len(),
            SignatureAlgorithm::MlDsa65.signature_size()
        );

        let valid =
            verify_signature(&pk, message, &signature, SignatureAlgorithm::MlDsa65).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_sign_verify_mldsa87() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa87).unwrap();
        let message = b"Test message for signing";

        let signature = sign_data(&sk, message, SignatureAlgorithm::MlDsa87).unwrap();
        assert_eq!(
            signature.len(),
            SignatureAlgorithm::MlDsa87.signature_size()
        );

        let valid =
            verify_signature(&pk, message, &signature, SignatureAlgorithm::MlDsa87).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_signature_keypair_wipe() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa44).unwrap();
        let keypair = SignatureKeyPair {
            algorithm: SignatureAlgorithm::MlDsa44,
            public_key: pk,
            secret_key: sk,
        };

        // Verify the keypair can sign
        let _message = b"test";
        let sig = sign_file(&keypair, &[0u8; 32]).unwrap();
        assert!(!sig.is_empty());

        // Drop will wipe the secret key
        drop(keypair);
    }

    // =========================================================================
    // SLH-DSA (FIPS 205) Tests - Pro/Enterprise only
    // =========================================================================

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn test_keypair_generation_slhdsa128s() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::SlhDsa128s).unwrap();
        assert_eq!(sk.len(), SignatureAlgorithm::SlhDsa128s.secret_key_size());
        assert_eq!(pk.len(), SignatureAlgorithm::SlhDsa128s.public_key_size());
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn test_keypair_generation_slhdsa192s() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::SlhDsa192s).unwrap();
        assert_eq!(sk.len(), SignatureAlgorithm::SlhDsa192s.secret_key_size());
        assert_eq!(pk.len(), SignatureAlgorithm::SlhDsa192s.public_key_size());
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn test_keypair_generation_slhdsa256s() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::SlhDsa256s).unwrap();
        assert_eq!(sk.len(), SignatureAlgorithm::SlhDsa256s.secret_key_size());
        assert_eq!(pk.len(), SignatureAlgorithm::SlhDsa256s.public_key_size());
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn test_sign_verify_slhdsa128s() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::SlhDsa128s).unwrap();
        let message = b"Test message for SLH-DSA signing";

        let signature = sign_data(&sk, message, SignatureAlgorithm::SlhDsa128s).unwrap();
        assert_eq!(
            signature.len(),
            SignatureAlgorithm::SlhDsa128s.signature_size()
        );

        let valid =
            verify_signature(&pk, message, &signature, SignatureAlgorithm::SlhDsa128s).unwrap();
        assert!(valid);

        // Test with wrong message
        let wrong_message = b"Wrong message";
        let invalid = verify_signature(
            &pk,
            wrong_message,
            &signature,
            SignatureAlgorithm::SlhDsa128s,
        )
        .unwrap();
        assert!(!invalid);
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn test_sign_verify_slhdsa192s() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::SlhDsa192s).unwrap();
        let message = b"Test message for SLH-DSA-192s signing";

        let signature = sign_data(&sk, message, SignatureAlgorithm::SlhDsa192s).unwrap();
        assert_eq!(
            signature.len(),
            SignatureAlgorithm::SlhDsa192s.signature_size()
        );

        let valid =
            verify_signature(&pk, message, &signature, SignatureAlgorithm::SlhDsa192s).unwrap();
        assert!(valid);
    }

    #[cfg(feature = "slh-dsa")]
    #[test]
    fn test_sign_verify_slhdsa256s() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::SlhDsa256s).unwrap();
        let message = b"Test message for SLH-DSA-256s signing";

        let signature = sign_data(&sk, message, SignatureAlgorithm::SlhDsa256s).unwrap();
        assert_eq!(
            signature.len(),
            SignatureAlgorithm::SlhDsa256s.signature_size()
        );

        let valid =
            verify_signature(&pk, message, &signature, SignatureAlgorithm::SlhDsa256s).unwrap();
        assert!(valid);
    }

    // =========================================================================
    // Hybrid ML-DSA + Ed25519 Tests (Defense-in-depth)
    // =========================================================================

    #[test]
    fn test_hybrid_algorithm_tags() {
        assert_eq!(SignatureAlgorithm::MlDsa44Ed25519Hybrid.to_tag(), 0x50);
        assert_eq!(SignatureAlgorithm::MlDsa65Ed25519Hybrid.to_tag(), 0x51);
        assert_eq!(SignatureAlgorithm::MlDsa87Ed25519Hybrid.to_tag(), 0x52);

        assert_eq!(
            SignatureAlgorithm::from_tag(0x50).unwrap(),
            SignatureAlgorithm::MlDsa44Ed25519Hybrid
        );
        assert_eq!(
            SignatureAlgorithm::from_tag(0x51).unwrap(),
            SignatureAlgorithm::MlDsa65Ed25519Hybrid
        );
        assert_eq!(
            SignatureAlgorithm::from_tag(0x52).unwrap(),
            SignatureAlgorithm::MlDsa87Ed25519Hybrid
        );
    }

    #[test]
    fn test_hybrid_sizes() {
        // ML-DSA-44 + Ed25519
        assert_eq!(
            SignatureAlgorithm::MlDsa44Ed25519Hybrid.public_key_size(),
            1312 + 32
        );
        assert_eq!(
            SignatureAlgorithm::MlDsa44Ed25519Hybrid.signature_size(),
            2420 + 64
        );
        assert_eq!(
            SignatureAlgorithm::MlDsa44Ed25519Hybrid.secret_key_size(),
            2560 + 32
        );

        // ML-DSA-65 + Ed25519
        assert_eq!(
            SignatureAlgorithm::MlDsa65Ed25519Hybrid.public_key_size(),
            1952 + 32
        );
        assert_eq!(
            SignatureAlgorithm::MlDsa65Ed25519Hybrid.signature_size(),
            3309 + 64
        );
        assert_eq!(
            SignatureAlgorithm::MlDsa65Ed25519Hybrid.secret_key_size(),
            4032 + 32
        );

        // ML-DSA-87 + Ed25519
        assert_eq!(
            SignatureAlgorithm::MlDsa87Ed25519Hybrid.public_key_size(),
            2592 + 32
        );
        assert_eq!(
            SignatureAlgorithm::MlDsa87Ed25519Hybrid.signature_size(),
            4627 + 64
        );
        assert_eq!(
            SignatureAlgorithm::MlDsa87Ed25519Hybrid.secret_key_size(),
            4896 + 32
        );
    }

    #[test]
    fn test_hybrid_classification() {
        // Hybrid algorithms are both lattice-based and hybrid
        assert!(SignatureAlgorithm::MlDsa44Ed25519Hybrid.is_lattice_based());
        assert!(SignatureAlgorithm::MlDsa44Ed25519Hybrid.is_hybrid());
        assert!(!SignatureAlgorithm::MlDsa44Ed25519Hybrid.is_hash_based());

        // Non-hybrid are not hybrid
        assert!(!SignatureAlgorithm::MlDsa44.is_hybrid());
        assert!(!SignatureAlgorithm::MlDsa65.is_hybrid());
    }

    #[test]
    fn test_keypair_generation_hybrid44() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa44Ed25519Hybrid).unwrap();
        assert_eq!(
            sk.len(),
            SignatureAlgorithm::MlDsa44Ed25519Hybrid.secret_key_size()
        );
        assert_eq!(
            pk.len(),
            SignatureAlgorithm::MlDsa44Ed25519Hybrid.public_key_size()
        );
    }

    #[test]
    fn test_keypair_generation_hybrid65() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa65Ed25519Hybrid).unwrap();
        assert_eq!(
            sk.len(),
            SignatureAlgorithm::MlDsa65Ed25519Hybrid.secret_key_size()
        );
        assert_eq!(
            pk.len(),
            SignatureAlgorithm::MlDsa65Ed25519Hybrid.public_key_size()
        );
    }

    #[test]
    fn test_keypair_generation_hybrid87() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa87Ed25519Hybrid).unwrap();
        assert_eq!(
            sk.len(),
            SignatureAlgorithm::MlDsa87Ed25519Hybrid.secret_key_size()
        );
        assert_eq!(
            pk.len(),
            SignatureAlgorithm::MlDsa87Ed25519Hybrid.public_key_size()
        );
    }

    #[test]
    fn test_sign_verify_hybrid44() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa44Ed25519Hybrid).unwrap();
        let message = b"Test message for hybrid signing";

        let signature = sign_data(&sk, message, SignatureAlgorithm::MlDsa44Ed25519Hybrid).unwrap();
        assert_eq!(
            signature.len(),
            SignatureAlgorithm::MlDsa44Ed25519Hybrid.signature_size()
        );

        let valid = verify_signature(
            &pk,
            message,
            &signature,
            SignatureAlgorithm::MlDsa44Ed25519Hybrid,
        )
        .unwrap();
        assert!(valid);

        // Test with wrong message - BOTH signatures should fail
        let wrong_message = b"Wrong message";
        let invalid = verify_signature(
            &pk,
            wrong_message,
            &signature,
            SignatureAlgorithm::MlDsa44Ed25519Hybrid,
        )
        .unwrap();
        assert!(!invalid);
    }

    #[test]
    fn test_sign_verify_hybrid65() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa65Ed25519Hybrid).unwrap();
        let message = b"Test message for ML-DSA-65 + Ed25519 hybrid signing";

        let signature = sign_data(&sk, message, SignatureAlgorithm::MlDsa65Ed25519Hybrid).unwrap();
        assert_eq!(
            signature.len(),
            SignatureAlgorithm::MlDsa65Ed25519Hybrid.signature_size()
        );

        let valid = verify_signature(
            &pk,
            message,
            &signature,
            SignatureAlgorithm::MlDsa65Ed25519Hybrid,
        )
        .unwrap();
        assert!(valid);
    }

    #[test]
    fn test_sign_verify_hybrid87() {
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa87Ed25519Hybrid).unwrap();
        let message = b"Test message for ML-DSA-87 + Ed25519 hybrid signing";

        let signature = sign_data(&sk, message, SignatureAlgorithm::MlDsa87Ed25519Hybrid).unwrap();
        assert_eq!(
            signature.len(),
            SignatureAlgorithm::MlDsa87Ed25519Hybrid.signature_size()
        );

        let valid = verify_signature(
            &pk,
            message,
            &signature,
            SignatureAlgorithm::MlDsa87Ed25519Hybrid,
        )
        .unwrap();
        assert!(valid);
    }

    #[test]
    fn test_hybrid_and_construction() {
        // This test verifies the AND construction:
        // If EITHER signature is invalid, verification must fail
        let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa44Ed25519Hybrid).unwrap();
        let message = b"Test AND construction";

        let mut signature =
            sign_data(&sk, message, SignatureAlgorithm::MlDsa44Ed25519Hybrid).unwrap();

        // Corrupt the Ed25519 signature (last 64 bytes)
        let sig_len = signature.len();
        signature[sig_len - 1] ^= 0xFF;

        // Verification should fail even though ML-DSA signature is valid
        let result = verify_signature(
            &pk,
            message,
            &signature,
            SignatureAlgorithm::MlDsa44Ed25519Hybrid,
        );
        assert!(result.is_ok());
        assert!(!result.unwrap()); // Should be false because Ed25519 fails

        // Now test corrupting the ML-DSA signature
        let mut signature2 =
            sign_data(&sk, message, SignatureAlgorithm::MlDsa44Ed25519Hybrid).unwrap();
        signature2[0] ^= 0xFF; // Corrupt first byte of ML-DSA signature

        let result2 = verify_signature(
            &pk,
            message,
            &signature2,
            SignatureAlgorithm::MlDsa44Ed25519Hybrid,
        );
        assert!(result2.is_ok());
        assert!(!result2.unwrap()); // Should be false because ML-DSA fails
    }
}
