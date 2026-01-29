//! Post-quantum digital signatures
//!
//! # Security
//!
//! - ML-DSA-44/65/87 provides post-quantum security (FIPS 204)
//! - SLH-DSA provides hash-based post-quantum security (FIPS 205)
//! - Hybrid ML-DSA + Ed25519 provides defense-in-depth
//! - Signatures are computed over BLAKE3 hash of the file
//! - Verification is done before any decryption
//!
//! # Algorithms
//!
//! - ML-DSA-44: NIST security level 2 (lattice-based)
//! - ML-DSA-65: NIST security level 3 (lattice-based)
//! - ML-DSA-87: NIST security level 5 (lattice-based)
//! - SLH-DSA-128s: NIST security level 1 (hash-based, small signatures)
//! - SLH-DSA-128f: NIST security level 1 (hash-based, fast signing)
//! - SLH-DSA-192s: NIST security level 3 (hash-based, small signatures)
//! - SLH-DSA-192f: NIST security level 3 (hash-based, fast signing)
//! - SLH-DSA-256s: NIST security level 5 (hash-based, small signatures)
//! - SLH-DSA-256f: NIST security level 5 (hash-based, fast signing)
//! - Hybrid ML-DSA-44 + Ed25519: Defense-in-depth (PQ + classical)
//! - Hybrid ML-DSA-65 + Ed25519: Defense-in-depth (PQ + classical)
//! - Hybrid ML-DSA-87 + Ed25519: Defense-in-depth (PQ + classical)
//!
//! # Availability
//!
//! - Free tier: ML-DSA-44 only
//! - Pro tier: ML-DSA-44/65
//! - Enterprise tier: All algorithms (ML-DSA-44/65/87, all SLH-DSA, all hybrids)

use crate::error::{Error, Result};
use crate::security::secure_wipe;
use ed25519_dalek::Signer as Ed25519Signer;
use ed25519_dalek::Verifier as Ed25519Verifier;
use ed25519_dalek::{SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
use hybrid_array::Array;
use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{KeyGen, MlDsa44, MlDsa65, MlDsa87};
use slh_dsa::signature::Signer as SlhSigner;
use slh_dsa::{
    Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, SigningKey as SlhSigningKey,
    VerifyingKey as SlhVerifyingKey,
};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

/// Signature algorithm selection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// No signature
    None,
    /// ML-DSA-44 (NIST level 2) - lattice-based
    MlDsa44,
    /// ML-DSA-65 (NIST level 3) - lattice-based
    MlDsa65,
    /// ML-DSA-87 (NIST level 5) - lattice-based
    MlDsa87,
    /// SLH-DSA-128s (NIST level 1) - hash-based, small signatures (FIPS 205)
    SlhDsa128s,
    /// SLH-DSA-128f (NIST level 1) - hash-based, fast signing (FIPS 205)
    SlhDsa128f,
    /// SLH-DSA-192s (NIST level 3) - hash-based, small signatures (FIPS 205)
    SlhDsa192s,
    /// SLH-DSA-192f (NIST level 3) - hash-based, fast signing (FIPS 205)
    SlhDsa192f,
    /// SLH-DSA-256s (NIST level 5) - hash-based, small signatures (FIPS 205)
    SlhDsa256s,
    /// SLH-DSA-256f (NIST level 5) - hash-based, fast signing (FIPS 205)
    SlhDsa256f,
    /// Hybrid ML-DSA-44 + Ed25519 (PQ + classical defense-in-depth)
    MlDsa44Ed25519Hybrid,
    /// Hybrid ML-DSA-65 + Ed25519 (PQ + classical defense-in-depth)
    MlDsa65Ed25519Hybrid,
    /// Hybrid ML-DSA-87 + Ed25519 (PQ + classical defense-in-depth)
    MlDsa87Ed25519Hybrid,
}

impl SignatureAlgorithm {
    /// Convert to algorithm tag for file format
    #[must_use]
    pub const fn to_tag(self) -> u8 {
        match self {
            Self::None => 0x00,
            // ML-DSA (FIPS 204) - 0x30-0x3F range
            Self::MlDsa44 => 0x30,
            Self::MlDsa65 => 0x31,
            Self::MlDsa87 => 0x32,
            // SLH-DSA (FIPS 205) - 0x40-0x4F range
            Self::SlhDsa128s => 0x40,
            Self::SlhDsa128f => 0x41,
            Self::SlhDsa192s => 0x42,
            Self::SlhDsa192f => 0x43,
            Self::SlhDsa256s => 0x44,
            Self::SlhDsa256f => 0x45,
            // Hybrid ML-DSA + Ed25519 - 0x50-0x5F range
            Self::MlDsa44Ed25519Hybrid => 0x50,
            Self::MlDsa65Ed25519Hybrid => 0x51,
            Self::MlDsa87Ed25519Hybrid => 0x52,
        }
    }

    /// Parse from algorithm tag
    pub fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            0x00 => Ok(Self::None),
            // ML-DSA (FIPS 204)
            0x30 => Ok(Self::MlDsa44),
            0x31 => Ok(Self::MlDsa65),
            0x32 => Ok(Self::MlDsa87),
            // SLH-DSA (FIPS 205)
            0x40 => Ok(Self::SlhDsa128s),
            0x41 => Ok(Self::SlhDsa128f),
            0x42 => Ok(Self::SlhDsa192s),
            0x43 => Ok(Self::SlhDsa192f),
            0x44 => Ok(Self::SlhDsa256s),
            0x45 => Ok(Self::SlhDsa256f),
            // Hybrid ML-DSA + Ed25519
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
            // ML-DSA public key sizes
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            // SLH-DSA public key sizes (all use 32 or 64 bytes depending on parameter set)
            Self::SlhDsa128s | Self::SlhDsa128f => 32,
            Self::SlhDsa192s | Self::SlhDsa192f => 48,
            Self::SlhDsa256s | Self::SlhDsa256f => 64,
            // Hybrid: ML-DSA + Ed25519 (32 bytes)
            Self::MlDsa44Ed25519Hybrid => 1312 + 32,
            Self::MlDsa65Ed25519Hybrid => 1952 + 32,
            Self::MlDsa87Ed25519Hybrid => 2592 + 32,
        }
    }

    /// Get the signature size for this algorithm
    #[must_use]
    pub const fn signature_size(self) -> usize {
        match self {
            Self::None => 0,
            // ML-DSA signature sizes
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            // SLH-DSA signature sizes (small vs fast trade-off)
            Self::SlhDsa128s => 7856,
            Self::SlhDsa128f => 17088,
            Self::SlhDsa192s => 16224,
            Self::SlhDsa192f => 35664,
            Self::SlhDsa256s => 29792,
            Self::SlhDsa256f => 49856,
            // Hybrid: ML-DSA + Ed25519 (64 bytes)
            Self::MlDsa44Ed25519Hybrid => 2420 + 64,
            Self::MlDsa65Ed25519Hybrid => 3309 + 64,
            Self::MlDsa87Ed25519Hybrid => 4627 + 64,
        }
    }

    /// Get the secret key size for this algorithm
    #[must_use]
    pub const fn secret_key_size(self) -> usize {
        match self {
            Self::None => 0,
            // ML-DSA secret key sizes
            Self::MlDsa44 => 2560,
            Self::MlDsa65 => 4032,
            Self::MlDsa87 => 4896,
            // SLH-DSA secret key sizes
            Self::SlhDsa128s | Self::SlhDsa128f => 64,
            Self::SlhDsa192s | Self::SlhDsa192f => 96,
            Self::SlhDsa256s | Self::SlhDsa256f => 128,
            // Hybrid: ML-DSA + Ed25519 (32 bytes)
            Self::MlDsa44Ed25519Hybrid => 2560 + 32,
            Self::MlDsa65Ed25519Hybrid => 4032 + 32,
            Self::MlDsa87Ed25519Hybrid => 4896 + 32,
        }
    }

    /// Check if this is a hybrid algorithm
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        matches!(
            self,
            Self::MlDsa44Ed25519Hybrid | Self::MlDsa65Ed25519Hybrid | Self::MlDsa87Ed25519Hybrid
        )
    }

    /// Check if this is a SLH-DSA (hash-based) algorithm
    #[must_use]
    pub const fn is_slh_dsa(self) -> bool {
        matches!(
            self,
            Self::SlhDsa128s
                | Self::SlhDsa128f
                | Self::SlhDsa192s
                | Self::SlhDsa192f
                | Self::SlhDsa256s
                | Self::SlhDsa256f
        )
    }

    /// Check if this is an ML-DSA (lattice-based) algorithm
    #[must_use]
    pub const fn is_ml_dsa(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    /// Get the NIST security level
    #[must_use]
    pub const fn security_level(self) -> u8 {
        match self {
            Self::None => 0,
            Self::MlDsa44 | Self::SlhDsa128s | Self::SlhDsa128f | Self::MlDsa44Ed25519Hybrid => 2,
            Self::MlDsa65 | Self::SlhDsa192s | Self::SlhDsa192f | Self::MlDsa65Ed25519Hybrid => 3,
            Self::MlDsa87 | Self::SlhDsa256s | Self::SlhDsa256f | Self::MlDsa87Ed25519Hybrid => 5,
        }
    }

    /// Get display name for the algorithm
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::SlhDsa128s => "SLH-DSA-128s",
            Self::SlhDsa128f => "SLH-DSA-128f",
            Self::SlhDsa192s => "SLH-DSA-192s",
            Self::SlhDsa192f => "SLH-DSA-192f",
            Self::SlhDsa256s => "SLH-DSA-256s",
            Self::SlhDsa256f => "SLH-DSA-256f",
            Self::MlDsa44Ed25519Hybrid => "ML-DSA-44 + Ed25519",
            Self::MlDsa65Ed25519Hybrid => "ML-DSA-65 + Ed25519",
            Self::MlDsa87Ed25519Hybrid => "ML-DSA-87 + Ed25519",
        }
    }

    /// Detect algorithm from secret key size
    ///
    /// Returns None if the size doesn't match any known algorithm
    #[must_use]
    pub const fn from_secret_key_size(size: usize) -> Option<Self> {
        match size {
            2560 => Some(Self::MlDsa44),
            4032 => Some(Self::MlDsa65),
            4896 => Some(Self::MlDsa87),
            64 => Some(Self::SlhDsa128s),  // Could be 128s or 128f
            96 => Some(Self::SlhDsa192s),  // Could be 192s or 192f
            128 => Some(Self::SlhDsa256s), // Could be 256s or 256f
            2592 => Some(Self::MlDsa44Ed25519Hybrid), // 2560 + 32
            4064 => Some(Self::MlDsa65Ed25519Hybrid), // 4032 + 32
            4928 => Some(Self::MlDsa87Ed25519Hybrid), // 4896 + 32
            _ => None,
        }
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
/// - Windows: Uses LockFileEx() for mandatory locking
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
        use windows_sys::Win32::Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
        use windows_sys::Win32::System::IO::OVERLAPPED;

        let handle = file.as_raw_handle() as HANDLE;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };

        let result = unsafe {
            LockFileEx(
                handle,
                LOCKFILE_EXCLUSIVE_LOCK,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        };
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
        use windows_sys::Win32::Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
        use windows_sys::Win32::System::IO::OVERLAPPED;

        let handle = file.as_raw_handle() as HANDLE;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };

        let result = unsafe {
            LockFileEx(
                handle,
                LOCKFILE_EXCLUSIVE_LOCK,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        };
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
/// Supports ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and hybrid ML-DSA + Ed25519.
pub fn generate_signing_keypair(algorithm: SignatureAlgorithm) -> Result<(Vec<u8>, Vec<u8>)> {
    // Generate a random 32-byte seed
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|_| Error::CryptoInternal)?;

    match algorithm {
        SignatureAlgorithm::None => Ok((Vec::new(), Vec::new())),

        // ML-DSA (FIPS 204) - lattice-based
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

        // SLH-DSA (FIPS 205) - hash-based
        // SLH-DSA requires three n-byte seeds: sk_seed, sk_prf, pk_seed
        // For 128-bit security, n=16 bytes
        SignatureAlgorithm::SlhDsa128s => {
            let mut seeds = [0u8; 48]; // 16 * 3 = 48 bytes
            seeds[..32].copy_from_slice(&seed);
            getrandom::getrandom(&mut seeds[32..]).map_err(|_| Error::CryptoInternal)?;
            let sk = SlhSigningKey::<Sha2_128s>::slh_keygen_internal(
                &seeds[0..16],
                &seeds[16..32],
                &seeds[32..48],
            );
            let pk = sk.verifying_key();
            secure_wipe(&mut seed);
            secure_wipe(&mut seeds);
            Ok((sk.to_bytes().to_vec(), pk.to_bytes().to_vec()))
        }
        SignatureAlgorithm::SlhDsa128f => {
            let mut seeds = [0u8; 48];
            seeds[..32].copy_from_slice(&seed);
            getrandom::getrandom(&mut seeds[32..]).map_err(|_| Error::CryptoInternal)?;
            let sk = SlhSigningKey::<Sha2_128f>::slh_keygen_internal(
                &seeds[0..16],
                &seeds[16..32],
                &seeds[32..48],
            );
            let pk = sk.verifying_key();
            secure_wipe(&mut seed);
            secure_wipe(&mut seeds);
            Ok((sk.to_bytes().to_vec(), pk.to_bytes().to_vec()))
        }
        // For 192-bit security, n=24 bytes
        SignatureAlgorithm::SlhDsa192s => {
            let mut seeds = [0u8; 72]; // 24 * 3 = 72 bytes
            seeds[..32].copy_from_slice(&seed);
            getrandom::getrandom(&mut seeds[32..]).map_err(|_| Error::CryptoInternal)?;
            let sk = SlhSigningKey::<Sha2_192s>::slh_keygen_internal(
                &seeds[0..24],
                &seeds[24..48],
                &seeds[48..72],
            );
            let pk = sk.verifying_key();
            secure_wipe(&mut seed);
            secure_wipe(&mut seeds);
            Ok((sk.to_bytes().to_vec(), pk.to_bytes().to_vec()))
        }
        SignatureAlgorithm::SlhDsa192f => {
            let mut seeds = [0u8; 72];
            seeds[..32].copy_from_slice(&seed);
            getrandom::getrandom(&mut seeds[32..]).map_err(|_| Error::CryptoInternal)?;
            let sk = SlhSigningKey::<Sha2_192f>::slh_keygen_internal(
                &seeds[0..24],
                &seeds[24..48],
                &seeds[48..72],
            );
            let pk = sk.verifying_key();
            secure_wipe(&mut seed);
            secure_wipe(&mut seeds);
            Ok((sk.to_bytes().to_vec(), pk.to_bytes().to_vec()))
        }
        // For 256-bit security, n=32 bytes
        SignatureAlgorithm::SlhDsa256s => {
            let mut seeds = [0u8; 96]; // 32 * 3 = 96 bytes
            seeds[..32].copy_from_slice(&seed);
            getrandom::getrandom(&mut seeds[32..]).map_err(|_| Error::CryptoInternal)?;
            let sk = SlhSigningKey::<Sha2_256s>::slh_keygen_internal(
                &seeds[0..32],
                &seeds[32..64],
                &seeds[64..96],
            );
            let pk = sk.verifying_key();
            secure_wipe(&mut seed);
            secure_wipe(&mut seeds);
            Ok((sk.to_bytes().to_vec(), pk.to_bytes().to_vec()))
        }
        SignatureAlgorithm::SlhDsa256f => {
            let mut seeds = [0u8; 96];
            seeds[..32].copy_from_slice(&seed);
            getrandom::getrandom(&mut seeds[32..]).map_err(|_| Error::CryptoInternal)?;
            let sk = SlhSigningKey::<Sha2_256f>::slh_keygen_internal(
                &seeds[0..32],
                &seeds[32..64],
                &seeds[64..96],
            );
            let pk = sk.verifying_key();
            secure_wipe(&mut seed);
            secure_wipe(&mut seeds);
            Ok((sk.to_bytes().to_vec(), pk.to_bytes().to_vec()))
        }

        // Hybrid ML-DSA + Ed25519 (defense-in-depth)
        SignatureAlgorithm::MlDsa44Ed25519Hybrid => {
            // Generate ML-DSA-44 keypair
            let seed_array = Array::from(seed);
            let ml_keypair = MlDsa44::from_seed(&seed_array);
            let ml_sk = ml_keypair.signing_key().to_expanded();
            let ml_pk = ml_keypair.verifying_key().encode();

            // Generate Ed25519 keypair
            let mut ed_seed = [0u8; 32];
            getrandom::getrandom(&mut ed_seed).map_err(|_| Error::CryptoInternal)?;
            let ed_sk = Ed25519SigningKey::from_bytes(&ed_seed);
            let ed_pk = ed_sk.verifying_key();

            // Combine keys: [ML-DSA sk][Ed25519 sk] and [ML-DSA pk][Ed25519 pk]
            let mut combined_sk = ml_sk.to_vec();
            combined_sk.extend_from_slice(ed_sk.as_bytes());
            let mut combined_pk = ml_pk.to_vec();
            combined_pk.extend_from_slice(ed_pk.as_bytes());

            secure_wipe(&mut seed);
            secure_wipe(&mut ed_seed);
            Ok((combined_sk, combined_pk))
        }
        SignatureAlgorithm::MlDsa65Ed25519Hybrid => {
            let seed_array = Array::from(seed);
            let ml_keypair = MlDsa65::from_seed(&seed_array);
            let ml_sk = ml_keypair.signing_key().to_expanded();
            let ml_pk = ml_keypair.verifying_key().encode();

            let mut ed_seed = [0u8; 32];
            getrandom::getrandom(&mut ed_seed).map_err(|_| Error::CryptoInternal)?;
            let ed_sk = Ed25519SigningKey::from_bytes(&ed_seed);
            let ed_pk = ed_sk.verifying_key();

            let mut combined_sk = ml_sk.to_vec();
            combined_sk.extend_from_slice(ed_sk.as_bytes());
            let mut combined_pk = ml_pk.to_vec();
            combined_pk.extend_from_slice(ed_pk.as_bytes());

            secure_wipe(&mut seed);
            secure_wipe(&mut ed_seed);
            Ok((combined_sk, combined_pk))
        }
        SignatureAlgorithm::MlDsa87Ed25519Hybrid => {
            let seed_array = Array::from(seed);
            let ml_keypair = MlDsa87::from_seed(&seed_array);
            let ml_sk = ml_keypair.signing_key().to_expanded();
            let ml_pk = ml_keypair.verifying_key().encode();

            let mut ed_seed = [0u8; 32];
            getrandom::getrandom(&mut ed_seed).map_err(|_| Error::CryptoInternal)?;
            let ed_sk = Ed25519SigningKey::from_bytes(&ed_seed);
            let ed_pk = ed_sk.verifying_key();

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

// =============================================================================
// INPUT VALIDATION SAFEGUARDS
// =============================================================================
// These functions provide defense-in-depth validation against known issues
// in upstream libraries (ml-dsa #1133: decode panics on invalid input).

/// Safely decode ML-DSA-44 signing key with panic guard
///
/// # Security
///
/// This addresses ml-dsa issue #1133 where decode can panic on invalid input.
/// Uses catch_unwind to convert panics to errors.
///
/// Note: We pass a reference to catch_unwind and access the closure's captures
/// by reference to avoid copying large arrays on the stack (addresses #1024).
fn safe_decode_mldsa44_sk(sk_bytes: &[u8; 2560]) -> Result<ml_dsa::SigningKey<MlDsa44>> {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    // Create the Array from bytes (this is unavoidable, but happens once)
    let sk_encoded = Array::from(*sk_bytes);

    // Wrap in AssertUnwindSafe since SigningKey doesn't impl UnwindSafe
    catch_unwind(AssertUnwindSafe(|| {
        ml_dsa::SigningKey::<MlDsa44>::from_expanded(&sk_encoded)
    }))
    .map_err(|_| Error::CryptoInternal)
}

/// Safely decode ML-DSA-65 signing key with panic guard
fn safe_decode_mldsa65_sk(sk_bytes: &[u8; 4032]) -> Result<ml_dsa::SigningKey<MlDsa65>> {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    let sk_encoded = Array::from(*sk_bytes);
    catch_unwind(AssertUnwindSafe(|| {
        ml_dsa::SigningKey::<MlDsa65>::from_expanded(&sk_encoded)
    }))
    .map_err(|_| Error::CryptoInternal)
}

/// Safely decode ML-DSA-87 signing key with panic guard
fn safe_decode_mldsa87_sk(sk_bytes: &[u8; 4896]) -> Result<ml_dsa::SigningKey<MlDsa87>> {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    let sk_encoded = Array::from(*sk_bytes);
    catch_unwind(AssertUnwindSafe(|| {
        ml_dsa::SigningKey::<MlDsa87>::from_expanded(&sk_encoded)
    }))
    .map_err(|_| Error::CryptoInternal)
}

/// Safely decode ML-DSA-44 verifying key with panic guard
fn safe_decode_mldsa44_vk(pk_bytes: &[u8; 1312]) -> Result<ml_dsa::VerifyingKey<MlDsa44>> {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    let pk_encoded = Array::from(*pk_bytes);
    catch_unwind(AssertUnwindSafe(|| {
        ml_dsa::VerifyingKey::<MlDsa44>::decode(&pk_encoded)
    }))
    .map_err(|_| Error::CryptoInternal)
}

/// Safely decode ML-DSA-65 verifying key with panic guard
fn safe_decode_mldsa65_vk(pk_bytes: &[u8; 1952]) -> Result<ml_dsa::VerifyingKey<MlDsa65>> {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    let pk_encoded = Array::from(*pk_bytes);
    catch_unwind(AssertUnwindSafe(|| {
        ml_dsa::VerifyingKey::<MlDsa65>::decode(&pk_encoded)
    }))
    .map_err(|_| Error::CryptoInternal)
}

/// Safely decode ML-DSA-87 verifying key with panic guard
fn safe_decode_mldsa87_vk(pk_bytes: &[u8; 2592]) -> Result<ml_dsa::VerifyingKey<MlDsa87>> {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    let pk_encoded = Array::from(*pk_bytes);
    catch_unwind(AssertUnwindSafe(|| {
        ml_dsa::VerifyingKey::<MlDsa87>::decode(&pk_encoded)
    }))
    .map_err(|_| Error::CryptoInternal)
}

/// Sign arbitrary data
///
/// Supports ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and hybrid ML-DSA + Ed25519.
/// This is used by the audit chain to sign individual entries.
pub fn sign_data(secret_key: &[u8], data: &[u8], algorithm: SignatureAlgorithm) -> Result<Vec<u8>> {
    match algorithm {
        SignatureAlgorithm::None => Err(Error::CryptoInternal),

        // ML-DSA (FIPS 204) - using safe decode wrappers (addresses ml-dsa #1133)
        SignatureAlgorithm::MlDsa44 => {
            let sk_bytes: &[u8; 2560] = secret_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let signing_key = safe_decode_mldsa44_sk(sk_bytes)?;
            let signature = signing_key.sign(data);
            Ok(signature.encode().to_vec())
        }
        SignatureAlgorithm::MlDsa65 => {
            let sk_bytes: &[u8; 4032] = secret_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let signing_key = safe_decode_mldsa65_sk(sk_bytes)?;
            let signature = signing_key.sign(data);
            Ok(signature.encode().to_vec())
        }
        SignatureAlgorithm::MlDsa87 => {
            let sk_bytes: &[u8; 4896] = secret_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let signing_key = safe_decode_mldsa87_sk(sk_bytes)?;
            let signature = signing_key.sign(data);
            Ok(signature.encode().to_vec())
        }

        // SLH-DSA (FIPS 205) - hash-based signatures
        // Use TryFrom<&[u8]> to deserialize signing keys
        // Use SlhSigner::sign which internally handles randomization
        // Use to_bytes().as_slice().to_vec() since alloc feature is not enabled
        SignatureAlgorithm::SlhDsa128s => {
            let signing_key = SlhSigningKey::<Sha2_128s>::try_from(secret_key)
                .map_err(|_| Error::CryptoInternal)?;
            let signature = SlhSigner::sign(&signing_key, data);
            Ok(signature.to_bytes().as_slice().to_vec())
        }
        SignatureAlgorithm::SlhDsa128f => {
            let signing_key = SlhSigningKey::<Sha2_128f>::try_from(secret_key)
                .map_err(|_| Error::CryptoInternal)?;
            let signature = SlhSigner::sign(&signing_key, data);
            Ok(signature.to_bytes().as_slice().to_vec())
        }
        SignatureAlgorithm::SlhDsa192s => {
            let signing_key = SlhSigningKey::<Sha2_192s>::try_from(secret_key)
                .map_err(|_| Error::CryptoInternal)?;
            let signature = SlhSigner::sign(&signing_key, data);
            Ok(signature.to_bytes().as_slice().to_vec())
        }
        SignatureAlgorithm::SlhDsa192f => {
            let signing_key = SlhSigningKey::<Sha2_192f>::try_from(secret_key)
                .map_err(|_| Error::CryptoInternal)?;
            let signature = SlhSigner::sign(&signing_key, data);
            Ok(signature.to_bytes().as_slice().to_vec())
        }
        SignatureAlgorithm::SlhDsa256s => {
            let signing_key = SlhSigningKey::<Sha2_256s>::try_from(secret_key)
                .map_err(|_| Error::CryptoInternal)?;
            let signature = SlhSigner::sign(&signing_key, data);
            Ok(signature.to_bytes().as_slice().to_vec())
        }
        SignatureAlgorithm::SlhDsa256f => {
            let signing_key = SlhSigningKey::<Sha2_256f>::try_from(secret_key)
                .map_err(|_| Error::CryptoInternal)?;
            let signature = SlhSigner::sign(&signing_key, data);
            Ok(signature.to_bytes().as_slice().to_vec())
        }

        // Hybrid ML-DSA + Ed25519 (both signatures concatenated)
        // Using safe decode wrappers (addresses ml-dsa #1133)
        SignatureAlgorithm::MlDsa44Ed25519Hybrid => {
            // Split secret key: [ML-DSA-44 sk (2560)][Ed25519 sk (32)]
            if secret_key.len() != 2560 + 32 {
                return Err(Error::CryptoInternal);
            }
            let ml_sk: &[u8; 2560] = secret_key[..2560]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_sk: &[u8; 32] = secret_key[2560..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;

            // Sign with ML-DSA-44 using safe decode
            let ml_signing_key = safe_decode_mldsa44_sk(ml_sk)?;
            let ml_sig = ml_signing_key.sign(data);

            // Sign with Ed25519
            let ed_signing_key = Ed25519SigningKey::from_bytes(ed_sk);
            let ed_sig = ed_signing_key.sign(data);

            // Combine signatures: [ML-DSA sig][Ed25519 sig (64 bytes)]
            let mut combined = ml_sig.encode().to_vec();
            combined.extend_from_slice(&ed_sig.to_bytes());
            Ok(combined)
        }
        SignatureAlgorithm::MlDsa65Ed25519Hybrid => {
            if secret_key.len() != 4032 + 32 {
                return Err(Error::CryptoInternal);
            }
            let ml_sk: &[u8; 4032] = secret_key[..4032]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_sk: &[u8; 32] = secret_key[4032..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;

            let ml_signing_key = safe_decode_mldsa65_sk(ml_sk)?;
            let ml_sig = ml_signing_key.sign(data);

            let ed_signing_key = Ed25519SigningKey::from_bytes(ed_sk);
            let ed_sig = ed_signing_key.sign(data);

            let mut combined = ml_sig.encode().to_vec();
            combined.extend_from_slice(&ed_sig.to_bytes());
            Ok(combined)
        }
        SignatureAlgorithm::MlDsa87Ed25519Hybrid => {
            if secret_key.len() != 4896 + 32 {
                return Err(Error::CryptoInternal);
            }
            let ml_sk: &[u8; 4896] = secret_key[..4896]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_sk: &[u8; 32] = secret_key[4896..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;

            let ml_signing_key = safe_decode_mldsa87_sk(ml_sk)?;
            let ml_sig = ml_signing_key.sign(data);

            let ed_signing_key = Ed25519SigningKey::from_bytes(ed_sk);
            let ed_sig = ed_signing_key.sign(data);

            let mut combined = ml_sig.encode().to_vec();
            combined.extend_from_slice(&ed_sig.to_bytes());
            Ok(combined)
        }
    }
}

/// Verify a signature on arbitrary data
///
/// Supports ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and hybrid ML-DSA + Ed25519.
/// This is used by the audit chain to verify entry signatures.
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

        // ML-DSA (FIPS 204) - using safe decode wrappers (addresses ml-dsa #1133)
        SignatureAlgorithm::MlDsa44 => {
            let pk_bytes: &[u8; 1312] = public_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let verifying_key = safe_decode_mldsa44_vk(pk_bytes)?;
            let sig = ml_dsa::Signature::<MlDsa44>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;
            Ok(verifying_key.verify(data, &sig).is_ok())
        }
        SignatureAlgorithm::MlDsa65 => {
            let pk_bytes: &[u8; 1952] = public_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let verifying_key = safe_decode_mldsa65_vk(pk_bytes)?;
            let sig = ml_dsa::Signature::<MlDsa65>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;
            Ok(verifying_key.verify(data, &sig).is_ok())
        }
        SignatureAlgorithm::MlDsa87 => {
            let pk_bytes: &[u8; 2592] = public_key.try_into().map_err(|_| Error::CryptoInternal)?;
            let verifying_key = safe_decode_mldsa87_vk(pk_bytes)?;
            let sig = ml_dsa::Signature::<MlDsa87>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;
            Ok(verifying_key.verify(data, &sig).is_ok())
        }

        // SLH-DSA (FIPS 205) - hash-based signatures
        // Use TryFrom<&[u8]> to deserialize verifying keys
        SignatureAlgorithm::SlhDsa128s => {
            let verifying_key = SlhVerifyingKey::<Sha2_128s>::try_from(public_key)
                .map_err(|_| Error::CryptoInternal)?;
            let sig = slh_dsa::Signature::<Sha2_128s>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;
            Ok(verifying_key.verify(data, &sig).is_ok())
        }
        SignatureAlgorithm::SlhDsa128f => {
            let verifying_key = SlhVerifyingKey::<Sha2_128f>::try_from(public_key)
                .map_err(|_| Error::CryptoInternal)?;
            let sig = slh_dsa::Signature::<Sha2_128f>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;
            Ok(verifying_key.verify(data, &sig).is_ok())
        }
        SignatureAlgorithm::SlhDsa192s => {
            let verifying_key = SlhVerifyingKey::<Sha2_192s>::try_from(public_key)
                .map_err(|_| Error::CryptoInternal)?;
            let sig = slh_dsa::Signature::<Sha2_192s>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;
            Ok(verifying_key.verify(data, &sig).is_ok())
        }
        SignatureAlgorithm::SlhDsa192f => {
            let verifying_key = SlhVerifyingKey::<Sha2_192f>::try_from(public_key)
                .map_err(|_| Error::CryptoInternal)?;
            let sig = slh_dsa::Signature::<Sha2_192f>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;
            Ok(verifying_key.verify(data, &sig).is_ok())
        }
        SignatureAlgorithm::SlhDsa256s => {
            let verifying_key = SlhVerifyingKey::<Sha2_256s>::try_from(public_key)
                .map_err(|_| Error::CryptoInternal)?;
            let sig = slh_dsa::Signature::<Sha2_256s>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;
            Ok(verifying_key.verify(data, &sig).is_ok())
        }
        SignatureAlgorithm::SlhDsa256f => {
            let verifying_key = SlhVerifyingKey::<Sha2_256f>::try_from(public_key)
                .map_err(|_| Error::CryptoInternal)?;
            let sig = slh_dsa::Signature::<Sha2_256f>::try_from(signature)
                .map_err(|_| Error::SignatureInvalid)?;
            Ok(verifying_key.verify(data, &sig).is_ok())
        }

        // Hybrid ML-DSA + Ed25519 (both signatures must verify)
        // Using safe decode wrappers (addresses ml-dsa #1133)
        SignatureAlgorithm::MlDsa44Ed25519Hybrid => {
            // Split public key and signature
            if public_key.len() != 1312 + 32 || signature.len() != 2420 + 64 {
                return Err(Error::SignatureInvalid);
            }
            let ml_pk: &[u8; 1312] = public_key[..1312]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_pk: &[u8; 32] = public_key[1312..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ml_sig_bytes = &signature[..2420];
            let ed_sig_bytes: &[u8; 64] = signature[2420..]
                .try_into()
                .map_err(|_| Error::SignatureInvalid)?;

            // Verify ML-DSA-44 using safe decode
            let ml_verifying_key = safe_decode_mldsa44_vk(ml_pk)?;
            let ml_sig = ml_dsa::Signature::<MlDsa44>::try_from(ml_sig_bytes)
                .map_err(|_| Error::SignatureInvalid)?;
            let ml_valid = ml_verifying_key.verify(data, &ml_sig).is_ok();

            // Verify Ed25519
            let ed_verifying_key =
                Ed25519VerifyingKey::from_bytes(ed_pk).map_err(|_| Error::CryptoInternal)?;
            let ed_sig = ed25519_dalek::Signature::from_bytes(ed_sig_bytes);
            let ed_valid = ed_verifying_key.verify(data, &ed_sig).is_ok();

            // SECURITY: Both signatures must be valid for hybrid security
            Ok(ml_valid && ed_valid)
        }
        SignatureAlgorithm::MlDsa65Ed25519Hybrid => {
            if public_key.len() != 1952 + 32 || signature.len() != 3309 + 64 {
                return Err(Error::SignatureInvalid);
            }
            let ml_pk: &[u8; 1952] = public_key[..1952]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_pk: &[u8; 32] = public_key[1952..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ml_sig_bytes = &signature[..3309];
            let ed_sig_bytes: &[u8; 64] = signature[3309..]
                .try_into()
                .map_err(|_| Error::SignatureInvalid)?;

            let ml_verifying_key = safe_decode_mldsa65_vk(ml_pk)?;
            let ml_sig = ml_dsa::Signature::<MlDsa65>::try_from(ml_sig_bytes)
                .map_err(|_| Error::SignatureInvalid)?;
            let ml_valid = ml_verifying_key.verify(data, &ml_sig).is_ok();

            let ed_verifying_key =
                Ed25519VerifyingKey::from_bytes(ed_pk).map_err(|_| Error::CryptoInternal)?;
            let ed_sig = ed25519_dalek::Signature::from_bytes(ed_sig_bytes);
            let ed_valid = ed_verifying_key.verify(data, &ed_sig).is_ok();

            Ok(ml_valid && ed_valid)
        }
        SignatureAlgorithm::MlDsa87Ed25519Hybrid => {
            if public_key.len() != 2592 + 32 || signature.len() != 4627 + 64 {
                return Err(Error::SignatureInvalid);
            }
            let ml_pk: &[u8; 2592] = public_key[..2592]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ed_pk: &[u8; 32] = public_key[2592..]
                .try_into()
                .map_err(|_| Error::CryptoInternal)?;
            let ml_sig_bytes = &signature[..4627];
            let ed_sig_bytes: &[u8; 64] = signature[4627..]
                .try_into()
                .map_err(|_| Error::SignatureInvalid)?;

            let ml_verifying_key = safe_decode_mldsa87_vk(ml_pk)?;
            let ml_sig = ml_dsa::Signature::<MlDsa87>::try_from(ml_sig_bytes)
                .map_err(|_| Error::SignatureInvalid)?;
            let ml_valid = ml_verifying_key.verify(data, &ml_sig).is_ok();

            let ed_verifying_key =
                Ed25519VerifyingKey::from_bytes(ed_pk).map_err(|_| Error::CryptoInternal)?;
            let ed_sig = ed25519_dalek::Signature::from_bytes(ed_sig_bytes);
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
        use windows_sys::Win32::Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
        use windows_sys::Win32::System::IO::OVERLAPPED;

        let handle = file.as_raw_handle() as HANDLE;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };

        let result = unsafe {
            LockFileEx(
                handle,
                LOCKFILE_EXCLUSIVE_LOCK,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        };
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

    /// Stack size for ML-DSA operations (8 MB)
    /// ML-DSA uses large internal matrices that can overflow the default 2MB test stack
    const TEST_STACK_SIZE: usize = 8 * 1024 * 1024;

    #[test]
    fn test_signature_algorithm_tags() {
        assert_eq!(SignatureAlgorithm::None.to_tag(), 0x00);
        assert_eq!(SignatureAlgorithm::MlDsa44.to_tag(), 0x30);
        assert_eq!(SignatureAlgorithm::MlDsa65.to_tag(), 0x31);
        assert_eq!(SignatureAlgorithm::MlDsa87.to_tag(), 0x32);

        assert_eq!(
            SignatureAlgorithm::from_tag(0x00).unwrap(),
            SignatureAlgorithm::None
        );
        assert_eq!(
            SignatureAlgorithm::from_tag(0x30).unwrap(),
            SignatureAlgorithm::MlDsa44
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
        assert_eq!(SignatureAlgorithm::MlDsa44.public_key_size(), 1312);
        assert_eq!(SignatureAlgorithm::MlDsa44.signature_size(), 2420);
        assert_eq!(SignatureAlgorithm::MlDsa65.public_key_size(), 1952);
        assert_eq!(SignatureAlgorithm::MlDsa65.signature_size(), 3309);
        assert_eq!(SignatureAlgorithm::MlDsa87.public_key_size(), 2592);
        assert_eq!(SignatureAlgorithm::MlDsa87.signature_size(), 4627);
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
        // Run in thread with larger stack to avoid ML-DSA stack overflow
        std::thread::Builder::new()
            .stack_size(TEST_STACK_SIZE)
            .spawn(|| {
                let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa44).unwrap();
                let message = b"Test message for signing";

                let signature = sign_data(&sk, message, SignatureAlgorithm::MlDsa44).unwrap();
                assert_eq!(
                    signature.len(),
                    SignatureAlgorithm::MlDsa44.signature_size()
                );

                let valid = verify_signature(&pk, message, &signature, SignatureAlgorithm::MlDsa44)
                    .unwrap();
                assert!(valid);

                // Test with wrong message
                let wrong_message = b"Wrong message";
                let invalid =
                    verify_signature(&pk, wrong_message, &signature, SignatureAlgorithm::MlDsa44)
                        .unwrap();
                assert!(!invalid);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn test_sign_verify_mldsa65() {
        // Run in thread with larger stack to avoid ML-DSA stack overflow
        std::thread::Builder::new()
            .stack_size(TEST_STACK_SIZE)
            .spawn(|| {
                let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa65).unwrap();
                let message = b"Test message for signing";

                let signature = sign_data(&sk, message, SignatureAlgorithm::MlDsa65).unwrap();
                assert_eq!(
                    signature.len(),
                    SignatureAlgorithm::MlDsa65.signature_size()
                );

                let valid = verify_signature(&pk, message, &signature, SignatureAlgorithm::MlDsa65)
                    .unwrap();
                assert!(valid);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn test_sign_verify_mldsa87() {
        // Run in thread with larger stack to avoid ML-DSA stack overflow
        std::thread::Builder::new()
            .stack_size(TEST_STACK_SIZE)
            .spawn(|| {
                let (sk, pk) = generate_signing_keypair(SignatureAlgorithm::MlDsa87).unwrap();
                let message = b"Test message for signing";

                let signature = sign_data(&sk, message, SignatureAlgorithm::MlDsa87).unwrap();
                assert_eq!(
                    signature.len(),
                    SignatureAlgorithm::MlDsa87.signature_size()
                );

                let valid = verify_signature(&pk, message, &signature, SignatureAlgorithm::MlDsa87)
                    .unwrap();
                assert!(valid);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn test_signature_keypair_wipe() {
        // Run in thread with larger stack to avoid ML-DSA stack overflow
        std::thread::Builder::new()
            .stack_size(TEST_STACK_SIZE)
            .spawn(|| {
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
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
