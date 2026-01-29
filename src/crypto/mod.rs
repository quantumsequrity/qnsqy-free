//! Cryptographic primitives for QNSQY
//!
//! This module provides:
//! - Random number generation (`random`)
//! - Argon2id password hashing (`argon2`)
//! - HKDF key derivation (`hkdf`)
//! - AEAD encryption/decryption (`aead`)
//! - Key commitment and confirmation (`commitment`)
//! - Post-quantum KEM (`kem`)
//! - Post-quantum signatures (`sign`)
//! - Data Encryption Key management (`dek`)
//!
//! # Security
//!
//! All cryptographic operations in this module:
//! - Use constant-time comparisons for secrets
//! - Wipe sensitive data after use
//! - Use proper nonce derivation (never random per-chunk)
//! - Validate all inputs before use

pub mod aead;
pub mod argon2;
pub mod commitment;
pub mod dek;
pub mod hkdf;
pub mod kem;
pub mod random;
pub mod shamir;
pub mod sign;

pub use self::aead::{build_chunk_aad, AeadAlgorithm, AeadContext};
pub use self::argon2::{check_memory_available, derive_master_secret, Argon2Config};
pub use self::commitment::{compute_key_commitment, verify_key_commitment, ConfirmationBlock};
pub use self::dek::{generate_dek, rewrap_dek, unwrap_dek, wrap_dek, WRAPPED_DEK_SIZE};
pub use self::hkdf::{derive_chunk_nonce, derive_keys, DerivedKeys};
pub use self::kem::{decapsulate, encapsulate, KemAlgorithm, KemCiphertext};
pub use self::random::{generate_salt, random_bytes};
pub use self::sign::{hash_file_for_signing, sign_file, verify_file, SignatureAlgorithm};
