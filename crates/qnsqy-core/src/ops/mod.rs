//! Encryption and decryption operations
//!
//! This module provides the core encrypt/decrypt functionality.

pub mod decrypt;
pub mod encrypt;
pub mod rekey;
pub mod shred;

pub use decrypt::{decrypt, DecryptOptions, DecryptProgress};
pub use encrypt::{encrypt, EncryptOptions, EncryptProgress};
pub use rekey::{rekey, RekeyOptions, RekeyProgress};
pub use shred::{detect_storage_type, secure_delete, ShredOptions, StorageType};
