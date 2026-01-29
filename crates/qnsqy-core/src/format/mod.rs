//! File format definitions for QNSQY encrypted files
//!
//! # File Format Structure
//!
//! ```text
//! +----------------------+
//! | Fixed Header (128B)  |
//! +----------------------+
//! | Encrypted Header     |
//! | (variable length)    |
//! +----------------------+
//! | Header MAC (32B)     |
//! +----------------------+
//! | Data Marker (4B)     |
//! +----------------------+
//! | Encrypted Chunks     |
//! | (ciphertext + tag)   |
//! +----------------------+
//! | Signature (optional) |
//! +----------------------+
//! ```
//!
//! # Version History
//!
//! - v6: Current version with post-quantum support

pub mod chunk;
pub mod header;
pub mod merkle;
pub mod padding;

pub use self::chunk::{select_chunk_size, validate_chunk_size, ChunkInfo};
pub use self::header::{
    EncryptedHeaderContents, FixedHeader, SignatureBlock, DATA_MARKER, FIXED_HEADER_SIZE,
    FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR, MAGIC, TAG_AES_256_GCM, TAG_ARGON2ID, TAG_BLAKE3,
    TAG_HKDF_SHA3_256, TAG_ML_DSA_44, TAG_ML_DSA_65, TAG_ML_DSA_87, TAG_ML_KEM_1024,
    TAG_ML_KEM_1024_X25519, TAG_ML_KEM_768, TAG_NONE, TAG_XCHACHA20_POLY1305, TAG_ZSTD,
    TIER_ENTERPRISE, TIER_FREE, TIER_PRO,
};
pub use self::merkle::MerkleTree;
pub use self::padding::{padded_size, padding_bytes, PaddingMode};
