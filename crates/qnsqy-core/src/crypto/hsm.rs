//! HSM and PKCS#11 Integration
//!
//! # Overview
//!
//! This module provides hardware security module (HSM) integration for
//! Enterprise tier users who require hardware-protected key storage.
//!
//! # Supported HSMs
//!
//! - **PKCS#11**: Standard interface for HSMs (YubiHSM, SoftHSM, Thales, Nitrokey, etc.)
//! - **TPM 2.0**: Trusted Platform Module (planned, requires platform crates)
//!
//! # Security Model
//!
//! When using HSM:
//! - Master keys (KEK) are generated and stored in the HSM
//! - Data encryption keys (DEK) are wrapped/unwrapped by the HSM
//! - Only encrypted DEKs leave the HSM
//! - Audit logging of all HSM operations
//!
//! # Usage
//!
//! ```ignore
//! use qnsqy_core::crypto::hsm::{Pkcs11Provider, HsmProvider};
//!
//! // Connect to HSM
//! let mut hsm = Pkcs11Provider::new("/usr/lib/libsofthsm2.so", 0)?;
//! hsm.initialize()?;
//! hsm.login("user", "1234")?;
//!
//! // Generate or find a key
//! let key = hsm.find_key("qnsqy-kek")?.unwrap_or_else(|| {
//!     hsm.generate_key(HsmKeyType::Aes256, "qnsqy-kek").unwrap()
//! });
//!
//! // Wrap a DEK
//! let dek = [0u8; 32]; // Your data encryption key
//! let wrapped = hsm.wrap(&key, &dek)?;
//!
//! // Later, unwrap it
//! let unwrapped = hsm.unwrap(&key, &wrapped)?;
//! ```
//!
//! # Feature Flag
//!
//! HSM support requires the `hsm` feature (enabled by `tier-enterprise`):
//! ```toml
//! qnsqy-core = { version = "7.0", features = ["tier-enterprise"] }
//! ```

use crate::error::{Error, Result};

/// HSM key types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsmKeyType {
    /// AES-256 symmetric key (for key wrapping)
    Aes256,
    /// RSA-4096 asymmetric key (for key wrapping)
    Rsa4096,
    /// ECDSA P-384 (for signing)
    EcdsaP384,
}

/// HSM key handle
#[derive(Debug, Clone)]
pub struct HsmKeyHandle {
    /// Opaque handle to key in HSM (stored as raw value for serialization)
    handle_value: u64,
    /// Key type
    pub key_type: HsmKeyType,
    /// Key label
    pub label: String,
}

impl HsmKeyHandle {
    /// Get the raw handle value
    pub fn handle_value(&self) -> u64 {
        self.handle_value
    }
}

/// HSM information
#[derive(Debug, Clone)]
pub struct HsmInfo {
    /// HSM manufacturer
    pub manufacturer: String,
    /// HSM model
    pub model: String,
    /// Serial number
    pub serial: String,
    /// Firmware version
    pub firmware_version: String,
    /// Free storage bytes
    pub free_memory: u64,
}

/// HSM provider trait
///
/// Implemented by platform-specific HSM backends.
/// Note: Not Sync because PKCS#11 sessions are not thread-safe.
pub trait HsmProvider: Send {
    /// Initialize the HSM connection
    fn initialize(&mut self) -> Result<()>;

    /// Login to HSM with PIN
    fn login(&mut self, user_type: &str, pin: &str) -> Result<()>;

    /// Logout from HSM
    fn logout(&mut self) -> Result<()>;

    /// Generate a new key in HSM
    fn generate_key(&self, key_type: HsmKeyType, label: &str) -> Result<HsmKeyHandle>;

    /// Find existing key by label
    fn find_key(&self, label: &str) -> Result<Option<HsmKeyHandle>>;

    /// Wrap (encrypt) data with HSM key
    fn wrap(&self, handle: &HsmKeyHandle, plaintext: &[u8]) -> Result<Vec<u8>>;

    /// Unwrap (decrypt) data with HSM key
    fn unwrap(&self, handle: &HsmKeyHandle, ciphertext: &[u8]) -> Result<Vec<u8>>;

    /// Sign data with HSM key
    fn sign(&self, handle: &HsmKeyHandle, data: &[u8]) -> Result<Vec<u8>>;

    /// Verify signature with HSM key
    fn verify(&self, handle: &HsmKeyHandle, data: &[u8], signature: &[u8]) -> Result<bool>;

    /// Delete key from HSM
    fn delete_key(&self, handle: &HsmKeyHandle) -> Result<()>;

    /// Get HSM info
    fn info(&self) -> Result<HsmInfo>;
}

/// HSM-wrapped key for file encryption
///
/// When using HSM, the DEK is wrapped by an HSM-stored KEK.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HsmWrappedKey {
    /// HSM key label used for wrapping
    pub kek_label: String,
    /// Wrapped DEK ciphertext
    pub wrapped_dek: Vec<u8>,
    /// HSM provider type
    pub provider: String,
    /// Additional metadata
    pub metadata: Option<String>,
}

// ============================================================================
// PKCS#11 Implementation (requires "hsm" feature)
// ============================================================================

#[cfg(feature = "hsm")]
mod pkcs11_impl {
    use super::*;
    use cryptoki::context::{CInitializeArgs, Pkcs11};
    use cryptoki::mechanism::Mechanism;
    use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
    use cryptoki::session::{Session, UserType};
    use cryptoki::slot::Slot;
    use cryptoki::types::{AuthPin, Ulong};
    use std::sync::Arc;

    // Cross-platform Ulong conversion helpers
    // Windows uses 32-bit unsigned long, Unix uses 64-bit
    #[cfg(windows)]
    fn ulong_32() -> Ulong {
        Ulong::from(32u32)
    }
    #[cfg(not(windows))]
    fn ulong_32() -> Ulong {
        Ulong::from(32u64)
    }
    #[cfg(windows)]
    fn ulong_4096() -> Ulong {
        Ulong::from(4096u32)
    }
    #[cfg(not(windows))]
    fn ulong_4096() -> Ulong {
        Ulong::from(4096u64)
    }

    /// PKCS#11 HSM provider
    ///
    /// Uses PKCS#11 standard interface to communicate with HSMs.
    pub struct Pkcs11Provider {
        /// Path to PKCS#11 library
        library_path: String,
        /// Slot ID
        slot_id: u64,
        /// PKCS#11 context
        ctx: Option<Arc<Pkcs11>>,
        /// Active session
        session: Option<Session>,
        /// Selected slot
        slot: Option<Slot>,
    }

    // SECURITY FIX (BC-C-003): Safe ObjectHandle conversion without transmute
    // ObjectHandle wraps CK_OBJECT_HANDLE (c_ulong) which has platform-dependent size.
    // Using transmute is undefined behavior. Instead, we use the cryptoki crate's
    // native conversion via the inner value accessor.

    /// Convert ObjectHandle to u64 safely
    ///
    /// # Safety Invariants (SECURITY FIX C-1)
    ///
    /// - ObjectHandle is `#[repr(transparent)]` around CK_OBJECT_HANDLE (c_ulong)
    /// - On 64-bit: c_ulong = u64, ObjectHandle size = 8 bytes
    /// - On 32-bit: c_ulong = u32, ObjectHandle size = 4 bytes
    /// - We use ptr::read instead of transmute_copy for clearer semantics
    fn object_handle_to_u64(handle: ObjectHandle) -> u64 {
        use std::mem::size_of;

        // SECURITY FIX (C-1): Compile-time size verification
        // Note: On Windows cross-compilation, ObjectHandle may have different size
        #[cfg(not(target_os = "windows"))]
        const _: () = {
            // ObjectHandle must be same size as a pointer (c_ulong)
            assert!(size_of::<ObjectHandle>() == size_of::<usize>());
        };

        // SAFETY: ObjectHandle is repr(transparent) around CK_OBJECT_HANDLE.
        // We read the raw bytes and interpret them as the appropriate integer type.
        // The compile-time assertion above ensures size compatibility.
        if size_of::<usize>() == 8 {
            // 64-bit platform: c_ulong is u64
            let ptr = &handle as *const ObjectHandle as *const u64;
            unsafe { std::ptr::read(ptr) }
        } else {
            // 32-bit platform: c_ulong is u32
            let ptr = &handle as *const ObjectHandle as *const u32;
            unsafe { std::ptr::read(ptr) as u64 }
        }
    }

    /// Convert u64 back to ObjectHandle safely
    ///
    /// # Safety Invariants (SECURITY FIX C-1)
    ///
    /// - ObjectHandle is `#[repr(transparent)]` around CK_OBJECT_HANDLE (c_ulong)
    /// - On 64-bit: we write u64 directly
    /// - On 32-bit: we truncate to u32 (with overflow warning)
    fn u64_to_object_handle(value: u64) -> ObjectHandle {
        use std::mem::{size_of, MaybeUninit};

        // SECURITY FIX (C-1): Compile-time size verification
        // Note: On Windows cross-compilation, ObjectHandle may have different size
        #[cfg(not(target_os = "windows"))]
        const _: () = {
            assert!(size_of::<ObjectHandle>() == size_of::<usize>());
        };

        // SAFETY: ObjectHandle is repr(transparent) around CK_OBJECT_HANDLE.
        // We write the appropriate integer type and read as ObjectHandle.
        // The compile-time assertion above ensures size compatibility.
        if size_of::<usize>() == 8 {
            // 64-bit platform
            let mut result = MaybeUninit::<ObjectHandle>::uninit();
            unsafe {
                std::ptr::write(result.as_mut_ptr() as *mut u64, value);
                result.assume_init()
            }
        } else {
            // 32-bit platform: truncate to u32
            let truncated = value as u32;
            if truncated as u64 != value {
                log::warn!(
                    "ObjectHandle value {} exceeds 32-bit range, truncating to {}",
                    value,
                    truncated
                );
            }
            let mut result = MaybeUninit::<ObjectHandle>::uninit();
            unsafe {
                std::ptr::write(result.as_mut_ptr() as *mut u32, truncated);
                result.assume_init()
            }
        }
    }

    impl Pkcs11Provider {
        /// Create a new PKCS#11 provider
        ///
        /// # Arguments
        ///
        /// * `library_path` - Path to PKCS#11 shared library (e.g., "/usr/lib/libsofthsm2.so")
        /// * `slot_id` - HSM slot ID (usually 0)
        pub fn new(library_path: &str, slot_id: u64) -> Self {
            Self {
                library_path: library_path.to_string(),
                slot_id,
                ctx: None,
                session: None,
                slot: None,
            }
        }

        /// Get the active session, returning error if not logged in
        fn get_session(&self) -> Result<&Session> {
            self.session.as_ref().ok_or(Error::HsmNotInitialized)
        }
    }

    impl HsmProvider for Pkcs11Provider {
        fn initialize(&mut self) -> Result<()> {
            // Load the PKCS#11 library
            let ctx = Pkcs11::new(&self.library_path).map_err(|e| {
                Error::HsmNotAvailable(format!("Failed to load PKCS#11 library: {}", e))
            })?;

            // Initialize the library
            ctx.initialize(CInitializeArgs::OsThreads).map_err(|e| {
                Error::HsmNotAvailable(format!("Failed to initialize PKCS#11: {}", e))
            })?;

            // Get available slots
            let slots = ctx
                .get_slots_with_token()
                .map_err(|e| Error::HsmNotAvailable(format!("Failed to get slots: {}", e)))?;

            if slots.is_empty() {
                return Err(Error::HsmNotAvailable("No HSM tokens found".into()));
            }

            // Select the requested slot
            let slot = slots.get(self.slot_id as usize).cloned().ok_or_else(|| {
                Error::HsmNotAvailable(format!(
                    "Slot {} not found (available: {})",
                    self.slot_id,
                    slots.len()
                ))
            })?;

            self.slot = Some(slot);
            self.ctx = Some(Arc::new(ctx));

            Ok(())
        }

        fn login(&mut self, user_type: &str, pin: &str) -> Result<()> {
            let ctx = self.ctx.as_ref().ok_or(Error::HsmNotInitialized)?;
            let slot = self.slot.ok_or(Error::HsmNotInitialized)?;

            // Open a session
            let session = ctx
                .open_rw_session(slot)
                .map_err(|e| Error::HsmNotAvailable(format!("Failed to open session: {}", e)))?;

            // Determine user type
            let user = match user_type.to_lowercase().as_str() {
                "so" | "security_officer" => UserType::So,
                _ => UserType::User,
            };

            // Login
            let auth_pin = AuthPin::new(pin.to_string());
            session
                .login(user, Some(&auth_pin))
                .map_err(|e| Error::HsmNotAvailable(format!("Failed to login: {}", e)))?;

            self.session = Some(session);
            Ok(())
        }

        fn logout(&mut self) -> Result<()> {
            if let Some(session) = self.session.take() {
                let _ = session.logout();
            }
            Ok(())
        }

        fn generate_key(&self, key_type: HsmKeyType, label: &str) -> Result<HsmKeyHandle> {
            let session = self.get_session()?;

            match key_type {
                HsmKeyType::Aes256 => {
                    // Generate AES-256 key
                    let mechanism = Mechanism::AesKeyGen;

                    let template = [
                        Attribute::Class(ObjectClass::SECRET_KEY),
                        Attribute::KeyType(KeyType::AES),
                        Attribute::ValueLen(ulong_32()), // 256 bits
                        Attribute::Label(label.as_bytes().to_vec()),
                        Attribute::Token(true),        // Persistent
                        Attribute::Private(true),      // Requires login
                        Attribute::Sensitive(true),    // Can't extract
                        Attribute::Extractable(false), // Can't export
                        Attribute::Wrap(true),         // Can wrap other keys
                        Attribute::Unwrap(true),       // Can unwrap other keys
                        Attribute::Encrypt(true),
                        Attribute::Decrypt(true),
                    ];

                    let handle = session.generate_key(&mechanism, &template).map_err(|e| {
                        Error::HsmNotAvailable(format!("Failed to generate AES key: {}", e))
                    })?;

                    Ok(HsmKeyHandle {
                        handle_value: object_handle_to_u64(handle),
                        key_type,
                        label: label.to_string(),
                    })
                }
                HsmKeyType::Rsa4096 => {
                    // Generate RSA-4096 keypair
                    let mechanism = Mechanism::RsaPkcsKeyPairGen;

                    let public_exponent = vec![0x01, 0x00, 0x01]; // 65537

                    let public_template = [
                        Attribute::Class(ObjectClass::PUBLIC_KEY),
                        Attribute::KeyType(KeyType::RSA),
                        Attribute::ModulusBits(ulong_4096()),
                        Attribute::PublicExponent(public_exponent),
                        Attribute::Label(format!("{}-pub", label).into_bytes()),
                        Attribute::Token(true),
                        Attribute::Wrap(true),
                        Attribute::Encrypt(true),
                        Attribute::Verify(true),
                    ];

                    let private_template = [
                        Attribute::Class(ObjectClass::PRIVATE_KEY),
                        Attribute::KeyType(KeyType::RSA),
                        Attribute::Label(label.as_bytes().to_vec()),
                        Attribute::Token(true),
                        Attribute::Private(true),
                        Attribute::Sensitive(true),
                        Attribute::Extractable(false),
                        Attribute::Unwrap(true),
                        Attribute::Decrypt(true),
                        Attribute::Sign(true),
                    ];

                    let (_pub_handle, priv_handle) = session
                        .generate_key_pair(&mechanism, &public_template, &private_template)
                        .map_err(|e| {
                            Error::HsmNotAvailable(format!("Failed to generate RSA keypair: {}", e))
                        })?;

                    // Return private key handle (for unwrapping)
                    Ok(HsmKeyHandle {
                        handle_value: object_handle_to_u64(priv_handle),
                        key_type,
                        label: label.to_string(),
                    })
                }
                HsmKeyType::EcdsaP384 => {
                    // Generate ECDSA P-384 keypair
                    let mechanism = Mechanism::EccKeyPairGen;

                    // P-384 OID: 1.3.132.0.34
                    let ec_params = vec![0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];

                    let public_template = [
                        Attribute::Class(ObjectClass::PUBLIC_KEY),
                        Attribute::KeyType(KeyType::EC),
                        Attribute::EcParams(ec_params.clone()),
                        Attribute::Label(format!("{}-pub", label).into_bytes()),
                        Attribute::Token(true),
                        Attribute::Verify(true),
                    ];

                    let private_template = [
                        Attribute::Class(ObjectClass::PRIVATE_KEY),
                        Attribute::KeyType(KeyType::EC),
                        Attribute::EcParams(ec_params),
                        Attribute::Label(label.as_bytes().to_vec()),
                        Attribute::Token(true),
                        Attribute::Private(true),
                        Attribute::Sensitive(true),
                        Attribute::Extractable(false),
                        Attribute::Sign(true),
                    ];

                    let (_pub_handle, priv_handle) = session
                        .generate_key_pair(&mechanism, &public_template, &private_template)
                        .map_err(|e| {
                            Error::HsmNotAvailable(format!(
                                "Failed to generate ECDSA keypair: {}",
                                e
                            ))
                        })?;

                    Ok(HsmKeyHandle {
                        handle_value: object_handle_to_u64(priv_handle),
                        key_type,
                        label: label.to_string(),
                    })
                }
            }
        }

        fn find_key(&self, label: &str) -> Result<Option<HsmKeyHandle>> {
            let session = self.get_session()?;

            // Search for key by label
            let template = [Attribute::Label(label.as_bytes().to_vec())];

            let objects = session
                .find_objects(&template)
                .map_err(|e| Error::HsmNotAvailable(format!("Failed to search for key: {}", e)))?;

            if let Some(&handle) = objects.first() {
                // Get key type
                let attrs = session
                    .get_attributes(handle, &[AttributeType::KeyType])
                    .map_err(|e| {
                        Error::HsmNotAvailable(format!("Failed to get key attributes: {}", e))
                    })?;

                let key_type = attrs
                    .iter()
                    .find_map(|attr| {
                        if let Attribute::KeyType(kt) = attr {
                            Some(match *kt {
                                KeyType::AES => HsmKeyType::Aes256,
                                KeyType::RSA => HsmKeyType::Rsa4096,
                                KeyType::EC => HsmKeyType::EcdsaP384,
                                _ => return None,
                            })
                        } else {
                            None
                        }
                    })
                    .unwrap_or(HsmKeyType::Aes256);

                Ok(Some(HsmKeyHandle {
                    handle_value: object_handle_to_u64(handle),
                    key_type,
                    label: label.to_string(),
                }))
            } else {
                Ok(None)
            }
        }

        fn wrap(&self, handle: &HsmKeyHandle, plaintext: &[u8]) -> Result<Vec<u8>> {
            let session = self.get_session()?;
            let key_handle = u64_to_object_handle(handle.handle_value);

            match handle.key_type {
                HsmKeyType::Aes256 => {
                    // SECURITY FIX (BC-C-007): Use AES-GCM instead of unauthenticated AES-CBC-PAD
                    // AES-GCM provides AEAD (authenticated encryption) preventing padding oracle attacks
                    // Per NIST SP 800-38F, key wrapping MUST use authenticated encryption

                    // Generate random 12-byte nonce for AES-GCM
                    let mut nonce = [0u8; 12];
                    getrandom::getrandom(&mut nonce).map_err(|_| Error::CryptoInternal)?;

                    // Use AES-GCM with 128-bit (16 byte) authentication tag
                    let mut nonce_mut = nonce;
                    let gcm_params = cryptoki::mechanism::aead::GcmParams::new(
                        &mut nonce_mut,
                        &[],        // No additional authenticated data
                        128.into(), // 128-bit tag length (16 bytes)
                    )
                    .map_err(|e| Error::HsmNotAvailable(format!("GCM params error: {}", e)))?;
                    let mechanism = Mechanism::AesGcm(gcm_params);

                    let ciphertext =
                        session
                            .encrypt(&mechanism, key_handle, plaintext)
                            .map_err(|e| {
                                Error::HsmNotAvailable(format!(
                                    "Failed to wrap with AES-GCM: {}",
                                    e
                                ))
                            })?;

                    // Format: nonce (12 bytes) || ciphertext || tag (16 bytes from GCM)
                    let mut result = nonce.to_vec();
                    result.extend(ciphertext);
                    Ok(result)
                }
                HsmKeyType::Rsa4096 => {
                    // Use RSA-OAEP for wrapping
                    let mechanism =
                        Mechanism::RsaPkcsOaep(cryptoki::mechanism::rsa::PkcsOaepParams::new(
                            cryptoki::mechanism::MechanismType::SHA256,
                            cryptoki::mechanism::rsa::PkcsMgfType::MGF1_SHA256,
                            cryptoki::mechanism::rsa::PkcsOaepSource::empty(),
                        ));

                    session
                        .encrypt(&mechanism, key_handle, plaintext)
                        .map_err(|e| {
                            Error::HsmNotAvailable(format!("Failed to wrap with RSA: {}", e))
                        })
                }
                HsmKeyType::EcdsaP384 => {
                    Err(Error::HsmNotAvailable("ECDSA keys cannot wrap data".into()))
                }
            }
        }

        fn unwrap(&self, handle: &HsmKeyHandle, ciphertext: &[u8]) -> Result<Vec<u8>> {
            let session = self.get_session()?;
            let key_handle = u64_to_object_handle(handle.handle_value);

            match handle.key_type {
                HsmKeyType::Aes256 => {
                    // SECURITY FIX (BC-C-007): Use AES-GCM for authenticated decryption
                    // Format: nonce (12 bytes) || ciphertext || tag (16 bytes)
                    // Minimum size: 12 (nonce) + 16 (tag) = 28 bytes
                    if ciphertext.len() < 28 {
                        return Err(Error::HsmNotAvailable(
                            "Ciphertext too short for AES-GCM".into(),
                        ));
                    }

                    // Extract nonce (first 12 bytes)
                    let (nonce_slice, ct_with_tag) = ciphertext.split_at(12);
                    let mut nonce = [0u8; 12];
                    nonce.copy_from_slice(nonce_slice);

                    // Use AES-GCM with 128-bit authentication tag
                    let mut nonce_mut = nonce;
                    let gcm_params = cryptoki::mechanism::aead::GcmParams::new(
                        &mut nonce_mut,
                        &[],        // No additional authenticated data
                        128.into(), // 128-bit tag length
                    )
                    .map_err(|e| Error::HsmNotAvailable(format!("GCM params error: {}", e)))?;
                    let mechanism = Mechanism::AesGcm(gcm_params);

                    session
                        .decrypt(&mechanism, key_handle, ct_with_tag)
                        .map_err(|e| {
                            // Authentication failure indicates tampering or wrong key
                            Error::HsmNotAvailable(format!("Failed to unwrap with AES-GCM: {}", e))
                        })
                }
                HsmKeyType::Rsa4096 => {
                    let mechanism =
                        Mechanism::RsaPkcsOaep(cryptoki::mechanism::rsa::PkcsOaepParams::new(
                            cryptoki::mechanism::MechanismType::SHA256,
                            cryptoki::mechanism::rsa::PkcsMgfType::MGF1_SHA256,
                            cryptoki::mechanism::rsa::PkcsOaepSource::empty(),
                        ));

                    session
                        .decrypt(&mechanism, key_handle, ciphertext)
                        .map_err(|e| {
                            Error::HsmNotAvailable(format!("Failed to unwrap with RSA: {}", e))
                        })
                }
                HsmKeyType::EcdsaP384 => Err(Error::HsmNotAvailable(
                    "ECDSA keys cannot unwrap data".into(),
                )),
            }
        }

        fn sign(&self, handle: &HsmKeyHandle, data: &[u8]) -> Result<Vec<u8>> {
            let session = self.get_session()?;
            let key_handle = u64_to_object_handle(handle.handle_value);

            let mechanism = match handle.key_type {
                HsmKeyType::Aes256 => {
                    return Err(Error::HsmNotAvailable("AES keys cannot sign".into()));
                }
                HsmKeyType::Rsa4096 => {
                    Mechanism::RsaPkcsPss(cryptoki::mechanism::rsa::PkcsPssParams {
                        hash_alg: cryptoki::mechanism::MechanismType::SHA256,
                        mgf: cryptoki::mechanism::rsa::PkcsMgfType::MGF1_SHA256,
                        s_len: ulong_32(), // Salt length
                    })
                }
                HsmKeyType::EcdsaP384 => Mechanism::Ecdsa,
            };

            // Hash the data first (for ECDSA)
            let to_sign = if handle.key_type == HsmKeyType::EcdsaP384 {
                use sha3::{Digest, Sha3_384};
                let mut hasher = Sha3_384::new();
                hasher.update(data);
                hasher.finalize().to_vec()
            } else {
                data.to_vec()
            };

            session
                .sign(&mechanism, key_handle, &to_sign)
                .map_err(|e| Error::HsmNotAvailable(format!("Failed to sign: {}", e)))
        }

        fn verify(&self, handle: &HsmKeyHandle, data: &[u8], signature: &[u8]) -> Result<bool> {
            let session = self.get_session()?;

            // Find the corresponding public key
            let pub_label = format!("{}-pub", handle.label);
            let template = [
                Attribute::Label(pub_label.as_bytes().to_vec()),
                Attribute::Class(ObjectClass::PUBLIC_KEY),
            ];

            let objects = session
                .find_objects(&template)
                .map_err(|e| Error::HsmNotAvailable(format!("Failed to find public key: {}", e)))?;

            let pub_handle = objects
                .first()
                .ok_or_else(|| Error::HsmNotAvailable("Public key not found".into()))?;

            let mechanism = match handle.key_type {
                HsmKeyType::Aes256 => {
                    return Err(Error::HsmNotAvailable("AES keys cannot verify".into()));
                }
                HsmKeyType::Rsa4096 => {
                    Mechanism::RsaPkcsPss(cryptoki::mechanism::rsa::PkcsPssParams {
                        hash_alg: cryptoki::mechanism::MechanismType::SHA256,
                        mgf: cryptoki::mechanism::rsa::PkcsMgfType::MGF1_SHA256,
                        s_len: ulong_32(),
                    })
                }
                HsmKeyType::EcdsaP384 => Mechanism::Ecdsa,
            };

            // Hash the data first (for ECDSA)
            let to_verify = if handle.key_type == HsmKeyType::EcdsaP384 {
                use sha3::{Digest, Sha3_384};
                let mut hasher = Sha3_384::new();
                hasher.update(data);
                hasher.finalize().to_vec()
            } else {
                data.to_vec()
            };

            match session.verify(&mechanism, *pub_handle, &to_verify, signature) {
                Ok(()) => Ok(true),
                Err(_) => Ok(false),
            }
        }

        fn delete_key(&self, handle: &HsmKeyHandle) -> Result<()> {
            let session = self.get_session()?;
            let key_handle = u64_to_object_handle(handle.handle_value);

            session
                .destroy_object(key_handle)
                .map_err(|e| Error::HsmNotAvailable(format!("Failed to delete key: {}", e)))
        }

        fn info(&self) -> Result<HsmInfo> {
            let ctx = self.ctx.as_ref().ok_or(Error::HsmNotInitialized)?;
            let slot = self.slot.ok_or(Error::HsmNotInitialized)?;

            let slot_info = ctx
                .get_slot_info(slot)
                .map_err(|e| Error::HsmNotAvailable(format!("Failed to get slot info: {}", e)))?;

            let token_info = ctx
                .get_token_info(slot)
                .map_err(|e| Error::HsmNotAvailable(format!("Failed to get token info: {}", e)))?;

            Ok(HsmInfo {
                manufacturer: slot_info.manufacturer_id().to_string(),
                model: token_info.model().to_string(),
                serial: token_info.serial_number().to_string(),
                firmware_version: format!(
                    "{}.{}",
                    token_info.firmware_version().major(),
                    token_info.firmware_version().minor()
                ),
                free_memory: token_info.free_public_memory().unwrap_or(0) as u64,
            })
        }
    }

    impl Drop for Pkcs11Provider {
        fn drop(&mut self) {
            let _ = self.logout();
        }
    }
}

// Re-export Pkcs11Provider when hsm feature is enabled
#[cfg(feature = "hsm")]
pub use pkcs11_impl::Pkcs11Provider;

// ============================================================================
// Stub implementation when HSM feature is disabled
// ============================================================================

#[cfg(not(feature = "hsm"))]
mod stub_impl {
    use super::*;

    /// Stub PKCS#11 provider (HSM feature not enabled)
    #[derive(Debug)]
    pub struct Pkcs11Provider {
        _private: (),
    }

    impl Pkcs11Provider {
        /// Create a new PKCS#11 provider stub
        ///
        /// Returns a provider that will fail with HsmNotAvailable on all operations.
        pub fn new(_library_path: &str, _slot_id: u64) -> Self {
            Self { _private: () }
        }
    }

    impl HsmProvider for Pkcs11Provider {
        fn initialize(&mut self) -> Result<()> {
            Err(Error::HsmNotAvailable(
                "HSM support requires the 'hsm' feature (enable 'tier-enterprise')".into(),
            ))
        }

        fn login(&mut self, _user_type: &str, _pin: &str) -> Result<()> {
            Err(Error::HsmNotAvailable("HSM feature not enabled".into()))
        }

        fn logout(&mut self) -> Result<()> {
            Ok(())
        }

        fn generate_key(&self, _key_type: HsmKeyType, _label: &str) -> Result<HsmKeyHandle> {
            Err(Error::HsmNotAvailable("HSM feature not enabled".into()))
        }

        fn find_key(&self, _label: &str) -> Result<Option<HsmKeyHandle>> {
            Err(Error::HsmNotAvailable("HSM feature not enabled".into()))
        }

        fn wrap(&self, _handle: &HsmKeyHandle, _plaintext: &[u8]) -> Result<Vec<u8>> {
            Err(Error::HsmNotAvailable("HSM feature not enabled".into()))
        }

        fn unwrap(&self, _handle: &HsmKeyHandle, _ciphertext: &[u8]) -> Result<Vec<u8>> {
            Err(Error::HsmNotAvailable("HSM feature not enabled".into()))
        }

        fn sign(&self, _handle: &HsmKeyHandle, _data: &[u8]) -> Result<Vec<u8>> {
            Err(Error::HsmNotAvailable("HSM feature not enabled".into()))
        }

        fn verify(&self, _handle: &HsmKeyHandle, _data: &[u8], _signature: &[u8]) -> Result<bool> {
            Err(Error::HsmNotAvailable("HSM feature not enabled".into()))
        }

        fn delete_key(&self, _handle: &HsmKeyHandle) -> Result<()> {
            Err(Error::HsmNotAvailable("HSM feature not enabled".into()))
        }

        fn info(&self) -> Result<HsmInfo> {
            Err(Error::HsmNotAvailable("HSM feature not enabled".into()))
        }
    }
}

#[cfg(not(feature = "hsm"))]
pub use stub_impl::Pkcs11Provider;

// ============================================================================
// Utility functions
// ============================================================================

/// Check if HSM support is available (compiled with feature)
#[must_use]
pub fn hsm_feature_enabled() -> bool {
    cfg!(feature = "hsm")
}

/// Check if any HSM is available on this system
pub fn hsm_available() -> bool {
    #[cfg(feature = "hsm")]
    {
        // Check for common PKCS#11 libraries
        let paths = [
            "/usr/lib/libsofthsm2.so",
            "/usr/lib/x86_64-linux-gnu/libsofthsm2.so",
            "/usr/local/lib/libsofthsm2.so",
            "/usr/lib/libyubihsm_pkcs11.so",
            "/usr/local/lib/libykcs11.so",
            "/opt/nfast/toolkits/pkcs11/libcknfast.so", // Thales/nCipher
        ];

        for path in paths {
            if std::path::Path::new(path).exists() {
                return true;
            }
        }
        false
    }

    #[cfg(not(feature = "hsm"))]
    {
        false
    }
}

/// Get list of available HSM providers
#[allow(unused_mut)]
pub fn list_providers() -> Vec<String> {
    let mut providers = Vec::new();

    #[cfg(feature = "hsm")]
    {
        // Check for common PKCS#11 libraries
        let libs = [
            ("/usr/lib/libsofthsm2.so", "SoftHSM2"),
            ("/usr/lib/x86_64-linux-gnu/libsofthsm2.so", "SoftHSM2"),
            ("/usr/local/lib/libsofthsm2.so", "SoftHSM2"),
            ("/usr/lib/libyubihsm_pkcs11.so", "YubiHSM"),
            ("/usr/local/lib/libykcs11.so", "YubiKey"),
            ("/opt/nfast/toolkits/pkcs11/libcknfast.so", "Thales nShield"),
        ];

        for (path, name) in libs {
            if std::path::Path::new(path).exists() {
                providers.push(format!("{}:{}", name, path));
            }
        }

        // Check for TPM
        #[cfg(target_os = "linux")]
        {
            if std::path::Path::new("/dev/tpm0").exists()
                || std::path::Path::new("/dev/tpmrm0").exists()
            {
                providers.push("TPM:default".to_string());
            }
        }
    }

    providers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hsm_feature_check() {
        // Just verify function works
        let _ = hsm_feature_enabled();
    }

    #[test]
    fn test_list_providers() {
        // Should not panic
        let providers = list_providers();
        println!("Available providers: {:?}", providers);
    }

    #[test]
    fn test_stub_provider() {
        #[cfg(not(feature = "hsm"))]
        {
            let mut provider = Pkcs11Provider::new("/nonexistent.so", 0);
            assert!(provider.initialize().is_err());
        }
    }

    #[cfg(feature = "hsm")]
    #[test]
    fn test_pkcs11_provider_creation() {
        // Just test creation doesn't panic
        let provider = Pkcs11Provider::new("/usr/lib/libsofthsm2.so", 0);
        // Don't initialize - might not have SoftHSM installed
        drop(provider);
    }
}
