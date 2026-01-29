//! HSM (Hardware Security Module) / PKCS#11 support
//!
//! Provides integration with PKCS#11-compatible HSMs for Enterprise tier:
//! - Key generation inside HSM
//! - Key wrapping with HSM-protected keys
//! - Signing operations with HSM keys
//!
//! # Supported HSMs
//!
//! Any PKCS#11-compatible HSM should work, including:
//! - YubiHSM 2
//! - Thales Luna
//! - AWS CloudHSM
//! - SoftHSM (for testing)
//!
//! # Security Model
//!
//! HSM provides:
//! - FIPS 140-2/3 certified key storage
//! - Non-extractable private keys
//! - Hardware random number generation
//! - Tamper-evident/resistant packaging
//! - Audit logging of all operations
//!
//! # Usage
//!
//! ```ignore
//! use qnsqy_core::hardware::hsm::{HsmDevice, HsmSlot};
//!
//! // Initialize HSM
//! let hsm = HsmDevice::new("/usr/lib/softhsm/libsofthsm2.so")?;
//!
//! // Open session
//! let slot = hsm.open_slot(0, "1234")?; // slot 0, PIN 1234
//!
//! // Generate key in HSM
//! let key_handle = slot.generate_aes_key("qnsqy-master-key")?;
//!
//! // Wrap data encryption key
//! let wrapped_dek = slot.wrap_key(key_handle, &dek)?;
//! ```
//!
//! # Requirements
//!
//! - Enterprise tier license
//! - PKCS#11 library for your HSM
//! - Configured HSM with initialized slots

use crate::error::{Error, Result};
use std::path::Path;

#[cfg(feature = "hsm")]
use cryptoki::context::Pkcs11;
#[cfg(feature = "hsm")]
use cryptoki::object::ObjectHandle;
#[cfg(feature = "hsm")]
use cryptoki::session::Session;

/// Convert ObjectHandle to u64 safely
///
/// ObjectHandle::handle() is private in cryptoki v0.10.0, so we use ptr::read.
///
/// # Safety Invariants (SECURITY FIX C-1)
///
/// - ObjectHandle is `#[repr(transparent)]` around CK_OBJECT_HANDLE (c_ulong)
/// - On 64-bit: c_ulong = u64, ObjectHandle size = 8 bytes
/// - On 32-bit: c_ulong = u32, ObjectHandle size = 4 bytes
/// - We use ptr::read instead of transmute_copy for clearer semantics
#[cfg(feature = "hsm")]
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
/// ObjectHandle::new() is private in cryptoki v0.10.0, so we use ptr::read.
///
/// # Safety Invariants (SECURITY FIX C-1)
///
/// - ObjectHandle is `#[repr(transparent)]` around CK_OBJECT_HANDLE (c_ulong)
/// - On 64-bit: we write u64 directly
/// - On 32-bit: we truncate to u32 (with overflow warning)
#[cfg(feature = "hsm")]
fn u64_to_object_handle(value: u64) -> ObjectHandle {
    use std::mem::{size_of, MaybeUninit};

    // SECURITY FIX (C-1): Compile-time size verification
    // Note: On Windows cross-compilation, ObjectHandle may have different size
    // We handle both 32-bit and 64-bit cases below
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

/// HSM device handle
#[allow(dead_code)] // Fields used when hsm feature is enabled
pub struct HsmDevice {
    /// Path to PKCS#11 library
    library_path: String,
    /// Whether device is initialized
    initialized: bool,
    #[cfg(feature = "hsm")]
    context: Option<Pkcs11>,
}

/// HSM slot/session handle
#[allow(dead_code)] // Fields used when hsm feature is enabled
pub struct HsmSlot {
    /// Slot ID
    slot_id: u64,
    /// Session handle
    #[cfg(feature = "hsm")]
    session: Option<Session>,
}

/// HSM key handle
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)] // Fields used when hsm feature is enabled
pub struct HsmKeyHandle(u64);

impl HsmDevice {
    /// Create a new HSM device connection
    ///
    /// # Arguments
    ///
    /// * `library_path` - Path to PKCS#11 library (.so on Linux)
    ///
    /// # Example
    ///
    /// ```ignore
    /// // SoftHSM for testing
    /// let hsm = HsmDevice::new("/usr/lib/softhsm/libsofthsm2.so")?;
    ///
    /// // YubiHSM
    /// let hsm = HsmDevice::new("/usr/lib/libyubihsm_pkcs11.so")?;
    /// ```
    #[cfg(feature = "hsm")]
    pub fn new(library_path: impl AsRef<Path>) -> Result<Self> {
        use cryptoki::context::CInitializeArgs;

        let path = library_path.as_ref();
        if !path.exists() {
            return Err(Error::HsmError(format!(
                "PKCS#11 library not found: {}",
                path.display()
            )));
        }

        let pkcs11 = Pkcs11::new(path)
            .map_err(|e| Error::HsmError(format!("Failed to load PKCS#11 library: {}", e)))?;

        pkcs11
            .initialize(CInitializeArgs::OsThreads)
            .map_err(|e| Error::HsmError(format!("Failed to initialize PKCS#11: {}", e)))?;

        Ok(Self {
            library_path: path.to_string_lossy().to_string(),
            initialized: true,
            context: Some(pkcs11),
        })
    }

    /// Create a new HSM device connection (stub - requires `hsm` feature)
    #[cfg(not(feature = "hsm"))]
    pub fn new(library_path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            library_path: library_path.as_ref().to_string_lossy().to_string(),
            initialized: false,
        })
    }

    /// List available slots
    #[cfg(feature = "hsm")]
    pub fn list_slots(&self) -> Result<Vec<HsmSlotInfo>> {
        let ctx = self
            .context
            .as_ref()
            .ok_or_else(|| Error::HsmError("HSM not initialized".into()))?;

        let slots = ctx
            .get_slots_with_token()
            .map_err(|e| Error::HsmError(format!("Failed to list slots: {}", e)))?;

        let mut result = Vec::new();
        for slot in slots {
            let info = ctx
                .get_token_info(slot)
                .map_err(|e| Error::HsmError(format!("Failed to get slot info: {}", e)))?;

            result.push(HsmSlotInfo {
                slot_id: slot.id(),
                label: info.label().trim().to_string(),
                manufacturer: info.manufacturer_id().trim().to_string(),
                model: info.model().trim().to_string(),
                serial: info.serial_number().trim().to_string(),
                initialized: info.token_initialized(),
            });
        }

        Ok(result)
    }

    /// List available slots (stub - requires `hsm` feature)
    #[cfg(not(feature = "hsm"))]
    pub fn list_slots(&self) -> Result<Vec<HsmSlotInfo>> {
        Err(Error::HsmError(
            "HSM support not compiled in. Build with --features hsm".into(),
        ))
    }

    /// Open a session to a slot
    ///
    /// # Arguments
    ///
    /// * `slot_id` - Slot ID (index into available slots, usually 0)
    /// * `pin` - User PIN for authentication
    #[cfg(feature = "hsm")]
    pub fn open_slot(&self, slot_id: u64, pin: &str) -> Result<HsmSlot> {
        use cryptoki::session::UserType;
        use cryptoki::types::AuthPin;

        let ctx = self
            .context
            .as_ref()
            .ok_or_else(|| Error::HsmError("HSM not initialized".into()))?;

        // Get available slots and find the one by index
        let slots = ctx
            .get_slots_with_token()
            .map_err(|e| Error::HsmError(format!("Failed to get slots: {}", e)))?;

        let slot = slots.get(slot_id as usize).ok_or_else(|| {
            Error::HsmError(format!(
                "Slot {} not found (available: {})",
                slot_id,
                slots.len()
            ))
        })?;

        let session = ctx
            .open_rw_session(*slot)
            .map_err(|e| Error::HsmError(format!("Failed to open session: {}", e)))?;

        let auth_pin = AuthPin::new(pin.to_string());
        session
            .login(UserType::User, Some(&auth_pin))
            .map_err(|e| Error::HsmError(format!("Failed to login: {}", e)))?;

        Ok(HsmSlot {
            slot_id,
            session: Some(session),
        })
    }

    /// Open a session to a slot (stub - requires `hsm` feature)
    #[cfg(not(feature = "hsm"))]
    pub fn open_slot(&self, _slot_id: u64, _pin: &str) -> Result<HsmSlot> {
        Err(Error::HsmError("HSM support not compiled in".into()))
    }
}

impl Drop for HsmDevice {
    fn drop(&mut self) {
        #[cfg(feature = "hsm")]
        {
            if let Some(ctx) = self.context.take() {
                ctx.finalize();
            }
        }
    }
}

/// Information about an HSM slot
#[derive(Debug, Clone)]
pub struct HsmSlotInfo {
    /// Slot ID
    pub slot_id: u64,
    /// Token label
    pub label: String,
    /// Manufacturer
    pub manufacturer: String,
    /// Model
    pub model: String,
    /// Serial number
    pub serial: String,
    /// Whether token is initialized
    pub initialized: bool,
}

impl HsmSlot {
    /// Generate an AES-256 key in the HSM
    ///
    /// The key is generated inside the HSM and cannot be extracted.
    #[cfg(feature = "hsm")]
    pub fn generate_aes_key(&self, label: &str) -> Result<HsmKeyHandle> {
        use cryptoki::mechanism::Mechanism;
        use cryptoki::object::{Attribute, KeyType, ObjectClass};

        let session = self
            .session
            .as_ref()
            .ok_or_else(|| Error::HsmError("Session not open".into()))?;

        let template = vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::AES),
            Attribute::ValueLen(32.into()), // 256 bits
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Encrypt(true),
            Attribute::Decrypt(true),
            Attribute::Wrap(true),
            Attribute::Unwrap(true),
        ];

        let handle = session
            .generate_key(&Mechanism::AesKeyGen, &template)
            .map_err(|e| Error::HsmError(format!("Failed to generate key: {}", e)))?;

        Ok(HsmKeyHandle(object_handle_to_u64(handle)))
    }

    /// Generate an AES-256 key in the HSM (stub - requires `hsm` feature)
    #[cfg(not(feature = "hsm"))]
    pub fn generate_aes_key(&self, _label: &str) -> Result<HsmKeyHandle> {
        Err(Error::HsmError("HSM support not compiled in".into()))
    }

    /// Find an existing key by label
    #[cfg(feature = "hsm")]
    pub fn find_key(&self, label: &str) -> Result<Option<HsmKeyHandle>> {
        use cryptoki::object::{Attribute, ObjectClass};

        let session = self
            .session
            .as_ref()
            .ok_or_else(|| Error::HsmError("Session not open".into()))?;

        let template = vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::Label(label.as_bytes().to_vec()),
        ];

        let handles = session
            .find_objects(&template)
            .map_err(|e| Error::HsmError(format!("Failed to find key: {}", e)))?;

        Ok(handles
            .first()
            .map(|h| HsmKeyHandle(object_handle_to_u64(*h))))
    }

    /// Find an existing key by label (stub - requires `hsm` feature)
    #[cfg(not(feature = "hsm"))]
    pub fn find_key(&self, _label: &str) -> Result<Option<HsmKeyHandle>> {
        Err(Error::HsmError("HSM support not compiled in".into()))
    }

    /// Wrap a key using HSM key
    ///
    /// # Arguments
    ///
    /// * `wrapping_key` - HSM key handle for wrapping
    /// * `key_to_wrap` - Plaintext key to wrap
    ///
    /// # Returns
    ///
    /// IV + wrapped key
    #[cfg(feature = "hsm")]
    pub fn wrap_key(&self, wrapping_key: HsmKeyHandle, key_to_wrap: &[u8]) -> Result<Vec<u8>> {
        use cryptoki::mechanism::Mechanism;
        use cryptoki::object::{Attribute, KeyType, ObjectClass};

        let session = self
            .session
            .as_ref()
            .ok_or_else(|| Error::HsmError("Session not open".into()))?;

        // Generate IV
        let mut iv = [0u8; 16];
        getrandom::getrandom(&mut iv)
            .map_err(|_| Error::HsmError("Failed to generate IV".into()))?;

        // Create temporary key object for the key to wrap
        let temp_template = vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::GENERIC_SECRET),
            Attribute::Value(key_to_wrap.to_vec()),
            Attribute::Token(false), // Session object
            Attribute::Extractable(true),
        ];

        let temp_key = session
            .create_object(&temp_template)
            .map_err(|e| Error::HsmError(format!("Failed to create temp key: {}", e)))?;

        // Wrap the key
        let mechanism = Mechanism::AesKeyWrapPad;
        let wrapping_handle = u64_to_object_handle(wrapping_key.0);

        let wrapped = session
            .wrap_key(&mechanism, wrapping_handle, temp_key)
            .map_err(|e| Error::HsmError(format!("Failed to wrap key: {}", e)))?;

        // Destroy temporary key
        let _ = session.destroy_object(temp_key);

        // Return IV + wrapped key
        let mut result = Vec::with_capacity(16 + wrapped.len());
        result.extend_from_slice(&iv);
        result.extend_from_slice(&wrapped);

        Ok(result)
    }

    /// Wrap a key using HSM key (stub - requires `hsm` feature)
    #[cfg(not(feature = "hsm"))]
    pub fn wrap_key(&self, _wrapping_key: HsmKeyHandle, _key_to_wrap: &[u8]) -> Result<Vec<u8>> {
        Err(Error::HsmError("HSM support not compiled in".into()))
    }

    /// Unwrap a key using HSM key
    #[cfg(feature = "hsm")]
    pub fn unwrap_key(&self, wrapping_key: HsmKeyHandle, wrapped: &[u8]) -> Result<Vec<u8>> {
        use cryptoki::mechanism::Mechanism;
        use cryptoki::object::{Attribute, KeyType, ObjectClass};

        if wrapped.len() < 16 {
            return Err(Error::HsmError("Wrapped key too short".into()));
        }

        let session = self
            .session
            .as_ref()
            .ok_or_else(|| Error::HsmError("Session not open".into()))?;

        let _iv = &wrapped[..16];
        let wrapped_key = &wrapped[16..];

        // Template for unwrapped key
        let template = vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::GENERIC_SECRET),
            Attribute::Token(false),      // Session object
            Attribute::Extractable(true), // Need to extract the value
        ];

        let mechanism = Mechanism::AesKeyWrapPad;
        let wrapping_handle = u64_to_object_handle(wrapping_key.0);

        let unwrapped_handle = session
            .unwrap_key(&mechanism, wrapping_handle, wrapped_key, &template)
            .map_err(|e| Error::HsmError(format!("Failed to unwrap key: {}", e)))?;

        // Extract the key value
        let attrs = session
            .get_attributes(unwrapped_handle, &[cryptoki::object::AttributeType::Value])
            .map_err(|e| Error::HsmError(format!("Failed to get key value: {}", e)))?;

        let value = attrs
            .into_iter()
            .find_map(|a| {
                if let Attribute::Value(v) = a {
                    Some(v)
                } else {
                    None
                }
            })
            .ok_or_else(|| Error::HsmError("Key value not found".into()))?;

        // Destroy temporary unwrapped key object
        let _ = session.destroy_object(unwrapped_handle);

        Ok(value)
    }

    /// Unwrap a key using HSM key (stub - requires `hsm` feature)
    #[cfg(not(feature = "hsm"))]
    pub fn unwrap_key(&self, _wrapping_key: HsmKeyHandle, _wrapped: &[u8]) -> Result<Vec<u8>> {
        Err(Error::HsmError("HSM support not compiled in".into()))
    }

    /// Sign data using HSM key (for ML-DSA hybrid signing)
    #[cfg(feature = "hsm")]
    pub fn sign(&self, key: HsmKeyHandle, data: &[u8]) -> Result<Vec<u8>> {
        use cryptoki::mechanism::Mechanism;

        let session = self
            .session
            .as_ref()
            .ok_or_else(|| Error::HsmError("Session not open".into()))?;

        let handle = u64_to_object_handle(key.0);

        // Use ECDSA for signing (P-256)
        let signature = session
            .sign(&Mechanism::Ecdsa, handle, data)
            .map_err(|e| Error::HsmError(format!("Failed to sign: {}", e)))?;

        Ok(signature)
    }

    /// Sign data using HSM key (stub - requires `hsm` feature)
    #[cfg(not(feature = "hsm"))]
    pub fn sign(&self, _key: HsmKeyHandle, _data: &[u8]) -> Result<Vec<u8>> {
        Err(Error::HsmError("HSM support not compiled in".into()))
    }
}

impl Drop for HsmSlot {
    fn drop(&mut self) {
        #[cfg(feature = "hsm")]
        {
            if let Some(session) = self.session.take() {
                let _ = session.logout();
            }
        }
    }
}

/// Check if HSM support is available
pub fn hsm_available() -> bool {
    #[cfg(feature = "hsm")]
    {
        true
    }
    #[cfg(not(feature = "hsm"))]
    {
        false
    }
}

/// Find common PKCS#11 library paths
pub fn find_pkcs11_library() -> Option<String> {
    let common_paths = [
        // SoftHSM (testing)
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        // YubiHSM
        "/usr/lib/libyubihsm_pkcs11.so",
        "/usr/local/lib/libyubihsm_pkcs11.so",
        // OpenSC
        "/usr/lib/opensc-pkcs11.so",
        "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
        // TPM2
        "/usr/lib/libtpm2_pkcs11.so",
    ];

    for path in common_paths {
        if std::path::Path::new(path).exists() {
            return Some(path.to_string());
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hsm_available() {
        // Just test the function doesn't panic
        let _ = hsm_available();
    }

    #[test]
    fn test_find_pkcs11_library() {
        // Just test the function doesn't panic
        let _ = find_pkcs11_library();
    }
}
