//! FIDO2/WebAuthn hardware key support
//!
//! Provides YubiKey and other FIDO2 authenticator integration for:
//! - Key wrapping (encrypt DEK with hardware-derived secret)
//! - Two-factor decryption (password + hardware key)
//! - Passwordless mode (Enterprise tier)
//!
//! # Security Model
//!
//! FIDO2 provides:
//! - Hardware-bound secrets that cannot be extracted
//! - User presence verification (touch required)
//! - Optional PIN protection
//! - Replay attack protection via challenge-response
//!
//! # Usage
//!
//! ```ignore
//! use qnsqy_core::hardware::fido2::{Fido2Device, Fido2Credential};
//!
//! // List available devices
//! let devices = Fido2Device::list_devices()?;
//!
//! // Create credential for key wrapping
//! let device = Fido2Device::open(&devices[0])?;
//! let credential = device.create_credential("qnsqy-key-wrap", b"file-id")?;
//!
//! // Use credential to wrap a key
//! let wrapped = device.wrap_key(&credential, &dek)?;
//! ```
//!
//! # Requirements
//!
//! - FIDO2 authenticator (YubiKey 5+, SoloKey, etc.)
//! - udev rules for USB HID access (Linux)
//! - User must touch the device for each operation

use crate::error::{Error, Result};
use std::time::Duration;

/// FIDO2 Relying Party ID for QNSQY
pub const RELYING_PARTY_ID: &str = "qnsqy.local";

/// FIDO2 Relying Party Name
pub const RELYING_PARTY_NAME: &str = "QNSQY Encryption";

/// Default timeout for FIDO2 operations
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// FIDO2 device information
#[derive(Clone)]
pub struct Fido2DeviceInfo {
    /// Product name
    pub product: String,
    /// Device info string
    pub info: String,
    /// Vendor ID
    pub vid: u16,
    /// Product ID
    pub pid: u16,
    /// Whether device supports HMAC-secret extension
    pub supports_hmac_secret: bool,
    /// Whether device supports credential protection
    pub supports_cred_protect: bool,
    /// HID parameter for opening device (internal use)
    #[cfg(feature = "fido2")]
    hid_param: ctap_hid_fido2::HidParam,
}

impl std::fmt::Debug for Fido2DeviceInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fido2DeviceInfo")
            .field("product", &self.product)
            .field("vid", &format!("0x{:04x}", self.vid))
            .field("pid", &format!("0x{:04x}", self.pid))
            .field("supports_hmac_secret", &self.supports_hmac_secret)
            .finish()
    }
}

/// FIDO2 credential for key operations
#[derive(Debug, Clone)]
pub struct Fido2Credential {
    /// Credential ID (stored with encrypted file)
    pub credential_id: Vec<u8>,
    /// Relying party ID
    pub rp_id: String,
    /// User ID (derived from file identifier)
    pub user_id: Vec<u8>,
    /// Public key (for verification)
    pub public_key: Vec<u8>,
}

impl Fido2Credential {
    /// Serialize credential for storage
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        // Version byte
        bytes.push(0x01);

        // Credential ID (length-prefixed)
        bytes.extend_from_slice(&(self.credential_id.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&self.credential_id);

        // RP ID (length-prefixed)
        let rp_bytes = self.rp_id.as_bytes();
        bytes.extend_from_slice(&(rp_bytes.len() as u16).to_le_bytes());
        bytes.extend_from_slice(rp_bytes);

        // User ID (length-prefixed)
        bytes.extend_from_slice(&(self.user_id.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&self.user_id);

        // Public key (length-prefixed)
        bytes.extend_from_slice(&(self.public_key.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&self.public_key);

        bytes
    }

    /// Deserialize credential from storage
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(Error::Fido2Error("Empty credential data".into()));
        }

        let mut pos = 0;

        // Version byte
        let version = bytes[pos];
        if version != 0x01 {
            return Err(Error::Fido2Error(format!(
                "Unsupported credential version: {}",
                version
            )));
        }
        pos += 1;

        // Helper to read length-prefixed data
        let read_prefixed = |bytes: &[u8], pos: &mut usize| -> Result<Vec<u8>> {
            if *pos + 2 > bytes.len() {
                return Err(Error::Fido2Error("Truncated credential".into()));
            }
            let len = u16::from_le_bytes([bytes[*pos], bytes[*pos + 1]]) as usize;
            *pos += 2;
            if *pos + len > bytes.len() {
                return Err(Error::Fido2Error("Truncated credential".into()));
            }
            let data = bytes[*pos..*pos + len].to_vec();
            *pos += len;
            Ok(data)
        };

        let credential_id = read_prefixed(bytes, &mut pos)?;
        let rp_id = String::from_utf8(read_prefixed(bytes, &mut pos)?)
            .map_err(|_| Error::Fido2Error("Invalid RP ID".into()))?;
        let user_id = read_prefixed(bytes, &mut pos)?;
        let public_key = read_prefixed(bytes, &mut pos)?;

        Ok(Self {
            credential_id,
            rp_id,
            user_id,
            public_key,
        })
    }
}

/// FIDO2 device handle
pub struct Fido2Device {
    info: Fido2DeviceInfo,
    #[cfg(feature = "fido2")]
    device: Option<ctap_hid_fido2::FidoKeyHid>,
}

impl Fido2Device {
    /// List all available FIDO2 devices
    #[cfg(feature = "fido2")]
    pub fn list_devices() -> Result<Vec<Fido2DeviceInfo>> {
        use ctap_hid_fido2::{Cfg, FidoKeyHidFactory};

        let devices = ctap_hid_fido2::get_fidokey_devices();

        let mut result = Vec::new();
        for dev in devices {
            // Try to get device info to check extensions
            let (supports_hmac, supports_cred_protect) = if let Ok(fidokey) =
                FidoKeyHidFactory::create_by_params(std::slice::from_ref(&dev.param), &Cfg::init())
            {
                // Get device info to check extensions
                let device_info = fidokey.get_info();
                let supports_hmac = device_info
                    .as_ref()
                    .map(|i| i.extensions.iter().any(|e| e == "hmac-secret"))
                    .unwrap_or(false);
                let supports_cred_protect = device_info
                    .as_ref()
                    .map(|i| i.extensions.iter().any(|e| e == "credProtect"))
                    .unwrap_or(false);

                (supports_hmac, supports_cred_protect)
            } else {
                (true, true) // Assume supported if can't query
            };

            let info = Fido2DeviceInfo {
                product: dev.product_string.clone(),
                info: dev.info.clone(),
                vid: dev.vid,
                pid: dev.pid,
                supports_hmac_secret: supports_hmac,
                supports_cred_protect,
                hid_param: dev.param.clone(),
            };
            result.push(info);
        }

        Ok(result)
    }

    /// List available FIDO2 devices (stub - requires `fido2` feature)
    #[cfg(not(feature = "fido2"))]
    pub fn list_devices() -> Result<Vec<Fido2DeviceInfo>> {
        Err(Error::Fido2Error(
            "FIDO2 support not compiled in. Build with --features fido2".into(),
        ))
    }

    /// Open a FIDO2 device
    #[cfg(feature = "fido2")]
    pub fn open(info: &Fido2DeviceInfo) -> Result<Self> {
        use ctap_hid_fido2::{Cfg, FidoKeyHidFactory};

        let device = FidoKeyHidFactory::create_by_params(
            std::slice::from_ref(&info.hid_param),
            &Cfg::init(),
        )
        .map_err(|e| Error::Fido2Error(format!("Failed to open device: {:?}", e)))?;

        Ok(Self {
            info: info.clone(),
            device: Some(device),
        })
    }

    /// Open a FIDO2 device (stub - requires `fido2` feature)
    #[cfg(not(feature = "fido2"))]
    pub fn open(_info: &Fido2DeviceInfo) -> Result<Self> {
        Err(Error::Fido2Error("FIDO2 support not compiled in".into()))
    }

    /// Get device information
    pub fn info(&self) -> &Fido2DeviceInfo {
        &self.info
    }

    /// Create a new credential for key wrapping
    ///
    /// This creates a resident credential that can be used for
    /// HMAC-secret extension to derive key-wrapping keys.
    ///
    /// # Arguments
    ///
    /// * `user_name` - User-visible name for the credential
    /// * `file_id` - Unique identifier for the file (used as user ID)
    ///
    /// # Security
    ///
    /// - Requires user touch
    /// - Optional PIN verification
    /// - Credential is bound to this specific device
    #[cfg(feature = "fido2")]
    pub fn create_credential(&self, user_name: &str, file_id: &[u8]) -> Result<Fido2Credential> {
        use ctap_hid_fido2::{
            fidokey::{CredentialExtension, MakeCredentialArgsBuilder},
            public_key_credential_user_entity::PublicKeyCredentialUserEntity,
            verifier,
        };

        let device = self
            .device
            .as_ref()
            .ok_or_else(|| Error::Fido2Error("Device not opened".into()))?;

        // Generate challenge
        let challenge = verifier::create_challenge();

        // Create user entity for resident key
        let user_entity =
            PublicKeyCredentialUserEntity::new(Some(file_id), Some(user_name), Some(user_name));

        // Build make credential args with HMAC-secret extension
        let args = MakeCredentialArgsBuilder::new(RELYING_PARTY_ID, &challenge)
            .extensions(&[CredentialExtension::HmacSecret(Some(true))])
            .user_entity(&user_entity)
            .resident_key()
            .build();

        eprintln!("Touch your security key to create credential...");

        let attestation = device
            .make_credential_with_args(&args)
            .map_err(|e| Error::Fido2Error(format!("Failed to create credential: {:?}", e)))?;

        // Extract credential ID and public key from attestation
        let credential_id = attestation.credential_descriptor.id.clone();

        // Serialize public key using DER format
        let public_key = attestation.credential_publickey.der.clone();

        Ok(Fido2Credential {
            credential_id,
            rp_id: RELYING_PARTY_ID.to_string(),
            user_id: file_id.to_vec(),
            public_key,
        })
    }

    /// Create a new credential (stub - requires `fido2` feature)
    #[cfg(not(feature = "fido2"))]
    pub fn create_credential(&self, _user_name: &str, _file_id: &[u8]) -> Result<Fido2Credential> {
        Err(Error::Fido2Error("FIDO2 support not compiled in".into()))
    }

    /// Derive a secret using HMAC-secret extension
    ///
    /// This uses the credential's HMAC-secret extension to derive
    /// a hardware-bound secret from a salt. The secret can be used
    /// for key wrapping.
    ///
    /// # Arguments
    ///
    /// * `credential` - The credential to use
    /// * `salt` - 32-byte salt for key derivation
    ///
    /// # Returns
    ///
    /// 32-byte derived secret
    ///
    /// # Security
    ///
    /// - Requires user touch
    /// - Secret is derived inside the hardware
    /// - Same salt always produces same secret (for this credential)
    #[cfg(feature = "fido2")]
    pub fn derive_secret(&self, credential: &Fido2Credential, salt: &[u8; 32]) -> Result<[u8; 32]> {
        use ctap_hid_fido2::{
            fidokey::{AssertionExtension, GetAssertionArgsBuilder},
            verifier,
        };

        let device = self
            .device
            .as_ref()
            .ok_or_else(|| Error::Fido2Error("Device not opened".into()))?;

        // Generate challenge
        let challenge = verifier::create_challenge();

        // Build get assertion args with HMAC-secret extension
        let args = GetAssertionArgsBuilder::new(&credential.rp_id, &challenge)
            .credential_id(&credential.credential_id)
            .extensions(&[AssertionExtension::HmacSecret(Some(*salt))])
            .build();

        eprintln!("Touch your security key to derive secret...");

        let assertions = device
            .get_assertion_with_args(&args)
            .map_err(|e| Error::Fido2Error(format!("Failed to get assertion: {:?}", e)))?;

        // Get first assertion
        let assertion = assertions
            .first()
            .ok_or_else(|| Error::Fido2Error("No assertion returned".into()))?;

        // Extract HMAC-secret output from extensions
        let secret = assertion
            .extensions
            .iter()
            .find_map(|e| {
                if let AssertionExtension::HmacSecret(Some(s)) = e {
                    Some(*s)
                } else {
                    None
                }
            })
            .ok_or_else(|| Error::Fido2Error("Device did not return HMAC-secret".into()))?;

        Ok(secret)
    }

    /// Derive a secret using HMAC-secret (stub - requires `fido2` feature)
    #[cfg(not(feature = "fido2"))]
    pub fn derive_secret(
        &self,
        _credential: &Fido2Credential,
        _salt: &[u8; 32],
    ) -> Result<[u8; 32]> {
        Err(Error::Fido2Error("FIDO2 support not compiled in".into()))
    }

    /// Wrap a key using hardware-derived secret
    ///
    /// # Arguments
    ///
    /// * `credential` - The credential to use
    /// * `key` - The key to wrap (e.g., DEK)
    ///
    /// # Returns
    ///
    /// Wrapped key (salt + encrypted key)
    pub fn wrap_key(&self, credential: &Fido2Credential, key: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};

        // Generate random salt
        let mut salt = [0u8; 32];
        getrandom::getrandom(&mut salt)
            .map_err(|_| Error::Fido2Error("Failed to generate salt".into()))?;

        // Derive wrapping key from hardware
        let wrapping_key = self.derive_secret(credential, &salt)?;

        // Generate nonce
        let mut nonce_bytes = [0u8; 12];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|_| Error::Fido2Error("Failed to generate nonce".into()))?;

        // Encrypt key
        let cipher = Aes256Gcm::new_from_slice(&wrapping_key)
            .map_err(|_| Error::Fido2Error("Failed to create cipher".into()))?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, key)
            .map_err(|_| Error::Fido2Error("Failed to wrap key".into()))?;

        // Return: salt (32) + nonce (12) + ciphertext
        let mut result = Vec::with_capacity(32 + 12 + ciphertext.len());
        result.extend_from_slice(&salt);
        result.extend_from_slice(&nonce_bytes);
        result.extend_from_slice(&ciphertext);

        // Zeroize wrapping key
        use zeroize::Zeroize;
        let mut wrapping_key = wrapping_key;
        wrapping_key.zeroize();

        Ok(result)
    }

    /// Unwrap a key using hardware-derived secret
    ///
    /// # Arguments
    ///
    /// * `credential` - The credential to use
    /// * `wrapped` - The wrapped key (from wrap_key)
    ///
    /// # Returns
    ///
    /// Unwrapped key
    pub fn unwrap_key(&self, credential: &Fido2Credential, wrapped: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};

        if wrapped.len() < 32 + 12 + 16 {
            return Err(Error::Fido2Error("Wrapped key too short".into()));
        }

        // Extract components
        let salt: [u8; 32] = wrapped[..32].try_into().unwrap();
        let nonce_bytes: [u8; 12] = wrapped[32..44].try_into().unwrap();
        let ciphertext = &wrapped[44..];

        // Derive wrapping key from hardware
        let wrapping_key = self.derive_secret(credential, &salt)?;

        // Decrypt key
        let cipher = Aes256Gcm::new_from_slice(&wrapping_key)
            .map_err(|_| Error::Fido2Error("Failed to create cipher".into()))?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let plaintext = cipher.decrypt(nonce, ciphertext).map_err(|_| {
            Error::Fido2Error("Failed to unwrap key (wrong device or corrupted)".into())
        })?;

        // Zeroize wrapping key
        use zeroize::Zeroize;
        let mut wrapping_key = wrapping_key;
        wrapping_key.zeroize();

        Ok(plaintext)
    }
}

/// Check if any FIDO2 device is available
pub fn fido2_available() -> bool {
    #[cfg(feature = "fido2")]
    {
        Fido2Device::list_devices()
            .map(|devices| !devices.is_empty())
            .unwrap_or(false)
    }
    #[cfg(not(feature = "fido2"))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credential_serialization() {
        let credential = Fido2Credential {
            credential_id: vec![1, 2, 3, 4],
            rp_id: "test.local".to_string(),
            user_id: vec![5, 6, 7, 8],
            public_key: vec![9, 10, 11, 12],
        };

        let bytes = credential.to_bytes();
        let restored = Fido2Credential::from_bytes(&bytes).unwrap();

        assert_eq!(credential.credential_id, restored.credential_id);
        assert_eq!(credential.rp_id, restored.rp_id);
        assert_eq!(credential.user_id, restored.user_id);
        assert_eq!(credential.public_key, restored.public_key);
    }

    #[test]
    fn test_fido2_available() {
        // Just test that the function doesn't panic
        let _ = fido2_available();
    }
}
