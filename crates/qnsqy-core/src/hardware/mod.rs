//! Hardware security module support
//!
//! This module provides integration with hardware security devices:
//!
//! - **FIDO2/YubiKey**: Hardware-bound key wrapping (Pro/Enterprise)
//! - **HSM/PKCS#11**: Hardware Security Module integration (Enterprise)
//!
//! # Tier Availability
//!
//! | Feature | Free | Pro | Enterprise |
//! |---------|------|-----|------------|
//! | FIDO2/YubiKey | - | ✓ | ✓ |
//! | HSM/PKCS#11 | - | - | ✓ |
//!
//! # Security Benefits
//!
//! Hardware keys provide:
//! - Non-extractable secrets (keys cannot be copied)
//! - Physical presence verification (touch required)
//! - Protection against remote attacks
//! - Tamper-resistant storage

pub mod fido2;
pub mod hsm;

pub use fido2::{fido2_available, Fido2Credential, Fido2Device, Fido2DeviceInfo};
pub use hsm::{hsm_available, HsmDevice, HsmSlot};
