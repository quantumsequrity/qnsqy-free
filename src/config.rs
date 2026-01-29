//! Configuration and tier management
//!
//! # Tiers
//!
//! - Free: Password-only encryption (Argon2id + AES-256-GCM), 1GB file limit
//! - Pro: Password, Key-based, or Hybrid (Password+Key) encryption
//!        ML-KEM-768 + X25519 + ML-DSA-65 (NIST Level 3), batch operations, 10GB limit
//! - Enterprise: Password, Key-based, or Hybrid (Password+Key) encryption
//!        ML-KEM-1024 + X25519 + ML-DSA-87 (NIST Level 5), full features, unlimited

use crate::crypto::argon2::{Argon2Config, Argon2Preset};
use crate::crypto::kem::KemAlgorithm;
use crate::crypto::sign::SignatureAlgorithm;
use crate::error::{Error, Result};
use crate::format::{TIER_ENTERPRISE, TIER_FREE, TIER_PRO};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Product tier
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Free tier
    Free,
    /// Pro tier
    Pro,
    /// Enterprise tier
    Enterprise,
}

impl Tier {
    /// Convert to byte for file format
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Free => TIER_FREE,
            Self::Pro => TIER_PRO,
            Self::Enterprise => TIER_ENTERPRISE,
        }
    }

    /// Parse from byte
    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            TIER_FREE => Ok(Self::Free),
            TIER_PRO => Ok(Self::Pro),
            TIER_ENTERPRISE => Ok(Self::Enterprise),
            _ => Err(Error::InvalidTier),
        }
    }

    /// Get the tier level (for comparison)
    #[must_use]
    pub const fn level(self) -> u8 {
        self.to_byte()
    }

    /// Check if this tier can open files from another tier
    #[must_use]
    pub const fn can_open(self, file_tier: Self) -> bool {
        self.level() >= file_tier.level()
    }

    /// Maximum file size for this tier
    #[must_use]
    pub const fn max_file_size(self) -> u64 {
        match self {
            Self::Free => 1024 * 1024 * 1024,     // 1 GB
            Self::Pro => 10 * 1024 * 1024 * 1024, // 10 GB
            Self::Enterprise => u64::MAX,         // Unlimited
        }
    }

    /// Get default Argon2 config for this tier
    #[must_use]
    pub fn default_argon2_config(self) -> Argon2Config {
        match self {
            Self::Free => Argon2Config::free(),
            Self::Pro => Argon2Config::pro(),
            Self::Enterprise => Argon2Config::enterprise(),
        }
    }

    /// Check if this tier supports memory locking
    ///
    /// All tiers support mlock - it's a security feature, not a business feature.
    #[must_use]
    pub const fn supports_mlock(self) -> bool {
        true // All tiers get memory protection
    }

    /// Check if this tier has audit logging
    #[must_use]
    pub const fn has_audit(self) -> bool {
        matches!(self, Self::Pro | Self::Enterprise)
    }

    /// Check if this tier supports KEM (quantum-safe key encapsulation)
    ///
    /// ALL tiers use hybrid ML-KEM + X25519 for quantum safety.
    /// The difference between tiers is the algorithm strength, not the feature:
    /// - Free: ML-KEM-512 + X25519 hybrid only
    /// - Pro: ML-KEM-512/768/1024 + X25519 hybrid
    /// - Enterprise: All KEM algorithms including legacy (non-hybrid)
    ///
    /// See [`can_use_kem`](Self::can_use_kem) for algorithm restrictions.
    #[must_use]
    pub const fn supports_kem(self) -> bool {
        true // ALL tiers are quantum-safe now
    }

    /// Check if this tier supports recipient key encryption (key-only, no password)
    ///
    /// Encrypt files to a recipient's public key without requiring a password.
    /// The recipient decrypts using their private key.
    ///
    /// ALL tiers support recipient-based encryption, with algorithm restrictions:
    /// - Free: ML-KEM-512 + X25519 hybrid only
    /// - Pro: ML-KEM-512/768/1024 + X25519 hybrid
    /// - Enterprise: All KEM algorithms (512/768/1024, hybrid and legacy)
    ///
    /// See [`can_use_kem`](Self::can_use_kem) for specific algorithm restrictions.
    #[must_use]
    pub const fn supports_recipient_encryption(self) -> bool {
        true // All tiers support recipient encryption now
    }

    /// Check if this tier supports hybrid encryption (password + key)
    ///
    /// ALL tiers support hybrid encryption (password + recipient key), with algorithm restrictions:
    /// - Free: ML-KEM-512 + X25519 hybrid only
    /// - Pro: ML-KEM-512/768/1024 + X25519 hybrid
    /// - Enterprise: All KEM algorithms (512/768/1024, hybrid and legacy)
    ///
    /// See [`can_use_kem`](Self::can_use_kem) for specific algorithm restrictions.
    #[must_use]
    pub const fn supports_hybrid_encryption(self) -> bool {
        true // All tiers support hybrid encryption now
    }

    /// Check if this tier supports signatures
    ///
    /// ALL tiers support ML-DSA signatures for quantum safety
    #[must_use]
    pub const fn supports_signatures(self) -> bool {
        true // All tiers are quantum-native
    }

    /// Check if this tier supports batch operations
    #[must_use]
    pub const fn supports_batch(self) -> bool {
        matches!(self, Self::Pro | Self::Enterprise)
    }

    /// Check if this tier supports algorithm selection
    ///
    /// Free tier uses defaults only (no selection). Pro/Enterprise can select:
    /// - Pro: All hybrid ML-KEM (512/768/1024 + X25519), all ML-DSA (44/65/87), AEAD selection
    /// - Enterprise: All algorithms including legacy and None
    #[must_use]
    pub const fn supports_algorithm_selection(self) -> bool {
        matches!(self, Self::Pro | Self::Enterprise)
    }

    /// Check if this tier can use a specific KEM algorithm
    ///
    /// - Free: ML-KEM-512 + X25519 hybrid only
    /// - Pro: All hybrid algorithms (512/768/1024 + X25519)
    /// - Enterprise: All algorithms including legacy (non-hybrid) and None
    #[must_use]
    pub const fn can_use_kem(self, kem: KemAlgorithm) -> bool {
        match self {
            Self::Free => matches!(kem, KemAlgorithm::MlKem512X25519Hybrid),
            Self::Pro => matches!(
                kem,
                KemAlgorithm::MlKem512X25519Hybrid
                    | KemAlgorithm::MlKem768X25519Hybrid
                    | KemAlgorithm::MlKem1024X25519Hybrid
            ),
            Self::Enterprise => true, // All KEM algorithms allowed (including legacy)
        }
    }

    /// Check if this tier can use a specific signature algorithm
    ///
    /// - Free: ML-DSA-44 only (Level 2)
    /// - Pro/Enterprise: All algorithms (44/65/87)
    #[must_use]
    pub const fn can_use_dsa(self, dsa: SignatureAlgorithm) -> bool {
        match self {
            Self::Free => matches!(dsa, SignatureAlgorithm::MlDsa44),
            Self::Pro | Self::Enterprise => true, // All DSA algorithms allowed
        }
    }

    /// Check if this tier can use a specific Argon2 preset
    ///
    /// - Free: Standard only (128 MB)
    /// - Pro: Standard and High (128 MB, 256 MB)
    /// - Enterprise: All presets (128 MB, 256 MB, 512 MB)
    #[must_use]
    pub const fn can_use_argon2_preset(self, preset: Argon2Preset) -> bool {
        match self {
            Self::Free => matches!(preset, Argon2Preset::Standard),
            Self::Pro => matches!(preset, Argon2Preset::Standard | Argon2Preset::High),
            Self::Enterprise => true, // All presets allowed
        }
    }

    /// Get available Argon2 presets for this tier
    #[must_use]
    pub const fn available_argon2_presets(self) -> &'static [Argon2Preset] {
        match self {
            Self::Free => &[Argon2Preset::Standard],
            Self::Pro => &[Argon2Preset::Standard, Argon2Preset::High],
            Self::Enterprise => &[
                Argon2Preset::Standard,
                Argon2Preset::High,
                Argon2Preset::Maximum,
            ],
        }
    }

    /// Get default Argon2 preset for this tier
    #[must_use]
    pub const fn default_argon2_preset(self) -> Argon2Preset {
        match self {
            Self::Free => Argon2Preset::Standard,
            Self::Pro => Argon2Preset::Standard,
            Self::Enterprise => Argon2Preset::Standard,
        }
    }

    /// Validate and get Argon2 config from preset, checking tier restrictions
    ///
    /// Returns error if preset is not allowed for this tier.
    pub fn argon2_config_from_preset(self, preset: Argon2Preset) -> Result<Argon2Config> {
        if !self.can_use_argon2_preset(preset) {
            let required_tier = match preset {
                Argon2Preset::Standard => "Free", // Always allowed
                Argon2Preset::High => "Pro",
                Argon2Preset::Maximum => "Enterprise",
            };
            return Err(Error::Argon2PresetNotAllowed {
                preset: preset.name().to_string(),
                required_tier,
                current_tier: self.name(),
            });
        }
        Ok(preset.to_config())
    }

    /// Check if this tier supports rekeying
    #[must_use]
    pub const fn supports_rekey(self) -> bool {
        matches!(self, Self::Enterprise)
    }

    /// Get default KEM algorithm for this tier
    ///
    /// ALL tiers use hybrid ML-KEM + X25519 for quantum safety:
    /// - Free: ML-KEM-512 + X25519 (NIST Level 1) - can only use 512
    /// - Pro: ML-KEM-768 + X25519 (NIST Level 3) - can select 512/768
    /// - Enterprise: ML-KEM-1024 + X25519 (NIST Level 5) - can select 512/768/1024
    #[must_use]
    pub const fn default_kem_algorithm(self) -> KemAlgorithm {
        match self {
            Self::Free => KemAlgorithm::MlKem512X25519Hybrid,
            Self::Pro => KemAlgorithm::MlKem768X25519Hybrid,
            Self::Enterprise => KemAlgorithm::MlKem1024X25519Hybrid,
        }
    }

    /// Get default signature algorithm for this tier
    ///
    /// ALL tiers use ML-DSA for quantum-safe signatures:
    /// - Free: ML-DSA-44 (NIST Level 2)
    /// - Pro: ML-DSA-65 (NIST Level 3)
    /// - Enterprise: ML-DSA-87 (NIST Level 5)
    #[must_use]
    pub const fn default_signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::Free => SignatureAlgorithm::MlDsa44,
            Self::Pro => SignatureAlgorithm::MlDsa65,
            Self::Enterprise => SignatureAlgorithm::MlDsa87,
        }
    }

    /// Get display name
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Free => "Free",
            Self::Pro => "Pro",
            Self::Enterprise => "Enterprise",
        }
    }
}

impl Default for Tier {
    fn default() -> Self {
        Self::Free
    }
}

impl std::fmt::Display for Tier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name())
    }
}

/// Application configuration (persisted)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    /// Last used output directory
    pub last_output_dir: Option<PathBuf>,
    /// Default compression setting
    pub default_compress: bool,
    /// Default secure delete passes
    pub default_shred_passes: u32,
    /// Show compression warning
    pub show_compression_warning: bool,
    /// Show SSD shred warning
    pub show_ssd_shred_warning: bool,
    /// Custom Argon2 settings (Enterprise only)
    pub custom_argon2: Option<Argon2Config>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            last_output_dir: None,
            default_compress: false,
            default_shred_passes: 3,
            show_compression_warning: true,
            show_ssd_shred_warning: true,
            custom_argon2: None,
        }
    }
}

impl AppConfig {
    /// Load configuration from disk
    pub fn load(machine_key: &[u8; 32]) -> Result<Self> {
        let path = Self::config_path()?;

        if !path.exists() {
            return Ok(Self::default());
        }

        // Read and decrypt
        let encrypted = std::fs::read(&path).map_err(|e| Error::IoPath {
            path: path.clone(),
            source: e,
        })?;

        let decrypted = decrypt_config(&encrypted, machine_key)?;
        serde_json::from_slice(&decrypted).map_err(|_| Error::ConfigCorrupted)
    }

    /// Save configuration to disk
    pub fn save(&self, machine_key: &[u8; 32]) -> Result<()> {
        let path = Self::config_path()?;

        // Ensure parent directory exists
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::IoPath {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }

        // Serialize and encrypt
        let plaintext = serde_json::to_vec(self).map_err(|_| Error::ConfigCorrupted)?;
        let encrypted = encrypt_config(&plaintext, machine_key)?;

        // Write atomically
        let temp_path = path.with_extension("tmp");
        std::fs::write(&temp_path, &encrypted).map_err(|e| Error::IoPath {
            path: temp_path.clone(),
            source: e,
        })?;

        std::fs::rename(&temp_path, &path).map_err(|e| Error::IoPath {
            path: path.clone(),
            source: e,
        })?;

        Ok(())
    }

    /// Get config file path
    fn config_path() -> Result<PathBuf> {
        let config_dir = dirs::config_dir().ok_or(Error::ConfigDirNotFound)?;
        Ok(config_dir.join("qnsqy").join("config.enc"))
    }
}

/// Path to the persistent random seed file
fn seed_file_path() -> Option<std::path::PathBuf> {
    dirs::config_dir().map(|d| d.join("qnsqy").join(".machine_seed"))
}

// NOTE: Fallback entropy was REMOVED as a security measure.
// Cryptographic operations require cryptographic randomness.
// If getrandom() fails, the application now aborts rather than
// using weak entropy sources. This is the correct fail-closed behavior.

/// SECURITY FIX (CRITICAL-1): Windows atomic file creation with owner-only ACL
///
/// Creates a file with SECURITY_ATTRIBUTES that set owner-only permissions
/// atomically during creation, preventing TOCTOU race conditions.
///
/// Uses Windows Security APIs to:
/// 1. Get current user's SID via process token
/// 2. Build a DACL with single ACE granting GENERIC_ALL to user
/// 3. Create SECURITY_DESCRIPTOR with that DACL
/// 4. Pass to CreateFileW via SECURITY_ATTRIBUTES
///
/// Returns true if successful, false if should fall back to legacy method.
#[cfg(windows)]
fn create_file_with_owner_only_acl(path: &std::path::Path, data: &[u8]) -> bool {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE, TRUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        SetEntriesInAclW, EXPLICIT_ACCESS_W, SET_ACCESS, TRUSTEE_IS_SID, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, InitializeSecurityDescriptor, SetSecurityDescriptorDacl, TokenUser,
        ACL, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, TOKEN_QUERY,
        TOKEN_USER,
    };
    // SECURITY_DESCRIPTOR_REVISION is always 1
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // Helper to convert path to wide string with null terminator
    let wide_path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();

    unsafe {
        // Step 1: Get current process token
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }

        // Step 2: Get token user information (contains SID)
        let mut token_user_size: u32 = 0;
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut token_user_size);

        let mut token_user_buffer = vec![0u8; token_user_size as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            token_user_buffer.as_mut_ptr() as *mut c_void,
            token_user_size,
            &mut token_user_size,
        ) == 0
        {
            CloseHandle(token);
            return false;
        }
        CloseHandle(token);

        let token_user = &*(token_user_buffer.as_ptr() as *const TOKEN_USER);
        let user_sid = token_user.User.Sid;

        // Step 3: Build EXPLICIT_ACCESS for owner with GENERIC_ALL
        let mut ea: EXPLICIT_ACCESS_W = std::mem::zeroed();
        ea.grfAccessPermissions = 0x1F01FF; // GENERIC_ALL for files (FILE_ALL_ACCESS)
        ea.grfAccessMode = SET_ACCESS;
        ea.grfInheritance = 0; // No inheritance
        ea.Trustee = TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: 0,
            ptstrName: user_sid as *mut u16,
        };

        // Step 4: Create DACL with this single entry
        let mut acl_ptr: *mut ACL = ptr::null_mut();
        if SetEntriesInAclW(1, &ea, ptr::null_mut(), &mut acl_ptr) != 0 {
            return false;
        }

        // Step 5: Create and initialize security descriptor
        let mut sd: SECURITY_DESCRIPTOR = std::mem::zeroed();
        if InitializeSecurityDescriptor(
            &mut sd as *mut _ as PSECURITY_DESCRIPTOR,
            SECURITY_DESCRIPTOR_REVISION,
        ) == 0
        {
            LocalFree(acl_ptr as *mut c_void);
            return false;
        }

        // Step 6: Set the DACL on the security descriptor
        if SetSecurityDescriptorDacl(
            &mut sd as *mut _ as PSECURITY_DESCRIPTOR,
            TRUE,    // DACL present
            acl_ptr, // The ACL
            0,       // Not defaulted
        ) == 0
        {
            LocalFree(acl_ptr as *mut c_void);
            return false;
        }

        // Step 7: Create SECURITY_ATTRIBUTES
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: &mut sd as *mut _ as *mut c_void,
            bInheritHandle: 0,
        };

        // Step 8: Create file with security attributes (ATOMIC!)
        let handle = CreateFileW(
            wide_path.as_ptr(),
            FILE_GENERIC_WRITE,
            0, // No sharing
            &sa,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        );

        if handle == INVALID_HANDLE_VALUE {
            LocalFree(acl_ptr as *mut c_void);
            return false;
        }

        // Step 9: Write the data
        let mut bytes_written: u32 = 0;
        let write_result = WriteFile(
            handle,
            data.as_ptr(),
            data.len() as u32,
            &mut bytes_written,
            ptr::null_mut(),
        );

        // Cleanup
        CloseHandle(handle);
        LocalFree(acl_ptr as *mut c_void);

        write_result != 0 && bytes_written == data.len() as u32
    }
}

/// Get or create a persistent random seed
///
/// This seed is generated once and stored on disk, providing
/// additional entropy that is unique to this installation.
fn get_or_create_seed() -> [u8; 32] {
    let path = match seed_file_path() {
        Some(p) => p,
        None => {
            // SECURITY: Cannot use zero seed - would make all machine keys predictable
            eprintln!(
                "FATAL: Cannot determine config directory. Cannot securely store machine seed."
            );
            std::process::exit(1);
        }
    };

    // Try to read existing seed
    if let Ok(data) = std::fs::read(&path) {
        if data.len() == 32 {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&data);
            return seed;
        }
    }

    // Generate new seed - FAIL CLOSED if entropy unavailable
    let mut seed = [0u8; 32];
    if getrandom::getrandom(&mut seed).is_err() {
        // NO FALLBACK - cryptographic operations require cryptographic randomness
        // A system without working CSPRNG is not a system where secrets should exist
        eprintln!();
        eprintln!("╔═════════════════════════════════════════════════════════════════╗");
        eprintln!("║              FATAL: ENTROPY SOURCE UNAVAILABLE                  ║");
        eprintln!("╠═════════════════════════════════════════════════════════════════╣");
        eprintln!("║ getrandom() failed - the system CSPRNG is not available.        ║");
        eprintln!("║                                                                 ║");
        eprintln!("║ Cryptographic operations REQUIRE cryptographic randomness.      ║");
        eprintln!("║ Running without proper entropy would be INSECURE.               ║");
        eprintln!("║                                                                 ║");
        eprintln!("║ Possible causes:                                                ║");
        eprintln!("║   • Running in a container without /dev/urandom                 ║");
        eprintln!("║   • Extremely early boot before entropy pool initialized        ║");
        eprintln!("║   • Kernel compiled without random number support               ║");
        eprintln!("║                                                                 ║");
        eprintln!("║ REFUSING TO CONTINUE - fix your system's entropy source.        ║");
        eprintln!("╚═════════════════════════════════════════════════════════════════╝");
        eprintln!();
        std::process::exit(1);
    }

    // Try to save it (create parent dir if needed)
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        // Write with restrictive permissions (0600)
        if let Ok(mut file) = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
        {
            let _ = file.write_all(&seed);
        }
    }

    #[cfg(windows)]
    {
        // SECURITY FIX (CRITICAL-1): Atomic file creation with ACL
        // Fixed TOCTOU race condition identified in 5-board adversarial audit.
        // Previous implementation had a race between std::fs::write() and icacls.
        // Now uses Windows API CreateFile with SECURITY_ATTRIBUTES for atomic ACL.
        use std::io::Write;
        use std::os::windows::io::FromRawHandle;

        // First try atomic creation with security descriptor
        let created_securely = create_file_with_owner_only_acl(&path, &seed);

        if !created_securely {
            // Fallback: Write file then immediately set ACL (legacy behavior with warning)
            eprintln!("WARNING: Could not create file with atomic ACL. Using legacy method.");
            eprintln!("         A brief TOCTOU window exists on multi-user systems.");

            if std::fs::write(&path, &seed).is_ok() {
                // Set restrictive ACL as quickly as possible
                if let Ok(username) = std::env::var("USERNAME") {
                    let path_str = path.to_string_lossy();
                    let _ = std::process::Command::new("icacls")
                        .args([
                            path_str.as_ref(),
                            "/inheritance:r",
                            "/grant:r",
                            &format!("{}:F", username),
                        ])
                        .output();
                }
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        // Fallback for other platforms - write without special permissions
        let _ = std::fs::write(&path, &seed);
    }

    seed
}

/// Derive machine key from system identifiers
///
/// # Security
///
/// Combines multiple entropy sources to create a machine-specific key:
/// - Platform-specific hardware/OS identifiers
/// - Persistent random seed (stored in config directory)
/// - User and home directory information
///
/// # Platform Notes
///
/// - Linux: Uses /etc/machine-id, DMI UUID, boot ID, CPU info
/// - macOS: Uses IOPlatformUUID, hardware serial
/// - Windows: Uses MachineGuid, BIOS serial, volume serial
pub fn derive_machine_key() -> Result<[u8; 32]> {
    let mut input = Vec::new();

    // === Persistent random seed (primary entropy source) ===
    let seed = get_or_create_seed();
    input.extend_from_slice(&seed);

    #[cfg(target_os = "linux")]
    {
        // /etc/machine-id (systemd machine identifier)
        if let Ok(machine_id) = std::fs::read_to_string("/etc/machine-id") {
            input.extend_from_slice(machine_id.trim().as_bytes());
        }

        // DMI product UUID if available (requires root on some systems)
        if let Ok(uuid) = std::fs::read_to_string("/sys/class/dmi/id/product_uuid") {
            input.extend_from_slice(uuid.trim().as_bytes());
        }

        // SECURITY FIX: Removed boot_id from machine key derivation
        // Boot ID changes on every reboot, which would make config files and
        // rate limit state undecryptable after reboot. This was identified as
        // HIGH-2 in the 5-board adversarial security audit (December 2025).
        // Machine key must remain stable across reboots.
        // Removed: /proc/sys/kernel/random/boot_id

        // CPU info for hardware binding
        if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
            // Extract model name and processor count
            for line in cpuinfo.lines() {
                if line.starts_with("model name") || line.starts_with("cpu MHz") {
                    input.extend_from_slice(line.as_bytes());
                    break; // Just need one line for uniqueness
                }
            }
        }

        // Filesystem UUID of root partition
        if let Ok(output) = std::process::Command::new("findmnt")
            .args(["-n", "-o", "UUID", "/"])
            .output()
        {
            input.extend_from_slice(output.stdout.trim_ascii());
        }

        // Additional entropy: hostname
        if let Ok(hostname) = std::fs::read_to_string("/etc/hostname") {
            input.extend_from_slice(hostname.trim().as_bytes());
        }

        // Board serial number (more persistent than boot_id)
        if let Ok(serial) = std::fs::read_to_string("/sys/class/dmi/id/board_serial") {
            input.extend_from_slice(serial.trim().as_bytes());
        }

        // All network interface MAC addresses
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let addr_path = entry.path().join("address");
                if let Ok(mac) = std::fs::read_to_string(&addr_path) {
                    let mac = mac.trim();
                    // Skip loopback and virtual interfaces
                    if !mac.starts_with("00:00:00:00:00:00") && mac.len() == 17 {
                        input.extend_from_slice(mac.as_bytes());
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        // IOPlatformUUID
        if let Ok(output) = std::process::Command::new("ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
        {
            let output_str = String::from_utf8_lossy(&output.stdout);
            for line in output_str.lines() {
                if line.contains("IOPlatformUUID") {
                    if let Some(uuid) = line.split('"').nth(3) {
                        input.extend_from_slice(uuid.as_bytes());
                    }
                }
                // Also get hardware serial
                if line.contains("IOPlatformSerialNumber") {
                    if let Some(serial) = line.split('"').nth(3) {
                        input.extend_from_slice(serial.as_bytes());
                    }
                }
            }
        }

        // MAC address of primary interface (hardware binding)
        if let Ok(output) = std::process::Command::new("ifconfig")
            .args(["en0"])
            .output()
        {
            let output_str = String::from_utf8_lossy(&output.stdout);
            for line in output_str.lines() {
                if line.contains("ether") {
                    input.extend_from_slice(line.as_bytes());
                    break;
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        // Read MachineGuid from registry
        // HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography\MachineGuid
        if let Ok(output) = std::process::Command::new("reg")
            .args([
                "query",
                "HKLM\\SOFTWARE\\Microsoft\\Cryptography",
                "/v",
                "MachineGuid",
            ])
            .output()
        {
            let output_str = String::from_utf8_lossy(&output.stdout);
            for line in output_str.lines() {
                if line.contains("MachineGuid") {
                    if let Some(guid) = line.split_whitespace().last() {
                        input.extend_from_slice(guid.as_bytes());
                    }
                }
            }
        }

        // BIOS serial number
        if let Ok(output) = std::process::Command::new("wmic")
            .args(["bios", "get", "serialnumber"])
            .output()
        {
            input.extend_from_slice(output.stdout.trim_ascii());
        }

        // Volume serial number of system drive
        if let Ok(output) = std::process::Command::new("vol").args(["C:"]).output() {
            input.extend_from_slice(output.stdout.trim_ascii());
        }

        // Computer name
        if let Ok(output) = std::process::Command::new("hostname").output() {
            input.extend_from_slice(output.stdout.trim_ascii());
        }

        // Processor ID (hardware-bound)
        if let Ok(output) = std::process::Command::new("wmic")
            .args(["cpu", "get", "processorid"])
            .output()
        {
            input.extend_from_slice(output.stdout.trim_ascii());
        }

        // Motherboard serial number
        if let Ok(output) = std::process::Command::new("wmic")
            .args(["baseboard", "get", "serialnumber"])
            .output()
        {
            input.extend_from_slice(output.stdout.trim_ascii());
        }

        // All network adapter MAC addresses
        if let Ok(output) = std::process::Command::new("getmac")
            .args(["/fo", "csv", "/nh"])
            .output()
        {
            input.extend_from_slice(output.stdout.trim_ascii());
        }
    }

    // === Cross-platform entropy sources ===

    // Username
    if let Ok(user) = std::env::var("USER").or_else(|_| std::env::var("USERNAME")) {
        input.extend_from_slice(user.as_bytes());
    }

    // Home directory path
    if let Some(home) = dirs::home_dir() {
        input.extend_from_slice(home.to_string_lossy().as_bytes());
    }

    // Config directory path (varies by user)
    if let Some(config) = dirs::config_dir() {
        input.extend_from_slice(config.to_string_lossy().as_bytes());
    }

    // Executable path (adds location-based entropy)
    if let Ok(exe) = std::env::current_exe() {
        input.extend_from_slice(exe.to_string_lossy().as_bytes());
    }

    // Derive key using BLAKE3 with domain separation
    // Version bumped to v3 due to additional entropy sources
    Ok(blake3::derive_key("qnsqy-machine-key-v3", &input))
}

/// Encrypt configuration with machine key
fn encrypt_config(plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };

    // Generate random nonce
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| Error::CryptoInternal)?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::CryptoInternal)?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| Error::CryptoInternal)?;

    // Prepend nonce
    let mut result = Vec::with_capacity(12 + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);

    Ok(result)
}

/// Decrypt configuration with machine key
fn decrypt_config(encrypted: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };

    if encrypted.len() < 12 + 16 {
        return Err(Error::ConfigCorrupted);
    }

    let (nonce_bytes, ciphertext) = encrypted.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::CryptoInternal)?;

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| Error::ConfigCorrupted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tier_byte_roundtrip() {
        for tier in [Tier::Free, Tier::Pro, Tier::Enterprise] {
            let byte = tier.to_byte();
            let restored = Tier::from_byte(byte).unwrap();
            assert_eq!(tier, restored);
        }
    }

    #[test]
    fn test_tier_levels() {
        assert!(Tier::Free.level() < Tier::Pro.level());
        assert!(Tier::Pro.level() < Tier::Enterprise.level());
    }

    #[test]
    fn test_tier_can_open() {
        // Free can only open Free
        assert!(Tier::Free.can_open(Tier::Free));
        assert!(!Tier::Free.can_open(Tier::Pro));
        assert!(!Tier::Free.can_open(Tier::Enterprise));

        // Pro can open Free and Pro
        assert!(Tier::Pro.can_open(Tier::Free));
        assert!(Tier::Pro.can_open(Tier::Pro));
        assert!(!Tier::Pro.can_open(Tier::Enterprise));

        // Enterprise can open all
        assert!(Tier::Enterprise.can_open(Tier::Free));
        assert!(Tier::Enterprise.can_open(Tier::Pro));
        assert!(Tier::Enterprise.can_open(Tier::Enterprise));
    }

    #[test]
    fn test_tier_features() {
        // Free tier - ML-KEM-512 recipient encryption
        assert!(Tier::Free.supports_mlock()); // All tiers get memory protection
        assert!(!Tier::Free.has_audit());
        assert!(Tier::Free.supports_kem()); // Free tier uses ephemeral KEM for quantum safety
        assert!(Tier::Free.supports_recipient_encryption()); // Free tier supports ML-KEM-512 recipient encryption
        assert!(Tier::Free.supports_hybrid_encryption()); // Free tier supports ML-KEM-512 hybrid mode
        assert!(Tier::Free.supports_signatures()); // All tiers support signatures
        assert!(!Tier::Free.supports_algorithm_selection()); // Free tier uses defaults only

        // Pro tier - quantum-native with ML-KEM-768 + ML-DSA-65, all encryption modes
        assert!(Tier::Pro.supports_mlock());
        assert!(Tier::Pro.has_audit());
        assert!(Tier::Pro.supports_kem()); // Pro supports key-based encryption
        assert!(Tier::Pro.supports_recipient_encryption()); // Pro supports recipient key encryption
        assert!(Tier::Pro.supports_hybrid_encryption()); // Pro supports password+key
        assert!(Tier::Pro.supports_signatures());
        assert!(Tier::Pro.supports_algorithm_selection());

        // Enterprise tier - quantum-native with ML-KEM-1024 + ML-DSA-87, all encryption modes
        assert!(Tier::Enterprise.supports_mlock());
        assert!(Tier::Enterprise.has_audit());
        assert!(Tier::Enterprise.supports_kem()); // Enterprise supports key-based encryption
        assert!(Tier::Enterprise.supports_recipient_encryption()); // Enterprise supports recipient key encryption
        assert!(Tier::Enterprise.supports_hybrid_encryption()); // Enterprise supports password+key
        assert!(Tier::Enterprise.supports_signatures());
        assert!(Tier::Enterprise.supports_algorithm_selection());
    }

    #[test]
    fn test_tier_kem_restrictions() {
        // Free tier: ML-KEM-512 only
        assert!(Tier::Free.supports_kem());
        assert!(Tier::Free.can_use_kem(KemAlgorithm::MlKem512X25519Hybrid));
        assert!(!Tier::Free.can_use_kem(KemAlgorithm::MlKem768X25519Hybrid));
        assert!(!Tier::Free.can_use_kem(KemAlgorithm::MlKem1024X25519Hybrid));

        // Pro tier: all KEM algorithms (512/768/1024)
        assert!(Tier::Pro.supports_kem());
        assert!(Tier::Pro.can_use_kem(KemAlgorithm::MlKem512X25519Hybrid));
        assert!(Tier::Pro.can_use_kem(KemAlgorithm::MlKem768X25519Hybrid));
        assert!(Tier::Pro.can_use_kem(KemAlgorithm::MlKem1024X25519Hybrid));

        // Enterprise tier: all KEM algorithms (512/768/1024)
        assert!(Tier::Enterprise.supports_kem());
        assert!(Tier::Enterprise.can_use_kem(KemAlgorithm::MlKem512X25519Hybrid));
        assert!(Tier::Enterprise.can_use_kem(KemAlgorithm::MlKem768X25519Hybrid));
        assert!(Tier::Enterprise.can_use_kem(KemAlgorithm::MlKem1024X25519Hybrid));
    }

    #[test]
    fn test_tier_dsa_restrictions() {
        use crate::crypto::sign::SignatureAlgorithm;

        // Free tier: ML-DSA-44 only
        assert!(Tier::Free.can_use_dsa(SignatureAlgorithm::MlDsa44));
        assert!(!Tier::Free.can_use_dsa(SignatureAlgorithm::MlDsa65));
        assert!(!Tier::Free.can_use_dsa(SignatureAlgorithm::MlDsa87));

        // Pro tier: all DSA algorithms (44/65/87)
        assert!(Tier::Pro.can_use_dsa(SignatureAlgorithm::MlDsa44));
        assert!(Tier::Pro.can_use_dsa(SignatureAlgorithm::MlDsa65));
        assert!(Tier::Pro.can_use_dsa(SignatureAlgorithm::MlDsa87));

        // Enterprise tier: all DSA algorithms (44/65/87)
        assert!(Tier::Enterprise.can_use_dsa(SignatureAlgorithm::MlDsa44));
        assert!(Tier::Enterprise.can_use_dsa(SignatureAlgorithm::MlDsa65));
        assert!(Tier::Enterprise.can_use_dsa(SignatureAlgorithm::MlDsa87));
    }

    #[test]
    fn test_tier_default_algorithms() {
        // Free tier - Level 1 security (ML-KEM-512, ML-DSA-44)
        assert_eq!(
            Tier::Free.default_kem_algorithm(),
            KemAlgorithm::MlKem512X25519Hybrid
        );
        assert_eq!(
            Tier::Free.default_signature_algorithm(),
            SignatureAlgorithm::MlDsa44
        );

        // Pro tier - Level 3 security (ML-KEM-768, ML-DSA-65)
        assert_eq!(
            Tier::Pro.default_kem_algorithm(),
            KemAlgorithm::MlKem768X25519Hybrid
        );
        assert_eq!(
            Tier::Pro.default_signature_algorithm(),
            SignatureAlgorithm::MlDsa65
        );

        // Enterprise tier - Level 5 security (ML-KEM-1024, ML-DSA-87)
        assert_eq!(
            Tier::Enterprise.default_kem_algorithm(),
            KemAlgorithm::MlKem1024X25519Hybrid
        );
        assert_eq!(
            Tier::Enterprise.default_signature_algorithm(),
            SignatureAlgorithm::MlDsa87
        );
    }

    #[test]
    fn test_derive_machine_key() {
        let key = derive_machine_key().unwrap();

        // Should produce 32 bytes
        assert_eq!(key.len(), 32);

        // Should be deterministic
        let key2 = derive_machine_key().unwrap();
        assert_eq!(key, key2);

        // Should not be all zeros
        assert!(!key.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_config_encryption() {
        let key = [0x42u8; 32];
        let plaintext = b"test configuration data";

        let encrypted = encrypt_config(plaintext, &key).unwrap();
        let decrypted = decrypt_config(&encrypted, &key).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_config_default() {
        let config = AppConfig::default();
        assert!(!config.default_compress);
        assert_eq!(config.default_shred_passes, 3);
    }

    // ========================================================================
    // COMPREHENSIVE TIER RESTRICTION TESTS
    // ========================================================================

    #[test]
    fn test_tier_argon2_preset_restrictions() {
        use crate::crypto::argon2::Argon2Preset;

        // Free tier: Standard only
        assert!(Tier::Free.can_use_argon2_preset(Argon2Preset::Standard));
        assert!(!Tier::Free.can_use_argon2_preset(Argon2Preset::High));
        assert!(!Tier::Free.can_use_argon2_preset(Argon2Preset::Maximum));

        // Pro tier: Standard and High only
        assert!(Tier::Pro.can_use_argon2_preset(Argon2Preset::Standard));
        assert!(Tier::Pro.can_use_argon2_preset(Argon2Preset::High));
        assert!(!Tier::Pro.can_use_argon2_preset(Argon2Preset::Maximum));

        // Enterprise tier: All presets
        assert!(Tier::Enterprise.can_use_argon2_preset(Argon2Preset::Standard));
        assert!(Tier::Enterprise.can_use_argon2_preset(Argon2Preset::High));
        assert!(Tier::Enterprise.can_use_argon2_preset(Argon2Preset::Maximum));
    }

    #[test]
    fn test_tier_available_argon2_presets() {
        use crate::crypto::argon2::Argon2Preset;

        // Free tier: only Standard
        let free_presets = Tier::Free.available_argon2_presets();
        assert_eq!(free_presets.len(), 1);
        assert!(free_presets.contains(&Argon2Preset::Standard));

        // Pro tier: Standard and High
        let pro_presets = Tier::Pro.available_argon2_presets();
        assert_eq!(pro_presets.len(), 2);
        assert!(pro_presets.contains(&Argon2Preset::Standard));
        assert!(pro_presets.contains(&Argon2Preset::High));

        // Enterprise tier: All presets
        let enterprise_presets = Tier::Enterprise.available_argon2_presets();
        assert_eq!(enterprise_presets.len(), 3);
        assert!(enterprise_presets.contains(&Argon2Preset::Standard));
        assert!(enterprise_presets.contains(&Argon2Preset::High));
        assert!(enterprise_presets.contains(&Argon2Preset::Maximum));
    }

    #[test]
    fn test_tier_default_argon2_preset() {
        use crate::crypto::argon2::Argon2Preset;

        // All tiers default to Standard (users can upgrade if tier allows)
        assert_eq!(Tier::Free.default_argon2_preset(), Argon2Preset::Standard);
        assert_eq!(Tier::Pro.default_argon2_preset(), Argon2Preset::Standard);
        assert_eq!(
            Tier::Enterprise.default_argon2_preset(),
            Argon2Preset::Standard
        );
    }

    #[test]
    fn test_tier_argon2_config_from_preset() {
        use crate::crypto::argon2::Argon2Preset;

        // Free tier can only use Standard
        assert!(Tier::Free
            .argon2_config_from_preset(Argon2Preset::Standard)
            .is_ok());
        assert!(Tier::Free
            .argon2_config_from_preset(Argon2Preset::High)
            .is_err());
        assert!(Tier::Free
            .argon2_config_from_preset(Argon2Preset::Maximum)
            .is_err());

        // Pro tier can use Standard and High
        assert!(Tier::Pro
            .argon2_config_from_preset(Argon2Preset::Standard)
            .is_ok());
        assert!(Tier::Pro
            .argon2_config_from_preset(Argon2Preset::High)
            .is_ok());
        assert!(Tier::Pro
            .argon2_config_from_preset(Argon2Preset::Maximum)
            .is_err());

        // Enterprise tier can use all
        assert!(Tier::Enterprise
            .argon2_config_from_preset(Argon2Preset::Standard)
            .is_ok());
        assert!(Tier::Enterprise
            .argon2_config_from_preset(Argon2Preset::High)
            .is_ok());
        assert!(Tier::Enterprise
            .argon2_config_from_preset(Argon2Preset::Maximum)
            .is_ok());
    }

    #[test]
    fn test_tier_default_argon2_config_values() {
        // Free tier: 128 MB, 3 iterations, 4 threads
        let free_config = Tier::Free.default_argon2_config();
        assert_eq!(free_config.memory_kb, 128 * 1024);
        assert_eq!(free_config.iterations, 3);
        assert_eq!(free_config.parallelism, 4);

        // Pro tier: 256 MB, 4 iterations, 4 threads
        let pro_config = Tier::Pro.default_argon2_config();
        assert_eq!(pro_config.memory_kb, 256 * 1024);
        assert_eq!(pro_config.iterations, 4);
        assert_eq!(pro_config.parallelism, 4);

        // Enterprise tier: 512 MB, 6 iterations, 8 threads
        let enterprise_config = Tier::Enterprise.default_argon2_config();
        assert_eq!(enterprise_config.memory_kb, 512 * 1024);
        assert_eq!(enterprise_config.iterations, 6);
        assert_eq!(enterprise_config.parallelism, 8);
    }

    #[test]
    fn test_tier_file_size_limits() {
        // Free tier: 1 GB
        assert_eq!(Tier::Free.max_file_size(), 1024 * 1024 * 1024);

        // Pro tier: 10 GB
        assert_eq!(Tier::Pro.max_file_size(), 10 * 1024 * 1024 * 1024);

        // Enterprise tier: Unlimited
        assert_eq!(Tier::Enterprise.max_file_size(), u64::MAX);

        // Verify ordering: Free < Pro < Enterprise
        assert!(Tier::Free.max_file_size() < Tier::Pro.max_file_size());
        assert!(Tier::Pro.max_file_size() < Tier::Enterprise.max_file_size());
    }

    #[test]
    fn test_tier_batch_operations() {
        // Free tier: No batch operations
        assert!(!Tier::Free.supports_batch());

        // Pro tier: Batch operations enabled
        assert!(Tier::Pro.supports_batch());

        // Enterprise tier: Batch operations enabled
        assert!(Tier::Enterprise.supports_batch());
    }

    #[test]
    fn test_tier_rekey_support() {
        // Free tier: No rekey
        assert!(!Tier::Free.supports_rekey());

        // Pro tier: No rekey
        assert!(!Tier::Pro.supports_rekey());

        // Enterprise tier: Rekey enabled
        assert!(Tier::Enterprise.supports_rekey());
    }

    #[test]
    fn test_tier_audit_logging() {
        // Free tier: No audit logging
        assert!(!Tier::Free.has_audit());

        // Pro tier: Audit logging enabled
        assert!(Tier::Pro.has_audit());

        // Enterprise tier: Audit logging enabled
        assert!(Tier::Enterprise.has_audit());
    }

    #[test]
    fn test_tier_names() {
        assert_eq!(Tier::Free.name(), "Free");
        assert_eq!(Tier::Pro.name(), "Pro");
        assert_eq!(Tier::Enterprise.name(), "Enterprise");
    }

    #[test]
    fn test_tier_default_is_free() {
        assert_eq!(Tier::default(), Tier::Free);
    }

    #[test]
    fn test_tier_display() {
        assert_eq!(format!("{}", Tier::Free), "Free");
        assert_eq!(format!("{}", Tier::Pro), "Pro");
        assert_eq!(format!("{}", Tier::Enterprise), "Enterprise");
    }

    #[test]
    fn test_tier_invalid_byte() {
        // Valid bytes: 0 (Free), 1 (Pro), 2 (Enterprise)
        assert!(Tier::from_byte(0).is_ok());
        assert!(Tier::from_byte(1).is_ok());
        assert!(Tier::from_byte(2).is_ok());

        // Invalid bytes
        assert!(Tier::from_byte(3).is_err());
        assert!(Tier::from_byte(255).is_err());
    }

    #[test]
    fn test_tier_kem_none_algorithm() {
        // KemAlgorithm::None (password-only, no quantum protection)
        // Free and Pro tiers require quantum-safe encryption
        assert!(!Tier::Free.can_use_kem(KemAlgorithm::None));
        assert!(!Tier::Pro.can_use_kem(KemAlgorithm::None));
        // Enterprise allows None for legacy compatibility (not recommended)
        assert!(Tier::Enterprise.can_use_kem(KemAlgorithm::None));
    }

    #[test]
    fn test_tier_kem_legacy_algorithms() {
        // Legacy standalone algorithms (no X25519 hybrid)
        // These should only be available to Enterprise for backwards compatibility
        assert!(!Tier::Free.can_use_kem(KemAlgorithm::MlKem768));
        assert!(!Tier::Free.can_use_kem(KemAlgorithm::MlKem1024));

        assert!(!Tier::Pro.can_use_kem(KemAlgorithm::MlKem768));
        assert!(!Tier::Pro.can_use_kem(KemAlgorithm::MlKem1024));

        // Enterprise can use legacy algorithms
        assert!(Tier::Enterprise.can_use_kem(KemAlgorithm::MlKem768));
        assert!(Tier::Enterprise.can_use_kem(KemAlgorithm::MlKem1024));
    }

    #[test]
    fn test_tier_default_algorithm_is_allowed() {
        // Verify that each tier's default algorithm is actually allowed for that tier
        assert!(Tier::Free.can_use_kem(Tier::Free.default_kem_algorithm()));
        assert!(Tier::Pro.can_use_kem(Tier::Pro.default_kem_algorithm()));
        assert!(Tier::Enterprise.can_use_kem(Tier::Enterprise.default_kem_algorithm()));

        assert!(Tier::Free.can_use_dsa(Tier::Free.default_signature_algorithm()));
        assert!(Tier::Pro.can_use_dsa(Tier::Pro.default_signature_algorithm()));
        assert!(Tier::Enterprise.can_use_dsa(Tier::Enterprise.default_signature_algorithm()));
    }

    #[test]
    fn test_tier_hierarchy_includes_lower() {
        // Pro tier should be able to use all Free tier algorithms
        assert!(Tier::Pro.can_use_kem(KemAlgorithm::MlKem512X25519Hybrid));
        assert!(Tier::Pro.can_use_dsa(SignatureAlgorithm::MlDsa44));

        // Enterprise tier should be able to use all Free and Pro tier algorithms
        assert!(Tier::Enterprise.can_use_kem(KemAlgorithm::MlKem512X25519Hybrid));
        assert!(Tier::Enterprise.can_use_kem(KemAlgorithm::MlKem768X25519Hybrid));
        assert!(Tier::Enterprise.can_use_dsa(SignatureAlgorithm::MlDsa44));
        assert!(Tier::Enterprise.can_use_dsa(SignatureAlgorithm::MlDsa65));
    }

    #[test]
    fn test_tier_argon2_config_ordering() {
        let free = Tier::Free.default_argon2_config();
        let pro = Tier::Pro.default_argon2_config();
        let enterprise = Tier::Enterprise.default_argon2_config();

        // Memory: Free < Pro < Enterprise
        assert!(free.memory_kb < pro.memory_kb);
        assert!(pro.memory_kb < enterprise.memory_kb);

        // Iterations: Free < Pro < Enterprise
        assert!(free.iterations < pro.iterations);
        assert!(pro.iterations < enterprise.iterations);

        // Parallelism: Free <= Pro < Enterprise
        assert!(free.parallelism <= pro.parallelism);
        assert!(pro.parallelism < enterprise.parallelism);
    }
}

// ============================================================================
// KANI FORMAL VERIFICATION PROOFS
// ============================================================================

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Prove tier byte encoding/decoding roundtrip is correct
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_tier_byte_roundtrip() {
        let tier_byte: u8 = kani::any();
        kani::assume(tier_byte <= 2); // Valid tier bytes are 0, 1, 2

        if let Ok(tier) = Tier::from_byte(tier_byte) {
            let encoded = tier.to_byte();
            assert!(
                encoded == tier_byte,
                "Tier roundtrip must preserve byte value"
            );
        }
    }

    /// Prove tier ordering is a total order
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_tier_ordering_total() {
        // Free < Pro < Enterprise must always hold
        assert!(Tier::Free.level() < Tier::Pro.level());
        assert!(Tier::Pro.level() < Tier::Enterprise.level());
        assert!(Tier::Free.level() < Tier::Enterprise.level());
    }

    /// Prove can_open is reflexive (tier can always open its own files)
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_tier_can_open_reflexive() {
        // All tiers can open their own files
        assert!(Tier::Free.can_open(Tier::Free));
        assert!(Tier::Pro.can_open(Tier::Pro));
        assert!(Tier::Enterprise.can_open(Tier::Enterprise));
    }

    /// Prove can_open is transitive (if A can open B's files and B can open C's, A can open C's)
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_tier_can_open_transitive() {
        // If Enterprise can open Pro and Pro can open Free,
        // then Enterprise can open Free
        if Tier::Enterprise.can_open(Tier::Pro) && Tier::Pro.can_open(Tier::Free) {
            assert!(Tier::Enterprise.can_open(Tier::Free));
        }
    }

    /// Prove higher tiers can open lower tier files
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_tier_can_open_hierarchy() {
        // Enterprise can open all
        assert!(Tier::Enterprise.can_open(Tier::Free));
        assert!(Tier::Enterprise.can_open(Tier::Pro));

        // Pro can open Free
        assert!(Tier::Pro.can_open(Tier::Free));

        // Free cannot open higher tiers
        assert!(!Tier::Free.can_open(Tier::Pro));
        assert!(!Tier::Free.can_open(Tier::Enterprise));

        // Pro cannot open Enterprise
        assert!(!Tier::Pro.can_open(Tier::Enterprise));
    }

    /// Prove file size limits are correctly ordered
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_tier_file_size_ordering() {
        let free_limit = Tier::Free.max_file_size();
        let pro_limit = Tier::Pro.max_file_size();
        let enterprise_limit = Tier::Enterprise.max_file_size();

        // Free < Pro < Enterprise
        assert!(free_limit < pro_limit);
        assert!(pro_limit < enterprise_limit);

        // Verify specific limits
        assert!(free_limit == 1024 * 1024 * 1024); // 1 GB
        assert!(pro_limit == 10 * 1024 * 1024 * 1024); // 10 GB
        assert!(enterprise_limit == u64::MAX); // Unlimited
    }

    /// Prove all tiers support mlock (security feature for all)
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_all_tiers_support_mlock() {
        assert!(Tier::Free.supports_mlock());
        assert!(Tier::Pro.supports_mlock());
        assert!(Tier::Enterprise.supports_mlock());
    }

    /// Prove invalid tier bytes return error
    #[kani::proof]
    #[kani::unwind(1)]
    fn proof_invalid_tier_byte_error() {
        let tier_byte: u8 = kani::any();
        kani::assume(tier_byte > 2); // Invalid tier bytes

        let result = Tier::from_byte(tier_byte);
        assert!(result.is_err(), "Invalid tier byte must return error");
    }
}
