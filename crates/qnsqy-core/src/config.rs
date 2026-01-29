//! Configuration and tier management
//!
//! # Tiers
//!
//! - Free: Password-only encryption (Argon2id + AES-256-GCM), 1GB file limit
//! - Pro: Password, Key-based, or Hybrid (Password+Key) encryption
//!        ML-KEM-768 + X25519 + ML-DSA-65 (NIST Level 3), batch operations, 10GB limit
//! - Enterprise: Password, Key-based, or Hybrid (Password+Key) encryption
//!        ML-KEM-1024 + X25519 + ML-DSA-87 (NIST Level 5), full features, unlimited

use crate::crypto::argon2::Argon2Config;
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

    /// Check if this tier supports KEM (ephemeral quantum-safe encryption)
    ///
    /// ALL tiers use hybrid ML-KEM + X25519 for quantum safety:
    /// - Free: Ephemeral KEM (fresh keypair per file, password-protected)
    /// - Pro/Enterprise: Ephemeral KEM + recipient key encryption
    ///
    /// The difference is that Free tier generates ephemeral keys per-file
    /// protected by password, while Pro/Enterprise can also encrypt to
    /// persistent recipient public keys.
    #[must_use]
    pub const fn supports_kem(self) -> bool {
        true // ALL tiers are quantum-safe now
    }

    /// Check if this tier supports recipient key encryption (key-only, no password)
    ///
    /// Encrypt files to a recipient's public key without requiring a password.
    /// The recipient decrypts using their private key.
    ///
    /// - Free: ML-KEM-512 only
    /// - Pro/Enterprise: All KEM algorithms (512/768/1024)
    #[must_use]
    pub const fn supports_recipient_encryption(self) -> bool {
        true // All tiers support recipient encryption now
    }

    /// Check if this tier supports hybrid encryption (password + key)
    ///
    /// - Free: ML-KEM-512 only
    /// - Pro/Enterprise: All KEM algorithms (512/768/1024)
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
    /// All tiers can select algorithms, but with tier-specific restrictions:
    /// - Free: ML-KEM-512 + X25519 hybrid, ML-DSA-44 only
    /// - Pro: All hybrid ML-KEM (512/768/1024 + X25519), all ML-DSA (44/65/87)
    /// - Enterprise: All algorithms including legacy and None
    #[must_use]
    pub const fn supports_algorithm_selection(self) -> bool {
        true // All tiers can select algorithms now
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

    /// Check if this tier supports rekeying
    #[must_use]
    pub const fn supports_rekey(self) -> bool {
        matches!(self, Self::Enterprise)
    }

    /// Get default KEM algorithm for this tier
    ///
    /// ALL tiers use hybrid ML-KEM + X25519 for quantum safety:
    /// - Free: ML-KEM-512 + X25519 (NIST Level 1) - can only use 512
    /// - Pro: ML-KEM-768 + X25519 (NIST Level 3) - can select 512/768/1024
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

/// Get or create a persistent random seed
///
/// This seed is generated once and stored on disk, providing
/// additional entropy that is unique to this installation.
fn get_or_create_seed() -> [u8; 32] {
    let path = match seed_file_path() {
        Some(p) => p,
        None => return [0u8; 32], // Fallback if no config dir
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
        // Write seed file - Windows inherits user permissions from parent directory
        // The user's home directory already has appropriate ACLs
        let _ = std::fs::write(&path, &seed);
    }

    #[cfg(not(any(unix, windows)))]
    {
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

        // Boot ID (unique per boot, adds temporal entropy)
        if let Ok(boot_id) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            input.extend_from_slice(boot_id.trim().as_bytes());
        }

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
        // SECURITY FIX (VULN-001): Use absolute path to prevent PATH hijacking
        // 5-board adversarial audit (BD-H-003, BE-001) found command injection via PATH manipulation
        if let Ok(output) = std::process::Command::new("/usr/bin/findmnt")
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
        // SECURITY FIX (VULN-001): Use absolute path to prevent PATH hijacking
        // 5-board adversarial audit (BD-H-003, BE-001) found command injection via PATH manipulation
        if let Ok(output) = std::process::Command::new("/usr/sbin/ioreg")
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
        // SECURITY FIX (VULN-001): Use absolute path
        if let Ok(output) = std::process::Command::new("/sbin/ifconfig")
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
        // SECURITY FIX (VULN-001): Use absolute paths for Windows commands
        // 5-board adversarial audit (BD-H-003, BE-001) found command injection via PATH manipulation
        // Windows system binaries are in %SystemRoot%\System32
        let system32 = std::env::var("SystemRoot")
            .map(|sr| format!("{}\\System32", sr))
            .unwrap_or_else(|_| "C:\\Windows\\System32".to_string());

        // Read MachineGuid from registry
        // HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography\MachineGuid
        if let Ok(output) = std::process::Command::new(format!("{}\\reg.exe", system32))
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
        if let Ok(output) = std::process::Command::new(format!("{}\\wbem\\wmic.exe", system32))
            .args(["bios", "get", "serialnumber"])
            .output()
        {
            input.extend_from_slice(output.stdout.trim_ascii());
        }

        // Computer name
        if let Ok(output) =
            std::process::Command::new(format!("{}\\hostname.exe", system32)).output()
        {
            input.extend_from_slice(output.stdout.trim_ascii());
        }

        // Processor ID (hardware-bound)
        if let Ok(output) = std::process::Command::new(format!("{}\\wbem\\wmic.exe", system32))
            .args(["cpu", "get", "processorid"])
            .output()
        {
            input.extend_from_slice(output.stdout.trim_ascii());
        }

        // Motherboard serial number
        if let Ok(output) = std::process::Command::new(format!("{}\\wbem\\wmic.exe", system32))
            .args(["baseboard", "get", "serialnumber"])
            .output()
        {
            input.extend_from_slice(output.stdout.trim_ascii());
        }

        // All network adapter MAC addresses
        if let Ok(output) = std::process::Command::new(format!("{}\\getmac.exe", system32))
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

    // SECURITY FIX (M-005): Validate minimum entropy was collected
    // At minimum we need the persistent random seed (32 bytes).
    // If we have less than 64 bytes total, something went very wrong
    // (seed should be 32, plus at least username/home directory).
    const MIN_ENTROPY_BYTES: usize = 64;
    if input.len() < MIN_ENTROPY_BYTES {
        return Err(Error::EntropyQualityLow);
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
        // Free tier - quantum-safe with ML-KEM-512 + ML-DSA-44
        assert!(Tier::Free.supports_mlock()); // All tiers get memory protection
        assert!(!Tier::Free.has_audit());
        assert!(Tier::Free.supports_kem()); // All tiers are quantum-safe now
        assert!(Tier::Free.supports_recipient_encryption()); // All tiers support recipient encryption
        assert!(Tier::Free.supports_hybrid_encryption()); // All tiers support hybrid encryption
        assert!(Tier::Free.supports_signatures()); // All tiers support signatures
        assert!(Tier::Free.supports_algorithm_selection()); // All tiers can select (with restrictions)

        // Pro tier - quantum-native with ML-KEM-768 + ML-DSA-65
        assert!(Tier::Pro.supports_mlock());
        assert!(Tier::Pro.has_audit());
        assert!(Tier::Pro.supports_kem());
        assert!(Tier::Pro.supports_signatures());
        assert!(Tier::Pro.supports_algorithm_selection());

        // Enterprise tier - quantum-native with ML-KEM-1024 + ML-DSA-87
        assert!(Tier::Enterprise.supports_mlock());
        assert!(Tier::Enterprise.has_audit());
        assert!(Tier::Enterprise.supports_kem());
        assert!(Tier::Enterprise.supports_signatures());
        assert!(Tier::Enterprise.supports_algorithm_selection());
    }

    #[test]
    fn test_tier_kem_restrictions() {
        // Free tier: ML-KEM-512 only
        assert!(Tier::Free.can_use_kem(KemAlgorithm::MlKem512X25519Hybrid));
        assert!(!Tier::Free.can_use_kem(KemAlgorithm::MlKem768X25519Hybrid));
        assert!(!Tier::Free.can_use_kem(KemAlgorithm::MlKem1024X25519Hybrid));

        // Pro tier: can use all
        assert!(Tier::Pro.can_use_kem(KemAlgorithm::MlKem512X25519Hybrid));
        assert!(Tier::Pro.can_use_kem(KemAlgorithm::MlKem768X25519Hybrid));
        assert!(Tier::Pro.can_use_kem(KemAlgorithm::MlKem1024X25519Hybrid));

        // Enterprise tier: can use all
        assert!(Tier::Enterprise.can_use_kem(KemAlgorithm::MlKem512X25519Hybrid));
        assert!(Tier::Enterprise.can_use_kem(KemAlgorithm::MlKem768X25519Hybrid));
        assert!(Tier::Enterprise.can_use_kem(KemAlgorithm::MlKem1024X25519Hybrid));
    }

    #[test]
    fn test_tier_dsa_restrictions() {
        use crate::crypto::sign::SignatureAlgorithm;

        // Free tier: only ML-DSA-44
        assert!(Tier::Free.can_use_dsa(SignatureAlgorithm::MlDsa44));
        assert!(!Tier::Free.can_use_dsa(SignatureAlgorithm::MlDsa65));
        assert!(!Tier::Free.can_use_dsa(SignatureAlgorithm::MlDsa87));

        // Pro tier: all DSA algorithms
        assert!(Tier::Pro.can_use_dsa(SignatureAlgorithm::MlDsa44));
        assert!(Tier::Pro.can_use_dsa(SignatureAlgorithm::MlDsa65));
        assert!(Tier::Pro.can_use_dsa(SignatureAlgorithm::MlDsa87));

        // Enterprise tier: all DSA algorithms
        assert!(Tier::Enterprise.can_use_dsa(SignatureAlgorithm::MlDsa44));
        assert!(Tier::Enterprise.can_use_dsa(SignatureAlgorithm::MlDsa65));
        assert!(Tier::Enterprise.can_use_dsa(SignatureAlgorithm::MlDsa87));
    }

    #[test]
    fn test_tier_default_algorithms() {
        // Free tier - Level 1 security (ML-KEM-512)
        assert_eq!(
            Tier::Free.default_kem_algorithm(),
            KemAlgorithm::MlKem512X25519Hybrid
        );
        assert_eq!(
            Tier::Free.default_signature_algorithm(),
            SignatureAlgorithm::MlDsa44
        );

        // Pro tier - Level 3 security
        assert_eq!(
            Tier::Pro.default_kem_algorithm(),
            KemAlgorithm::MlKem768X25519Hybrid
        );
        assert_eq!(
            Tier::Pro.default_signature_algorithm(),
            SignatureAlgorithm::MlDsa65
        );

        // Enterprise tier - Level 5 security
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
}
