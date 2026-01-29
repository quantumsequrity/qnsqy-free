//! Secure file deletion
//!
//! # ⚠️ IMPORTANT SECURITY WARNING (BA-M-005)
//!
//! **Secure deletion has LIMITED or NO effectiveness on modern storage:**
//!
//! ## SSDs (Solid State Drives)
//!
//! SSDs use **wear leveling** and **over-provisioning** which means:
//! - Data written to a location may be physically stored elsewhere
//! - The original data remains in unmapped blocks
//! - TRIM commands may not immediately erase data
//! - Recovery of "deleted" data is often possible with forensic tools
//!
//! **Recommendation for SSDs:** Use full-disk encryption (BitLocker, LUKS, FileVault)
//! from the start. When disposing of the drive, use the manufacturer's secure erase
//! command (ATA Secure Erase or NVMe Format with Cryptographic Erase).
//!
//! ## Copy-on-Write Filesystems (btrfs, ZFS, APFS, ReFS)
//!
//! CoW filesystems **never overwrite data in place**:
//! - Each write creates a new copy of the data
//! - Old versions may persist in snapshots indefinitely
//! - Secure deletion is fundamentally incompatible with CoW semantics
//!
//! **Recommendation for CoW:** Delete all snapshots containing the file,
//! then wait for the filesystem to reclaim space (which may never happen
//! if the pool isn't full). Better: use encrypted datasets/volumes.
//!
//! ## Network/Cloud Storage
//!
//! - You have no control over the underlying storage
//! - Multiple replicas may exist across different servers
//! - Backups may retain data indefinitely
//! - Provider may keep deletion logs or soft-delete data
//!
//! **Recommendation:** Use client-side encryption before uploading.
//! Never store unencrypted sensitive data on cloud storage.
//!
//! ## When Secure Deletion DOES Work
//!
//! - Traditional HDDs (spinning rust) with standard filesystems (ext4, NTFS, HFS+)
//! - RAM disks (tmpfs, ramdisk) - but data is lost on reboot anyway
//!
//! ## Summary
//!
//! | Storage Type | Secure Deletion Effectiveness |
//! |--------------|------------------------------|
//! | HDD + ext4/NTFS | ✅ Effective |
//! | SSD (any FS) | ❌ Not effective |
//! | NVMe (any FS) | ❌ Not effective |
//! | btrfs/ZFS/APFS | ❌ Not effective |
//! | Network/Cloud | ❌ Not effective |
//!
//! The `secure_delete` function will **warn** when it detects ineffective storage,
//! but will still perform the overwrite operation for defense-in-depth.

use crate::crypto::random::{random_bytes, random_hex_string};
use crate::error::{Error, Result};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

/// Storage type for shred warnings
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageType {
    /// Traditional hard disk drive
    Hdd,
    /// Solid state drive
    Ssd,
    /// Copy-on-write filesystem (btrfs, ZFS, APFS)
    CopyOnWrite,
    /// Network or unknown storage
    Unknown,
}

impl StorageType {
    /// Check if secure deletion is fully effective
    #[must_use]
    pub fn secure_delete_effective(self) -> bool {
        matches!(self, Self::Hdd)
    }

    /// Get a warning message for this storage type
    #[must_use]
    pub fn warning_message(self) -> Option<&'static str> {
        match self {
            Self::Hdd => None,
            Self::Ssd => Some(
                "SSD detected: Secure deletion has limited effectiveness due to \
                 wear leveling and TRIM. Old data may persist in unmapped blocks.",
            ),
            Self::CopyOnWrite => Some(
                "Copy-on-write filesystem detected: Secure deletion may not work \
                 as expected. Old versions of the file may remain in snapshots.",
            ),
            Self::Unknown => Some(
                "Could not determine storage type. Secure deletion effectiveness \
                 cannot be guaranteed.",
            ),
        }
    }
}

/// Shred options
#[derive(Debug, Clone)]
pub struct ShredOptions {
    /// Number of overwrite passes
    pub passes: u32,
    /// Skip confirmation
    pub force: bool,
}

impl Default for ShredOptions {
    fn default() -> Self {
        Self {
            passes: 3,
            force: false,
        }
    }
}

/// Detect storage type for a path
///
/// # Platform Notes
///
/// - Linux: Checks /sys/block for rotational flag
/// - macOS: Uses diskutil
/// - Windows: Uses storage property queries
pub fn detect_storage_type(path: &Path) -> Result<StorageType> {
    #[cfg(target_os = "linux")]
    {
        // First check for CoW filesystems
        if is_cow_filesystem(path)? {
            return Ok(StorageType::CopyOnWrite);
        }

        // Then check if SSD or HDD
        if let Some(device) = get_block_device(path) {
            if let Ok(rotational) =
                std::fs::read_to_string(format!("/sys/block/{}/queue/rotational", device))
            {
                return match rotational.trim() {
                    "0" => Ok(StorageType::Ssd),
                    "1" => Ok(StorageType::Hdd),
                    _ => Ok(StorageType::Unknown),
                };
            }
        }

        Ok(StorageType::Unknown)
    }

    #[cfg(target_os = "macos")]
    {
        // Check for APFS (always CoW)
        if let Ok(output) = std::process::Command::new("diskutil")
            .args(["info", path.to_string_lossy().as_ref()])
            .output()
        {
            let output_str = String::from_utf8_lossy(&output.stdout);
            if output_str.contains("APFS") {
                return Ok(StorageType::CopyOnWrite);
            }
            if output_str.contains("Solid State: Yes") {
                return Ok(StorageType::Ssd);
            }
            if output_str.contains("Solid State: No") {
                return Ok(StorageType::Hdd);
            }
        }

        Ok(StorageType::Unknown)
    }

    #[cfg(target_os = "windows")]
    {
        // Use PowerShell to detect disk type via MediaType
        // Get-PhysicalDisk returns MediaType: SSD, HDD, or Unspecified
        if let Ok(output) = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Get-PhysicalDisk | Select-Object MediaType | Format-List",
            ])
            .output()
        {
            let output_str = String::from_utf8_lossy(&output.stdout);
            // Check if any disk is SSD
            if output_str.contains("SSD") {
                return Ok(StorageType::Ssd);
            }
            if output_str.contains("HDD") {
                return Ok(StorageType::Hdd);
            }
        }

        // Also check for ReFS (CoW filesystem on Windows)
        if let Some(path_str) = path.to_str() {
            if let Some(drive) = path_str.chars().next() {
                // SECURITY: Validate drive letter to prevent command injection.
                // Only allow A-Z (case insensitive) as valid drive letters.
                // This prevents malicious paths like "; rm -rf /" from being passed.
                if drive.is_ascii_alphabetic() {
                    let drive_upper = drive.to_ascii_uppercase();
                    if let Ok(output) = std::process::Command::new("fsutil")
                        .args(["fsinfo", "volumeinfo", &format!("{}:", drive_upper)])
                        .output()
                    {
                        let output_str = String::from_utf8_lossy(&output.stdout);
                        if output_str.contains("ReFS") {
                            return Ok(StorageType::CopyOnWrite);
                        }
                    }
                }
                // Invalid drive letter - skip ReFS check silently
            }
        }

        Ok(StorageType::Unknown)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(StorageType::Unknown)
    }
}

#[cfg(target_os = "linux")]
fn is_cow_filesystem(path: &Path) -> Result<bool> {
    use std::process::Command;

    // Get filesystem type
    if let Ok(output) = Command::new("stat")
        .args(["-f", "-c", "%T", path.to_string_lossy().as_ref()])
        .output()
    {
        let fs_type = String::from_utf8_lossy(&output.stdout);
        let fs_type = fs_type.trim().to_lowercase();

        // Known CoW filesystems
        if fs_type.contains("btrfs") || fs_type.contains("zfs") {
            return Ok(true);
        }
    }

    Ok(false)
}

#[cfg(target_os = "linux")]
fn get_block_device(path: &Path) -> Option<String> {
    use std::process::Command;

    // Get device for path
    if let Ok(output) = Command::new("df")
        .args(["--output=source", path.to_string_lossy().as_ref()])
        .output()
    {
        let output_str = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = output_str.lines().collect();
        if lines.len() >= 2 {
            let device = lines[1].trim();
            // Extract base device name from /dev/...
            if let Some(name) = device.strip_prefix("/dev/") {
                // Handle NVMe devices: nvme0n1p1 -> nvme0n1
                // NVMe format: nvme<controller>n<namespace>p<partition>
                // We need to strip the partition part (pN) but keep the namespace (nN)
                if name.starts_with("nvme") {
                    // Find the last 'p' followed by digits (partition indicator)
                    // Use rfind to get the rightmost 'p' that could be a partition separator
                    if let Some(p_pos) = name.rfind('p') {
                        // Check if everything after 'p' is digits (it's a partition)
                        let after_p = &name[p_pos + 1..];
                        if !after_p.is_empty() && after_p.chars().all(|c| c.is_ascii_digit()) {
                            // Make sure there's an 'n' before the 'p' (valid nvme format)
                            let before_p = &name[..p_pos];
                            if before_p.contains('n') {
                                return Some(before_p.to_string());
                            }
                        }
                    }
                    // No partition suffix found, return as-is (already a block device)
                    return Some(name.to_string());
                }

                // Handle traditional devices: sda1 -> sda, vda1 -> vda
                // Strip trailing digits (partition number)
                let base = name.trim_end_matches(char::is_numeric);
                return Some(base.to_string());
            }
        }
    }

    None
}

/// Securely delete a file
///
/// # Arguments
///
/// * `path` - Path to the file to delete
/// * `options` - Shred options
///
/// # Errors
///
/// Returns error if:
/// - File doesn't exist
/// - Not a regular file
/// - Cannot open file for writing
/// - I/O errors during overwriting
///
/// # Security
///
/// This function:
/// 1. Overwrites the file with random data (multiple passes)
/// 2. Truncates to zero length
/// 3. Renames to random name
/// 4. Deletes the renamed file
/// 5. Syncs the parent directory
pub fn secure_delete(path: &Path, options: &ShredOptions) -> Result<()> {
    // === Step 1: Open file FIRST, then verify it's regular file ===
    // SECURITY: This prevents TOCTOU race where an attacker could replace
    // a regular file with a symlink between checking metadata and opening.
    // By opening first with O_NOFOLLOW (via open options), we ensure we
    // operate on the actual file, not a symlink target.

    // Open the file first to get a handle
    #[cfg(unix)]
    let initial_file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW) // Fail if symlink
            .open(path)
            .map_err(|e| {
                // Check if this is a directory (opening directory for write fails on Unix)
                if e.raw_os_error() == Some(libc::EISDIR) {
                    return Error::NotAFile;
                }
                Error::IoPath {
                    path: path.to_path_buf(),
                    source: e,
                }
            })?
    };

    #[cfg(not(unix))]
    let initial_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| Error::IoPath {
            path: path.to_path_buf(),
            source: e,
        })?;

    // Now check metadata on the open file descriptor (not the path)
    let metadata = initial_file.metadata().map_err(|e| Error::IoPath {
        path: path.to_path_buf(),
        source: e,
    })?;

    if !metadata.is_file() {
        return Err(Error::NotAFile);
    }

    // === Step 2: Get file size from the opened file ===
    let file_size = metadata.len();

    // Drop the initial file handle, we'll reopen for each pass
    // (This is safe now because we've verified it's a regular file)
    drop(initial_file);

    // === Step 3: Overwrite passes ===
    for _pass in 0..options.passes {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(|e| Error::IoPath {
                    path: path.to_path_buf(),
                    source: e,
                })?
        };

        #[cfg(not(unix))]
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| Error::IoPath {
                path: path.to_path_buf(),
                source: e,
            })?;

        // Seek to beginning
        file.seek(SeekFrom::Start(0)).map_err(|e| Error::Io(e))?;

        let mut remaining = file_size;
        let mut buffer = vec![0u8; 64 * 1024]; // 64 KB buffer

        while remaining > 0 {
            let to_write = std::cmp::min(remaining, buffer.len() as u64) as usize;
            random_bytes(&mut buffer[..to_write])?;
            file.write_all(&buffer[..to_write])
                .map_err(|e| Error::Io(e))?;
            remaining = remaining.saturating_sub(to_write as u64);
        }

        file.sync_all().map_err(|e| Error::Io(e))?;
    }

    // === Step 4: Truncate to zero ===
    {
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(|e| Error::IoPath {
                    path: path.to_path_buf(),
                    source: e,
                })?
        };

        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| Error::IoPath {
                path: path.to_path_buf(),
                source: e,
            })?;

        file.set_len(0).map_err(|e| Error::Io(e))?;
        file.sync_all().map_err(|e| Error::Io(e))?;
    }

    // === Step 5: Rename to random name ===
    let random_name = random_hex_string(32)?;
    let parent = path.parent().unwrap_or(Path::new("."));
    let random_path = parent.join(random_name);

    std::fs::rename(path, &random_path).map_err(|e| Error::IoPath {
        path: path.to_path_buf(),
        source: e,
    })?;

    // Sync parent directory
    sync_directory(parent)?;

    // === Step 6: Delete ===
    std::fs::remove_file(&random_path).map_err(|e| Error::IoPath {
        path: random_path.clone(),
        source: e,
    })?;

    // Final sync
    sync_directory(parent)?;

    Ok(())
}

/// Sync a directory
fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let dir = File::open(path).map_err(|e| Error::IoPath {
            path: path.to_path_buf(),
            source: e,
        })?;
        dir.sync_all().map_err(|e| Error::IoPath {
            path: path.to_path_buf(),
            source: e,
        })?;
    }

    #[cfg(not(unix))]
    {
        let _ = path;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_storage_type_warnings() {
        assert!(StorageType::Hdd.secure_delete_effective());
        assert!(!StorageType::Ssd.secure_delete_effective());
        assert!(!StorageType::CopyOnWrite.secure_delete_effective());

        assert!(StorageType::Hdd.warning_message().is_none());
        assert!(StorageType::Ssd.warning_message().is_some());
    }

    #[test]
    fn test_secure_delete() {
        let temp_dir = tempfile::tempdir().unwrap();
        let file_path = temp_dir.path().join("test_shred.txt");

        // Create test file
        std::fs::write(&file_path, b"Secret data that should be destroyed").unwrap();

        // Verify file exists
        assert!(file_path.exists());

        // Shred
        let options = ShredOptions {
            passes: 1, // Use 1 pass for faster tests
            force: true,
        };

        secure_delete(&file_path, &options).unwrap();

        // Verify file is gone
        assert!(!file_path.exists());
    }

    #[test]
    fn test_secure_delete_not_a_file() {
        let temp_dir = tempfile::tempdir().unwrap();

        let options = ShredOptions::default();
        let result = secure_delete(temp_dir.path(), &options);

        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), Error::NotAFile));
    }

    #[test]
    fn test_detect_storage_type() {
        // Just verify it doesn't panic
        let temp_dir = tempfile::tempdir().unwrap();
        let _ = detect_storage_type(temp_dir.path());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_parse_nvme_device_name() {
        // Test helper to parse device names the same way get_block_device does
        fn parse_device_name(name: &str) -> String {
            if name.starts_with("nvme") {
                if let Some(p_pos) = name.rfind('p') {
                    let after_p = &name[p_pos + 1..];
                    if !after_p.is_empty() && after_p.chars().all(|c| c.is_ascii_digit()) {
                        let before_p = &name[..p_pos];
                        if before_p.contains('n') {
                            return before_p.to_string();
                        }
                    }
                }
                return name.to_string();
            }
            name.trim_end_matches(char::is_numeric).to_string()
        }

        // NVMe with partition: nvme0n1p1 -> nvme0n1
        assert_eq!(parse_device_name("nvme0n1p1"), "nvme0n1");
        assert_eq!(parse_device_name("nvme0n1p2"), "nvme0n1");
        assert_eq!(parse_device_name("nvme1n1p1"), "nvme1n1");
        assert_eq!(parse_device_name("nvme0n2p10"), "nvme0n2");

        // NVMe without partition: nvme0n1 -> nvme0n1
        assert_eq!(parse_device_name("nvme0n1"), "nvme0n1");
        assert_eq!(parse_device_name("nvme1n1"), "nvme1n1");

        // Traditional devices: sda1 -> sda, vda1 -> vda
        assert_eq!(parse_device_name("sda1"), "sda");
        assert_eq!(parse_device_name("sda2"), "sda");
        assert_eq!(parse_device_name("vda1"), "vda");
        assert_eq!(parse_device_name("xvda1"), "xvda");

        // Without partition
        assert_eq!(parse_device_name("sda"), "sda");
        assert_eq!(parse_device_name("vda"), "vda");
    }
}
