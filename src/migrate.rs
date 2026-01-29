//! Format migration support
//!
//! Handles migration of encrypted files between format versions.
//!
//! # Version History
//!
//! - v6.0: Current version (this implementation)
//! - Future versions will be backward compatible

use crate::error::{Error, Result};
use crate::format::header::{
    FixedHeader, FIXED_HEADER_SIZE, FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR,
};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Migration information
#[derive(Debug)]
pub struct MigrationInfo {
    /// Source version (major.minor)
    pub source_version: (u16, u16),
    /// Target version (major.minor)
    pub target_version: (u16, u16),
    /// Whether migration is needed
    pub migration_needed: bool,
    /// Whether migration is possible
    pub migration_possible: bool,
    /// Description of migration
    pub description: String,
}

/// Check if a file needs migration
pub fn check_migration(path: &Path) -> Result<MigrationInfo> {
    // Read header
    let mut file = File::open(path).map_err(|e| Error::IoPath {
        path: path.to_path_buf(),
        source: e,
    })?;

    let mut header_bytes = [0u8; FIXED_HEADER_SIZE];
    file.read_exact(&mut header_bytes)
        .map_err(|e| Error::Io(e))?;

    let header = FixedHeader::from_bytes(&header_bytes)?;

    let source_version = (header.version_major, header.version_minor);
    let target_version = (FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR);

    let migration_needed = source_version != target_version;
    let migration_possible = can_migrate(source_version, target_version);

    let description = if !migration_needed {
        "File is already at current version".to_string()
    } else if migration_possible {
        format!(
            "Migration from v{}.{} to v{}.{} is possible",
            source_version.0, source_version.1, target_version.0, target_version.1
        )
    } else {
        format!(
            "Migration from v{}.{} to v{}.{} is not supported",
            source_version.0, source_version.1, target_version.0, target_version.1
        )
    };

    Ok(MigrationInfo {
        source_version,
        target_version,
        migration_needed,
        migration_possible,
        description,
    })
}

/// Check if migration is possible between versions
fn can_migrate(source: (u16, u16), target: (u16, u16)) -> bool {
    // Same major version, any minor version
    if source.0 == target.0 {
        return true;
    }

    // Currently we only support v6.x
    // Future versions would add migration paths here
    false
}

/// Migrate a file to current version
///
/// # Arguments
///
/// * `input_path` - Path to encrypted file
/// * `output_path` - Path for migrated file
/// * `password` - Password for decryption/re-encryption
///
/// # Migration Strategy
///
/// Migration is performed by:
/// 1. Decrypting with old format
/// 2. Re-encrypting with new format
///
/// This ensures all security properties are maintained.
pub fn migrate_file(_input_path: &Path, _output_path: &Path, _password: &[u8]) -> Result<()> {
    // For v6.0, no migration is needed as this is the initial version
    // Future versions would implement actual migration logic here

    // The migration process would:
    // 1. Check if migration is needed
    // 2. Decrypt with old format parser
    // 3. Re-encrypt with new format
    // 4. Verify the new file
    // 5. Replace original (or write to new path)

    Err(Error::FeatureNotAvailable)
}

/// Version compatibility check result
#[derive(Debug)]
pub enum VersionCompatibility {
    /// File can be read directly
    Compatible,
    /// File needs migration (which is possible)
    NeedsMigration,
    /// File cannot be read (future version or incompatible)
    Incompatible,
}

/// Check version compatibility
pub fn check_version_compatibility(path: &Path) -> Result<VersionCompatibility> {
    let info = check_migration(path)?;

    if !info.migration_needed {
        Ok(VersionCompatibility::Compatible)
    } else if info.migration_possible {
        Ok(VersionCompatibility::NeedsMigration)
    } else {
        Ok(VersionCompatibility::Incompatible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_can_migrate() {
        // Same version
        assert!(can_migrate((6, 0), (6, 0)));

        // Same major, different minor
        assert!(can_migrate((6, 0), (6, 1)));
        assert!(can_migrate((6, 1), (6, 0)));

        // Different major
        assert!(!can_migrate((5, 0), (6, 0)));
        assert!(!can_migrate((7, 0), (6, 0)));
    }
}
