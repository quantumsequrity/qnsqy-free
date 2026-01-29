//! Platform-Independent Zeroized Buffer
//!
//! # Security Note
//!
//! This is a platform-independent buffer that uses zeroize for secure wiping.
//! Actual memory locking (mlock/VirtualLock) is done in the platform crates.
//!
//! This module provides the interface that ops code expects without
//! platform-specific syscalls.
//!
//! # IMPORTANT: NO MEMORY LOCKING
//!
//! This `ZeroizedBuffer` does NOT call mlock()/VirtualLock()!
//! It ONLY provides secure zeroization on drop.
//!
//! For actual memory protection that prevents swapping to disk:
//! - On Linux: Use `qnsqy-linux::mlock::LockedBuffer` which calls mlock(2)
//! - On Windows: Use `qnsqy-windows::mlock::LockedBuffer` which calls VirtualLock
//! - On macOS: Use `qnsqy-macos::mlock::LockedBuffer` which calls mlock(2)
//!
//! Using this core implementation directly will NOT prevent secrets from being
//! swapped to disk. Always use the platform-specific crates for production code.

use crate::Result;
use zeroize::Zeroize;

/// Standard buffer size for sensitive data
pub const ZEROIZED_BUFFER_SIZE: usize = 1024 * 1024; // 1 MB

/// Deprecated: Use ZEROIZED_BUFFER_SIZE instead
#[deprecated(since = "2.0.0", note = "Use ZEROIZED_BUFFER_SIZE instead")]
pub const LOCKED_BUFFER_SIZE: usize = ZEROIZED_BUFFER_SIZE;

/// A buffer that is securely zeroed on drop
///
/// # IMPORTANT: NO MEMORY LOCKING
///
/// This buffer provides ONLY:
/// - Heap allocation to avoid stack overflow for large buffers
/// - Secure zeroization on drop via `zeroize`
///
/// This buffer does NOT:
/// - Lock memory to prevent swapping (no mlock/VirtualLock)
/// - Prevent memory from being written to swap/pagefile
/// - Provide any protection beyond zeroization
///
/// For actual memory protection against swapping to disk, use:
/// - `qnsqy-linux::mlock::LockedBuffer` (Linux)
/// - `qnsqy-windows::mlock::LockedBuffer` (Windows)
/// - `qnsqy-macos::mlock::LockedBuffer` (macOS)
pub struct ZeroizedBuffer<const N: usize> {
    data: Box<[u8; N]>,
}

impl<const N: usize> ZeroizedBuffer<N> {
    /// Create a new zeroized buffer
    ///
    /// # Note
    ///
    /// This returns `Result` for API compatibility with platform crates
    /// that may fail if memory locking fails. This core implementation
    /// always succeeds but does NOT provide memory locking.
    ///
    /// # Errors
    ///
    /// This core implementation always succeeds, but returns `Result`
    /// for API compatibility with platform implementations.
    pub fn new() -> Result<Self> {
        // Use vec to avoid stack allocation, then convert to boxed array
        let data = vec![0u8; N].into_boxed_slice();
        // SAFETY: This transmute from Box<[u8]> to Box<[u8; N]> is safe because:
        // 1. The vec was created with exactly N elements (vec![0u8; N])
        // 2. Box<[u8]> and Box<[u8; N]> have the same memory layout
        // 3. We consume ownership via into_raw/from_raw, so no double-free
        // 4. The pointer alignment is correct (u8 has alignment 1)
        let data: Box<[u8; N]> = unsafe { Box::from_raw(Box::into_raw(data) as *mut [u8; N]) };
        Ok(Self { data })
    }

    /// Get the buffer contents
    pub fn as_slice(&self) -> &[u8] {
        &*self.data
    }

    /// Get mutable buffer contents
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut *self.data
    }
}

impl<const N: usize> Drop for ZeroizedBuffer<N> {
    fn drop(&mut self) {
        // Securely zeroize before deallocation
        self.data.zeroize();
    }
}

impl<const N: usize> Default for ZeroizedBuffer<N> {
    fn default() -> Self {
        // Safe because core implementation always succeeds
        Self::new().expect("ZeroizedBuffer::new() should never fail")
    }
}

impl<const N: usize> AsRef<[u8]> for ZeroizedBuffer<N> {
    fn as_ref(&self) -> &[u8] {
        &*self.data
    }
}

impl<const N: usize> AsMut<[u8]> for ZeroizedBuffer<N> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut *self.data
    }
}

/// Deprecated type alias for backwards compatibility
///
/// # Deprecation Notice
///
/// `LockedBuffer` is misleading because this core implementation
/// does NOT actually lock memory. Use `ZeroizedBuffer` instead,
/// which accurately describes what it does (zeroize on drop).
///
/// For actual memory locking, use platform-specific implementations:
/// - `qnsqy-linux::mlock::LockedBuffer`
/// - `qnsqy-windows::mlock::LockedBuffer`
/// - `qnsqy-macos::mlock::LockedBuffer`
#[deprecated(
    since = "2.0.0",
    note = "LockedBuffer is misleading - this does NOT lock memory. Use ZeroizedBuffer instead, or use platform-specific LockedBuffer from qnsqy-linux/qnsqy-windows/qnsqy-macos for actual memory locking."
)]
pub type LockedBuffer<const N: usize> = ZeroizedBuffer<N>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zeroized_buffer_creation() {
        let buf: ZeroizedBuffer<32> = ZeroizedBuffer::new().unwrap();
        assert_eq!(buf.as_slice().len(), 32);
        assert!(buf.as_slice().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_zeroized_buffer_write_and_read() {
        let mut buf: ZeroizedBuffer<32> = ZeroizedBuffer::new().unwrap();
        buf.as_mut_slice()[0] = 0x42;
        assert_eq!(buf.as_slice()[0], 0x42);
    }
}
