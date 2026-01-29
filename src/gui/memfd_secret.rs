//! memfd_secret support for secure memory allocation
//!
//! # Security
//!
//! memfd_secret (Linux 5.14+) provides:
//! - Memory pages hidden from kernel
//! - Not visible in /proc/[pid]/maps
//! - Not included in core dumps
//! - Cannot be read by ptrace
//! - Cannot be read even by root
//!
//! This is the strongest memory protection available on Linux.
//!
//! # Fallback
//!
//! If memfd_secret is not available, falls back to:
//! 1. mlock() - prevents swapping
//! 2. madvise(MADV_DONTDUMP) - excludes from core dumps
//!
//! # Usage
//!
//! ```ignore
//! use qnsqy::gui::memfd_secret::SecretMemory;
//!
//! let mut secret = SecretMemory::new(32)?;
//! secret.as_mut_slice().copy_from_slice(&key_bytes);
//! // ... use the secret ...
//! // Automatically zeroized on drop
//! ```

use std::ptr::NonNull;
use zeroize::Zeroize;

/// Check if memfd_secret is available on this kernel
pub fn memfd_secret_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        // Try to create a memfd_secret - if it fails, not available
        unsafe {
            let fd = libc::syscall(libc::SYS_memfd_secret, 0u32);
            if fd >= 0 {
                libc::close(fd as i32);
                return true;
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Secure memory allocation using memfd_secret or fallback
pub struct SecretMemory {
    ptr: NonNull<u8>,
    len: usize,
    #[cfg(target_os = "linux")]
    fd: Option<i32>,
    using_memfd_secret: bool,
}

impl SecretMemory {
    /// Allocate secure memory of the given size
    ///
    /// Tries memfd_secret first, falls back to mlock if unavailable.
    pub fn new(size: usize) -> Result<Self, SecretMemoryError> {
        if size == 0 {
            return Err(SecretMemoryError::InvalidSize);
        }

        #[cfg(target_os = "linux")]
        {
            // Try memfd_secret first
            if let Ok(mem) = Self::new_memfd_secret(size) {
                return Ok(mem);
            }

            // Fallback to mlock
            Self::new_mlock(size)
        }

        #[cfg(not(target_os = "linux"))]
        {
            // Non-Linux: just use regular allocation with best-effort protection
            Self::new_fallback(size)
        }
    }

    /// Allocate using memfd_secret (Linux 5.14+)
    #[cfg(target_os = "linux")]
    fn new_memfd_secret(size: usize) -> Result<Self, SecretMemoryError> {
        unsafe {
            // Create memfd_secret
            let fd = libc::syscall(libc::SYS_memfd_secret, 0u32);
            if fd < 0 {
                return Err(SecretMemoryError::MemfdSecretUnavailable);
            }
            let fd = fd as i32;

            // Set size
            if libc::ftruncate(fd, size as libc::off_t) != 0 {
                libc::close(fd);
                return Err(SecretMemoryError::AllocationFailed);
            }

            // Map the memory
            let ptr = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            );

            if ptr == libc::MAP_FAILED {
                libc::close(fd);
                return Err(SecretMemoryError::AllocationFailed);
            }

            Ok(Self {
                ptr: NonNull::new_unchecked(ptr as *mut u8),
                len: size,
                fd: Some(fd),
                using_memfd_secret: true,
            })
        }
    }

    /// Allocate using mlock (fallback)
    #[cfg(target_os = "linux")]
    fn new_mlock(size: usize) -> Result<Self, SecretMemoryError> {
        unsafe {
            // Allocate page-aligned memory
            let page_size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
            let aligned_size = (size + page_size - 1) & !(page_size - 1);

            let ptr = libc::mmap(
                std::ptr::null_mut(),
                aligned_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );

            if ptr == libc::MAP_FAILED {
                return Err(SecretMemoryError::AllocationFailed);
            }

            // Lock memory (prevent swapping)
            if libc::mlock(ptr, aligned_size) != 0 {
                // mlock failed, but continue - still better than nothing
                eprintln!("[Warning] mlock failed - memory may be swapped");
            }

            // Exclude from core dumps
            libc::madvise(ptr, aligned_size, libc::MADV_DONTDUMP);

            Ok(Self {
                ptr: NonNull::new_unchecked(ptr as *mut u8),
                len: aligned_size,
                fd: None,
                using_memfd_secret: false,
            })
        }
    }

    /// Fallback allocation for non-Linux systems
    #[cfg(not(target_os = "linux"))]
    fn new_fallback(size: usize) -> Result<Self, SecretMemoryError> {
        let layout = std::alloc::Layout::from_size_align(size, 8)
            .map_err(|_| SecretMemoryError::InvalidSize)?;

        unsafe {
            let ptr = std::alloc::alloc_zeroed(layout);
            if ptr.is_null() {
                return Err(SecretMemoryError::AllocationFailed);
            }

            Ok(Self {
                ptr: NonNull::new_unchecked(ptr),
                len: size,
                using_memfd_secret: false,
            })
        }
    }

    /// Get the memory as a slice
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// Get the memory as a mutable slice
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    /// Get the length
    pub fn len(&self) -> usize {
        self.len
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Check if using memfd_secret
    pub fn is_memfd_secret(&self) -> bool {
        self.using_memfd_secret
    }

    /// Get protection level description
    pub fn protection_level(&self) -> &'static str {
        if self.using_memfd_secret {
            "memfd_secret (kernel-hidden)"
        } else {
            #[cfg(target_os = "linux")]
            {
                "mlock (swap-protected)"
            }
            #[cfg(not(target_os = "linux"))]
            {
                "standard (best-effort)"
            }
        }
    }
}

impl Drop for SecretMemory {
    fn drop(&mut self) {
        // Zeroize memory before freeing
        self.as_mut_slice().zeroize();

        #[cfg(target_os = "linux")]
        unsafe {
            // Unmap memory
            libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.len);

            // Close fd if memfd_secret
            if let Some(fd) = self.fd {
                libc::close(fd);
            }
        }

        #[cfg(not(target_os = "linux"))]
        unsafe {
            let layout = std::alloc::Layout::from_size_align_unchecked(self.len, 8);
            std::alloc::dealloc(self.ptr.as_ptr(), layout);
        }
    }
}

// SecretMemory is Send + Sync since we own the memory exclusively
unsafe impl Send for SecretMemory {}
unsafe impl Sync for SecretMemory {}

/// Errors for secret memory operations
#[derive(Debug)]
pub enum SecretMemoryError {
    /// Invalid size requested
    InvalidSize,
    /// memfd_secret not available on this kernel
    MemfdSecretUnavailable,
    /// Memory allocation failed
    AllocationFailed,
}

impl std::fmt::Display for SecretMemoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSize => write!(f, "Invalid memory size"),
            Self::MemfdSecretUnavailable => write!(f, "memfd_secret not available"),
            Self::AllocationFailed => write!(f, "Memory allocation failed"),
        }
    }
}

impl std::error::Error for SecretMemoryError {}

/// Secure string using memfd_secret
pub struct SecretString {
    memory: SecretMemory,
    len: usize,
}

impl SecretString {
    /// Create a new secret string
    pub fn new(s: &str) -> Result<Self, SecretMemoryError> {
        let bytes = s.as_bytes();
        let mut memory = SecretMemory::new(bytes.len())?;
        memory.as_mut_slice().copy_from_slice(bytes);
        Ok(Self {
            memory,
            len: bytes.len(),
        })
    }

    /// Get the string as a reference
    pub fn as_str(&self) -> &str {
        // Safe because we only store valid UTF-8
        unsafe { std::str::from_utf8_unchecked(&self.memory.as_slice()[..self.len]) }
    }

    /// Get the length
    pub fn len(&self) -> usize {
        self.len
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_memory_allocation() {
        let mut mem = SecretMemory::new(32).unwrap();
        assert_eq!(mem.len(), 32);

        // Write some data
        mem.as_mut_slice().copy_from_slice(&[0x42u8; 32]);
        assert_eq!(mem.as_slice()[0], 0x42);

        eprintln!("Protection level: {}", mem.protection_level());
    }

    #[test]
    fn test_secret_string() {
        let secret = SecretString::new("password123").unwrap();
        assert_eq!(secret.as_str(), "password123");
        assert_eq!(secret.len(), 11);
    }

    #[test]
    fn test_memfd_secret_available() {
        let available = memfd_secret_available();
        eprintln!("memfd_secret available: {}", available);
    }

    #[test]
    fn test_zero_size() {
        let result = SecretMemory::new(0);
        assert!(result.is_err());
    }
}
