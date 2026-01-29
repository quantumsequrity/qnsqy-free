//! Secure memory wiping utilities
//!
//! This module provides wrappers for sensitive data that ensure
//! the data is securely wiped from memory when no longer needed.
//!
//! # Security
//!
//! - Uses `zeroize` crate with compiler fence to prevent optimization
//! - All sensitive data should use `Secret<T>` wrapper
//! - Memory is wiped on drop, even if panic occurs

use std::fmt;
use std::ops::Deref;
use std::sync::atomic::{compiler_fence, Ordering};
use zeroize::Zeroize;

/// Securely wipe data with a compiler fence to prevent optimization
///
/// # Arguments
///
/// * `data` - Mutable reference to data implementing `Zeroize`
///
/// # Security
///
/// Uses a `SeqCst` compiler fence after zeroing to ensure the
/// compiler doesn't optimize away the memory writes.
pub fn secure_wipe<T: Zeroize>(data: &mut T) {
    data.zeroize();
    compiler_fence(Ordering::SeqCst);
}

/// A wrapper for sensitive data that is zeroized on drop
///
/// # Type Parameters
///
/// * `T` - The type of sensitive data to wrap
///
/// # Security
///
/// - Data is automatically zeroed when the `Secret` is dropped
/// - The inner value is only accessible via `expose()` or `expose_mut()`
/// - Debug output shows `[REDACTED]` instead of actual value
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    /// Create a new Secret wrapping the given value
    ///
    /// # Arguments
    ///
    /// * `value` - The sensitive value to wrap
    ///
    /// # Returns
    ///
    /// A new `Secret` containing the value
    #[must_use]
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Expose the inner value for reading
    ///
    /// # Security
    ///
    /// Use sparingly - the exposed reference should not be stored
    /// or leaked to prevent the secret from being copied.
    #[must_use]
    pub fn expose(&self) -> &T {
        &self.0
    }

    /// Expose the inner value for mutation
    ///
    /// # Security
    ///
    /// Use sparingly - modifications should be done carefully
    /// to maintain security properties.
    pub fn expose_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize + Default> Secret<T> {
    /// Take the inner value, consuming the Secret
    ///
    /// # Security
    ///
    /// **DEPRECATED**: Prefer `expose()` or `expose_mut()` to avoid leaving
    /// unzeroized copies. The caller becomes responsible for zeroizing the
    /// returned value. Use with extreme caution.
    ///
    /// # Safety Note
    ///
    /// The internal storage is explicitly wiped before returning, but the
    /// returned value is the caller's responsibility to zeroize.
    #[must_use]
    #[deprecated(
        since = "0.5.0",
        note = "Use expose() or expose_mut() instead to keep secret protected"
    )]
    pub fn into_inner(mut self) -> T {
        // Take the value out and replace with default
        let value = std::mem::take(&mut self.0);
        // SECURITY FIX (H-3): Explicitly wipe the default value left behind
        // before forgetting self, ensuring no residue in the original location
        self.0.zeroize();
        compiler_fence(Ordering::SeqCst);
        // Forget self to prevent double-zeroize (value is now caller's responsibility)
        std::mem::forget(self);
        value
    }

    /// Create a Secret containing the default/zeroed value
    #[must_use]
    pub fn zero() -> Self {
        Self(T::default())
    }
}

impl<T: Zeroize + Clone> Clone for Secret<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T: Zeroize> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T: Zeroize + Default> Default for Secret<T> {
    fn default() -> Self {
        Self::zero()
    }
}

/// Type alias for Secret<Vec<u8>>
pub type SecretVec = Secret<Vec<u8>>;

/// Fixed-size secret bytes
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    /// Create new secret bytes
    #[must_use]
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Create zeroed secret bytes
    #[must_use]
    pub fn zero() -> Self {
        Self([0u8; N])
    }

    /// Expose the bytes
    #[must_use]
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    /// Expose the bytes mutably
    pub fn expose_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    /// Get the length
    #[must_use]
    pub const fn len() -> usize {
        N
    }
}

impl<const N: usize> Clone for SecretBytes<N> {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<const N: usize> Default for SecretBytes<N> {
    fn default() -> Self {
        Self::zero()
    }
}

impl<const N: usize> Deref for SecretBytes<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const N: usize> AsRef<[u8]> for SecretBytes<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> From<[u8; N]> for SecretBytes<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self::new(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_wipe_on_drop() {
        let data = vec![0x42u8; 32];
        let _ptr = data.as_ptr();

        {
            let _secret = Secret::new(data);
            // data is moved into secret
        }
        // After drop, we can't directly check the memory,
        // but zeroize + drop should have run
    }

    #[test]
    fn test_secret_debug_redacted() {
        let secret = Secret::new(vec![0x42u8; 32]);
        let debug_str = format!("{:?}", secret);
        assert_eq!(debug_str, "[REDACTED]");
        assert!(!debug_str.contains("42"));
    }

    #[test]
    fn test_secret_display_redacted() {
        let secret = Secret::new(vec![0x42u8; 32]);
        let display_str = format!("{}", secret);
        assert_eq!(display_str, "[REDACTED]");
    }

    #[test]
    fn test_secret_expose() {
        let secret = Secret::new(vec![0x42u8; 32]);
        let exposed = secret.expose();
        assert_eq!(exposed.len(), 32);
        assert!(exposed.iter().all(|&b| b == 0x42));
    }

    #[test]
    fn test_secure_wipe() {
        let mut data = vec![0x42u8; 32];
        secure_wipe(&mut data);
        assert!(data.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_secret_bytes() {
        let bytes: SecretBytes<32> = SecretBytes::new([0x42u8; 32]);
        assert_eq!(bytes.expose().len(), 32);
        assert!(bytes.expose().iter().all(|&b| b == 0x42));
    }

    #[test]
    fn test_secret_bytes_zero() {
        let bytes: SecretBytes<32> = SecretBytes::zero();
        assert!(bytes.expose().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_secret_clone() {
        let original = Secret::new(vec![0x42u8; 32]);
        let cloned = original.clone();
        assert_eq!(original.expose(), cloned.expose());
    }
}
