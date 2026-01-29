//! Rate limiting to prevent brute force attacks
//!
//! # Security
//!
//! Rate limiting is essential to prevent password brute-forcing.
//! The state is persisted to disk (encrypted with machine key) to
//! prevent reset attacks.
//!
//! ## Anti-Bypass Protection (Security Fix BE-H-005)
//!
//! This implementation includes protection against state file deletion attacks:
//! - Once a failure has been recorded, the state file existence is tracked
//! - If the file is deleted while failures are recorded, operations FAIL CLOSED
//! - This prevents attackers from bypassing rate limiting by deleting the state file
//!
//! ## Protected Storage Recommendations
//!
//! For maximum security, store the state file in:
//! - **Linux**: `/var/lib/qnsqy/rate_limit.enc` (root-owned, 0600 permissions)
//! - **macOS**: `~/Library/Application Support/qnsqy/rate_limit.enc` (sandboxed)
//! - **Windows**: `%LOCALAPPDATA%\qnsqy\rate_limit.enc` (with restrictive ACL)
//!
//! # Configuration
//!
//! - Free: 5 failures in 5 minutes → 15 minute lockout
//! - Pro: 5 failures in 5 minutes → 30 minute lockout
//! - Enterprise: 3 failures in 5 minutes → 60 minute lockout (configurable)

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Rate limit configuration
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Maximum failures allowed in the window
    pub max_failures: usize,
    /// Time window in seconds
    pub window_seconds: u64,
    /// Lockout duration in seconds after max failures
    pub lockout_seconds: u64,
}

impl RateLimitConfig {
    /// Configuration for Free tier
    #[must_use]
    pub fn free() -> Self {
        Self {
            max_failures: 5,
            window_seconds: 5 * 60,   // 5 minutes
            lockout_seconds: 15 * 60, // 15 minutes
        }
    }

    /// Configuration for Pro tier
    #[must_use]
    pub fn pro() -> Self {
        Self {
            max_failures: 5,
            window_seconds: 5 * 60,   // 5 minutes
            lockout_seconds: 30 * 60, // 30 minutes
        }
    }

    /// Configuration for Enterprise tier (default)
    #[must_use]
    pub fn enterprise() -> Self {
        Self {
            max_failures: 3,
            window_seconds: 5 * 60,   // 5 minutes
            lockout_seconds: 60 * 60, // 60 minutes
        }
    }
}

/// Persistent rate limit state
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitState {
    /// Timestamps of recent failures (Unix timestamps)
    failures: Vec<u64>,
    /// Lockout expiration time (Unix timestamp), if any
    lockout_until: Option<u64>,
}

impl Default for RateLimitState {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimitState {
    /// Create a new empty state
    #[must_use]
    pub fn new() -> Self {
        Self {
            failures: Vec::new(),
            lockout_until: None,
        }
    }

    /// Check if currently rate limited (uses provided timestamp)
    ///
    /// # Arguments
    ///
    /// * `config` - Rate limit configuration
    /// * `now` - Current timestamp (should be monotonic to prevent clock manipulation)
    ///
    /// # Errors
    ///
    /// Returns `Error::RateLimited` if in lockout period
    pub fn check_at(&self, config: &RateLimitConfig, now: u64) -> Result<()> {
        if let Some(lockout) = self.lockout_until {
            if now < lockout {
                let retry_after = lockout.saturating_sub(now);
                return Err(Error::RateLimitedWithTime {
                    retry_after_seconds: retry_after,
                });
            }
        }

        // Check if we have too many recent failures
        let window_start = now.saturating_sub(config.window_seconds);
        let recent_failures = self.failures.iter().filter(|&&t| t >= window_start).count();

        if recent_failures >= config.max_failures {
            // Should be locked out
            return Err(Error::RateLimitedWithTime {
                retry_after_seconds: config.lockout_seconds,
            });
        }

        Ok(())
    }

    /// Record a failed attempt (uses provided timestamp)
    ///
    /// # Arguments
    ///
    /// * `config` - Rate limit configuration
    /// * `now` - Current timestamp (should be monotonic to prevent clock manipulation)
    pub fn record_failure_at(&mut self, config: &RateLimitConfig, now: u64) {
        let window_start = now.saturating_sub(config.window_seconds);

        // Remove old failures outside the window
        self.failures.retain(|&t| t >= window_start);

        // Add new failure
        self.failures.push(now);

        // Check if lockout is needed
        if self.failures.len() >= config.max_failures {
            self.lockout_until = Some(now.saturating_add(config.lockout_seconds));
            self.failures.clear();
        }
    }

    /// Record a successful attempt (clears failures)
    pub fn record_success(&mut self) {
        self.failures.clear();
        self.lockout_until = None;
    }

    /// Get remaining lockout time in seconds (uses provided timestamp)
    #[must_use]
    pub fn remaining_lockout_at(&self, now: u64) -> Option<u64> {
        self.lockout_until.and_then(|lockout| {
            if now < lockout {
                Some(lockout - now)
            } else {
                None
            }
        })
    }

    /// Check if in lockout (uses provided timestamp)
    #[must_use]
    pub fn is_locked_out_at(&self, now: u64) -> bool {
        self.remaining_lockout_at(now).is_some()
    }
}

/// Rate limiter with persistent state
///
/// # Security
///
/// Uses monotonic time (Instant) for runtime checks to prevent clock
/// manipulation attacks. Unix timestamps are only used for persistence.
///
/// Thread-safe: Internal mutex protects all state operations.
pub struct RateLimiter {
    /// Internal state protected by mutex for thread safety
    inner: std::sync::Mutex<RateLimiterInner>,
}

/// Internal state for RateLimiter (protected by mutex)
struct RateLimiterInner {
    state: RateLimitState,
    config: RateLimitConfig,
    state_path: Option<PathBuf>,
    machine_key: Option<[u8; 32]>,
    /// Base instant for monotonic time calculations
    base_instant: Instant,
    /// Unix timestamp at base_instant (for converting to/from persistence)
    base_unix: u64,
    /// SECURITY FIX (BE-H-005): Track if we've ever saved state with failures
    /// If true and file is missing, an attacker may have deleted it
    state_file_was_created: bool,
}

impl RateLimiterInner {
    /// Get current Unix timestamp using wall clock
    fn wall_clock_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Get current monotonic timestamp
    ///
    /// Converts the current Instant to a Unix-like timestamp using
    /// the base instant as reference. This is resistant to clock manipulation.
    fn monotonic_now(&self) -> u64 {
        let elapsed = self.base_instant.elapsed().as_secs();
        self.base_unix.saturating_add(elapsed)
    }
}

impl RateLimiter {
    /// Get current Unix timestamp using wall clock
    fn wall_clock_now() -> u64 {
        RateLimiterInner::wall_clock_now()
    }

    /// Create a new rate limiter with default state
    #[must_use]
    pub fn new(config: RateLimitConfig) -> Self {
        let base_instant = Instant::now();
        let base_unix = Self::wall_clock_now();
        Self {
            inner: std::sync::Mutex::new(RateLimiterInner {
                state: RateLimitState::new(),
                config,
                state_path: None,
                machine_key: None,
                base_instant,
                base_unix,
                state_file_was_created: false,
            }),
        }
    }

    /// Create a rate limiter with persistent state
    ///
    /// # Arguments
    ///
    /// * `config` - Rate limit configuration
    /// * `state_path` - Path to store state file
    /// * `machine_key` - Key for encrypting state file
    pub fn with_persistence(
        config: RateLimitConfig,
        state_path: PathBuf,
        machine_key: [u8; 32],
    ) -> Result<Self> {
        let base_instant = Instant::now();
        let base_unix = Self::wall_clock_now();

        // Check if state file already exists (was created before)
        let file_existed = state_path.exists();

        let limiter = Self {
            inner: std::sync::Mutex::new(RateLimiterInner {
                state: RateLimitState::new(),
                config,
                state_path: Some(state_path.clone()),
                machine_key: Some(machine_key),
                base_instant,
                base_unix,
                state_file_was_created: file_existed,
            }),
        };

        // Try to load existing state
        // SECURITY: Fail CLOSED on corruption - don't silently continue
        // This prevents attackers from bypassing rate limiting by corrupting state
        {
            let mut inner = limiter.inner.lock().map_err(|_| Error::CryptoInternal)?;
            if let Err(e) = Self::load_state_inner(&mut inner) {
                // Check if file exists but is corrupted (vs just missing)
                if inner.state_path.as_ref().is_some_and(|p| p.exists()) {
                    // In debug builds, auto-recover by deleting corrupted state
                    // This is safe in debug mode since it's for development/testing only
                    #[cfg(debug_assertions)]
                    {
                        eprintln!(
                            "Warning: Rate limit state corrupted, auto-recovering in debug mode"
                        );
                        eprintln!("  Error: {}", e);
                        if let Some(ref path) = inner.state_path {
                            if let Err(del_err) = std::fs::remove_file(path) {
                                eprintln!("  Failed to delete corrupted state file: {}", del_err);
                            } else {
                                eprintln!("  Deleted corrupted state file: {}", path.display());
                                // Reset the flag since file no longer exists
                                inner.state_file_was_created = false;
                            }
                        }
                    }

                    // In release builds, fail closed for security
                    #[cfg(not(debug_assertions))]
                    return Err(Error::RateLimitCorrupted(format!(
                        "State file exists but cannot be loaded: {}. \
                         Delete the state file to reset (this will clear lockout history).",
                        e
                    )));
                }
                // File doesn't exist - OK to start fresh
                #[cfg(debug_assertions)]
                eprintln!("Note: Starting with fresh rate limit state");
            }
        }

        Ok(limiter)
    }

    /// Create a rate limiter with persistent state, auto-recovering from corruption
    ///
    /// This is the recommended method for GUI applications where user experience
    /// is prioritized. If the state file is corrupted (e.g., due to machine key
    /// change), it will be automatically deleted and recreated.
    ///
    /// # Security Note
    ///
    /// This method auto-recovers from corruption, which means an attacker who can
    /// corrupt the state file can reset rate limiting. For CLI/server use cases
    /// where security is paramount, use `with_persistence` instead.
    ///
    /// # Arguments
    ///
    /// * `config` - Rate limit configuration
    /// * `state_path` - Path to store state file
    /// * `machine_key` - Key for encrypting state file
    pub fn with_persistence_auto_recover(
        config: RateLimitConfig,
        state_path: PathBuf,
        machine_key: [u8; 32],
    ) -> Result<Self> {
        // First, try normal initialization
        match Self::with_persistence(config.clone(), state_path.clone(), machine_key) {
            Ok(limiter) => Ok(limiter),
            Err(e) => {
                // Any error - delete state file and retry
                eprintln!("Warning: Rate limit initialization failed ({}), auto-recovering...", e);
                if state_path.exists() {
                    if let Err(del_e) = std::fs::remove_file(&state_path) {
                        eprintln!("Warning: Failed to delete state file: {}", del_e);
                    } else {
                        eprintln!("Deleted corrupted state file: {}", state_path.display());
                    }
                }
                // Retry with fresh state
                match Self::with_persistence(config.clone(), state_path, machine_key) {
                    Ok(limiter) => Ok(limiter),
                    Err(_) => {
                        // If still failing, return in-memory only rate limiter
                        eprintln!("Warning: Rate limit recovery failed, using in-memory only");
                        Ok(Self::new(config))
                    }
                }
            }
        }
    }

    /// Check if an operation is allowed
    ///
    /// Uses monotonic time to prevent clock manipulation attacks.
    /// Thread-safe: acquires internal mutex.
    ///
    /// # Errors
    ///
    /// Returns `Error::RateLimited` if in lockout period
    ///
    /// # Security (BE-H-005)
    ///
    /// If the state file was previously created but is now missing,
    /// this returns an error to prevent rate limit bypass via file deletion.
    pub fn check(&self) -> Result<()> {
        let inner = self.inner.lock().map_err(|_| Error::CryptoInternal)?;

        // SECURITY FIX (BE-H-005): Detect state file deletion
        // If the file was created before (had failures recorded) but is now missing,
        // an attacker may have deleted it to bypass rate limiting
        if inner.state_file_was_created {
            if let Some(ref path) = inner.state_path {
                if !path.exists() {
                    return Err(Error::RateLimitCorrupted(
                        "Rate limit state file was deleted (potential bypass attack). \
                         The file must be restored or the lockout period must expire."
                            .to_string(),
                    ));
                }
            }
        }

        let now = inner.monotonic_now();
        inner.state.check_at(&inner.config, now)
    }

    /// Atomically check if operation is allowed and record failure if not
    ///
    /// This is the recommended method for rate limiting as it prevents
    /// TOCTOU race conditions between check() and record_failure().
    ///
    /// # Returns
    ///
    /// - `Ok(true)` - Operation allowed, failure recorded
    /// - `Ok(false)` - Already rate limited, no action taken
    /// - `Err(_)` - State persistence failed
    ///
    /// # Security
    ///
    /// This atomic operation prevents race conditions where multiple
    /// concurrent attempts could bypass rate limiting.
    pub fn check_and_record_failure(&self) -> Result<bool> {
        let mut inner = self.inner.lock().map_err(|_| Error::CryptoInternal)?;
        let now = inner.monotonic_now();

        // Check if rate limited
        if inner.state.check_at(&inner.config, now).is_err() {
            return Ok(false); // Already rate limited
        }

        // Record the failure atomically
        // Split borrow: get config reference first to avoid conflicting borrows
        let config = inner.config.clone();
        inner.state.record_failure_at(&config, now);
        Self::save_state_inner(&inner)?;

        // SECURITY FIX (BE-H-005): Mark that state file was created
        // This enables detection of file deletion attacks
        inner.state_file_was_created = true;

        Ok(true)
    }

    /// Record a failed attempt
    ///
    /// Uses monotonic time to prevent clock manipulation attacks.
    /// Thread-safe: acquires internal mutex.
    ///
    /// # Errors
    ///
    /// Returns error if state cannot be persisted
    ///
    /// # Security Note
    ///
    /// Prefer `check_and_record_failure()` for atomic check-and-record
    /// to prevent TOCTOU race conditions.
    pub fn record_failure(&self) -> Result<()> {
        let mut inner = self.inner.lock().map_err(|_| Error::CryptoInternal)?;
        let now = inner.monotonic_now();
        // Split borrow: get config reference first to avoid conflicting borrows
        let config = inner.config.clone();
        inner.state.record_failure_at(&config, now);
        Self::save_state_inner(&inner)?;

        // SECURITY FIX (BE-H-005): Mark that state file was created
        inner.state_file_was_created = true;

        Ok(())
    }

    /// Record a successful attempt
    ///
    /// Thread-safe: acquires internal mutex.
    ///
    /// # Errors
    ///
    /// Returns error if state cannot be persisted
    pub fn record_success(&self) -> Result<()> {
        let mut inner = self.inner.lock().map_err(|_| Error::CryptoInternal)?;
        inner.state.record_success();
        Self::save_state_inner(&inner)
    }

    /// Load state from disk (internal helper)
    fn load_state_inner(inner: &mut RateLimiterInner) -> Result<()> {
        let path = match &inner.state_path {
            Some(p) => p,
            None => return Ok(()), // No persistence configured
        };

        if !path.exists() {
            return Ok(()); // No state file yet
        }

        let encrypted = std::fs::read(path).map_err(|e| Error::IoPath {
            path: path.clone(),
            source: e,
        })?;

        // Decrypt state
        let key = inner.machine_key.as_ref().ok_or(Error::ConfigCorrupted)?;
        let plaintext = Self::decrypt_state_static(&encrypted, key)?;

        // Deserialize
        inner.state = serde_json::from_slice(&plaintext).map_err(|_| Error::ConfigCorrupted)?;

        Ok(())
    }

    /// Save state to disk (internal helper)
    fn save_state_inner(inner: &RateLimiterInner) -> Result<()> {
        let path = match &inner.state_path {
            Some(p) => p,
            None => return Ok(()), // No persistence configured
        };

        let key = match &inner.machine_key {
            Some(k) => k,
            None => return Ok(()), // No encryption key
        };

        // Serialize
        let plaintext = serde_json::to_vec(&inner.state).map_err(|_| Error::ConfigCorrupted)?;

        // Encrypt
        let encrypted = Self::encrypt_state_static(&plaintext, key)?;

        // Ensure parent directory exists
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::IoPath {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }

        // Write atomically with restrictive permissions
        let temp_path = path.with_extension("tmp");

        #[cfg(unix)]
        {
            use std::fs::OpenOptions;
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;

            // SECURITY FIX (HIGH-3, HIGH-5): Use O_NOFOLLOW + create_new to prevent symlink attacks
            // 5-board adversarial audit found TOCTOU vulnerability.
            // O_NOFOLLOW prevents following symlinks (fails with ELOOP if symlink exists)
            // create_new atomically creates, failing if file exists
            // Combined, this prevents symlink races.

            // Try to create new file with O_NOFOLLOW first
            // If it fails because file exists, try removing and retry once
            let mut file = match OpenOptions::new()
                .write(true)
                .create_new(true) // Atomic: fails if exists
                .mode(0o600) // Owner read/write only
                .custom_flags(libc::O_NOFOLLOW) // Don't follow symlinks
                .open(&temp_path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // File exists - could be stale temp file or symlink attack
                    // Remove it (O_NOFOLLOW ensures we remove the symlink itself, not target)
                    std::fs::remove_file(&temp_path).map_err(|e| Error::IoPath {
                        path: temp_path.clone(),
                        source: e,
                    })?;

                    // Retry create - if it still fails, it's likely an attack
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&temp_path)
                        .map_err(|e| Error::IoPath {
                            path: temp_path.clone(),
                            source: e,
                        })?
                }
                Err(e) => {
                    return Err(Error::IoPath {
                        path: temp_path.clone(),
                        source: e,
                    });
                }
            };

            file.write_all(&encrypted).map_err(|e| Error::IoPath {
                path: temp_path.clone(),
                source: e,
            })?;

            file.sync_all().map_err(|e| Error::IoPath {
                path: temp_path.clone(),
                source: e,
            })?;
        }

        #[cfg(windows)]
        {
            std::fs::write(&temp_path, &encrypted).map_err(|e| Error::IoPath {
                path: temp_path.clone(),
                source: e,
            })?;

            // Set restrictive ACL on Windows (owner-only access)
            if let Ok(username) = std::env::var("USERNAME") {
                let path_str = temp_path.to_string_lossy();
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

        #[cfg(not(any(unix, windows)))]
        {
            std::fs::write(&temp_path, &encrypted).map_err(|e| Error::IoPath {
                path: temp_path.clone(),
                source: e,
            })?;
        }

        std::fs::rename(&temp_path, path).map_err(|e| Error::IoPath {
            path: path.clone(),
            source: e,
        })?;

        Ok(())
    }

    /// Encrypt state with machine key (static helper)
    fn encrypt_state_static(plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
        use aes_gcm::{
            aead::{Aead, KeyInit},
            Aes256Gcm, Nonce,
        };
        use getrandom::getrandom;

        // Generate random nonce
        let mut nonce_bytes = [0u8; 12];
        getrandom(&mut nonce_bytes).map_err(|_| Error::CryptoInternal)?;

        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::CryptoInternal)?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| Error::CryptoInternal)?;

        // Prepend nonce to ciphertext
        let mut result = Vec::with_capacity(12 + ciphertext.len());
        result.extend_from_slice(&nonce_bytes);
        result.extend_from_slice(&ciphertext);

        Ok(result)
    }

    /// Decrypt state with machine key (static helper)
    fn decrypt_state_static(encrypted: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
        use aes_gcm::{
            aead::{Aead, KeyInit},
            Aes256Gcm, Nonce,
        };

        if encrypted.len() < 12 + 16 {
            // Too short for nonce + tag
            return Err(Error::ConfigCorrupted);
        }

        let (nonce_bytes, ciphertext) = encrypted.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);

        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::CryptoInternal)?;

        cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| Error::ConfigCorrupted)
    }

    /// Get a copy of the current configuration
    ///
    /// Thread-safe: acquires internal mutex.
    #[must_use]
    pub fn config(&self) -> RateLimitConfig {
        self.inner
            .lock()
            .map(|inner| inner.config.clone())
            .unwrap_or_else(|_| RateLimitConfig::free())
    }

    /// Get remaining lockout time
    ///
    /// Uses monotonic time to prevent clock manipulation.
    /// Thread-safe: acquires internal mutex.
    #[must_use]
    pub fn remaining_lockout(&self) -> Option<Duration> {
        let inner = self.inner.lock().ok()?;
        let now = inner.monotonic_now();
        inner.state.lockout_until.and_then(|lockout| {
            if now < lockout {
                Some(Duration::from_secs(lockout - now))
            } else {
                None
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rate_limit_config() {
        let free = RateLimitConfig::free();
        assert_eq!(free.max_failures, 5);
        assert_eq!(free.lockout_seconds, 15 * 60);

        let enterprise = RateLimitConfig::enterprise();
        assert_eq!(enterprise.max_failures, 3);
        assert_eq!(enterprise.lockout_seconds, 60 * 60);
    }

    #[test]
    fn test_rate_limit_state_check() {
        let state = RateLimitState::new();
        let config = RateLimitConfig::free();
        let now = 1000000u64; // Fixed timestamp for testing

        // Fresh state should pass
        assert!(state.check_at(&config, now).is_ok());
    }

    #[test]
    fn test_rate_limit_failures() {
        let mut state = RateLimitState::new();
        let config = RateLimitConfig {
            max_failures: 3,
            window_seconds: 60,
            lockout_seconds: 60,
        };
        let mut now = 1000000u64;

        // Record failures
        state.record_failure_at(&config, now);
        assert!(state.check_at(&config, now).is_ok());

        now += 1;
        state.record_failure_at(&config, now);
        assert!(state.check_at(&config, now).is_ok());

        now += 1;
        state.record_failure_at(&config, now);
        // Now should be locked out
        assert!(state.check_at(&config, now).is_err());
        assert!(state.is_locked_out_at(now));
    }

    #[test]
    fn test_rate_limit_success_clears() {
        let mut state = RateLimitState::new();
        let config = RateLimitConfig::free();
        let now = 1000000u64;

        // Add some failures
        state.record_failure_at(&config, now);
        state.record_failure_at(&config, now + 1);
        assert_eq!(state.failures.len(), 2);

        // Success clears them
        state.record_success();
        assert!(state.failures.is_empty());
        assert!(!state.is_locked_out_at(now));
    }

    #[test]
    fn test_rate_limiter() {
        let config = RateLimitConfig {
            max_failures: 2,
            window_seconds: 60,
            lockout_seconds: 60,
        };
        let limiter = RateLimiter::new(config);

        assert!(limiter.check().is_ok());

        limiter.record_failure().unwrap();
        assert!(limiter.check().is_ok());

        limiter.record_failure().unwrap();
        assert!(limiter.check().is_err());
    }

    #[test]
    fn test_rate_limiter_atomic_check_and_record() {
        let config = RateLimitConfig {
            max_failures: 2,
            window_seconds: 60,
            lockout_seconds: 60,
        };
        let limiter = RateLimiter::new(config);

        // First attempt should succeed and record
        assert!(limiter.check_and_record_failure().unwrap());
        assert!(limiter.check().is_ok());

        // Second attempt should succeed and trigger lockout
        assert!(limiter.check_and_record_failure().unwrap());
        assert!(limiter.check().is_err());

        // Third attempt should return false (already rate limited)
        assert!(!limiter.check_and_record_failure().unwrap());
    }

    #[test]
    fn test_rate_limiter_persistence() {
        let temp_dir = tempfile::tempdir().unwrap();
        let state_path = temp_dir.path().join("rate_limit.enc");
        let machine_key = [0x42u8; 32];

        let config = RateLimitConfig {
            max_failures: 5,
            window_seconds: 60,
            lockout_seconds: 60,
        };

        // Create limiter and add failure
        {
            let limiter =
                RateLimiter::with_persistence(config.clone(), state_path.clone(), machine_key)
                    .unwrap();
            limiter.record_failure().unwrap();
        }

        // Load and verify state persisted
        {
            let limiter = RateLimiter::with_persistence(config, state_path, machine_key).unwrap();
            assert!(limiter.check().is_ok());
            // State should have been loaded with one failure
        }
    }

    #[test]
    fn test_rate_limiter_thread_safety() {
        use std::sync::Arc;
        use std::thread;

        let config = RateLimitConfig {
            max_failures: 100,
            window_seconds: 60,
            lockout_seconds: 60,
        };
        let limiter = Arc::new(RateLimiter::new(config));

        let mut handles = vec![];
        for _ in 0..10 {
            let limiter = Arc::clone(&limiter);
            handles.push(thread::spawn(move || {
                for _ in 0..10 {
                    let _ = limiter.check_and_record_failure();
                }
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }

        // After 100 failures, should be rate limited
        assert!(limiter.check().is_err());
    }
}
