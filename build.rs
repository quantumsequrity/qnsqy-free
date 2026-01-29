//! Build script for QNSQY
//!
//! This script handles:
//! 1. Compiling Slint UI files (when gui feature is enabled)
//! 2. Setting up rerun triggers for rebuilding
//! 3. Binary integrity hash generation (SECURITY FIX A-001)
//!
//! # Binary Integrity System
//!
//! The binary integrity system works as follows:
//! 1. Build script creates a placeholder hash file (all zeros for first build)
//! 2. Binary is built with the placeholder hash embedded
//! 3. Post-build script (scripts/compute-binary-hash.sh) computes actual hash
//! 4. Hash file is updated for next build
//!
//! For release builds, run: `./scripts/compute-binary-hash.sh` after `cargo build --release`
//! Then rebuild to embed the correct hash.

use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    let hash_file = Path::new(&out_dir).join("binary_hash.bin");

    // SECURITY FIX (A-001): Generate binary hash placeholder for integrity verification
    // 6-board adversarial audit found hash file was never generated
    //
    // In debug builds: Always use all-zeros (verification skipped)
    // In release builds: Use cached hash if available, otherwise zeros (first build)
    //
    // The actual hash must be computed post-build using scripts/compute-binary-hash.sh

    // Check if we have a pre-computed hash from a previous release build
    let cached_hash_path = Path::new("binary_hash.cache");

    let hash_bytes: [u8; 32] = if cfg!(debug_assertions) {
        // Debug builds: always use zeros (verification skipped anyway)
        [0u8; 32]
    } else if cached_hash_path.exists() {
        // Release build with cached hash: use the cached hash
        match fs::read(cached_hash_path) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                eprintln!("cargo:warning=Using cached binary hash from binary_hash.cache");
                arr
            }
            _ => {
                eprintln!("cargo:warning=Invalid binary_hash.cache, using zeros");
                [0u8; 32]
            }
        }
    } else {
        // First release build: use zeros, warn user to run post-build script
        eprintln!("cargo:warning=No binary_hash.cache found. Binary integrity verification will be skipped.");
        eprintln!("cargo:warning=For release builds, run: ./scripts/compute-binary-hash.sh after building");
        [0u8; 32]
    };

    // Write the hash file to OUT_DIR for include_bytes! in integrity.rs
    fs::write(&hash_file, hash_bytes).expect("Failed to write binary_hash.bin");

    // Compile Slint UI files
    #[cfg(feature = "gui")]
    {
        slint_build::compile("ui/main.slint").expect("Slint compilation failed");
    }

    // Set up rerun triggers
    println!("cargo:rerun-if-changed=ui/main.slint");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=claude.md");
    println!("cargo:rerun-if-changed=binary_hash.cache");
}
