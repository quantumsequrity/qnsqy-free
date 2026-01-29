// CLIPPY SUPPRESSION: needless_return is required because of conditional compilation.
// The get_tier() function uses #[cfg(...)] blocks that require explicit returns to avoid
// "unreachable expression" errors when certain features are enabled. This is a known
// limitation of cfg-based conditional compilation in Rust.
#![allow(clippy::needless_return)]

//! QNSQY Command Line Tool
//!
//! A quantum-safe encryption tool with tiered features.
//!
//! # Tier Selection
//!
//! The tier is determined at compile time:
//! - `cargo build` - Free tier (default)
//! - `cargo build --features tier-pro` - Pro tier
//! - `cargo build --features tier-enterprise` - Enterprise tier
//!
//! # Security
//!
//! At startup, this binary performs:
//! 1. Binary integrity verification (release builds)
//! 2. Debugger detection (release builds)
//! 3. Sandbox application (blocks network access)

use qnsqy::config::Tier;
use qnsqy::security::init_signal_handler;
use qnsqy::startup::{startup_checks_cli, startup_checks_minimal};

/// Determine tier at compile time based on features
fn get_tier() -> Tier {
    #[cfg(feature = "tier-enterprise")]
    {
        return Tier::Enterprise;
    }
    #[cfg(all(feature = "tier-pro", not(feature = "tier-enterprise")))]
    {
        return Tier::Pro;
    }
    #[cfg(not(any(feature = "tier-pro", feature = "tier-enterprise")))]
    {
        Tier::Free
    }
}

fn main() {
    // Initialize signal handler for temp file cleanup
    init_signal_handler();

    let tier = get_tier();

    // Check if this is a help/version/info command (no sandbox needed)
    let args: Vec<String> = std::env::args().collect();
    let is_info_command = args.iter().any(|arg| {
        arg == "--help"
            || arg == "-h"
            || arg == "--version"
            || arg == "-V"
            || arg == "help"
            || arg == "version"
    });

    if is_info_command {
        // Minimal checks for help/version (no sandbox - doesn't touch secrets)
        if let Err(e) = startup_checks_minimal() {
            eprintln!("Security check failed: {}", e.to_user_message());
            std::process::exit(1);
        }
    } else {
        // For actual operations, perform full security checks including sandbox
        if let Err(e) = startup_checks_cli() {
            eprintln!("Security check failed: {}", e.to_user_message());
            std::process::exit(1);
        }
    }

    // Run CLI
    if let Err(e) = qnsqy::cli::run(tier) {
        eprintln!("Error: {}", e.to_user_message());
        std::process::exit(1);
    }
}
