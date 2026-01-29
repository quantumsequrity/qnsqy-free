// Allow indexing/slicing in crypto code where bounds are ensured by design
#![allow(clippy::indexing_slicing)]

//! QNSQY - Quantum-resistant hybrid file encryption tool
//!
//! This crate provides secure file encryption using:
//! - Argon2id for password hashing
//! - HKDF-SHA3-256 for key derivation
//! - AES-256-GCM or XChaCha20-Poly1305 for AEAD
//! - BLAKE3 for hashing and key commitment
//! - ML-KEM-768/1024 for post-quantum KEM (Pro/Enterprise)
//! - ML-DSA-44/65/87 for post-quantum signatures (Enterprise)
//!
//! # Security
//!
//! This is security-critical software. All code paths have been designed with:
//! - Constant-time operations for secret comparisons
//! - Secure memory wiping via zeroize
//! - Memory locking to prevent swapping (Pro/Enterprise)
//! - Sandboxing to block network access (Linux CLI only)
//! - Rate limiting to prevent brute force attacks
//! - Binary integrity verification
//!
//! # Platform Security Differences
//!
//! | Platform | Network Blocking | Air-Gapped Capable |
//! |----------|-----------------|-------------------|
//! | Linux CLI | seccomp-bpf (kernel enforced) | **YES** |
//! | macOS CLI | sandbox_init (deprecated API) | Partial |
//! | Windows CLI | Best-effort firewall rules | **NO** |
//! | GUI (all) | Not blocked (requires sockets) | **NO** |
//!
//! **⚠️ Windows does NOT support kernel-level network blocking.** For true
//! air-gapped security on Windows, physically disconnect from the network.

#![forbid(unsafe_op_in_unsafe_fn)]
// Note: Strict lints like unwrap_used/panic are not denied as they appear in
// tests, initialization code, and dependency-generated code where appropriate
#![warn(missing_docs)]
#![allow(
    elided_lifetimes_in_paths,
    unexpected_cfgs,
    unused_imports,
    dead_code,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::module_name_repetitions,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::must_use_candidate,
    clippy::doc_markdown,
    clippy::redundant_closure_for_method_calls,
    clippy::needless_pass_by_value,
    clippy::unnecessary_cast,
    clippy::useless_conversion,
    clippy::redundant_closure,
    clippy::or_fun_call,
    clippy::io_other_error,
    clippy::ptr_as_ptr,
    clippy::missing_const_for_fn,
    clippy::uninlined_format_args,
    clippy::expect_used,
    clippy::significant_drop_tightening,
    clippy::needless_pass_by_ref_mut,
    clippy::needless_return,
    clippy::manual_range_contains,
    clippy::derivable_impls,
    clippy::option_if_let_else,
    clippy::manual_div_ceil,
    clippy::needless_borrowed_reference,
    clippy::manual_is_multiple_of,
    clippy::doc_overindented_list_items,
    clippy::get_first,
    clippy::needless_range_loop,
    clippy::let_and_return,
    clippy::redundant_locals,
    clippy::clone_on_copy,
    clippy::manual_slice_fill,
    clippy::op_ref,
    clippy::doc_lazy_continuation,
    clippy::unnecessary_lazy_evaluations,
    clippy::redundant_pattern_matching,
    clippy::should_implement_trait,
    clippy::collapsible_if,
    deprecated
)]

pub mod audit;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod error;
pub mod format;
pub mod license;
pub mod migrate;
pub mod ops;
pub mod security;
pub mod startup;

#[cfg(feature = "gui")]
pub mod gui;

pub use config::Tier;
pub use error::{Error, Result};

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Format version major number
pub const FORMAT_VERSION_MAJOR: u16 = 6;
/// Format version minor number
pub const FORMAT_VERSION_MINOR: u16 = 0;
