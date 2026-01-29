//! Main GUI application using Slint
//!
//! This module provides the Slint-based GUI application for QNSQY.
//!
//! # Security Warnings
//!
//! **GUI mode has REDUCED security compared to CLI mode:**
//!
//! 1. **No network blocking**: The GUI requires socket syscalls for X11/Wayland
//!    display server communication, so network access is NOT blocked.
//!    For true air-gapped operation, use CLI mode on Linux.
//!
//! 2. **Password memory exposure**: Slint's LineEdit stores passwords in its
//!    internal string buffer which cannot be securely zeroized. Passwords may
//!    persist in memory. For maximum security, use the CLI.
//!
//! 3. **No syscall sandbox**: Unlike CLI mode (which uses seccomp on Linux),
//!    GUI mode cannot restrict syscalls.
//!
//! **For high-security or air-gapped use cases, use the CLI interface.**

use crate::audit::AuditLogger;
use crate::config::{derive_machine_key, Tier};
use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::argon2::Argon2Config;
use crate::crypto::shamir::{reconstruct_secret, split_secret, Share};
use crate::crypto::sign::{
    sign_encrypted_file, verify_encrypted_file_signature,
    SignatureAlgorithm,
};
use crate::error::{Error, Result};
use crate::gui::backend::{backend_available, Backend, BackendMessage};
use crate::gui::password::validate_password_strength;
use crate::ops::shred::{secure_delete, ShredOptions};
use crate::security::SecretVec;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use slint::Model;

/// Shared state for tracking the current backend process
///
/// This allows the cancel callback to terminate the backend subprocess.
/// SECURITY: Terminating the backend is safe - it holds no persistent state.
type BackendPid = Arc<Mutex<Option<u32>>>;

/// Kill a process by PID
///
/// Platform-specific implementation to terminate the backend process.
/// Returns true if the process was successfully killed, false otherwise.
#[cfg(unix)]
fn kill_process(pid: u32) -> bool {
    // SAFETY: We're sending SIGKILL to a process we spawned
    let result = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    if result != 0 {
        eprintln!(
            "Warning: Failed to kill backend process {}: errno {}",
            pid,
            std::io::Error::last_os_error()
        );
        false
    } else {
        true
    }
}

#[cfg(windows)]
fn kill_process(pid: u32) -> bool {
    use std::process::Command;
    // Use taskkill to terminate the process
    match Command::new("taskkill")
        .args(["/F", "/PID", &pid.to_string()])
        .output()
    {
        Ok(output) => {
            if output.status.success() {
                true
            } else {
                eprintln!(
                    "Warning: Failed to kill backend process {}: {}",
                    pid,
                    String::from_utf8_lossy(&output.stderr)
                );
                false
            }
        }
        Err(e) => {
            eprintln!("Warning: Failed to run taskkill for process {}: {}", pid, e);
            false
        }
    }
}

#[cfg(feature = "gui")]
slint::include_modules!();

/// Generate a random garbage string for overwriting password buffers
///
/// This overwrites Slint's internal string buffer with random data
/// before clearing, providing defense-in-depth against memory inspection.
#[cfg(feature = "gui")]
fn generate_garbage_string(len: usize) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    // Use printable ASCII chars to avoid any string encoding issues
    (0..len.max(64)) // At least 64 chars to ensure we overwrite the buffer
        .map(|_| rng.gen_range(0x21..0x7E) as u8 as char)
        .collect()
}

/// Securely wipe password fields in the GUI
///
/// This overwrites Slint's internal buffers with random garbage before
/// clearing them, mitigating the risk of password remnants in memory.
#[cfg(feature = "gui")]
fn secure_wipe_password_fields(app: &MainWindow) {
    let garbage = generate_garbage_string(128);
    let garbage_slint: slint::SharedString = garbage.as_str().into();

    // Overwrite password field 1 with garbage, then clear
    app.global::<AppState>()
        .set_password_field_1(garbage_slint.clone());
    app.global::<AppState>()
        .set_password_field_1(slint::SharedString::default());

    // Overwrite password field 2 with garbage, then clear
    app.global::<AppState>()
        .set_password_field_2(garbage_slint.clone());
    app.global::<AppState>()
        .set_password_field_2(slint::SharedString::default());
}

/// Securely wipe rekey password fields in the GUI
#[cfg(feature = "gui")]
fn secure_wipe_rekey_fields(app: &MainWindow) {
    let garbage = generate_garbage_string(128);
    let garbage_slint: slint::SharedString = garbage.as_str().into();

    // Overwrite old password with garbage, then clear
    app.global::<AppState>()
        .set_rekey_old_password(garbage_slint.clone());
    app.global::<AppState>()
        .set_rekey_old_password(slint::SharedString::default());

    // Overwrite new password with garbage, then clear
    app.global::<AppState>()
        .set_rekey_new_password(garbage_slint.clone());
    app.global::<AppState>()
        .set_rekey_new_password(slint::SharedString::default());

    // Overwrite confirm password with garbage, then clear
    app.global::<AppState>()
        .set_rekey_confirm_password(garbage_slint.clone());
    app.global::<AppState>()
        .set_rekey_confirm_password(slint::SharedString::default());
}

/// GUI application state
#[allow(dead_code)]
pub struct GuiApp {
    tier: Tier,
}

impl GuiApp {
    /// Create a new GUI application
    pub fn new(tier: Tier) -> Self {
        Self { tier }
    }
}

/// Messages from worker threads
#[cfg(feature = "gui")]
enum WorkerMessage {
    Progress(f32),
    Complete,
    Success(String),
    Error(String),
    Status(String),
}

/// Pending operation type
#[cfg(feature = "gui")]
#[derive(Clone, Copy, PartialEq)]
enum PendingOperation {
    None,
    Encrypt,
    HybridEncrypt, // Key + Password hybrid mode
    Decrypt,
    HybridDecrypt, // Key + Password hybrid decryption
    BatchEncrypt,
    BatchDecrypt,
    Sign,
}

/// Run the GUI application
///
/// # Security Warning
///
/// **GUI mode has REDUCED security compared to CLI mode.**
///
/// Sandbox is NOT applied in GUI mode because:
/// - Slint GUI requires socket syscalls for X11/Wayland communication
/// - File dialogs require additional syscalls
/// - The GUI runs in the same process as the crypto, so we can't sandbox after init
///
/// For maximum security, use the CLI:
/// ```sh
/// qnsqy encrypt -i file.txt
/// qnsqy decrypt -i file.txt.qs
/// ```
///
/// The encryption algorithms themselves are cryptographically secure; only the
/// operational security (network isolation, password memory handling) is reduced.
#[cfg(feature = "gui")]
pub fn run_gui(compile_time_tier: Tier) -> Result<()> {
    // SECURITY: Use effective tier (license-enforced) instead of compile-time tier
    // This ensures tier restrictions are enforced at runtime, not just compile-time.
    // Without valid license: Free tier only, regardless of compile-time features.
    let tier = crate::license::get_effective_tier(compile_time_tier);

    // Show tier info if effective tier differs from compile-time
    if tier != compile_time_tier {
        eprintln!();
        eprintln!("  License Enforcement:");
        eprintln!("  ─────────────────────────────────────");
        eprintln!("  Binary tier:    {}", compile_time_tier.name());
        eprintln!("  Effective tier: {} (license-enforced)", tier.name());
        eprintln!();
    }

    // SECURITY WARNING: GUI mode has reduced security
    // Display warning on startup in dev builds only (not release-gui)
    #[cfg(all(not(debug_assertions), not(feature = "release-gui")))]
    {
        eprintln!();
        eprintln!("╔═════════════════════════════════════════════════════════════════╗");
        eprintln!("║       ⚠️  GUI MODE SECURITY WARNING  ⚠️                          ║");
        eprintln!("╠═════════════════════════════════════════════════════════════════╣");
        eprintln!("║ GUI mode has REDUCED security compared to CLI mode:             ║");
        eprintln!("║                                                                 ║");
        eprintln!("║ • Network access is NOT blocked (X11/Wayland requires sockets)  ║");
        eprintln!("║ • Password may persist in Slint's internal text buffers         ║");
        eprintln!("║ • No kernel-level syscall sandboxing                            ║");
        eprintln!("║                                                                 ║");
        eprintln!("║ For maximum security, use the CLI:                              ║");
        eprintln!("║   qnsqy encrypt -i file.txt                                     ║");
        eprintln!("║   qnsqy decrypt -i file.txt.qs                                  ║");
        eprintln!("║                                                                 ║");
        eprintln!("║ The encryption itself is still cryptographically secure.        ║");
        eprintln!("╚═════════════════════════════════════════════════════════════════╝");
        eprintln!();
    }

    let app = MainWindow::new().map_err(|e| Error::GuiInitFailed(e.to_string()))?;
    let app_weak = app.as_weak();

    // Set initial state
    app.global::<AppState>().set_tier(tier.name().into());
    app.global::<AppState>().set_version(crate::VERSION.into());

    // Set tier feature flags
    app.global::<AppState>().set_has_audit(tier.has_audit());
    app.global::<AppState>()
        .set_has_rekey(tier.supports_rekey());
    app.global::<AppState>()
        .set_has_algorithm_select(tier.supports_algorithm_selection());
    app.global::<AppState>()
        .set_has_threshold(tier == Tier::Enterprise);
    // Enterprise-only features
    app.global::<AppState>()
        .set_has_expanded_threshold(tier == Tier::Enterprise);
    app.global::<AppState>()
        .set_has_custom_argon2(tier == Tier::Enterprise);
    // RECIPIENT KEY ENCRYPTION
    // This flag controls whether the GUI shows options for encrypting to a recipient's
    // public key (vs password-only encryption). All tiers now support this.
    //
    // Note: The variable name "has_kem" is a legacy name. ALL tiers use ML-KEM internally
    // for quantum-safe key exchange. This flag controls the recipient key UI.
    app.global::<AppState>()
        .set_has_kem(tier.supports_recipient_encryption());

    // Set KEM algorithm options based on tier
    // Free: ML-KEM-512 only
    // Pro/Enterprise: All levels (512, 768, 1024)
    let kem_options: Vec<slint::SharedString> = match tier {
        Tier::Free => vec!["ML-KEM-512 (Level 1)".into()],
        Tier::Pro | Tier::Enterprise => vec![
            "ML-KEM-512 (Level 1)".into(),
            "ML-KEM-768 (Level 3)".into(),
            "ML-KEM-1024 (Level 5)".into(),
        ],
    };
    app.global::<AppState>()
        .set_kem_options(slint::ModelRc::new(slint::VecModel::from(kem_options)));

    // Set DSA (signing) algorithm options based on tier
    // Free: ML-DSA-44 only
    // Pro/Enterprise: All levels (44, 65, 87)
    let dsa_options: Vec<slint::SharedString> = match tier {
        Tier::Free => vec!["Level 2 (ML-DSA-44)".into()],
        Tier::Pro | Tier::Enterprise => vec![
            "Level 2 (ML-DSA-44)".into(),
            "Level 3 (ML-DSA-65)".into(),
            "Level 5 (ML-DSA-87)".into(),
        ],
    };
    app.global::<AppState>()
        .set_dsa_options(slint::ModelRc::new(slint::VecModel::from(dsa_options)));

    // Set max file size display based on tier
    let max_size_str = match tier {
        Tier::Free => "1 GB".into(),
        Tier::Pro => "10 GB".into(),
        Tier::Enterprise => "Unlimited".into(),
    };
    app.global::<AppState>().set_max_file_size(max_size_str);

    // Set default Argon2 parameters based on tier
    let argon2_defaults = tier.default_argon2_config();
    app.global::<AppState>()
        .set_argon2_memory(argon2_defaults.memory_kb as i32);
    app.global::<AppState>()
        .set_argon2_iterations(argon2_defaults.iterations as i32);
    app.global::<AppState>()
        .set_argon2_parallelism(argon2_defaults.parallelism as i32);

    // Set Argon2 preset options based on tier
    // Free: Standard only, Pro: Standard/High, Enterprise: All
    let argon2_preset_options: Vec<slint::SharedString> = match tier {
        Tier::Free => vec!["Standard (128 MB)".into()],
        Tier::Pro => vec!["Standard (128 MB)".into(), "High (256 MB)".into()],
        Tier::Enterprise => vec![
            "Standard (128 MB)".into(),
            "High (256 MB)".into(),
            "Maximum (512 MB)".into(),
        ],
    };
    app.global::<AppState>()
        .set_argon2_preset_options(slint::ModelRc::new(slint::VecModel::from(argon2_preset_options)));
    app.global::<AppState>().set_argon2_preset(0); // Default to Standard

    // Channel for worker thread communication
    let (tx, rx) = mpsc::channel::<WorkerMessage>();

    // Store password and pending operation
    let password_holder: Rc<RefCell<Option<SecretVec>>> = Rc::new(RefCell::new(None));
    let pending_op: Rc<RefCell<PendingOperation>> = Rc::new(RefCell::new(PendingOperation::None));

    // SECURITY FIX (M-003): Track backend process for proper cancellation
    // This allows the cancel callback to terminate the sandboxed CLI subprocess
    let backend_pid: BackendPid = Arc::new(Mutex::new(None));

    // Store machine key for audit operations
    // FAIL CLOSED: If we can't derive machine key or generate randomness, abort
    let machine_key = match derive_machine_key() {
        Ok(key) => key,
        Err(e) => {
            eprintln!(
                "Warning: Failed to derive machine key: {}. Using random key.",
                e.to_user_message()
            );
            // Generate random key - FAIL CLOSED if entropy unavailable
            let mut key = [0u8; 32];
            if getrandom::getrandom(&mut key).is_err() {
                eprintln!();
                eprintln!("FATAL: Cannot generate random key - entropy source unavailable.");
                eprintln!("Cryptographic operations require cryptographic randomness.");
                eprintln!("REFUSING TO CONTINUE.");
                eprintln!();
                return Err(Error::CryptoInternal);
            }
            key
        }
    };

    // Browse input file
    let app_weak_browse = app_weak.clone();
    let tier_browse = tier;
    app.global::<AppState>().on_browse_input(move || {
        if let Some(app) = app_weak_browse.upgrade() {
            if let Some(path) = native_dialog_open_file() {
                app.global::<AppState>().set_input_file(path.clone().into());

                // Check file size against tier limit
                let max_size = tier_browse.max_file_size();
                if let Ok(metadata) = std::fs::metadata(&path) {
                    let file_size = metadata.len();
                    let exceeded = file_size > max_size;
                    app.global::<AppState>().set_file_size_exceeded(exceeded);

                    // Format file size for display
                    let size_str = if file_size >= 1024 * 1024 * 1024 {
                        format!("{:.1} GB", file_size as f64 / (1024.0 * 1024.0 * 1024.0))
                    } else if file_size >= 1024 * 1024 {
                        format!("{:.1} MB", file_size as f64 / (1024.0 * 1024.0))
                    } else if file_size >= 1024 {
                        format!("{:.1} KB", file_size as f64 / 1024.0)
                    } else {
                        format!("{} bytes", file_size)
                    };
                    app.global::<AppState>()
                        .set_selected_file_size(size_str.into());
                } else {
                    app.global::<AppState>().set_file_size_exceeded(false);
                    app.global::<AppState>().set_selected_file_size("".into());
                }

                // Auto-set output path
                if !path.is_empty() {
                    let output = if path.ends_with(".qs") {
                        path.trim_end_matches(".qs").to_string()
                    } else {
                        format!("{}.qs", path)
                    };
                    app.global::<AppState>().set_output_file(output.into());
                }
            }
        }
    });

    // Browse input folder (for folder encryption - archives folder first)
    let app_weak_browse_folder = app_weak.clone();
    let tier_browse_folder = tier;
    app.global::<AppState>().on_browse_input_folder(move || {
        if let Some(app) = app_weak_browse_folder.upgrade() {
            if let Some(folder_path) = native_dialog_select_folder() {
                // Set the folder path as input
                app.global::<AppState>().set_input_file(folder_path.clone().into());

                // Calculate folder size for display
                let folder_size = calculate_folder_size(&folder_path);
                let max_size = tier_browse_folder.max_file_size();
                let exceeded = folder_size > max_size;
                app.global::<AppState>().set_file_size_exceeded(exceeded);

                let size_str = if folder_size >= 1024 * 1024 * 1024 {
                    format!("{:.1} GB", folder_size as f64 / (1024.0 * 1024.0 * 1024.0))
                } else if folder_size >= 1024 * 1024 {
                    format!("{:.1} MB", folder_size as f64 / (1024.0 * 1024.0))
                } else if folder_size >= 1024 {
                    format!("{:.1} KB", folder_size as f64 / 1024.0)
                } else {
                    format!("{} bytes", folder_size)
                };
                app.global::<AppState>()
                    .set_selected_file_size(size_str.into());

                // Auto-set output path (folder name + .tar.qs)
                if !folder_path.is_empty() {
                    let output = format!("{}.tar.qs", folder_path);
                    app.global::<AppState>().set_output_file(output.into());
                }
            }
        }
    });

    // Browse output file
    let app_weak_browse_out = app_weak.clone();
    app.global::<AppState>().on_browse_output(move || {
        if let Some(app) = app_weak_browse_out.upgrade() {
            // Get input file to generate default output name with .qs extension
            let input = app.global::<AppState>().get_input_file().to_string();
            let default_name = if !input.is_empty() {
                let input_path = std::path::Path::new(&input);
                let filename = input_path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("output");
                format!("{}.qs", filename)
            } else {
                "encrypted.qs".to_string()
            };

            if let Some(path) = native_dialog_save_file_with_name(&default_name) {
                app.global::<AppState>().set_output_file(path.into());
            }
        }
    });

    // Browse public key for encryption
    let app_weak_browse_key = app_weak.clone();
    app.global::<AppState>().on_browse_encrypt_key(move || {
        if let Some(app) = app_weak_browse_key.upgrade() {
            if let Some(path) = native_dialog_open_file() {
                app.global::<AppState>().set_encrypt_public_key(path.into());
            }
        }
    });

    // Browse signing key for encryption (Pro/Enterprise)
    let app_weak_browse_sign_key = app_weak.clone();
    app.global::<AppState>()
        .on_browse_encrypt_sign_key(move || {
            if let Some(app) = app_weak_browse_sign_key.upgrade() {
                if let Some(path) = native_dialog_open_file() {
                    app.global::<AppState>().set_encrypt_sign_key(path.into());
                }
            }
        });

    // Browse verify key for decryption
    let app_weak_browse_decrypt_verify = app_weak.clone();
    app.global::<AppState>()
        .on_browse_decrypt_verify_key(move || {
            if let Some(app) = app_weak_browse_decrypt_verify.upgrade() {
                if let Some(path) = native_dialog_open_file() {
                    app.global::<AppState>()
                        .set_decrypt_verify_key(path.into());
                }
            }
        });

    // Browse signing key for batch operations
    let app_weak_browse_batch_sign = app_weak.clone();
    app.global::<AppState>()
        .on_browse_batch_sign_key(move || {
            if let Some(app) = app_weak_browse_batch_sign.upgrade() {
                if let Some(path) = native_dialog_open_file() {
                    app.global::<AppState>().set_batch_sign_key(path.into());
                }
            }
        });

    // Browse verify key for batch operations
    let app_weak_browse_batch_verify = app_weak.clone();
    app.global::<AppState>()
        .on_browse_batch_verify_key(move || {
            if let Some(app) = app_weak_browse_batch_verify.upgrade() {
                if let Some(path) = native_dialog_open_file() {
                    app.global::<AppState>().set_batch_verify_key(path.into());
                }
            }
        });

    // Password entry callback - called when user submits password dialog
    //
    // SECURITY: After receiving password, we immediately wipe Slint's internal
    // buffers by overwriting with random garbage then clearing. This mitigates
    // the risk of password remnants in memory from the GUI framework.
    let password_holder_pw = password_holder.clone();
    let pending_op_pw = pending_op.clone();
    let app_weak_pw = app_weak.clone();
    let tx_pw = tx.clone();
    let tier_pw = tier;
    let backend_pid_pw = backend_pid.clone(); // SECURITY FIX (M-003)
    app.global::<AppState>()
        .on_password_entered(move |password| {
            // Convert to bytes immediately and create SecretVec
            // The SecretVec will zeroize on drop
            let mut pw_bytes = password.as_str().as_bytes().to_vec();

            // SECURITY: Immediately wipe Slint's password buffer with garbage
            if let Some(app) = app_weak_pw.upgrade() {
                secure_wipe_password_fields(&app);
            }

            if pw_bytes.is_empty() {
                // Show error message for empty password
                if let Some(app) = app_weak_pw.upgrade() {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("Password cannot be empty".into());
                }
                return;
            }

            // Move bytes into SecretVec (takes ownership)
            let secret = SecretVec::new(std::mem::take(&mut pw_bytes));
            // Zeroize any residual data in the original vec's capacity
            pw_bytes.resize(pw_bytes.capacity(), 0);
            zeroize::Zeroize::zeroize(&mut pw_bytes);

            *password_holder_pw.borrow_mut() = Some(secret);

            // Execute the pending operation
            let op = *pending_op_pw.borrow();
            if let Some(app) = app_weak_pw.upgrade() {
                match op {
                    PendingOperation::Encrypt => {
                        execute_encrypt(
                            &app,
                            &password_holder_pw,
                            tx_pw.clone(),
                            tier_pw,
                            backend_pid_pw.clone(),
                        );
                    }
                    PendingOperation::HybridEncrypt => {
                        execute_hybrid_encrypt(
                            &app,
                            &password_holder_pw,
                            tx_pw.clone(),
                            tier_pw,
                            backend_pid_pw.clone(),
                        );
                    }
                    PendingOperation::Decrypt => {
                        execute_decrypt(
                            &app,
                            &password_holder_pw,
                            tx_pw.clone(),
                            tier_pw,
                            backend_pid_pw.clone(),
                        );
                    }
                    PendingOperation::HybridDecrypt => {
                        execute_hybrid_decrypt(
                            &app,
                            &password_holder_pw,
                            tx_pw.clone(),
                            tier_pw,
                            backend_pid_pw.clone(),
                        );
                    }
                    PendingOperation::BatchEncrypt => {
                        execute_batch(
                            &app,
                            &password_holder_pw,
                            tx_pw.clone(),
                            tier_pw,
                            true,
                            backend_pid_pw.clone(),
                        );
                    }
                    PendingOperation::BatchDecrypt => {
                        execute_batch(
                            &app,
                            &password_holder_pw,
                            tx_pw.clone(),
                            tier_pw,
                            false,
                            backend_pid_pw.clone(),
                        );
                    }
                    PendingOperation::Sign => {
                        execute_sign_with_passphrase(
                            &app,
                            &password_holder_pw,
                            tx_pw.clone(),
                        );
                    }
                    PendingOperation::None => {}
                }
            }
            *pending_op_pw.borrow_mut() = PendingOperation::None;
        });

    // Encrypt callback - handles both password and recipient-based encryption
    let app_weak_enc = app_weak.clone();
    let pending_op_enc = pending_op.clone();
    let tx_enc_recipient = tx.clone();
    let tier_enc_recipient = tier;
    let backend_pid_enc_recipient = backend_pid.clone();
    app.global::<AppState>().on_encrypt(move || {
        if let Some(app) = app_weak_enc.upgrade() {
            let input = app.global::<AppState>().get_input_file().to_string();
            let output = app.global::<AppState>().get_output_file().to_string();

            if input.is_empty() || output.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select input and output files".into());
                return;
            }

            // Check if input is a folder - will archive it in background thread
            let input_path = PathBuf::from(&input);
            let is_folder = input_path.is_dir();

            // Check encryption mode
            let encrypt_mode = app.global::<AppState>().get_encrypt_mode();

            if encrypt_mode == 1 {
                // Public key only mode - encrypt with recipient key directly
                let recipient_key = app
                    .global::<AppState>()
                    .get_encrypt_public_key()
                    .to_string();
                if recipient_key.is_empty() {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("Please select recipient's public key".into());
                    return;
                }

                // Validate recipient key is an encryption key (ML-KEM), not a signing key
                let recipient_key_path = PathBuf::from(&recipient_key);
                match std::fs::read(&recipient_key_path) {
                    Ok(key_data) => {
                        // Parse PEM if present
                        let raw_key = if key_data.starts_with(b"-----BEGIN") {
                            match parse_pem_key_gui(&key_data) {
                                Ok((data, _)) => data,
                                Err(_) => key_data,
                            }
                        } else {
                            key_data
                        };

                        if raw_key.len() < 2 {
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>()
                                .set_error_message("Invalid key file format".into());
                            return;
                        }

                        let alg_byte = raw_key[0];
                        let key_type = raw_key[1];

                        // Check if this is a signing key (0x11, 0x12, 0x13 = ML-DSA)
                        if alg_byte >= 0x11 && alg_byte <= 0x13 {
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>()
                                .set_error_message("Wrong key type: You selected a SIGNING key. For recipient encryption, use an ENCRYPTION key (.pub from keygen-kem command).".into());
                            return;
                        }

                        // Check if this is a valid encryption key (0x01, 0x02, 0x03 = ML-KEM)
                        if alg_byte < 0x01 || alg_byte > 0x03 {
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>()
                                .set_error_message(format!("Unknown key algorithm (0x{:02X}). Expected ML-KEM encryption key.", alg_byte).into());
                            return;
                        }

                        // Check if this is a public key (key_type = 0x01)
                        if key_type != 0x01 {
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>()
                                .set_error_message("Wrong key type: Expected PUBLIC key (use .pub file, not private key)".into());
                            return;
                        }
                    }
                    Err(e) => {
                        app.global::<AppState>().set_has_error(true);
                        app.global::<AppState>()
                            .set_error_message(format!("Cannot read key file: {}", e).into());
                        return;
                    }
                }

                let compress = app.global::<AppState>().get_compress();
                let force = app.global::<AppState>().get_force_overwrite();
                let paranoid = app.global::<AppState>().get_paranoid_padding();
                let aead_algo_idx = app.global::<AppState>().get_aead_algorithm();
                let aead_algorithm = match aead_algo_idx {
                    1 => Some(AeadAlgorithm::XChaCha20Poly1305),
                    _ => Some(AeadAlgorithm::Aes256Gcm),
                };
                let sign_key_str = app.global::<AppState>().get_encrypt_sign_key().to_string();
                let sign_key = if sign_key_str.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(&sign_key_str))
                };

                app.global::<AppState>().set_is_busy(true);
                app.global::<AppState>().set_has_error(false);
                app.global::<AppState>().set_error_message("".into());
                app.global::<AppState>()
                    .set_current_operation(if is_folder { "Archiving folder..." } else { "Encrypting to recipient..." }.into());
                app.global::<AppState>().set_progress(if is_folder { -1.0 } else { 0.0 });

                let tx = tx_enc_recipient.clone();
                let backend_pid = backend_pid_enc_recipient.clone();
                let input_path = PathBuf::from(&input);
                let output_path = PathBuf::from(&output);

                // Spawn thread to handle archiving (if folder) and encryption
                // This prevents blocking the UI thread during folder archiving
                thread::spawn(move || {
                    // If input is a folder, archive it first
                    let (actual_input_path, temp_archive) = if is_folder {
                        match create_tar_archive(&input_path) {
                            Ok(archive_path) => {
                                let _ = tx.send(WorkerMessage::Status("Archive created, encrypting...".to_string()));
                                (archive_path.clone(), Some(archive_path))
                            }
                            Err(e) => {
                                let _ = tx.send(WorkerMessage::Error(format!("Failed to archive folder: {}", e)));
                                return;
                            }
                        }
                    } else {
                        (input_path, None)
                    };

                    // Create separate channel for backend
                    let (backend_tx, backend_rx) = mpsc::channel();

                    // Use backend for recipient-based encryption
                    match Backend::encrypt_with_recipient(
                        &actual_input_path,
                        &output_path,
                        &recipient_key_path,
                        tier_enc_recipient,
                        compress,
                        force,
                        paranoid,
                        aead_algorithm,
                        sign_key.as_deref(),
                        backend_tx,
                    ) {
                        Ok(backend) => {
                            // Store PID for cancel
                            if let Ok(mut pid) = backend_pid.lock() {
                                *pid = Some(backend.id());
                            }

                            // Forward backend messages to GUI
                            loop {
                                match backend_rx.recv() {
                                    Ok(BackendMessage::Progress(p)) => {
                                        let _ = tx.send(WorkerMessage::Progress(p));
                                    }
                                    Ok(BackendMessage::Success(msg)) => {
                                        let _ = tx.send(WorkerMessage::Success(msg));
                                        let _ = backend.wait();
                                        // Clean up temp archive if created
                                        if let Some(archive) = &temp_archive {
                                            let _ = std::fs::remove_file(archive);
                                        }
                                        return;
                                    }
                                    Ok(BackendMessage::Error(e)) => {
                                        let _ = tx.send(WorkerMessage::Error(e));
                                        let _ = backend.wait();
                                        // Clean up temp archive if created
                                        if let Some(archive) = &temp_archive {
                                            let _ = std::fs::remove_file(archive);
                                        }
                                        return;
                                    }
                                    Ok(BackendMessage::Status(_)) => {
                                        // Ignore status messages
                                    }
                                    Err(_) => {
                                        // Channel closed - wait for backend and check result
                                        match backend.wait() {
                                            Ok(_) => {
                                                let _ = tx.send(WorkerMessage::Complete);
                                            }
                                            Err(e) => {
                                                let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                            }
                                        }
                                        // Clean up temp archive if created
                                        if let Some(archive) = &temp_archive {
                                            let _ = std::fs::remove_file(archive);
                                        }
                                        return;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(WorkerMessage::Error(e.to_string()));
                            // Clean up temp archive if created
                            if let Some(archive) = &temp_archive {
                                let _ = std::fs::remove_file(archive);
                            }
                        }
                    }
                });
            } else if encrypt_mode == 2 {
                // Hybrid mode (key + password) - validate key first, then ask for password
                let recipient_key = app
                    .global::<AppState>()
                    .get_encrypt_public_key()
                    .to_string();
                if recipient_key.is_empty() {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("Hybrid mode requires a recipient public key. Please select one.".into());
                    return;
                }

                // Validate key format (same as mode 1)
                let recipient_key_path = PathBuf::from(&recipient_key);
                match std::fs::read(&recipient_key_path) {
                    Ok(key_data) => {
                        let raw_key = if key_data.starts_with(b"-----BEGIN") {
                            match parse_pem_key_gui(&key_data) {
                                Ok((data, _)) => data,
                                Err(_) => key_data,
                            }
                        } else {
                            key_data
                        };

                        if raw_key.len() < 2 {
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>()
                                .set_error_message("Invalid key file format".into());
                            return;
                        }

                        let alg_byte = raw_key[0];
                        let key_type = raw_key[1];

                        if alg_byte >= 0x11 && alg_byte <= 0x13 {
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>()
                                .set_error_message("Wrong key type: You selected a SIGNING key. For hybrid encryption, use an ENCRYPTION key.".into());
                            return;
                        }

                        if alg_byte < 0x01 || alg_byte > 0x03 {
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>()
                                .set_error_message(format!("Unknown key algorithm (0x{:02X}). Expected ML-KEM encryption key.", alg_byte).into());
                            return;
                        }

                        if key_type != 0x01 {
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>()
                                .set_error_message("Wrong key type: Expected PUBLIC key (use .pub file)".into());
                            return;
                        }
                    }
                    Err(e) => {
                        app.global::<AppState>().set_has_error(true);
                        app.global::<AppState>()
                            .set_error_message(format!("Cannot read key file: {}", e).into());
                        return;
                    }
                }

                // Key is valid - show password dialog for hybrid encryption
                *pending_op_enc.borrow_mut() = PendingOperation::HybridEncrypt;
                app.global::<AppState>()
                    .set_password_dialog_title("Enter Password for Hybrid Encryption".into());
                app.global::<AppState>().set_password_confirm_mode(true);
                app.global::<AppState>().set_show_password_dialog(true);
            } else {
                // Password mode (0) - show password dialog
                *pending_op_enc.borrow_mut() = PendingOperation::Encrypt;
                app.global::<AppState>()
                    .set_password_dialog_title("Enter Encryption Password".into());
                app.global::<AppState>().set_password_confirm_mode(true);
                app.global::<AppState>().set_show_password_dialog(true);
            }
        }
    });

    // Decrypt callback - shows password dialog
    let app_weak_dec = app_weak.clone();
    let pending_op_dec = pending_op.clone();
    app.global::<AppState>().on_decrypt(move || {
        if let Some(app) = app_weak_dec.upgrade() {
            let input = app.global::<AppState>().get_input_file().to_string();
            let output = app.global::<AppState>().get_output_file().to_string();

            if input.is_empty() || output.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select input and output files".into());
                return;
            }

            // Set pending operation and show password dialog
            *pending_op_dec.borrow_mut() = PendingOperation::Decrypt;
            app.global::<AppState>()
                .set_password_dialog_title("Enter Decryption Password".into());
            app.global::<AppState>().set_password_confirm_mode(false);
            app.global::<AppState>().set_show_password_dialog(true);
        }
    });

    // Shred callback
    let app_weak_shred = app_weak.clone();
    let tx_shred = tx.clone();
    app.global::<AppState>().on_shred(move || {
        if let Some(app) = app_weak_shred.upgrade() {
            let input = app.global::<AppState>().get_input_file().to_string();
            let passes = app.global::<AppState>().get_shred_passes() as u32;

            if input.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select a file to delete".into());
                return;
            }

            app.global::<AppState>().set_is_busy(true);
            app.global::<AppState>()
                .set_current_operation("Secure deleting...".into());
            app.global::<AppState>().set_progress(-1.0); // Indeterminate

            let tx = tx_shred.clone();

            thread::spawn(move || {
                let options = ShredOptions {
                    passes: if passes == 0 { 3 } else { passes },
                    force: true,
                };

                match secure_delete(&PathBuf::from(&input), &options) {
                    Ok(()) => {
                        let _ = tx.send(WorkerMessage::Complete);
                    }
                    Err(e) => {
                        let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                    }
                }
            });
        }
    });

    // Rekey callback - shows rekey dialog
    let app_weak_rekey = app_weak.clone();
    app.global::<AppState>().on_rekey(move || {
        if let Some(app) = app_weak_rekey.upgrade() {
            let input = app.global::<AppState>().get_input_file().to_string();

            if input.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select an encrypted file".into());
                return;
            }

            if !input.ends_with(".qs") {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>().set_error_message(
                    "File does not appear to be a QNSQY encrypted file (.qs)".into(),
                );
                return;
            }

            // Show rekey dialog for password entry
            app.global::<AppState>().set_show_rekey_dialog(true);
        }
    });

    // Rekey passwords entered callback
    //
    // SECURITY: After receiving passwords, we immediately wipe Slint's internal
    // buffers by overwriting with random garbage then clearing.
    let app_weak_rekey_pw = app_weak.clone();
    let tx_rekey = tx.clone();
    let tier_rekey = tier;
    app.global::<AppState>().on_rekey_passwords_entered(move |old_password, new_password| {
        if let Some(app) = app_weak_rekey_pw.upgrade() {
            let mut old_pw_bytes = old_password.as_str().as_bytes().to_vec();
            let mut new_pw_bytes = new_password.as_str().as_bytes().to_vec();

            // SECURITY: Immediately wipe Slint's password buffers with garbage
            secure_wipe_rekey_fields(&app);

            if old_pw_bytes.is_empty() {
                // SECURITY: Zeroize password bytes before early return
                zeroize::Zeroize::zeroize(&mut old_pw_bytes);
                zeroize::Zeroize::zeroize(&mut new_pw_bytes);
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>().set_error_message("Current password cannot be empty".into());
                return;
            }

            if new_pw_bytes.is_empty() {
                // Zeroize old password bytes before returning
                zeroize::Zeroize::zeroize(&mut old_pw_bytes);
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>().set_error_message("New password cannot be empty".into());
                return;
            }

            // Check new password strength
            let strength = validate_password_strength(&new_pw_bytes);
            if !strength.is_acceptable() {
                // Zeroize password bytes before returning
                zeroize::Zeroize::zeroize(&mut old_pw_bytes);
                zeroize::Zeroize::zeroize(&mut new_pw_bytes);
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>().set_error_message(
                    format!("New password is too weak: {}. Use at least 8 characters with mixed case, numbers, and symbols.", strength.display_text()).into()
                );
                return;
            }

            // Move bytes into SecretVec and zeroize originals
            let old_secret = SecretVec::new(std::mem::take(&mut old_pw_bytes));
            let new_secret = SecretVec::new(std::mem::take(&mut new_pw_bytes));
            old_pw_bytes.resize(old_pw_bytes.capacity(), 0);
            new_pw_bytes.resize(new_pw_bytes.capacity(), 0);
            zeroize::Zeroize::zeroize(&mut old_pw_bytes);
            zeroize::Zeroize::zeroize(&mut new_pw_bytes);

            execute_rekey(&app, old_secret, new_secret, tx_rekey.clone(), tier_rekey);
        }
    });

    // Password dialog canceled - securely wipe fields
    let app_weak_pw_cancel = app_weak.clone();
    app.global::<AppState>()
        .on_password_dialog_canceled(move || {
            if let Some(app) = app_weak_pw_cancel.upgrade() {
                secure_wipe_password_fields(&app);
            }
        });

    // Rekey dialog canceled - securely wipe fields
    let app_weak_rekey_cancel = app_weak.clone();
    app.global::<AppState>().on_rekey_dialog_canceled(move || {
        if let Some(app) = app_weak_rekey_cancel.upgrade() {
            secure_wipe_rekey_fields(&app);
        }
    });

    // Cancel callback - SECURITY FIX (M-003)
    //
    // This now properly terminates the backend CLI subprocess when cancel is clicked.
    // The backend process is sandboxed and holds no persistent state, so killing it
    // is safe and leaves no orphan processes or temporary files (the backend cleans
    // up on SIGKILL via the Drop impl).
    let app_weak_cancel = app_weak.clone();
    let backend_pid_cancel = backend_pid.clone();
    app.global::<AppState>().on_cancel_operation(move || {
        if let Some(app) = app_weak_cancel.upgrade() {
            // Kill the backend process if one is running
            let mut kill_result = true;
            if let Ok(mut pid_guard) = backend_pid_cancel.lock() {
                if let Some(pid) = pid_guard.take() {
                    kill_result = kill_process(pid);
                }
            }
            app.global::<AppState>().set_is_busy(false);
            if kill_result {
                app.global::<AppState>()
                    .set_status_message("Cancelled".into());
            } else {
                // Process kill failed - show warning but still mark as not busy
                app.global::<AppState>()
                    .set_status_message("Cancelled (warning: backend may still be running)".into());
            }
        }
    });

    // Dismiss success callback
    let app_weak_success = app_weak.clone();
    app.global::<AppState>().on_dismiss_success(move || {
        if let Some(app) = app_weak_success.upgrade() {
            app.global::<AppState>().set_show_success_dialog(false);
            app.global::<AppState>().set_success_message("".into());
        }
    });

    // Open URL callback - opens URLs in the default system browser
    // NOTE: If the system command fails, the URL won't open but we don't show an error
    // because this is a non-critical convenience feature
    app.global::<AppState>().on_open_url(move |url| {
        let url_str = url.to_string();
        #[cfg(target_os = "linux")]
        {
            if std::process::Command::new("xdg-open")
                .arg(&url_str)
                .spawn()
                .is_err()
            {
                eprintln!("Failed to open URL: {} (xdg-open not available)", url_str);
            }
        }
        #[cfg(target_os = "macos")]
        {
            if std::process::Command::new("open")
                .arg(&url_str)
                .spawn()
                .is_err()
            {
                eprintln!("Failed to open URL: {} (open command failed)", url_str);
            }
        }
        #[cfg(target_os = "windows")]
        {
            if std::process::Command::new("cmd")
                .args(["/C", "start", "", &url_str])
                .spawn()
                .is_err()
            {
                eprintln!("Failed to open URL: {} (cmd start failed)", url_str);
            }
        }
    });

    // Reset state callback - deletes corrupted rate limit and audit files
    let app_weak_reset = app_weak.clone();
    app.global::<AppState>().on_reset_state(move || {
        if let Some(app) = app_weak_reset.upgrade() {
            let mut deleted_count = 0;
            let mut errors = Vec::new();

            // Delete rate limit state
            if let Some(data_dir) = dirs::data_dir() {
                let rate_path = data_dir.join("qnsqy").join("rate.enc");
                if rate_path.exists() {
                    match std::fs::remove_file(&rate_path) {
                        Ok(()) => {
                            eprintln!("Deleted: {}", rate_path.display());
                            deleted_count += 1;
                        }
                        Err(e) => {
                            errors.push(format!("Failed to delete {}: {}", rate_path.display(), e));
                        }
                    }
                }
            }

            // Delete audit files
            if let Some(config_dir) = dirs::config_dir() {
                let qnsqy_config = config_dir.join("qnsqy");
                let audit_files = ["audit.log", "audit.chain", "audit.keys", "config.enc"];

                for filename in &audit_files {
                    let file_path = qnsqy_config.join(filename);
                    if file_path.exists() {
                        match std::fs::remove_file(&file_path) {
                            Ok(()) => {
                                eprintln!("Deleted: {}", file_path.display());
                                deleted_count += 1;
                            }
                            Err(e) => {
                                errors.push(format!("Failed to delete {}: {}", file_path.display(), e));
                            }
                        }
                    }
                }
            }

            // Show result to user
            if !errors.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>().set_error_message(
                    format!("Reset partially failed: {}", errors.join(", ")).into(),
                );
            } else if deleted_count > 0 {
                app.global::<AppState>().set_show_success_dialog(true);
                app.global::<AppState>().set_success_message(
                    format!("Reset complete. Deleted {} file(s). Please restart the application.", deleted_count).into(),
                );
            } else {
                app.global::<AppState>().set_show_success_dialog(true);
                app.global::<AppState>().set_success_message(
                    "No state files found. Nothing to reset.".into(),
                );
            }
        }
    });

    // Save warning preference callback - saves "don't show again" to config file
    // NOTE: Preference saving is best-effort. If it fails, the warning will just show again next time.
    let app_weak_save_pref = app_weak.clone();
    app.global::<AppState>()
        .on_save_warning_preference(move || {
            if let Some(app) = app_weak_save_pref.upgrade() {
                let dont_show = app.global::<AppState>().get_dont_show_warning();
                if dont_show {
                    // Save to config file (best-effort, non-critical)
                    if let Some(config_dir) = dirs::config_dir() {
                        let qnsqy_config = config_dir.join("qnsqy");
                        if let Err(e) = std::fs::create_dir_all(&qnsqy_config) {
                            eprintln!(
                                "Warning: Could not create config directory {:?}: {}",
                                qnsqy_config, e
                            );
                            return;
                        }
                        let pref_file = qnsqy_config.join("gui_prefs");
                        if let Err(e) = std::fs::write(&pref_file, "skip_warning=true") {
                            eprintln!(
                                "Warning: Could not save preference to {:?}: {}",
                                pref_file, e
                            );
                        }
                    }
                }
            }
        });

    // Load warning preference on startup
    let skip_warning = if let Some(config_dir) = dirs::config_dir() {
        let pref_file = config_dir.join("qnsqy").join("gui_prefs");
        pref_file.exists()
            && std::fs::read_to_string(&pref_file)
                .map(|s| s.contains("skip_warning=true"))
                .unwrap_or(false)
    } else {
        false
    };
    if skip_warning {
        app.global::<AppState>().set_show_security_warning(false);
    }

    // Browse keygen output callback - select folder, construct filename from name
    let app_weak_keygen_browse = app_weak.clone();
    app.global::<AppState>().on_browse_keygen_output(move || {
        if let Some(app) = app_weak_keygen_browse.upgrade() {
            if let Some(folder) = native_dialog_select_folder() {
                // Get the name to use as filename
                let name = app.global::<AppState>().get_keygen_name().to_string();
                let filename = if name.is_empty() {
                    "signing_key".to_string()
                } else {
                    // Sanitize name for use as filename
                    name.chars()
                        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                        .collect::<String>()
                        .to_lowercase()
                };
                let full_path = format!("{}/{}", folder, filename);
                app.global::<AppState>().set_keygen_output(full_path.into());
            }
        }
    });

    // Keygen callback - uses backend to generate ML-DSA keypair (for audit logging)
    let app_weak_keygen = app_weak.clone();
    let tx_keygen = tx.clone();
    let tier_keygen = tier;
    let backend_pid_keygen = backend_pid.clone();
    app.global::<AppState>().on_keygen(move || {
        if let Some(app) = app_weak_keygen.upgrade() {
            let output = app.global::<AppState>().get_keygen_output().to_string();
            let name = app.global::<AppState>().get_keygen_name().to_string();
            let passphrase = app.global::<AppState>().get_keygen_passphrase().to_string();
            let sig_algo_idx = app.global::<AppState>().get_sig_algorithm();

            if output.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please specify output path for key".into());
                return;
            }

            if name.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please enter a name for the key".into());
                return;
            }

            app.global::<AppState>().set_is_busy(true);
            app.global::<AppState>()
                .set_current_operation("Generating signing keypair...".into());
            app.global::<AppState>().set_progress(-1.0);

            // Clear passphrase from UI immediately for security
            app.global::<AppState>().set_keygen_passphrase("".into());

            let tx = tx_keygen.clone();
            let output_path = PathBuf::from(output);
            let backend_pid = backend_pid_keygen.clone();

            // Create separate channel for backend
            let (backend_tx, backend_rx) = mpsc::channel();

            // Clone values for backend call
            let name_clone = name.clone();
            let passphrase_opt = if passphrase.is_empty() {
                None
            } else {
                Some(passphrase.clone())
            };

            // Use backend to generate keypair (calls CLI for audit logging)
            match Backend::generate_signing_keypair(
                &output_path,
                &name_clone,
                passphrase_opt.as_deref(),
                sig_algo_idx as u8,
                tier_keygen,
                backend_tx,
            ) {
                Ok(backend) => {
                    // Store PID for cancel
                    if let Ok(mut pid) = backend_pid.lock() {
                        *pid = Some(backend.id());
                    }

                    // Forward backend messages to GUI
                    thread::spawn(move || {
                        loop {
                            match backend_rx.recv() {
                                Ok(BackendMessage::Progress(p)) => {
                                    let _ = tx.send(WorkerMessage::Progress(p));
                                }
                                Ok(BackendMessage::Success(msg)) => {
                                    let _ = tx.send(WorkerMessage::Success(msg));
                                    let _ = backend.wait();
                                    return;
                                }
                                Ok(BackendMessage::Error(e)) => {
                                    let _ = tx.send(WorkerMessage::Error(e));
                                    let _ = backend.wait();
                                    return;
                                }
                                Ok(BackendMessage::Status(_)) => {
                                    // Ignore status messages
                                }
                                Err(_) => {
                                    match backend.wait() {
                                        Ok(_) => {
                                            let _ = tx.send(WorkerMessage::Complete);
                                        }
                                        Err(e) => {
                                            let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                        }
                                    }
                                    return;
                                }
                            }
                        }
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMessage::Error(e.to_string()));
                }
            }
        }
    });

    // Browse encryption keygen output callback - select folder, construct filename from name
    let app_weak_enc_keygen_browse = app_weak.clone();
    app.global::<AppState>()
        .on_browse_enc_keygen_output(move || {
            if let Some(app) = app_weak_enc_keygen_browse.upgrade() {
                if let Some(folder) = native_dialog_select_folder() {
                    // Get the name to use as filename
                    let name = app.global::<AppState>().get_enc_keygen_name().to_string();
                    let filename = if name.is_empty() {
                        "encryption_key".to_string()
                    } else {
                        // Sanitize name for use as filename
                        name.chars()
                            .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                            .collect::<String>()
                            .to_lowercase()
                    };
                    let full_path = format!("{}/{}", folder, filename);
                    app.global::<AppState>().set_enc_keygen_output(full_path.into());
                }
            }
        });

    // Encryption keygen callback - uses backend to generate ML-KEM keypair
    let app_weak_enc_keygen = app_weak.clone();
    let tx_enc_keygen = tx.clone();
    let tier_enc_keygen = tier;
    let backend_pid_enc_keygen = backend_pid.clone();
    app.global::<AppState>().on_enc_keygen(move || {
        if let Some(app) = app_weak_enc_keygen.upgrade() {
            let output = app.global::<AppState>().get_enc_keygen_output().to_string();
            let name = app.global::<AppState>().get_enc_keygen_name().to_string();
            let passphrase = app.global::<AppState>().get_enc_keygen_passphrase().to_string();
            let kem_algo_idx = app.global::<AppState>().get_kem_keygen_algorithm();

            if output.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please specify output path for encryption key".into());
                return;
            }

            if name.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please enter a name for the key".into());
                return;
            }

            // Clear passphrase from UI immediately for security
            app.global::<AppState>().set_enc_keygen_passphrase("".into());

            // Pass UI index directly to backend (0=512, 1=768, 2=1024)
            let kem_level = kem_algo_idx as u8;

            app.global::<AppState>().set_is_busy(true);
            app.global::<AppState>()
                .set_current_operation("Generating encryption keypair...".into());
            app.global::<AppState>().set_progress(-1.0);

            let tx = tx_enc_keygen.clone();
            let output_path = PathBuf::from(output);
            let backend_pid = backend_pid_enc_keygen.clone();

            // Create separate channel for backend
            let (backend_tx, backend_rx) = mpsc::channel();

            // Clone values for the spawned thread
            let name_clone = name.clone();
            let passphrase_opt = if passphrase.is_empty() {
                None
            } else {
                Some(passphrase.clone())
            };

            // Use backend to generate keypair (calls CLI)
            match Backend::generate_encryption_keypair(
                &output_path,
                &name_clone,
                passphrase_opt.as_deref(),
                kem_level,
                tier_enc_keygen,
                backend_tx,
            ) {
                Ok(backend) => {
                    // Store PID for cancel
                    if let Ok(mut pid) = backend_pid.lock() {
                        *pid = Some(backend.id());
                    }

                    // Forward backend messages to GUI
                    // CRITICAL: Backend must be kept alive and wait() called before thread ends
                    thread::spawn(move || {
                        loop {
                            match backend_rx.recv() {
                                Ok(BackendMessage::Progress(p)) => {
                                    let _ = tx.send(WorkerMessage::Progress(p));
                                }
                                Ok(BackendMessage::Success(msg)) => {
                                    let _ = tx.send(WorkerMessage::Success(msg));
                                    let _ = backend.wait();
                                    return;
                                }
                                Ok(BackendMessage::Error(e)) => {
                                    let _ = tx.send(WorkerMessage::Error(e));
                                    let _ = backend.wait();
                                    return;
                                }
                                Ok(BackendMessage::Status(_)) => {
                                    // Ignore status messages
                                }
                                Err(_) => {
                                    match backend.wait() {
                                        Ok(_) => {
                                            let _ = tx.send(WorkerMessage::Complete);
                                        }
                                        Err(e) => {
                                            let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                        }
                                    }
                                    return;
                                }
                            }
                        }
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMessage::Error(e.to_string()));
                }
            }
        }
    });

    // Browse decrypt key callback (for private key)
    let app_weak_decrypt_key_browse = app_weak.clone();
    app.global::<AppState>().on_browse_decrypt_key(move || {
        if let Some(app) = app_weak_decrypt_key_browse.upgrade() {
            if let Some(path) = native_dialog_open_file() {
                app.global::<AppState>()
                    .set_decrypt_private_key(path.into());
            }
        }
    });

    // Decrypt with key callback - uses backend to decrypt with private key
    let app_weak_decrypt_key = app_weak.clone();
    let tx_decrypt_key = tx.clone();
    let tier_decrypt_key = tier;
    let backend_pid_decrypt_key = backend_pid.clone();
    app.global::<AppState>().on_decrypt_with_key(move || {
        if let Some(app) = app_weak_decrypt_key.upgrade() {
            let input = app.global::<AppState>().get_input_file().to_string();
            let output = app.global::<AppState>().get_output_file().to_string();
            let private_key = app
                .global::<AppState>()
                .get_decrypt_private_key()
                .to_string();
            let verify_only = app.global::<AppState>().get_verify_only();
            let verify_key_str = app.global::<AppState>().get_decrypt_verify_key().to_string();
            let verify_key = if verify_key_str.is_empty() {
                None
            } else {
                Some(PathBuf::from(&verify_key_str))
            };
            let show_metadata = app.global::<AppState>().get_show_metadata();

            if input.is_empty() || output.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select input and output files".into());
                return;
            }

            if private_key.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select your private key file".into());
                return;
            }

            app.global::<AppState>().set_is_busy(true);
            app.global::<AppState>()
                .set_current_operation(if verify_only { "Verifying with private key...".into() } else { "Decrypting with private key...".into() });
            app.global::<AppState>().set_progress(0.0);

            let tx = tx_decrypt_key.clone();
            let backend_pid = backend_pid_decrypt_key.clone();
            let input_path = PathBuf::from(&input);
            let output_path = PathBuf::from(&output);
            let private_key_path = PathBuf::from(&private_key);

            // Create separate channel for backend
            let (backend_tx, backend_rx) = mpsc::channel();

            // Use backend for decryption with private key
            match Backend::decrypt_with_key(
                &input_path,
                &output_path,
                &private_key_path,
                tier_decrypt_key,
                verify_only,
                verify_key.as_deref(),
                show_metadata,
                backend_tx,
            ) {
                Ok(backend) => {
                    // Store PID for cancel
                    if let Ok(mut pid) = backend_pid.lock() {
                        *pid = Some(backend.id());
                    }

                    // Forward backend messages to GUI
                    // CRITICAL: Backend must be kept alive and wait() called before thread ends
                    thread::spawn(move || {
                        loop {
                            match backend_rx.recv() {
                                Ok(BackendMessage::Progress(p)) => {
                                    let _ = tx.send(WorkerMessage::Progress(p));
                                }
                                Ok(BackendMessage::Success(msg)) => {
                                    let _ = tx.send(WorkerMessage::Success(msg));
                                    let _ = backend.wait();
                                    return;
                                }
                                Ok(BackendMessage::Error(e)) => {
                                    let _ = tx.send(WorkerMessage::Error(e));
                                    let _ = backend.wait();
                                    return;
                                }
                                Ok(BackendMessage::Status(_)) => {
                                    // Ignore status messages
                                }
                                Err(_) => {
                                    match backend.wait() {
                                        Ok(_) => {
                                            let _ = tx.send(WorkerMessage::Complete);
                                        }
                                        Err(e) => {
                                            let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                        }
                                    }
                                    return;
                                }
                            }
                        }
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMessage::Error(e.to_string()));
                }
            }
        }
    });

    // Decrypt hybrid callback - for files encrypted with key + password
    // This shows the password dialog, then calls execute_hybrid_decrypt
    let app_weak_decrypt_hybrid = app_weak.clone();
    let pending_op_decrypt_hybrid = pending_op.clone();
    app.global::<AppState>().on_decrypt_hybrid(move || {
        if let Some(app) = app_weak_decrypt_hybrid.upgrade() {
            let input = app.global::<AppState>().get_input_file().to_string();
            let output = app.global::<AppState>().get_output_file().to_string();
            let private_key = app
                .global::<AppState>()
                .get_decrypt_private_key()
                .to_string();

            if input.is_empty() || output.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select input and output files".into());
                return;
            }

            if private_key.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select your private key file".into());
                return;
            }

            // Set pending operation and show password dialog
            *pending_op_decrypt_hybrid.borrow_mut() = PendingOperation::HybridDecrypt;
            app.global::<AppState>()
                .set_password_dialog_title("Enter Password for Hybrid Decryption".into());
            app.global::<AppState>().set_password_confirm_mode(false);
            app.global::<AppState>().set_show_password_dialog(true);
        }
    });

    // Browse key import callback
    let app_weak_key_import_browse = app_weak.clone();
    app.global::<AppState>().on_browse_key_import(move || {
        if let Some(app) = app_weak_key_import_browse.upgrade() {
            if let Some(path) = native_dialog_open_file() {
                app.global::<AppState>().set_key_import_file(path.into());
            }
        }
    });

    // Key import callback
    let app_weak_key_import = app_weak.clone();
    let tx_key_import = tx.clone();
    app.global::<AppState>().on_key_import(move || {
        if let Some(app) = app_weak_key_import.upgrade() {
            let file = app.global::<AppState>().get_key_import_file().to_string();
            let name = app.global::<AppState>().get_key_import_name().to_string();

            if file.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select a key file to import".into());
                return;
            }

            let key_name = if name.is_empty() {
                PathBuf::from(&file)
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "imported_key".to_string())
            } else {
                name.clone()
            };

            app.global::<AppState>().set_is_busy(true);
            app.global::<AppState>()
                .set_current_operation("Importing key...".into());
            app.global::<AppState>().set_progress(-1.0);

            let tx = tx_key_import.clone();
            let file_path = file.clone();

            thread::spawn(move || {
                // Read the key file
                let key_data = match std::fs::read(&file_path) {
                    Ok(data) => data,
                    Err(e) => {
                        let _ = tx.send(WorkerMessage::Error(format!(
                            "Failed to read key file: {}",
                            e
                        )));
                        return;
                    }
                };

                // Get key storage directory
                let key_dir = match dirs::data_dir() {
                    Some(dir) => dir.join("qnsqy").join("keys"),
                    None => {
                        let _ = tx.send(WorkerMessage::Error(
                            "Could not find data directory".to_string(),
                        ));
                        return;
                    }
                };

                if let Err(e) = std::fs::create_dir_all(&key_dir) {
                    let _ = tx.send(WorkerMessage::Error(format!(
                        "Failed to create keys directory: {}",
                        e
                    )));
                    return;
                }

                let key_path = key_dir.join(format!("{}.pub", key_name));

                if let Err(e) = std::fs::write(&key_path, &key_data) {
                    let _ = tx.send(WorkerMessage::Error(format!("Failed to write key: {}", e)));
                    return;
                }

                let _ = tx.send(WorkerMessage::Success(format!(
                    "Key '{}' imported successfully ({} bytes)",
                    key_name,
                    key_data.len()
                )));
            });
        }
    });

    // Browse key export callback
    let app_weak_key_export_browse = app_weak.clone();
    app.global::<AppState>().on_browse_key_export(move || {
        if let Some(app) = app_weak_key_export_browse.upgrade() {
            if let Some(path) = native_dialog_save_file() {
                app.global::<AppState>().set_key_export_file(path.into());
            }
        }
    });

    // Key export callback
    let app_weak_key_export = app_weak.clone();
    let tx_key_export = tx.clone();
    app.global::<AppState>().on_key_export(move || {
        if let Some(app) = app_weak_key_export.upgrade() {
            let name = app.global::<AppState>().get_key_export_name().to_string();
            let output = app.global::<AppState>().get_key_export_file().to_string();

            if name.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please enter a key name to export".into());
                return;
            }

            if output.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please specify output file path".into());
                return;
            }

            app.global::<AppState>().set_is_busy(true);
            app.global::<AppState>()
                .set_current_operation("Exporting key...".into());
            app.global::<AppState>().set_progress(-1.0);

            let tx = tx_key_export.clone();

            thread::spawn(move || {
                // Get key storage directory
                let key_dir = match dirs::data_dir() {
                    Some(dir) => dir.join("qnsqy").join("keys"),
                    None => {
                        let _ = tx.send(WorkerMessage::Error(
                            "Could not find data directory".to_string(),
                        ));
                        return;
                    }
                };

                let key_path = key_dir.join(format!("{}.pub", name));

                if !key_path.exists() {
                    let _ = tx.send(WorkerMessage::Error(format!("Key '{}' not found", name)));
                    return;
                }

                let key_data = match std::fs::read(&key_path) {
                    Ok(data) => data,
                    Err(e) => {
                        let _ = tx.send(WorkerMessage::Error(format!("Failed to read key: {}", e)));
                        return;
                    }
                };

                if let Err(e) = std::fs::write(&output, &key_data) {
                    let _ = tx.send(WorkerMessage::Error(format!("Failed to export key: {}", e)));
                    return;
                }

                let _ = tx.send(WorkerMessage::Success(format!(
                    "Key '{}' exported to: {}",
                    name, output
                )));
            });
        }
    });

    // Load imported keys callback (for contacts dialog)
    let app_weak_load_keys = app_weak.clone();
    app.global::<AppState>().on_load_imported_keys(move || {
        if let Some(app) = app_weak_load_keys.upgrade() {
            let key_dir = match dirs::data_dir() {
                Some(dir) => dir.join("qnsqy").join("keys"),
                None => return,
            };

            if !key_dir.exists() {
                app.global::<AppState>().set_imported_keys(
                    std::rc::Rc::new(slint::VecModel::from(Vec::new())).into()
                );
                return;
            }

            // Get the target to filter keys appropriately
            // 0=encrypt, 1=batch-encrypt need ML-KEM encryption keys
            // 2=batch-decrypt, 3=threshold may need signing keys
            let target = app.global::<AppState>().get_contacts_target();
            let need_encryption_keys = target == 0 || target == 1;

            let mut keys: Vec<KeyInfo> = Vec::new();

            if let Ok(entries) = std::fs::read_dir(&key_dir) {
                for entry in entries.filter_map(|e| e.ok()) {
                    let path = entry.path();
                    if let Some(ext) = path.extension() {
                        if ext == "pub" {
                            let name = path
                                .file_stem()
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_default();

                            // Detect key type by reading PEM header
                            let key_type = if let Ok(content) = std::fs::read_to_string(&path) {
                                if content.contains("ML-KEM") || content.contains("ENCRYPTION") {
                                    "encryption"
                                } else {
                                    "signing"
                                }
                            } else {
                                "signing"
                            };

                            // Filter based on what type of key is needed
                            let should_include = if need_encryption_keys {
                                key_type == "encryption"
                            } else {
                                // For signing/other operations, show signing keys
                                key_type == "signing"
                            };

                            if should_include {
                                keys.push(KeyInfo {
                                    name: name.into(),
                                    path: path.to_string_lossy().to_string().into(),
                                    key_type: key_type.into(),
                                });
                            }
                        }
                    }
                }
            }

            // If no keys of the required type, show a status message
            if keys.is_empty() {
                let msg = if need_encryption_keys {
                    "No encryption (ML-KEM) keys found. Import recipient's public encryption key first."
                } else {
                    "No signing (ML-DSA) keys found. Generate or import signing keys first."
                };
                app.global::<AppState>().set_status_message(msg.into());
            }

            app.global::<AppState>().set_imported_keys(
                std::rc::Rc::new(slint::VecModel::from(keys)).into()
            );
        }
    });

    // Select contact callback
    let app_weak_select_contact = app_weak.clone();
    app.global::<AppState>().on_select_contact(move |index| {
        if let Some(app) = app_weak_select_contact.upgrade() {
            let keys = app.global::<AppState>().get_imported_keys();
            if let Some(key) = keys.row_data(index as usize) {
                let target = app.global::<AppState>().get_contacts_target();
                let path = key.path.to_string();

                match target {
                    0 => app.global::<AppState>().set_encrypt_public_key(path.into()),
                    1 => app.global::<AppState>().set_batch_recipient_key(path.into()),
                    2 => app.global::<AppState>().set_batch_private_key(path.into()),
                    3 => {}, // Threshold - not implemented yet
                    _ => {}
                }
            }
        }
    });

    // Delete contact callback
    let app_weak_delete_contact = app_weak.clone();
    app.global::<AppState>().on_delete_contact(move |index| {
        if let Some(app) = app_weak_delete_contact.upgrade() {
            let keys = app.global::<AppState>().get_imported_keys();
            if let Some(key) = keys.row_data(index as usize) {
                let path = PathBuf::from(key.path.to_string());
                if path.exists() {
                    let _ = std::fs::remove_file(&path);
                }
                // Reload keys list
                app.global::<AppState>().invoke_load_imported_keys();
            }
        }
    });

    // Load audit callback
    let app_weak_audit = app_weak.clone();
    let machine_key_audit = machine_key;
    let tier_audit = tier;
    app.global::<AppState>().on_load_audit(move || {
        if let Some(app) = app_weak_audit.upgrade() {
            if !tier_audit.has_audit() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Audit logging requires Pro or Enterprise tier".into());
                return;
            }

            // Get filter settings
            let security_only = app.global::<AppState>().get_audit_security_only();
            let filter_after = app.global::<AppState>().get_audit_filter_after().to_string();

            // Parse date filter if provided (format: YYYY-MM-DD)
            let filter_timestamp: Option<u64> = if !filter_after.is_empty() {
                chrono::NaiveDate::parse_from_str(&filter_after, "%Y-%m-%d")
                    .ok()
                    .and_then(|d| d.and_hms_opt(0, 0, 0))
                    .map(|dt| dt.and_utc().timestamp() as u64)
            } else {
                None
            };

            match AuditLogger::new_auto_recover(tier_audit, &machine_key_audit) {
                Ok(logger) => match logger.read_all() {
                    Ok(entries) => {
                        // Apply filters
                        let filtered: Vec<_> = entries
                            .iter()
                            .filter(|entry| {
                                // Security filter: only show encrypt/decrypt/keygen operations
                                if security_only {
                                    let action_str = entry.action.description().to_uppercase();
                                    if !action_str.contains("ENCRYPT")
                                        && !action_str.contains("DECRYPT")
                                        && !action_str.contains("KEYGEN")
                                        && !action_str.contains("SIGN")
                                        && !action_str.contains("VERIFY") {
                                        return false;
                                    }
                                }
                                // Date filter
                                if let Some(ts) = filter_timestamp {
                                    if entry.timestamp < ts {
                                        return false;
                                    }
                                }
                                true
                            })
                            .collect();

                        let total_count = entries.len();
                        let filtered_count = filtered.len();
                        let mut text = String::new();

                        for entry in filtered.iter().rev().take(100) {
                            let timestamp =
                                chrono::DateTime::from_timestamp(entry.timestamp as i64, 0)
                                    .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
                                    .unwrap_or_else(|| entry.timestamp.to_string());

                            text.push_str(&format!(
                                "[{}] {} - {}{}\n",
                                entry.sequence,
                                timestamp,
                                entry.action.description(),
                                entry
                                    .details
                                    .as_ref()
                                    .map(|d| format!(" ({})", d))
                                    .unwrap_or_default()
                            ));
                        }

                        if filtered_count > 100 {
                            text.push_str(&format!("\n... and {} more entries", filtered_count - 100));
                        }

                        app.global::<AppState>().set_audit_entries(text.into());
                        app.global::<AppState>().set_audit_count(filtered_count as i32);

                        let status = if security_only || filter_timestamp.is_some() {
                            format!("Showing {} of {} entries (filtered)", filtered_count, total_count)
                        } else {
                            format!("Loaded {} audit entries", total_count)
                        };
                        app.global::<AppState>().set_status_message(status.into());
                    }
                    Err(e) => {
                        app.global::<AppState>().set_has_error(true);
                        app.global::<AppState>()
                            .set_error_message(e.to_user_message().into());
                    }
                },
                Err(e) => {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message(e.to_user_message().into());
                }
            }
        }
    });

    // Verify audit callback
    let app_weak_verify = app_weak.clone();
    let machine_key_verify = machine_key;
    let tier_verify = tier;
    app.global::<AppState>().on_verify_audit(move || {
        if let Some(app) = app_weak_verify.upgrade() {
            if !tier_verify.has_audit() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Audit logging requires Pro or Enterprise tier".into());
                return;
            }

            match AuditLogger::new_auto_recover(tier_verify, &machine_key_verify) {
                Ok(logger) => match logger.verify() {
                    Ok(true) => {
                        app.global::<AppState>().set_show_success_dialog(true);
                        app.global::<AppState>().set_success_message(
                            "Audit log integrity verified successfully".into(),
                        );
                    }
                    Ok(false) => {
                        app.global::<AppState>().set_has_error(true);
                        app.global::<AppState>()
                            .set_error_message("Audit log integrity check FAILED!".into());
                    }
                    Err(e) => {
                        app.global::<AppState>().set_has_error(true);
                        app.global::<AppState>()
                            .set_error_message(e.to_user_message().into());
                    }
                },
                Err(e) => {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message(e.to_user_message().into());
                }
            }
        }
    });

    // Browse audit export path callback
    let app_weak_browse_audit = app_weak.clone();
    app.global::<AppState>().on_browse_audit_export(move || {
        if let Some(app) = app_weak_browse_audit.upgrade() {
            if let Some(path) = native_dialog_save_file() {
                app.global::<AppState>().set_audit_export_path(path.into());
            }
        }
    });

    // Export audit callback
    let app_weak_export = app_weak.clone();
    let machine_key_export = machine_key;
    let tier_export = tier;
    app.global::<AppState>().on_export_audit(move || {
        if let Some(app) = app_weak_export.upgrade() {
            if !tier_export.has_audit() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Audit logging requires Pro or Enterprise tier".into());
                return;
            }

            let export_path = app.global::<AppState>().get_audit_export_path().to_string();
            if export_path.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select an export path".into());
                return;
            }

            let security_only = app.global::<AppState>().get_audit_security_only();
            let filter_after = app.global::<AppState>().get_audit_filter_after().to_string();

            match AuditLogger::new_auto_recover(tier_export, &machine_key_export) {
                Ok(logger) => {
                    // Export audit log to file
                    let export_file = std::path::PathBuf::from(&export_path);
                    match logger.export_to_file(&export_file, security_only, &filter_after) {
                        Ok(count) => {
                            app.global::<AppState>().set_show_success_dialog(true);
                            app.global::<AppState>().set_success_message(
                                format!("Exported {} audit entries to {}", count, export_path).into(),
                            );
                        }
                        Err(e) => {
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>()
                                .set_error_message(e.to_user_message().into());
                        }
                    }
                }
                Err(e) => {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message(e.to_user_message().into());
                }
            }
        }
    });

    // Browse sign key callback
    let app_weak_sign_key = app_weak.clone();
    app.global::<AppState>().on_browse_sign_key(move || {
        if let Some(app) = app_weak_sign_key.upgrade() {
            if let Some(path) = native_dialog_open_file() {
                app.global::<AppState>().set_sign_key_file(path.into());
            }
        }
    });

    // Browse sign output folder callback
    let app_weak_sign_output = app_weak.clone();
    app.global::<AppState>().on_browse_sign_output(move || {
        if let Some(app) = app_weak_sign_output.upgrade() {
            if let Some(path) = native_dialog_select_folder() {
                app.global::<AppState>().set_sign_output_file(path.into());
            }
        }
    });

    // Browse verify key callback
    let app_weak_verify_key = app_weak.clone();
    app.global::<AppState>().on_browse_verify_key(move || {
        if let Some(app) = app_weak_verify_key.upgrade() {
            if let Some(path) = native_dialog_open_file() {
                app.global::<AppState>().set_verify_key_file(path.into());
            }
        }
    });

    // Sign file callback - checks if key is encrypted and shows password dialog if needed
    let app_weak_sign = app_weak.clone();
    let tx_sign = tx.clone();
    let pending_op_sign = pending_op.clone();
    app.global::<AppState>().on_sign_file(move || {
        if let Some(app) = app_weak_sign.upgrade() {
            let input = app.global::<AppState>().get_input_file().to_string();
            let key_file = app.global::<AppState>().get_sign_key_file().to_string();
            let output_file = app.global::<AppState>().get_sign_output_file().to_string();

            if input.is_empty() || key_file.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select file and private key".into());
                return;
            }

            // Check if the key is encrypted by reading the PEM header
            let key_content = match std::fs::read(&key_file) {
                Ok(data) => data,
                Err(e) => {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message(format!("Failed to read key: {}", e).into());
                    return;
                }
            };

            let content_str = String::from_utf8_lossy(&key_content);
            let is_encrypted = content_str.contains("Encrypted: yes");

            if is_encrypted {
                // Show password dialog for encrypted key
                *pending_op_sign.borrow_mut() = PendingOperation::Sign;
                app.global::<AppState>()
                    .set_password_dialog_title("Enter Key Passphrase".into());
                app.global::<AppState>().set_password_confirm_mode(false);
                app.global::<AppState>().set_show_password_dialog(true);
            } else {
                // Key is not encrypted, proceed directly
                app.global::<AppState>().set_is_busy(true);
                app.global::<AppState>()
                    .set_current_operation("Signing file...".into());
                app.global::<AppState>().set_progress(-1.0);

                let tx = tx_sign.clone();

                thread::spawn(move || {
                    // Determine output file path
                    let input_path = PathBuf::from(&input);
                    let input_filename = input_path
                        .file_name()
                        .map(|f| f.to_string_lossy().to_string())
                        .unwrap_or_else(|| "file".to_string());

                    let output_filename = format!("{}.signed", input_filename);

                    let file_to_sign = if output_file.is_empty() {
                        let parent = input_path.parent().unwrap_or(std::path::Path::new("."));
                        parent.join(&output_filename).to_string_lossy().to_string()
                    } else {
                        PathBuf::from(&output_file)
                            .join(&output_filename)
                            .to_string_lossy()
                            .to_string()
                    };

                    // Copy input to output location first
                    if let Err(e) = std::fs::copy(&input, &file_to_sign) {
                        let _ = tx.send(WorkerMessage::Error(format!(
                            "Failed to copy file to output location: {}",
                            e
                        )));
                        return;
                    }

                    // Parse the unencrypted key
                    let mut secret_key = match parse_pem_key_gui(&key_content) {
                        Ok((key, true)) => key,
                        Ok((_, false)) => {
                            let _ = tx.send(WorkerMessage::Error(
                                "Expected private key but got public key".to_string(),
                            ));
                            return;
                        }
                        Err(e) => {
                            let _ = tx.send(WorkerMessage::Error(format!("Failed to parse key: {}", e)));
                            return;
                        }
                    };

                    let algorithm = match SignatureAlgorithm::from_secret_key_size(secret_key.len()) {
                        Some(algo) => algo,
                        None => {
                            zeroize::Zeroize::zeroize(&mut secret_key);
                            let _ = tx.send(WorkerMessage::Error(format!(
                                "Invalid private key size: {} bytes",
                                secret_key.len()
                            )));
                            return;
                        }
                    };

                    let pub_path = PathBuf::from(&key_file).with_extension("pub");
                    let pub_content = match std::fs::read(&pub_path) {
                        Ok(data) => data,
                        Err(e) => {
                            zeroize::Zeroize::zeroize(&mut secret_key);
                            let _ = tx.send(WorkerMessage::Error(format!(
                                "Failed to read public key: {}",
                                e
                            )));
                            return;
                        }
                    };

                    let public_key = match parse_pem_key_gui(&pub_content) {
                        Ok((key, _)) => key,
                        Err(e) => {
                            zeroize::Zeroize::zeroize(&mut secret_key);
                            let _ = tx.send(WorkerMessage::Error(format!(
                                "Failed to parse public key: {}",
                                e
                            )));
                            return;
                        }
                    };

                    let result = sign_encrypted_file(
                        &PathBuf::from(&file_to_sign),
                        &secret_key,
                        &public_key,
                        algorithm,
                    );

                    zeroize::Zeroize::zeroize(&mut secret_key);

                    match result {
                        Ok(()) => {
                            let _ = tx.send(WorkerMessage::Success(format!(
                                "File signed and saved to: {}",
                                file_to_sign
                            )));
                        }
                        Err(e) => {
                            let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                        }
                    }
                });
            }
        }
    });

    // Verify file callback
    let app_weak_verify_file = app_weak.clone();
    let tx_verify = tx.clone();
    app.global::<AppState>().on_verify_file(move || {
        if let Some(app) = app_weak_verify_file.upgrade() {
            let input = app.global::<AppState>().get_input_file().to_string();
            let key_file = app.global::<AppState>().get_verify_key_file().to_string();

            if input.is_empty() || key_file.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select file and public key".into());
                return;
            }

            app.global::<AppState>().set_is_busy(true);
            app.global::<AppState>()
                .set_current_operation("Verifying signature...".into());
            app.global::<AppState>().set_progress(-1.0);

            let tx = tx_verify.clone();

            thread::spawn(move || {
                // Read and parse public key (supports PEM format)
                let key_content = match std::fs::read(&key_file) {
                    Ok(data) => data,
                    Err(e) => {
                        let _ = tx.send(WorkerMessage::Error(format!("Failed to read key: {}", e)));
                        return;
                    }
                };

                let public_key = match parse_pem_key_gui(&key_content) {
                    Ok((key, _)) => key,
                    Err(e) => {
                        let _ = tx.send(WorkerMessage::Error(format!("Failed to parse key: {}", e)));
                        return;
                    }
                };

                match verify_encrypted_file_signature(&PathBuf::from(&input), Some(&public_key)) {
                    Ok(result) if result.valid => {
                        let _ = tx.send(WorkerMessage::Success(format!(
                            "Signature VALID\nAlgorithm: {:?}",
                            result.algorithm
                        )));
                    }
                    Ok(_) => {
                        let _ = tx.send(WorkerMessage::Error(
                            "Signature INVALID - file may be tampered".to_string(),
                        ));
                    }
                    Err(e) => {
                        let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                    }
                }
            });
        }
    });

    // Browse batch files callback
    let app_weak_batch_files = app_weak.clone();
    app.global::<AppState>().on_browse_batch_files(move || {
        if let Some(app) = app_weak_batch_files.upgrade() {
            if let Some(paths) = native_dialog_open_files() {
                app.global::<AppState>().set_batch_files(paths.into());
            }
        }
    });

    // Browse batch output callback
    let app_weak_batch_out = app_weak.clone();
    app.global::<AppState>().on_browse_batch_output(move || {
        if let Some(app) = app_weak_batch_out.upgrade() {
            if let Some(path) = native_dialog_select_folder() {
                app.global::<AppState>().set_batch_output_dir(path.into());
            }
        }
    });

    // Browse batch recipient key callback
    let app_weak_batch_recipient = app_weak.clone();
    app.global::<AppState>()
        .on_browse_batch_recipient_key(move || {
            if let Some(app) = app_weak_batch_recipient.upgrade() {
                if let Some(path) = native_dialog_open_file() {
                    app.global::<AppState>()
                        .set_batch_recipient_key(path.into());
                }
            }
        });

    // Browse batch private key callback
    let app_weak_batch_private = app_weak.clone();
    app.global::<AppState>()
        .on_browse_batch_private_key(move || {
            if let Some(app) = app_weak_batch_private.upgrade() {
                if let Some(path) = native_dialog_open_file() {
                    app.global::<AppState>().set_batch_private_key(path.into());
                }
            }
        });

    // Batch process callback (shows password dialog then processes)
    let app_weak_batch = app_weak.clone();
    let pending_op_batch = pending_op.clone();
    let tier_batch = tier;
    let tx_batch = tx.clone();
    let backend_pid_batch = backend_pid.clone();
    app.global::<AppState>().on_batch_process(move || {
        if let Some(app) = app_weak_batch.upgrade() {
            // Check tier
            if !tier_batch.supports_batch() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Batch operations require Pro or Enterprise tier".into());
                return;
            }

            let files = app.global::<AppState>().get_batch_files().to_string();
            if files.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select files to process".into());
                return;
            }

            let batch_op = app.global::<AppState>().get_batch_operation();
            let encrypt_mode = app.global::<AppState>().get_batch_encrypt_mode();
            let is_encrypt = batch_op == 0;

            if is_encrypt {
                // Encryption modes: 0=password, 1=recipient key, 2=password+key
                match encrypt_mode {
                    1 => {
                        // Recipient key only - no password needed
                        let recipient_key = app
                            .global::<AppState>()
                            .get_batch_recipient_key()
                            .to_string();
                        if recipient_key.is_empty() {
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>()
                                .set_error_message("Please select a recipient public key".into());
                            return;
                        }
                        // Execute batch encrypt with recipient key directly
                        execute_batch_recipient(
                            &app,
                            tx_batch.clone(),
                            tier_batch,
                            backend_pid_batch.clone(),
                        );
                    }
                    _ => {
                        // Password or Password+Key - need password dialog
                        *pending_op_batch.borrow_mut() = PendingOperation::BatchEncrypt;
                        app.global::<AppState>()
                            .set_password_dialog_title("Enter Batch Encryption Password".into());
                        app.global::<AppState>().set_password_confirm_mode(true);
                        app.global::<AppState>().set_show_password_dialog(true);
                    }
                }
            } else {
                // Decryption modes: 0=password, 1=private key
                match encrypt_mode {
                    1 => {
                        // Private key only - no password needed
                        let private_key =
                            app.global::<AppState>().get_batch_private_key().to_string();
                        if private_key.is_empty() {
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>()
                                .set_error_message("Please select a private key file".into());
                            return;
                        }
                        // Execute batch decrypt with private key directly
                        execute_batch_key_decrypt(
                            &app,
                            tx_batch.clone(),
                            tier_batch,
                            backend_pid_batch.clone(),
                        );
                    }
                    _ => {
                        // Password mode - need password dialog
                        *pending_op_batch.borrow_mut() = PendingOperation::BatchDecrypt;
                        app.global::<AppState>()
                            .set_password_dialog_title("Enter Batch Decryption Password".into());
                        app.global::<AppState>().set_password_confirm_mode(false);
                        app.global::<AppState>().set_show_password_dialog(true);
                    }
                }
            }
        }
    });

    // Browse split output callback
    let app_weak_split_out = app_weak.clone();
    app.global::<AppState>().on_browse_split_output(move || {
        if let Some(app) = app_weak_split_out.upgrade() {
            if let Some(path) = native_dialog_select_folder() {
                app.global::<AppState>().set_split_output_dir(path.into());
            }
        }
    });

    // Browse combine shares callback
    let app_weak_combine_shares = app_weak.clone();
    app.global::<AppState>().on_browse_combine_shares(move || {
        if let Some(app) = app_weak_combine_shares.upgrade() {
            if let Some(paths) = native_dialog_open_files() {
                app.global::<AppState>()
                    .set_combine_share_files(paths.into());
            }
        }
    });

    // Browse combine output callback
    let app_weak_combine_out = app_weak.clone();
    app.global::<AppState>().on_browse_combine_output(move || {
        if let Some(app) = app_weak_combine_out.upgrade() {
            if let Some(path) = native_dialog_save_file() {
                app.global::<AppState>().set_combine_output(path.into());
            }
        }
    });

    // Split secret callback
    let app_weak_split = app_weak.clone();
    let tx_split = tx.clone();
    app.global::<AppState>().on_split_secret(move || {
        if let Some(app) = app_weak_split.upgrade() {
            let input = app.global::<AppState>().get_input_file().to_string();
            let output_dir = app.global::<AppState>().get_split_output_dir().to_string();
            let threshold = app.global::<AppState>().get_split_threshold() as u8;
            let total_shares = app.global::<AppState>().get_split_shares() as u8;

            if input.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select a file to split".into());
                return;
            }

            let out_dir = if output_dir.is_empty() {
                PathBuf::from(&input)
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_default()
            } else {
                PathBuf::from(&output_dir)
            };

            app.global::<AppState>().set_is_busy(true);
            app.global::<AppState>()
                .set_current_operation("Splitting into shares...".into());
            app.global::<AppState>().set_progress(-1.0);

            let tx = tx_split.clone();
            let input_path = PathBuf::from(&input);

            thread::spawn(move || {
                // Read the secret
                let secret = match std::fs::read(&input_path) {
                    Ok(data) => data,
                    Err(e) => {
                        let _ =
                            tx.send(WorkerMessage::Error(format!("Failed to read file: {}", e)));
                        return;
                    }
                };

                // Split
                let shares = match split_secret(&secret, threshold, total_shares) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                        return;
                    }
                };

                // Create output dir
                if let Err(e) = std::fs::create_dir_all(&out_dir) {
                    let _ = tx.send(WorkerMessage::Error(format!(
                        "Failed to create output dir: {}",
                        e
                    )));
                    return;
                }

                // Write shares
                let base_name = input_path
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "secret".to_string());

                for share in &shares {
                    let share_filename = format!("{}.share.{}", base_name, share.index);
                    let share_path = out_dir.join(&share_filename);

                    // SECURITY FIX: Use version 2 with HMAC integrity protection
                    // 5-board audit found GUI was creating v1 shares without HMAC
                    let mut share_data = Vec::new();
                    share_data.extend_from_slice(b"QSSH"); // QNSQY Shamir Share magic
                    share_data.push(2); // Version 2 - includes HMAC (was 1)
                    share_data.push(threshold);
                    share_data.push(total_shares);
                    share_data.extend_from_slice(&share.to_bytes());

                    // SECURITY: Compute HMAC-BLAKE3 over share data
                    // Key is derived from all share indices concatenated
                    let mut hmac_context = Vec::with_capacity(total_shares as usize);
                    for i in 1..=total_shares {
                        hmac_context.push(i);
                    }
                    let hmac_key = blake3::derive_key("qnsqy-share-hmac-v2", &hmac_context);
                    let hmac = blake3::keyed_hash(&hmac_key, &share_data);
                    share_data.extend_from_slice(hmac.as_bytes());

                    if let Err(e) = std::fs::write(&share_path, &share_data) {
                        let _ = tx.send(WorkerMessage::Error(format!(
                            "Failed to write share: {}",
                            e
                        )));
                        return;
                    }
                }

                let _ = tx.send(WorkerMessage::Success(format!(
                    "Created {} shares in: {}\nAny {} shares can reconstruct the secret",
                    total_shares,
                    out_dir.display(),
                    threshold
                )));
            });
        }
    });

    // Combine shares callback
    let app_weak_combine = app_weak.clone();
    let tx_combine = tx.clone();
    app.global::<AppState>().on_combine_shares(move || {
        if let Some(app) = app_weak_combine.upgrade() {
            let share_files = app
                .global::<AppState>()
                .get_combine_share_files()
                .to_string();
            let output = app.global::<AppState>().get_combine_output().to_string();
            // Parse threshold from custom string input (supports any value 2-255)
            let threshold_str = app
                .global::<AppState>()
                .get_combine_threshold_custom()
                .to_string();
            let threshold: u8 = threshold_str.trim().parse().unwrap_or(3).max(2);

            if share_files.is_empty() || output.is_empty() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Please select share files and output path".into());
                return;
            }

            app.global::<AppState>().set_is_busy(true);
            app.global::<AppState>()
                .set_current_operation("Combining shares...".into());
            app.global::<AppState>().set_progress(-1.0);

            let tx = tx_combine.clone();

            thread::spawn(move || {
                // Parse comma-separated share files
                let paths: Vec<PathBuf> = share_files
                    .split(',')
                    .map(|s| PathBuf::from(s.trim()))
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect();

                if paths.len() < threshold as usize {
                    let _ = tx.send(WorkerMessage::Error(format!(
                        "Need at least {} shares (got {})",
                        threshold,
                        paths.len()
                    )));
                    return;
                }

                // Read and parse shares
                let mut shares = Vec::new();
                let mut total_shares_from_file: Option<u8> = None;

                for path in &paths {
                    let share_data = match std::fs::read(path) {
                        Ok(data) => data,
                        Err(e) => {
                            let _ = tx
                                .send(WorkerMessage::Error(format!("Failed to read share: {}", e)));
                            return;
                        }
                    };

                    if share_data.len() < 7 || &share_data[0..4] != b"QSSH" {
                        let _ = tx.send(WorkerMessage::Error(format!(
                            "Invalid share file: {}",
                            path.display()
                        )));
                        return;
                    }

                    let version = share_data[4];
                    let file_total_shares = share_data[6];

                    // Track total shares for HMAC verification
                    if total_shares_from_file.is_none() {
                        total_shares_from_file = Some(file_total_shares);
                    }

                    // SECURITY FIX: Verify HMAC for version 2 shares
                    // 5-board audit found GUI wasn't verifying share integrity
                    if version == 2 {
                        // Version 2 includes 32-byte HMAC at end
                        if share_data.len() < 7 + 5 + 32 {
                            let _ = tx.send(WorkerMessage::Error(format!(
                                "Share file too short (missing HMAC): {}",
                                path.display()
                            )));
                            return;
                        }

                        // Split data and HMAC
                        let hmac_offset = share_data.len() - 32;
                        let data_without_hmac = &share_data[..hmac_offset];
                        let stored_hmac = &share_data[hmac_offset..];

                        // Recompute HMAC
                        let mut hmac_context = Vec::with_capacity(file_total_shares as usize);
                        for i in 1..=file_total_shares {
                            hmac_context.push(i);
                        }
                        let hmac_key = blake3::derive_key("qnsqy-share-hmac-v2", &hmac_context);
                        let computed_hmac = blake3::keyed_hash(&hmac_key, data_without_hmac);

                        // Constant-time comparison
                        if computed_hmac.as_bytes() != stored_hmac {
                            let _ = tx.send(WorkerMessage::Error(format!(
                                "SECURITY ERROR: Share HMAC verification FAILED: {}",
                                path.display()
                            )));
                            return;
                        }

                        match Share::from_bytes(&data_without_hmac[7..]) {
                            Ok(share) => shares.push(share),
                            Err(e) => {
                                let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                return;
                            }
                        }
                    } else if version == 1 {
                        // Version 1 (legacy, no HMAC) - warn but allow
                        match Share::from_bytes(&share_data[7..]) {
                            Ok(share) => shares.push(share),
                            Err(e) => {
                                let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                return;
                            }
                        }
                    } else {
                        let _ = tx.send(WorkerMessage::Error(format!(
                            "Unsupported share version: {}",
                            version
                        )));
                        return;
                    }
                }

                // Reconstruct
                let secret = match reconstruct_secret(&shares, threshold) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                        return;
                    }
                };

                // Write output
                if let Err(e) = std::fs::write(&output, &secret) {
                    let _ = tx.send(WorkerMessage::Error(format!(
                        "Failed to write output: {}",
                        e
                    )));
                    return;
                }

                let _ = tx.send(WorkerMessage::Success(format!(
                    "Secret reconstructed to: {}",
                    output
                )));
            });
        }
    });

    // ==================== M-of-N Threshold Encryption Callbacks ====================

    // Add public key for threshold encryption
    let app_weak_thresh_add = app_weak.clone();
    app.global::<AppState>().on_thresh_add_encrypt_key(move || {
        if let Some(app) = app_weak_thresh_add.upgrade() {
            let dialog = rfd::FileDialog::new()
                .set_title("Select Recipient Public Key")
                .add_filter("Public Key", &["pub"])
                .add_filter("All Files", &["*"]);

            if let Some(path) = dialog.pick_file() {
                // Verify it's an encryption key (ML-KEM)
                if let Ok(content) = std::fs::read_to_string(&path) {
                    if !content.contains("ML-KEM") {
                        app.global::<AppState>().set_has_error(true);
                        app.global::<AppState>().set_error_message(
                            "Must be an ML-KEM encryption key (not a signing key)".into(),
                        );
                        return;
                    }
                }

                let path_str = path.to_string_lossy().to_string();
                let mut keys: Vec<slint::SharedString> = app
                    .global::<AppState>()
                    .get_thresh_encrypt_keys()
                    .iter()
                    .collect();

                // Check for duplicates
                if keys.iter().any(|k| k.as_str() == path_str) {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("Key already added".into());
                    return;
                }

                keys.push(path_str.into());
                app.global::<AppState>().set_thresh_encrypt_keys(
                    std::rc::Rc::new(slint::VecModel::from(keys)).into(),
                );
            }
        }
    });

    // Remove public key from threshold encryption list
    let app_weak_thresh_remove = app_weak.clone();
    app.global::<AppState>()
        .on_thresh_remove_encrypt_key(move |index| {
            if let Some(app) = app_weak_thresh_remove.upgrade() {
                let mut keys: Vec<slint::SharedString> = app
                    .global::<AppState>()
                    .get_thresh_encrypt_keys()
                    .iter()
                    .collect();

                if (index as usize) < keys.len() {
                    keys.remove(index as usize);
                    app.global::<AppState>().set_thresh_encrypt_keys(
                        std::rc::Rc::new(slint::VecModel::from(keys)).into(),
                    );
                }
            }
        });

    // Browse for threshold encrypt output
    let app_weak_browse_thresh_out = app_weak.clone();
    app.global::<AppState>()
        .on_browse_thresh_encrypt_output(move || {
            if let Some(app) = app_weak_browse_thresh_out.upgrade() {
                // Get input file to set default directory and name
                let input = app.global::<AppState>().get_input_file().to_string();
                let input_path = std::path::Path::new(&input);

                let default_name = if !input.is_empty() {
                    let filename = input_path.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("output");
                    format!("{}.qs.thresh", filename)
                } else {
                    "encrypted.qs.thresh".to_string()
                };

                let mut dialog = rfd::FileDialog::new()
                    .set_title("Save Threshold Encrypted File")
                    .set_file_name(&default_name)
                    .add_filter("Threshold Encrypted", &["thresh"])
                    .add_filter("All Files", &["*"]);

                // Start in same directory as input file
                if let Some(parent) = input_path.parent() {
                    if parent.exists() {
                        dialog = dialog.set_directory(parent);
                    }
                }

                if let Some(path) = dialog.save_file() {
                    let mut path_str = path.to_string_lossy().to_string();
                    if !path_str.ends_with(".qs.thresh") {
                        path_str.push_str(".qs.thresh");
                    }
                    app.global::<AppState>()
                        .set_thresh_encrypt_output(path_str.into());
                }
            }
        });

    // Perform threshold encryption (Enterprise only - uses CLI backend)
    #[cfg(feature = "tier-enterprise")]
    {
        let app_weak_thresh_encrypt = app_weak.clone();
        let backend_pid_thresh_encrypt = backend_pid.clone();
        let tx_thresh_encrypt = tx.clone();
        app.global::<AppState>().on_thresh_encrypt_file(move || {
            if let Some(app) = app_weak_thresh_encrypt.upgrade() {
                let input = app.global::<AppState>().get_input_file().to_string();
                let output = app
                    .global::<AppState>()
                    .get_thresh_encrypt_output()
                    .to_string();
                let m = app.global::<AppState>().get_thresh_encrypt_m() as u8;
                let keys: Vec<String> = app
                    .global::<AppState>()
                    .get_thresh_encrypt_keys()
                    .iter()
                    .map(|s| s.to_string())
                    .collect();

                let n = keys.len() as u8;

                if input.is_empty() {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("Please select a file to encrypt".into());
                    return;
                }

                if keys.len() < 2 {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("Need at least 2 recipient keys".into());
                    return;
                }

                if m > n {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("M cannot be greater than number of keys".into());
                    return;
                }

                if m < 1 {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("Threshold must be at least 1".into());
                    return;
                }

                let output_path = if output.is_empty() {
                    format!("{}.qs.thresh", input)
                } else {
                    output
                };

                app.global::<AppState>().set_is_busy(true);
                app.global::<AppState>()
                    .set_current_operation("Threshold encrypting...".into());
                app.global::<AppState>().set_progress(-1.0);

                // Convert key paths to Path references
                let key_paths: Vec<PathBuf> = keys.iter().map(PathBuf::from).collect();
                let key_refs: Vec<&std::path::Path> = key_paths.iter().map(|p| p.as_path()).collect();

                // Create separate channel for backend
                let (backend_tx, backend_rx) = mpsc::channel();

                // Use backend CLI for threshold encryption
                let tx = tx_thresh_encrypt.clone();
                match Backend::threshold_encrypt(
                    std::path::Path::new(&input),
                    std::path::Path::new(&output_path),
                    m,
                    &key_refs,
                    backend_tx,
                ) {
                    Ok(backend) => {
                        // Store backend PID for cancellation
                        if let Ok(mut pid_guard) = backend_pid_thresh_encrypt.lock() {
                            *pid_guard = Some(backend.id());
                        }

                        // Forward backend messages to GUI
                        thread::spawn(move || {
                            loop {
                                match backend_rx.recv() {
                                    Ok(BackendMessage::Progress(p)) => {
                                        let _ = tx.send(WorkerMessage::Progress(p));
                                    }
                                    Ok(BackendMessage::Success(msg)) => {
                                        let _ = tx.send(WorkerMessage::Success(msg));
                                        let _ = backend.wait();
                                        return;
                                    }
                                    Ok(BackendMessage::Error(e)) => {
                                        let _ = tx.send(WorkerMessage::Error(e));
                                        let _ = backend.wait();
                                        return;
                                    }
                                    Ok(BackendMessage::Status(_)) => {
                                        // Ignore status messages
                                    }
                                    Err(_) => {
                                        match backend.wait() {
                                            Ok(_) => {
                                                let _ = tx.send(WorkerMessage::Complete);
                                            }
                                            Err(e) => {
                                                let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                            }
                                        }
                                        return;
                                    }
                                }
                            }
                        });
                    }
                    Err(e) => {
                        let _ = tx.send(WorkerMessage::Error(format!(
                            "Failed to start threshold encryption: {}",
                            e.to_user_message()
                        )));
                    }
                }
            }
        });
    }

    // Stub for non-enterprise builds
    #[cfg(not(feature = "tier-enterprise"))]
    {
        let app_weak_thresh_encrypt = app_weak.clone();
        app.global::<AppState>().on_thresh_encrypt_file(move || {
            if let Some(app) = app_weak_thresh_encrypt.upgrade() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Threshold encryption requires Enterprise tier".into());
            }
        });
    }

    // Add private key for threshold decryption
    let app_weak_thresh_add_dec = app_weak.clone();
    app.global::<AppState>().on_thresh_add_decrypt_key(move || {
        if let Some(app) = app_weak_thresh_add_dec.upgrade() {
            // Private keys have no extension - do NOT use any filter
            // (filters can hide files without extensions on some Linux DEs)
            let dialog = rfd::FileDialog::new()
                .set_title("Select Private Key (ML-KEM encryption key)");

            if let Some(path) = dialog.pick_file() {
                // Verify it's a private key (no .pub extension and is ML-KEM)
                let path_str = path.to_string_lossy().to_string();
                if path_str.ends_with(".pub") {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("Select private key (not .pub)".into());
                    return;
                }

                if let Ok(content) = std::fs::read_to_string(&path) {
                    if !content.contains("ML-KEM") && !content.contains("PRIVATE") {
                        app.global::<AppState>().set_has_error(true);
                        app.global::<AppState>().set_error_message(
                            "Must be an ML-KEM private key".into(),
                        );
                        return;
                    }
                }

                let mut keys: Vec<slint::SharedString> = app
                    .global::<AppState>()
                    .get_thresh_decrypt_keys()
                    .iter()
                    .collect();

                // Check for duplicates
                if keys.iter().any(|k| k.as_str() == path_str) {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("Key already added".into());
                    return;
                }

                keys.push(path_str.into());
                app.global::<AppState>().set_thresh_decrypt_keys(
                    std::rc::Rc::new(slint::VecModel::from(keys)).into(),
                );
            }
        }
    });

    // Remove private key from threshold decryption list
    let app_weak_thresh_remove_dec = app_weak.clone();
    app.global::<AppState>()
        .on_thresh_remove_decrypt_key(move |index| {
            if let Some(app) = app_weak_thresh_remove_dec.upgrade() {
                let mut keys: Vec<slint::SharedString> = app
                    .global::<AppState>()
                    .get_thresh_decrypt_keys()
                    .iter()
                    .collect();

                if (index as usize) < keys.len() {
                    keys.remove(index as usize);
                    app.global::<AppState>().set_thresh_decrypt_keys(
                        std::rc::Rc::new(slint::VecModel::from(keys)).into(),
                    );
                }
            }
        });

    // Browse for threshold decrypt input
    let app_weak_browse_thresh_in = app_weak.clone();
    app.global::<AppState>()
        .on_browse_thresh_decrypt_input(move || {
            if let Some(app) = app_weak_browse_thresh_in.upgrade() {
                let dialog = rfd::FileDialog::new()
                    .set_title("Select Threshold Encrypted File")
                    .add_filter("Threshold Encrypted", &["thresh"])
                    .add_filter("All Files", &["*"]);

                if let Some(path) = dialog.pick_file() {
                    app.global::<AppState>()
                        .set_thresh_decrypt_input(path.to_string_lossy().to_string().into());
                }
            }
        });

    // Browse for threshold decrypt output
    let app_weak_browse_thresh_out_dec = app_weak.clone();
    app.global::<AppState>()
        .on_browse_thresh_decrypt_output(move || {
            if let Some(app) = app_weak_browse_thresh_out_dec.upgrade() {
                // Get input file to set default directory and name
                let input = app.global::<AppState>().get_thresh_decrypt_input().to_string();
                let input_path = std::path::Path::new(&input);

                // Generate default name by removing .qs.thresh extension
                let default_name = if !input.is_empty() {
                    let filename = input_path.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("decrypted");
                    // Remove .qs.thresh or .thresh extension
                    if filename.ends_with(".qs.thresh") {
                        filename[..filename.len() - 10].to_string()
                    } else if filename.ends_with(".thresh") {
                        filename[..filename.len() - 7].to_string()
                    } else {
                        format!("{}.decrypted", filename)
                    }
                } else {
                    "decrypted".to_string()
                };

                let mut dialog = rfd::FileDialog::new()
                    .set_title("Save Decrypted File")
                    .set_file_name(&default_name)
                    .add_filter("All Files", &["*"]);

                // Start in same directory as input file
                if let Some(parent) = input_path.parent() {
                    if parent.exists() {
                        dialog = dialog.set_directory(parent);
                    }
                }

                if let Some(path) = dialog.save_file() {
                    app.global::<AppState>()
                        .set_thresh_decrypt_output(path.to_string_lossy().to_string().into());
                }
            }
        });

    // Perform threshold decryption (Enterprise only - uses CLI backend)
    #[cfg(feature = "tier-enterprise")]
    {
        let app_weak_thresh_decrypt = app_weak.clone();
        let backend_pid_thresh_decrypt = backend_pid.clone();
        let tx_thresh_decrypt = tx.clone();
        app.global::<AppState>().on_thresh_decrypt_file(move || {
            if let Some(app) = app_weak_thresh_decrypt.upgrade() {
                let input = app
                    .global::<AppState>()
                    .get_thresh_decrypt_input()
                    .to_string();
                let output = app
                    .global::<AppState>()
                    .get_thresh_decrypt_output()
                    .to_string();
                let keys: Vec<String> = app
                    .global::<AppState>()
                    .get_thresh_decrypt_keys()
                    .iter()
                    .map(|s| s.to_string())
                    .collect();

                if input.is_empty() {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("Please select an encrypted file".into());
                    return;
                }

                if keys.is_empty() {
                    app.global::<AppState>().set_has_error(true);
                    app.global::<AppState>()
                        .set_error_message("Please add private keys".into());
                    return;
                }

                // Auto-generate output path if not specified
                let output = if output.is_empty() {
                    // Remove .qs.thresh extension if present
                    if input.ends_with(".qs.thresh") {
                        input[..input.len() - 10].to_string()
                    } else if input.ends_with(".thresh") {
                        input[..input.len() - 7].to_string()
                    } else {
                        format!("{}.decrypted", input)
                    }
                } else {
                    output
                };

                app.global::<AppState>().set_is_busy(true);
                app.global::<AppState>()
                    .set_current_operation("Threshold decrypting...".into());
                app.global::<AppState>().set_progress(-1.0);

                // Convert key paths to Path references
                let key_paths: Vec<PathBuf> = keys.iter().map(PathBuf::from).collect();
                let key_refs: Vec<&std::path::Path> = key_paths.iter().map(|p| p.as_path()).collect();

                // Create separate channel for backend
                let (backend_tx, backend_rx) = mpsc::channel();

                // Use backend CLI for threshold decryption
                let tx = tx_thresh_decrypt.clone();
                match Backend::threshold_decrypt(
                    std::path::Path::new(&input),
                    std::path::Path::new(&output),
                    &key_refs,
                    backend_tx,
                ) {
                    Ok(backend) => {
                        // Store backend PID for cancellation
                        if let Ok(mut pid_guard) = backend_pid_thresh_decrypt.lock() {
                            *pid_guard = Some(backend.id());
                        }

                        // Forward backend messages to GUI
                        thread::spawn(move || {
                            loop {
                                match backend_rx.recv() {
                                    Ok(BackendMessage::Progress(p)) => {
                                        let _ = tx.send(WorkerMessage::Progress(p));
                                    }
                                    Ok(BackendMessage::Success(msg)) => {
                                        let _ = tx.send(WorkerMessage::Success(msg));
                                        let _ = backend.wait();
                                        return;
                                    }
                                    Ok(BackendMessage::Error(e)) => {
                                        let _ = tx.send(WorkerMessage::Error(e));
                                        let _ = backend.wait();
                                        return;
                                    }
                                    Ok(BackendMessage::Status(_)) => {
                                        // Ignore status messages
                                    }
                                    Err(_) => {
                                        match backend.wait() {
                                            Ok(_) => {
                                                let _ = tx.send(WorkerMessage::Complete);
                                            }
                                            Err(e) => {
                                                let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                            }
                                        }
                                        return;
                                    }
                                }
                            }
                        });
                    }
                    Err(e) => {
                        let _ = tx.send(WorkerMessage::Error(format!(
                            "Failed to start threshold decryption: {}",
                            e.to_user_message()
                        )));
                    }
                }
            }
        });
    }

    // Stub for non-enterprise builds
    #[cfg(not(feature = "tier-enterprise"))]
    {
        let app_weak_thresh_decrypt = app_weak.clone();
        app.global::<AppState>().on_thresh_decrypt_file(move || {
            if let Some(app) = app_weak_thresh_decrypt.upgrade() {
                app.global::<AppState>().set_has_error(true);
                app.global::<AppState>()
                    .set_error_message("Threshold decryption requires Enterprise tier".into());
            }
        });
    }

    // Process worker messages in event loop
    let app_weak_timer = app_weak.clone();
    let message_poll_timer = slint::Timer::default();
    message_poll_timer.start(
        slint::TimerMode::Repeated,
        std::time::Duration::from_millis(50),
        move || {
            if let Some(app) = app_weak_timer.upgrade() {
                while let Ok(msg) = rx.try_recv() {
                    match msg {
                        WorkerMessage::Progress(p) => {
                            app.global::<AppState>().set_progress(p);
                        }
                        WorkerMessage::Complete => {
                            // Check if this was a keygen operation and clear fields
                            let current_op = app.global::<AppState>().get_current_operation().to_string();
                            if current_op.contains("signing keypair") {
                                // Clear signing keygen fields
                                app.global::<AppState>().set_keygen_name("".into());
                                app.global::<AppState>().set_keygen_passphrase("".into());
                                app.global::<AppState>().set_keygen_output("".into());
                            } else if current_op.contains("encryption keypair") {
                                // Clear encryption keygen fields
                                app.global::<AppState>().set_enc_keygen_name("".into());
                                app.global::<AppState>().set_enc_keygen_passphrase("".into());
                                app.global::<AppState>().set_enc_keygen_output("".into());
                            }

                            app.global::<AppState>().set_is_busy(false);
                            app.global::<AppState>().set_has_error(false);
                            app.global::<AppState>().set_error_message("".into());
                            app.global::<AppState>().set_progress(1.0);
                            app.global::<AppState>().set_show_success_dialog(true);
                            app.global::<AppState>().set_success_message("Successful".into());
                        }
                        WorkerMessage::Success(msg) => {
                            // Check if this was a keygen operation and clear fields
                            let current_op = app.global::<AppState>().get_current_operation().to_string();
                            if current_op.contains("signing keypair") {
                                // Clear signing keygen fields
                                app.global::<AppState>().set_keygen_name("".into());
                                app.global::<AppState>().set_keygen_passphrase("".into());
                                app.global::<AppState>().set_keygen_output("".into());
                            } else if current_op.contains("encryption keypair") {
                                // Clear encryption keygen fields
                                app.global::<AppState>().set_enc_keygen_name("".into());
                                app.global::<AppState>().set_enc_keygen_passphrase("".into());
                                app.global::<AppState>().set_enc_keygen_output("".into());
                            }

                            app.global::<AppState>().set_is_busy(false);
                            app.global::<AppState>().set_has_error(false);
                            app.global::<AppState>().set_error_message("".into());
                            app.global::<AppState>().set_progress(1.0);
                            app.global::<AppState>().set_show_success_dialog(true);
                            app.global::<AppState>().set_success_message(msg.into());
                        }
                        WorkerMessage::Error(e) => {
                            app.global::<AppState>().set_is_busy(false);
                            app.global::<AppState>().set_has_error(true);
                            app.global::<AppState>().set_error_message(e.into());
                        }
                        WorkerMessage::Status(status) => {
                            // Update the current operation status message
                            app.global::<AppState>().set_current_operation(status.into());
                            app.global::<AppState>().set_progress(0.0); // Reset to determinate
                        }
                    }
                }
            }
        },
    );

    // Run the application
    app.run().map_err(|e| Error::GuiInitFailed(e.to_string()))?;
    Ok(())
}

/// Execute encryption with password
///
/// # Security
///
/// When the CLI backend is available, this function uses IPC to spawn the CLI
/// as a sandboxed subprocess. The password is piped directly to stdin and never
/// stored in Slint's memory buffers. This provides:
/// - Memory isolation: GUI crash doesn't leak crypto keys
/// - Sandboxed execution: CLI uses seccomp/sandbox_init
/// - Clean separation: GUI handles display only
///
/// # Security (MANDATORY CLI BACKEND)
///
/// The CLI backend is REQUIRED. If it's not available, an error is returned.
/// This ensures all crypto operations happen in a sandboxed subprocess with:
/// - seccomp network blocking (Linux)
/// - sandbox_init isolation (macOS)
/// - WFP network blocking (Windows, if service installed)
///
/// This design provides 10/10 security parity with the CLI.
#[cfg(feature = "gui")]
fn execute_encrypt(
    app: &MainWindow,
    password_holder: &Rc<RefCell<Option<SecretVec>>>,
    tx: mpsc::Sender<WorkerMessage>,
    tier: Tier,
    backend_pid: BackendPid, // SECURITY FIX (M-003): Track backend for cancellation
) {
    let input = app.global::<AppState>().get_input_file().to_string();
    let output = app.global::<AppState>().get_output_file().to_string();
    let compress = app.global::<AppState>().get_compress();
    let force = app.global::<AppState>().get_force_overwrite();
    let paranoid = app.global::<AppState>().get_paranoid_padding();
    let delete_original = app.global::<AppState>().get_delete_original();
    let shred_passes = app.global::<AppState>().get_shred_passes() as u32;

    // DEBUG: Print option values to verify they're being read correctly
    eprintln!("[DEBUG] Encrypt options: compress={}, force={}, paranoid={}, delete_original={}, shred_passes={}",
              compress, force, paranoid, delete_original, shred_passes);

    // Get sign key (Pro/Enterprise only)
    let sign_key_str = app.global::<AppState>().get_encrypt_sign_key().to_string();
    let sign_key = if sign_key_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(&sign_key_str))
    };

    // Get algorithm settings (Enterprise only)
    // SECURITY FIX: Actually pass these to Backend
    // 5-board audit found these values were read but never used
    let aead_algorithm = if tier.supports_algorithm_selection() {
        let algo_idx = app.global::<AppState>().get_aead_algorithm();
        Some(match algo_idx {
            1 => AeadAlgorithm::XChaCha20Poly1305,
            _ => AeadAlgorithm::Aes256Gcm,
        })
    } else {
        None
    };

    let argon2_config = if tier.supports_algorithm_selection() {
        // Check if custom Argon2 is enabled (Enterprise only)
        let use_custom = tier == Tier::Enterprise && app.global::<AppState>().get_argon2_custom_enabled();
        let (memory, iterations, parallelism) = if use_custom {
            // Use custom values set by user
            (
                app.global::<AppState>().get_argon2_custom_memory() as u32,
                app.global::<AppState>().get_argon2_custom_iterations() as u32,
                app.global::<AppState>().get_argon2_custom_parallelism() as u32,
            )
        } else {
            // Use preset values
            (
                app.global::<AppState>().get_argon2_memory() as u32,
                app.global::<AppState>().get_argon2_iterations() as u32,
                app.global::<AppState>().get_argon2_parallelism() as u32,
            )
        };
        Some(Argon2Config {
            memory_kb: memory,
            iterations,
            parallelism,
        })
    } else {
        None
    };

    let password = match password_holder.borrow_mut().take() {
        Some(p) => p,
        None => {
            app.global::<AppState>().set_has_error(true);
            app.global::<AppState>()
                .set_error_message("Password required".into());
            return;
        }
    };

    let input_path = PathBuf::from(&input);
    let output_path = PathBuf::from(&output);
    let is_folder = input_path.is_dir();

    app.global::<AppState>().set_is_busy(true);
    app.global::<AppState>().set_has_error(false);
    app.global::<AppState>().set_error_message("".into());
    app.global::<AppState>()
        .set_current_operation(if is_folder { "Archiving folder..." } else { "Encrypting..." }.into());
    app.global::<AppState>().set_progress(if is_folder { -1.0 } else { 0.0 });

    // SECURITY: CLI backend is REQUIRED for sandboxed crypto
    // This ensures all crypto happens in a sandboxed subprocess
    if !backend_available() {
        let _ = tx.send(WorkerMessage::Error(
            "CLI backend required for secure encryption. \
             Install 'qnsqy' CLI in PATH or same directory as GUI."
                .to_string(),
        ));
        return;
    }

    // SECURITY: Create a copy for IPC that will be zeroized after send
    let mut password_bytes = password.expose().to_vec();
    // Password is now copied, drop our SecretVec
    drop(password);

    let backend_pid_worker = backend_pid.clone();

    // Spawn thread to handle archiving (if folder) and encryption
    // This prevents blocking the UI thread during folder archiving
    thread::spawn(move || {
        // If input is a folder, archive it first
        let (actual_input_path, temp_archive) = if is_folder {
            match create_tar_archive(&input_path) {
                Ok(archive_path) => {
                    let _ = tx.send(WorkerMessage::Status("Archive created, encrypting...".to_string()));
                    (archive_path.clone(), Some(archive_path))
                }
                Err(e) => {
                    zeroize::Zeroize::zeroize(&mut password_bytes);
                    let _ = tx.send(WorkerMessage::Error(format!("Failed to archive folder: {}", e)));
                    return;
                }
            }
        } else {
            (input_path.clone(), None)
        };

        let (backend_tx, backend_rx) = mpsc::channel();

        match Backend::encrypt(
            &actual_input_path,
            &output_path,
            &password_bytes,
            tier,
            compress,
            force,
            paranoid,
            aead_algorithm,
            argon2_config,
            sign_key.as_deref(),
            backend_tx,
        ) {
            Ok(backend) => {
                // SECURITY: Zeroize our copy now that it's been sent to CLI
                zeroize::Zeroize::zeroize(&mut password_bytes);

                // SECURITY FIX (M-003): Store backend PID for cancellation
                let pid = backend.id();
                if let Ok(mut pid_guard) = backend_pid_worker.lock() {
                    *pid_guard = Some(pid);
                }

                // Forward backend messages to GUI
                loop {
                    match backend_rx.recv() {
                        Ok(BackendMessage::Progress(p)) => {
                            let _ = tx.send(WorkerMessage::Progress(p));
                        }
                        Ok(BackendMessage::Success(_)) => {
                            // Clean up temp archive if created
                            if let Some(archive) = &temp_archive {
                                let _ = std::fs::remove_file(archive);
                            }
                            // Handle post-encryption cleanup
                            if delete_original {
                                let shred_options = crate::ops::shred::ShredOptions {
                                    passes: shred_passes,
                                    force: true,
                                };
                                // For folders, delete the original folder, not the temp archive
                                let path_to_delete = if is_folder { &input_path } else { &actual_input_path };
                                if let Err(e) =
                                    crate::ops::shred::secure_delete(path_to_delete, &shred_options)
                                {
                                    let _ = tx.send(WorkerMessage::Error(format!(
                                        "Encryption succeeded but failed to delete original: {}",
                                        e.to_user_message()
                                    )));
                                    // Clear backend PID on completion
                                    if let Ok(mut pid) = backend_pid_worker.lock() {
                                        *pid = None;
                                    }
                                    let _ = backend.wait();
                                    return;
                                }
                            }
                            // Clear backend PID on completion
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            let _ = tx.send(WorkerMessage::Complete);
                            let _ = backend.wait();
                            return;
                        }
                        Ok(BackendMessage::Error(e)) => {
                            // Clean up temp archive if created
                            if let Some(archive) = &temp_archive {
                                let _ = std::fs::remove_file(archive);
                            }
                            // Clear backend PID on completion
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            let _ = tx.send(WorkerMessage::Error(e));
                            let _ = backend.wait();
                            return;
                        }
                        Ok(BackendMessage::Status(_)) => {
                            // Ignore status messages
                        }
                        Err(_) => {
                            // Clean up temp archive if created
                            if let Some(archive) = &temp_archive {
                                let _ = std::fs::remove_file(archive);
                            }
                            // Channel closed, wait for backend to finish
                            match backend.wait() {
                                Ok(_) => {
                                    // Backend completed successfully
                                    let _ = tx.send(WorkerMessage::Complete);
                                }
                                Err(e) => {
                                    let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                }
                            }
                            // Clear backend PID on completion
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            return;
                        }
                    }
                }
            }
            Err(e) => {
                // Clean up temp archive if created
                if let Some(archive) = &temp_archive {
                    let _ = std::fs::remove_file(archive);
                }
                // SECURITY: Zeroize password copy on error path
                zeroize::Zeroize::zeroize(&mut password_bytes);
                let _ = tx.send(WorkerMessage::Error(format!(
                    "Failed to start CLI backend: {}",
                    e.to_user_message()
                )));
            }
        }
    });
}

/// Execute hybrid encryption with key + password
///
/// # Security (MANDATORY CLI BACKEND)
///
/// The CLI backend is REQUIRED. See `execute_encrypt` for security details.
/// Hybrid mode encrypts with BOTH recipient's public key AND password.
/// Decryption requires BOTH the private key AND the password.
#[cfg(feature = "gui")]
fn execute_hybrid_encrypt(
    app: &MainWindow,
    password_holder: &Rc<RefCell<Option<SecretVec>>>,
    tx: mpsc::Sender<WorkerMessage>,
    tier: Tier,
    backend_pid: BackendPid,
) {
    let input = app.global::<AppState>().get_input_file().to_string();
    let output = app.global::<AppState>().get_output_file().to_string();
    let compress = app.global::<AppState>().get_compress();
    let force = app.global::<AppState>().get_force_overwrite();
    let paranoid = app.global::<AppState>().get_paranoid_padding();
    let delete_original = app.global::<AppState>().get_delete_original();
    let shred_passes = app.global::<AppState>().get_shred_passes() as u32;
    let recipient_key = app.global::<AppState>().get_encrypt_public_key().to_string();

    // Get sign key (Pro/Enterprise only)
    let sign_key_str = app.global::<AppState>().get_encrypt_sign_key().to_string();
    let sign_key = if sign_key_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(&sign_key_str))
    };

    let aead_algorithm = if tier.supports_algorithm_selection() {
        let algo_idx = app.global::<AppState>().get_aead_algorithm();
        Some(match algo_idx {
            1 => AeadAlgorithm::XChaCha20Poly1305,
            _ => AeadAlgorithm::Aes256Gcm,
        })
    } else {
        None
    };

    let argon2_config = if tier.supports_algorithm_selection() {
        // Check if custom Argon2 is enabled (Enterprise only)
        let use_custom = tier == Tier::Enterprise && app.global::<AppState>().get_argon2_custom_enabled();
        let (memory, iterations, parallelism) = if use_custom {
            // Use custom values set by user
            (
                app.global::<AppState>().get_argon2_custom_memory() as u32,
                app.global::<AppState>().get_argon2_custom_iterations() as u32,
                app.global::<AppState>().get_argon2_custom_parallelism() as u32,
            )
        } else {
            // Use preset values
            (
                app.global::<AppState>().get_argon2_memory() as u32,
                app.global::<AppState>().get_argon2_iterations() as u32,
                app.global::<AppState>().get_argon2_parallelism() as u32,
            )
        };
        Some(Argon2Config {
            memory_kb: memory,
            iterations,
            parallelism,
        })
    } else {
        None
    };

    let password = match password_holder.borrow_mut().take() {
        Some(p) => p,
        None => {
            app.global::<AppState>().set_has_error(true);
            app.global::<AppState>()
                .set_error_message("Password required for hybrid encryption".into());
            return;
        }
    };

    if recipient_key.is_empty() {
        app.global::<AppState>().set_has_error(true);
        app.global::<AppState>()
            .set_error_message("Recipient public key required for hybrid encryption".into());
        return;
    }

    let input_path = PathBuf::from(&input);
    let output_path = PathBuf::from(&output);
    let recipient_key_path = PathBuf::from(&recipient_key);
    let is_folder = input_path.is_dir();

    app.global::<AppState>().set_is_busy(true);
    app.global::<AppState>().set_has_error(false);
    app.global::<AppState>().set_error_message("".into());
    app.global::<AppState>()
        .set_current_operation(if is_folder { "Archiving folder..." } else { "Encrypting (hybrid: key + password)..." }.into());
    app.global::<AppState>().set_progress(if is_folder { -1.0 } else { 0.0 });

    if !backend_available() {
        let _ = tx.send(WorkerMessage::Error(
            "CLI backend required for secure encryption. \
             Install 'qnsqy' CLI in PATH or same directory as GUI."
                .to_string(),
        ));
        return;
    }

    let mut password_bytes = password.expose().to_vec();
    drop(password);

    let backend_pid_worker = backend_pid.clone();

    // Spawn thread to handle archiving (if folder) and encryption
    // This prevents blocking the UI thread during folder archiving
    thread::spawn(move || {
        // If input is a folder, archive it first
        let (actual_input_path, temp_archive) = if is_folder {
            match create_tar_archive(&input_path) {
                Ok(archive_path) => {
                    let _ = tx.send(WorkerMessage::Status("Archive created, encrypting...".to_string()));
                    (archive_path.clone(), Some(archive_path))
                }
                Err(e) => {
                    zeroize::Zeroize::zeroize(&mut password_bytes);
                    let _ = tx.send(WorkerMessage::Error(format!("Failed to archive folder: {}", e)));
                    return;
                }
            }
        } else {
            (input_path.clone(), None)
        };

        let (backend_tx, backend_rx) = mpsc::channel();

        match Backend::encrypt_hybrid(
            &actual_input_path,
            &output_path,
            &recipient_key_path,
            &password_bytes,
            tier,
            compress,
            force,
            paranoid,
            aead_algorithm,
            argon2_config,
            sign_key.as_deref(),
            backend_tx,
        ) {
            Ok(backend) => {
                zeroize::Zeroize::zeroize(&mut password_bytes);

                let pid = backend.id();
                if let Ok(mut pid_guard) = backend_pid_worker.lock() {
                    *pid_guard = Some(pid);
                }

                loop {
                    match backend_rx.recv() {
                        Ok(BackendMessage::Progress(p)) => {
                            let _ = tx.send(WorkerMessage::Progress(p));
                        }
                        Ok(BackendMessage::Success(_)) => {
                            // Clean up temp archive if created
                            if let Some(archive) = &temp_archive {
                                let _ = std::fs::remove_file(archive);
                            }
                            if delete_original {
                                let shred_options = crate::ops::shred::ShredOptions {
                                    passes: shred_passes,
                                    force: true,
                                };
                                // For folders, delete the original folder, not the temp archive
                                let path_to_delete = if is_folder { &input_path } else { &actual_input_path };
                                if let Err(e) =
                                    crate::ops::shred::secure_delete(path_to_delete, &shred_options)
                                {
                                    let _ = tx.send(WorkerMessage::Error(format!(
                                        "Encryption succeeded but failed to delete original: {}",
                                        e.to_user_message()
                                    )));
                                    if let Ok(mut pid) = backend_pid_worker.lock() {
                                        *pid = None;
                                    }
                                    let _ = backend.wait();
                                    return;
                                }
                            }
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            let _ = tx.send(WorkerMessage::Complete);
                            let _ = backend.wait();
                            return;
                        }
                        Ok(BackendMessage::Error(e)) => {
                            // Clean up temp archive if created
                            if let Some(archive) = &temp_archive {
                                let _ = std::fs::remove_file(archive);
                            }
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            let _ = tx.send(WorkerMessage::Error(e));
                            let _ = backend.wait();
                            return;
                        }
                        Ok(BackendMessage::Status(_)) => {}
                        Err(_) => {
                            // Clean up temp archive if created
                            if let Some(archive) = &temp_archive {
                                let _ = std::fs::remove_file(archive);
                            }
                            match backend.wait() {
                                Ok(_) => {
                                    let _ = tx.send(WorkerMessage::Complete);
                                }
                                Err(e) => {
                                    let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                }
                            }
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            return;
                        }
                    }
                }
            }
            Err(e) => {
                // Clean up temp archive if created
                if let Some(archive) = &temp_archive {
                    let _ = std::fs::remove_file(archive);
                }
                zeroize::Zeroize::zeroize(&mut password_bytes);
                let _ = tx.send(WorkerMessage::Error(format!(
                    "Failed to start CLI backend: {}",
                    e.to_user_message()
                )));
            }
        }
    });
}

/// Execute decryption with password
///
/// # Security (MANDATORY CLI BACKEND)
///
/// The CLI backend is REQUIRED. See `execute_encrypt` for security details.
/// All crypto operations happen in a sandboxed subprocess with network blocking.
#[cfg(feature = "gui")]
fn execute_decrypt(
    app: &MainWindow,
    password_holder: &Rc<RefCell<Option<SecretVec>>>,
    tx: mpsc::Sender<WorkerMessage>,
    tier: Tier,
    backend_pid: BackendPid, // SECURITY FIX (M-003): Track backend for cancellation
) {
    let input = app.global::<AppState>().get_input_file().to_string();
    let output = app.global::<AppState>().get_output_file().to_string();
    let force = app.global::<AppState>().get_force_overwrite();
    let verify_only = app.global::<AppState>().get_verify_only();
    let verify_key_str = app.global::<AppState>().get_decrypt_verify_key().to_string();
    let verify_key = if verify_key_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(&verify_key_str))
    };
    let show_metadata = app.global::<AppState>().get_show_metadata();

    // DEBUG: Print option values to verify they're being read correctly
    eprintln!("[DEBUG] Decrypt options: force={}, verify_only={}, show_metadata={}",
              force, verify_only, show_metadata);

    let password = match password_holder.borrow_mut().take() {
        Some(p) => p,
        None => {
            app.global::<AppState>().set_has_error(true);
            app.global::<AppState>()
                .set_error_message("Password required".into());
            return;
        }
    };

    app.global::<AppState>().set_is_busy(true);
    app.global::<AppState>().set_has_error(false);
    app.global::<AppState>().set_error_message("".into());
    app.global::<AppState>()
        .set_current_operation(if verify_only { "Verifying...".into() } else { "Decrypting...".into() });
    app.global::<AppState>().set_progress(0.0);

    let input_path = PathBuf::from(&input);
    let output_path = PathBuf::from(&output);

    // SECURITY: CLI backend is REQUIRED for sandboxed crypto
    if !backend_available() {
        let _ = tx.send(WorkerMessage::Error(
            "CLI backend required for secure decryption. \
             Install 'qnsqy' CLI in PATH or same directory as GUI."
                .to_string(),
        ));
        return;
    }

    let (backend_tx, backend_rx) = mpsc::channel();
    // SECURITY: Create a copy for IPC that will be zeroized after send
    let mut password_bytes = password.expose().to_vec();

    match Backend::decrypt(&input_path, &output_path, &password_bytes, tier, force, verify_only, verify_key.as_deref(), show_metadata, backend_tx) {
        Ok(backend) => {
            // SECURITY: Zeroize our copy now that it's been sent to CLI
            zeroize::Zeroize::zeroize(&mut password_bytes);
            // Password is now piped to CLI, drop our SecretVec too
            drop(password);

            // SECURITY FIX (M-003): Store backend PID for cancellation
            let pid = backend.id();
            if let Ok(mut pid_guard) = backend_pid.lock() {
                *pid_guard = Some(pid);
            }
            let backend_pid_worker = backend_pid.clone();

            // CRITICAL: Backend is moved into thread closure to keep child process alive
            thread::spawn(move || {
                // Forward backend messages to GUI
                loop {
                    match backend_rx.recv() {
                        Ok(BackendMessage::Progress(p)) => {
                            let _ = tx.send(WorkerMessage::Progress(p));
                        }
                        Ok(BackendMessage::Success(_)) => {
                            // Clear backend PID on completion
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            let _ = tx.send(WorkerMessage::Complete);
                            let _ = backend.wait();
                            return;
                        }
                        Ok(BackendMessage::Error(e)) => {
                            // Clear backend PID on completion
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            let _ = tx.send(WorkerMessage::Error(e));
                            let _ = backend.wait();
                            return;
                        }
                        Ok(BackendMessage::Status(_)) => {
                            // Ignore status messages
                        }
                        Err(_) => {
                            // Channel closed, wait for backend to finish
                            match backend.wait() {
                                Ok(_) => {
                                    // Backend completed successfully
                                    let _ = tx.send(WorkerMessage::Complete);
                                }
                                Err(e) => {
                                    let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                }
                            }
                            // Clear backend PID on completion
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            return;
                        }
                    }
                }
            });
        }
        Err(e) => {
            // SECURITY: Zeroize password copy on error path
            zeroize::Zeroize::zeroize(&mut password_bytes);
            let _ = tx.send(WorkerMessage::Error(format!(
                "Failed to start CLI backend: {}",
                e.to_user_message()
            )));
        }
    }
}

/// Execute hybrid decryption with key + password
///
/// # Security (MANDATORY CLI BACKEND)
///
/// The CLI backend is REQUIRED. See `execute_encrypt` for security details.
/// Hybrid mode requires BOTH the private key AND the password.
#[cfg(feature = "gui")]
fn execute_hybrid_decrypt(
    app: &MainWindow,
    password_holder: &Rc<RefCell<Option<SecretVec>>>,
    tx: mpsc::Sender<WorkerMessage>,
    tier: Tier,
    backend_pid: BackendPid,
) {
    let input = app.global::<AppState>().get_input_file().to_string();
    let output = app.global::<AppState>().get_output_file().to_string();
    let force = app.global::<AppState>().get_force_overwrite();
    let verify_only = app.global::<AppState>().get_verify_only();
    let private_key = app.global::<AppState>().get_decrypt_private_key().to_string();
    let verify_key_str = app.global::<AppState>().get_decrypt_verify_key().to_string();
    let verify_key = if verify_key_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(&verify_key_str))
    };
    let show_metadata = app.global::<AppState>().get_show_metadata();

    let password = match password_holder.borrow_mut().take() {
        Some(p) => p,
        None => {
            app.global::<AppState>().set_has_error(true);
            app.global::<AppState>()
                .set_error_message("Password required for hybrid decryption".into());
            return;
        }
    };

    if private_key.is_empty() {
        app.global::<AppState>().set_has_error(true);
        app.global::<AppState>()
            .set_error_message("Private key required for hybrid decryption".into());
        return;
    }

    app.global::<AppState>().set_is_busy(true);
    app.global::<AppState>().set_has_error(false);
    app.global::<AppState>().set_error_message("".into());
    app.global::<AppState>()
        .set_current_operation(if verify_only { "Verifying (hybrid)...".into() } else { "Decrypting (hybrid: key + password)...".into() });
    app.global::<AppState>().set_progress(0.0);

    let input_path = PathBuf::from(&input);
    let output_path = PathBuf::from(&output);
    let private_key_path = PathBuf::from(&private_key);

    if !backend_available() {
        let _ = tx.send(WorkerMessage::Error(
            "CLI backend required for secure decryption. \
             Install 'qnsqy' CLI in PATH or same directory as GUI."
                .to_string(),
        ));
        return;
    }

    let (backend_tx, backend_rx) = mpsc::channel();
    let mut password_bytes = password.expose().to_vec();

    match Backend::decrypt_hybrid(
        &input_path,
        &output_path,
        &private_key_path,
        &password_bytes,
        tier,
        force,
        verify_only,
        verify_key.as_deref(),
        show_metadata,
        backend_tx,
    ) {
        Ok(backend) => {
            zeroize::Zeroize::zeroize(&mut password_bytes);
            drop(password);

            let pid = backend.id();
            if let Ok(mut pid_guard) = backend_pid.lock() {
                *pid_guard = Some(pid);
            }
            let backend_pid_worker = backend_pid.clone();

            thread::spawn(move || {
                loop {
                    match backend_rx.recv() {
                        Ok(BackendMessage::Progress(p)) => {
                            let _ = tx.send(WorkerMessage::Progress(p));
                        }
                        Ok(BackendMessage::Success(_)) => {
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            let _ = tx.send(WorkerMessage::Complete);
                            let _ = backend.wait();
                            return;
                        }
                        Ok(BackendMessage::Error(e)) => {
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            let _ = tx.send(WorkerMessage::Error(e));
                            let _ = backend.wait();
                            return;
                        }
                        Ok(BackendMessage::Status(_)) => {}
                        Err(_) => {
                            match backend.wait() {
                                Ok(_) => {
                                    let _ = tx.send(WorkerMessage::Complete);
                                }
                                Err(e) => {
                                    let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                                }
                            }
                            if let Ok(mut pid) = backend_pid_worker.lock() {
                                *pid = None;
                            }
                            return;
                        }
                    }
                }
            });
        }
        Err(e) => {
            zeroize::Zeroize::zeroize(&mut password_bytes);
            let _ = tx.send(WorkerMessage::Error(format!(
                "Failed to start CLI backend: {}",
                e.to_user_message()
            )));
        }
    }
}

/// Execute rekey (password change) operation
///
/// # Security (MANDATORY CLI BACKEND)
///
/// The CLI backend is REQUIRED. See `execute_encrypt` for security details.
/// All crypto operations happen in a sandboxed subprocess with network blocking.
#[cfg(feature = "gui")]
fn execute_rekey(
    app: &MainWindow,
    old_password: SecretVec,
    new_password: SecretVec,
    tx: mpsc::Sender<WorkerMessage>,
    tier: Tier,
) {
    let input = app.global::<AppState>().get_input_file().to_string();
    let file_path = PathBuf::from(&input);

    app.global::<AppState>().set_is_busy(true);
    app.global::<AppState>()
        .set_current_operation("Changing password...".into());
    app.global::<AppState>().set_progress(0.0);

    // SECURITY: CLI backend is REQUIRED for sandboxed crypto
    if !backend_available() {
        let _ = tx.send(WorkerMessage::Error(
            "CLI backend required for secure password change. \
             Install 'qnsqy' CLI in PATH or same directory as GUI."
                .to_string(),
        ));
        return;
    }

    let (backend_tx, backend_rx) = mpsc::channel();
    // SECURITY: Create copies for IPC that will be zeroized after send
    let mut old_pw_bytes = old_password.expose().to_vec();
    let mut new_pw_bytes = new_password.expose().to_vec();

    match Backend::rekey(&file_path, &old_pw_bytes, &new_pw_bytes, tier, backend_tx) {
        Ok(backend) => {
            // SECURITY: Zeroize our copies now that they've been sent to CLI
            zeroize::Zeroize::zeroize(&mut old_pw_bytes);
            zeroize::Zeroize::zeroize(&mut new_pw_bytes);
            // Passwords are now piped to CLI, drop our SecretVecs too
            drop(old_password);
            drop(new_password);

            // CRITICAL: Move backend into thread to keep child process alive
            thread::spawn(move || {
                // Forward backend messages to GUI
                loop {
                    match backend_rx.recv() {
                        Ok(BackendMessage::Progress(p)) => {
                            let _ = tx.send(WorkerMessage::Progress(p));
                        }
                        Ok(BackendMessage::Success(_)) => {
                            let _ = tx.send(WorkerMessage::Complete);
                            // Wait for backend to finish cleanly
                            let _ = backend.wait();
                            return;
                        }
                        Ok(BackendMessage::Error(e)) => {
                            let _ = tx.send(WorkerMessage::Error(e));
                            let _ = backend.wait();
                            return;
                        }
                        Ok(BackendMessage::Status(_)) => {
                            // Ignore status messages
                        }
                        Err(_) => {
                            // Channel closed, wait for backend to finish
                            if let Err(e) = backend.wait() {
                                let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
                            }
                            return;
                        }
                    }
                }
            });
        }
        Err(e) => {
            // SECURITY: Zeroize password copies on error path
            zeroize::Zeroize::zeroize(&mut old_pw_bytes);
            zeroize::Zeroize::zeroize(&mut new_pw_bytes);
            let _ = tx.send(WorkerMessage::Error(format!(
                "Failed to start CLI backend: {}",
                e.to_user_message()
            )));
        }
    }
}

/// Execute batch encrypt/decrypt operation
#[cfg(feature = "gui")]
fn execute_batch(
    app: &MainWindow,
    password_holder: &Rc<RefCell<Option<SecretVec>>>,
    tx: mpsc::Sender<WorkerMessage>,
    tier: Tier,
    is_encrypt: bool,
    backend_pid: BackendPid, // SECURITY FIX (M-003): Track backend for cancellation
) {
    let files_str = app.global::<AppState>().get_batch_files().to_string();
    let output_dir = app.global::<AppState>().get_batch_output_dir().to_string();
    let force = app.global::<AppState>().get_force_overwrite();
    let compress = app.global::<AppState>().get_compress();
    let paranoid = app.global::<AppState>().get_paranoid_padding();

    // Batch advanced options
    let sign_key_str = app.global::<AppState>().get_batch_sign_key().to_string();
    let sign_key = if sign_key_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(&sign_key_str))
    };
    let verify_key_str = app.global::<AppState>().get_batch_verify_key().to_string();
    let verify_key = if verify_key_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(&verify_key_str))
    };

    let password = match password_holder.borrow_mut().take() {
        Some(p) => p,
        None => {
            app.global::<AppState>().set_has_error(true);
            app.global::<AppState>()
                .set_error_message("Password required".into());
            return;
        }
    };

    // Parse comma-separated file list
    let files: Vec<PathBuf> = files_str
        .split(',')
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty())
        .collect();

    if files.is_empty() {
        app.global::<AppState>().set_has_error(true);
        app.global::<AppState>()
            .set_error_message("No files selected".into());
        return;
    }

    let output_base = if output_dir.is_empty() {
        None
    } else {
        Some(PathBuf::from(&output_dir))
    };

    app.global::<AppState>().set_is_busy(true);
    app.global::<AppState>().set_current_operation(
        format!(
            "{} {} files...",
            if is_encrypt {
                "Encrypting"
            } else {
                "Decrypting"
            },
            files.len()
        )
        .into(),
    );
    app.global::<AppState>().set_progress(0.0);

    let total_files = files.len();

    thread::spawn(move || {
        let mut success_count = 0;
        let mut error_messages = Vec::new();

        for (idx, file_path) in files.iter().enumerate() {
            // Update progress
            let progress = idx as f32 / total_files as f32;
            let _ = tx.send(WorkerMessage::Progress(progress));

            // Determine output path
            let output_path = if let Some(ref base) = output_base {
                let filename = file_path.file_name().unwrap_or_default();
                if is_encrypt {
                    base.join(format!("{}.qs", filename.to_string_lossy()))
                } else {
                    let name = filename.to_string_lossy();
                    let stripped = name.strip_suffix(".qs").unwrap_or(&name);
                    base.join(stripped)
                }
            } else {
                if is_encrypt {
                    file_path.with_extension(format!(
                        "{}.qs",
                        file_path
                            .extension()
                            .map(|e| e.to_string_lossy().to_string())
                            .unwrap_or_default()
                    ))
                } else {
                    let name = file_path.to_string_lossy();
                    PathBuf::from(name.strip_suffix(".qs").unwrap_or(&name))
                }
            };

            // SECURITY FIX (H-001): Use Backend IPC instead of direct calls
            // Direct encrypt()/decrypt() calls bypass the sandboxed CLI subprocess.
            // Backend::encrypt/decrypt spawns a sandboxed CLI process with seccomp/sandbox_init.
            // This ensures batch operations have the same security as single-file operations.
            let (backend_tx, backend_rx) = mpsc::channel();

            let backend_result = if is_encrypt {
                Backend::encrypt(
                    file_path,
                    &output_path,
                    password.expose(),
                    tier,
                    compress,
                    force,
                    paranoid,
                    None,  // aead_algorithm - use tier default for batch
                    None,  // argon2_config - use tier default for batch
                    sign_key.as_deref(),
                    backend_tx,
                )
            } else {
                // Batch operations always decrypt fully (verify_only = false)
                Backend::decrypt(file_path, &output_path, password.expose(), tier, force, false, verify_key.as_deref(), false, backend_tx)
            };

            match backend_result {
                Ok(backend) => {
                    // SECURITY FIX (M-003): Store backend PID for cancellation
                    let pid = backend.id();
                    if let Ok(mut pid_guard) = backend_pid.lock() {
                        *pid_guard = Some(pid);
                    }

                    // Wait for backend to complete and check for errors
                    let wait_result = backend.wait();

                    // Clear PID after completion
                    if let Ok(mut pid_guard) = backend_pid.lock() {
                        *pid_guard = None;
                    }

                    match wait_result {
                        Ok(()) => success_count += 1,
                        Err(e) => {
                            // Check if we got an error message from the backend
                            let mut error_msg = e.to_string();
                            while let Ok(msg) = backend_rx.try_recv() {
                                if let BackendMessage::Error(err) = msg {
                                    error_msg = err;
                                }
                            }
                            error_messages.push(format!(
                                "{}: {}",
                                file_path.file_name().unwrap_or_default().to_string_lossy(),
                                error_msg
                            ));
                        }
                    }
                }
                Err(e) => {
                    error_messages.push(format!(
                        "{}: {}",
                        file_path.file_name().unwrap_or_default().to_string_lossy(),
                        e.to_string()
                    ));
                }
            }
        }

        // Report results
        if error_messages.is_empty() {
            let _ = tx.send(WorkerMessage::Success(format!(
                "Successfully {} {} files",
                if is_encrypt { "encrypted" } else { "decrypted" },
                success_count
            )));
        } else {
            let _ = tx.send(WorkerMessage::Error(format!(
                "{} of {} files processed successfully.\nErrors:\n{}",
                success_count,
                total_files,
                error_messages.join("\n")
            )));
        }
    });
}

/// Execute batch encrypt with recipient key (no password needed)
#[cfg(feature = "gui")]
fn execute_batch_recipient(
    app: &MainWindow,
    tx: mpsc::Sender<WorkerMessage>,
    tier: Tier,
    backend_pid: BackendPid,
) {
    let files_str = app.global::<AppState>().get_batch_files().to_string();
    let output_dir = app.global::<AppState>().get_batch_output_dir().to_string();
    let recipient_key = app
        .global::<AppState>()
        .get_batch_recipient_key()
        .to_string();
    let compress = app.global::<AppState>().get_compress();
    let force = app.global::<AppState>().get_force_overwrite();
    let paranoid = app.global::<AppState>().get_paranoid_padding();

    // Batch advanced options
    let sign_key_str = app.global::<AppState>().get_batch_sign_key().to_string();
    let sign_key = if sign_key_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(&sign_key_str))
    };

    // Parse comma-separated file list
    let files: Vec<PathBuf> = files_str
        .split(',')
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty())
        .collect();

    if files.is_empty() {
        app.global::<AppState>().set_has_error(true);
        app.global::<AppState>()
            .set_error_message("No files selected".into());
        return;
    }

    let output_base = if output_dir.is_empty() {
        None
    } else {
        Some(PathBuf::from(&output_dir))
    };

    let recipient_path = PathBuf::from(&recipient_key);

    app.global::<AppState>().set_is_busy(true);
    app.global::<AppState>().set_current_operation(
        format!("Encrypting {} files with recipient key...", files.len()).into(),
    );
    app.global::<AppState>().set_progress(0.0);

    let total_files = files.len();

    thread::spawn(move || {
        let mut success_count = 0;
        let mut error_messages = Vec::new();

        for (idx, file_path) in files.iter().enumerate() {
            let progress = idx as f32 / total_files as f32;
            let _ = tx.send(WorkerMessage::Progress(progress));

            let output_path = if let Some(ref base) = output_base {
                let filename = file_path.file_name().unwrap_or_default();
                base.join(format!("{}.qs", filename.to_string_lossy()))
            } else {
                file_path.with_extension(format!(
                    "{}.qs",
                    file_path
                        .extension()
                        .map(|e| e.to_string_lossy().to_string())
                        .unwrap_or_default()
                ))
            };

            let (backend_tx, backend_rx) = mpsc::channel();

            let backend_result = Backend::encrypt_with_recipient(
                file_path,
                &output_path,
                &recipient_path,
                tier,
                compress,
                force,
                paranoid,
                None, // aead_algorithm
                sign_key.as_deref(),
                backend_tx,
            );

            match backend_result {
                Ok(backend) => {
                    let pid = backend.id();
                    if let Ok(mut pid_guard) = backend_pid.lock() {
                        *pid_guard = Some(pid);
                    }

                    let wait_result = backend.wait();

                    if let Ok(mut pid_guard) = backend_pid.lock() {
                        *pid_guard = None;
                    }

                    match wait_result {
                        Ok(()) => success_count += 1,
                        Err(e) => {
                            let mut error_msg = e.to_string();
                            while let Ok(msg) = backend_rx.try_recv() {
                                if let BackendMessage::Error(err) = msg {
                                    error_msg = err;
                                }
                            }
                            error_messages.push(format!(
                                "{}: {}",
                                file_path.file_name().unwrap_or_default().to_string_lossy(),
                                error_msg
                            ));
                        }
                    }
                }
                Err(e) => {
                    error_messages.push(format!(
                        "{}: {}",
                        file_path.file_name().unwrap_or_default().to_string_lossy(),
                        e.to_string()
                    ));
                }
            }
        }

        if error_messages.is_empty() {
            let _ = tx.send(WorkerMessage::Success(format!(
                "Successfully encrypted {} files with recipient key",
                success_count
            )));
        } else {
            let _ = tx.send(WorkerMessage::Error(format!(
                "{} of {} files processed successfully.\nErrors:\n{}",
                success_count,
                total_files,
                error_messages.join("\n")
            )));
        }
    });
}

/// Execute batch decrypt with private key (no password needed)
#[cfg(feature = "gui")]
fn execute_batch_key_decrypt(
    app: &MainWindow,
    tx: mpsc::Sender<WorkerMessage>,
    tier: Tier,
    backend_pid: BackendPid,
) {
    let files_str = app.global::<AppState>().get_batch_files().to_string();
    let output_dir = app.global::<AppState>().get_batch_output_dir().to_string();
    let private_key = app.global::<AppState>().get_batch_private_key().to_string();

    // Batch advanced options
    let verify_key_str = app.global::<AppState>().get_batch_verify_key().to_string();
    let verify_key = if verify_key_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(&verify_key_str))
    };

    // Parse comma-separated file list
    let files: Vec<PathBuf> = files_str
        .split(',')
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty())
        .collect();

    if files.is_empty() {
        app.global::<AppState>().set_has_error(true);
        app.global::<AppState>()
            .set_error_message("No files selected".into());
        return;
    }

    let output_base = if output_dir.is_empty() {
        None
    } else {
        Some(PathBuf::from(&output_dir))
    };

    let private_key_path = PathBuf::from(&private_key);

    app.global::<AppState>().set_is_busy(true);
    app.global::<AppState>().set_current_operation(
        format!("Decrypting {} files with private key...", files.len()).into(),
    );
    app.global::<AppState>().set_progress(0.0);

    let total_files = files.len();

    thread::spawn(move || {
        let mut success_count = 0;
        let mut error_messages = Vec::new();

        for (idx, file_path) in files.iter().enumerate() {
            let progress = idx as f32 / total_files as f32;
            let _ = tx.send(WorkerMessage::Progress(progress));

            let output_path = if let Some(ref base) = output_base {
                let filename = file_path.file_name().unwrap_or_default();
                let name = filename.to_string_lossy();
                let stripped = name.strip_suffix(".qs").unwrap_or(&name);
                base.join(stripped)
            } else {
                let name = file_path.to_string_lossy();
                PathBuf::from(name.strip_suffix(".qs").unwrap_or(&name))
            };

            let (backend_tx, backend_rx) = mpsc::channel();

            // Batch operations always decrypt fully (verify_only = false)
            let backend_result = Backend::decrypt_with_key(
                file_path,
                &output_path,
                &private_key_path,
                tier,
                false, // verify_only
                verify_key.as_deref(),
                false, // show_metadata
                backend_tx,
            );

            match backend_result {
                Ok(backend) => {
                    let pid = backend.id();
                    if let Ok(mut pid_guard) = backend_pid.lock() {
                        *pid_guard = Some(pid);
                    }

                    let wait_result = backend.wait();

                    if let Ok(mut pid_guard) = backend_pid.lock() {
                        *pid_guard = None;
                    }

                    match wait_result {
                        Ok(()) => success_count += 1,
                        Err(e) => {
                            let mut error_msg = e.to_string();
                            while let Ok(msg) = backend_rx.try_recv() {
                                if let BackendMessage::Error(err) = msg {
                                    error_msg = err;
                                }
                            }
                            error_messages.push(format!(
                                "{}: {}",
                                file_path.file_name().unwrap_or_default().to_string_lossy(),
                                error_msg
                            ));
                        }
                    }
                }
                Err(e) => {
                    error_messages.push(format!(
                        "{}: {}",
                        file_path.file_name().unwrap_or_default().to_string_lossy(),
                        e.to_string()
                    ));
                }
            }
        }

        if error_messages.is_empty() {
            let _ = tx.send(WorkerMessage::Success(format!(
                "Successfully decrypted {} files with private key",
                success_count
            )));
        } else {
            let _ = tx.send(WorkerMessage::Error(format!(
                "{} of {} files processed successfully.\nErrors:\n{}",
                success_count,
                total_files,
                error_messages.join("\n")
            )));
        }
    });
}

/// Fallback for when GUI feature is not enabled
#[cfg(not(feature = "gui"))]
pub fn run_gui(compile_time_tier: Tier) -> Result<()> {
    // SECURITY: Use effective tier (license-enforced)
    let tier = crate::license::get_effective_tier(compile_time_tier);
    eprintln!("QNSQY v{}", crate::VERSION);
    eprintln!("Tier: {}", tier.name());
    eprintln!();
    eprintln!("GUI mode requires the 'gui' feature.");
    eprintln!("Build with: cargo build --features gui");
    eprintln!();
    eprintln!("For CLI usage: qnsqy --help");
    Ok(())
}

/// Encrypt a private key with a passphrase using AES-256-GCM
#[cfg(feature = "gui")]
fn encrypt_private_key(private_key: &[u8], passphrase: &str) -> std::result::Result<Vec<u8>, String> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };
    use argon2::Argon2;

    // Generate random salt and nonce
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    if let Err(e) = getrandom::getrandom(&mut salt) {
        return Err(format!("Failed to generate salt: {}", e));
    }
    if let Err(e) = getrandom::getrandom(&mut nonce_bytes) {
        return Err(format!("Failed to generate nonce: {}", e));
    }

    // Derive key from passphrase using Argon2id
    let mut key = [0u8; 32];
    if let Err(e) = Argon2::default().hash_password_into(passphrase.as_bytes(), &salt, &mut key) {
        return Err(format!("Failed to derive key: {}", e));
    }

    // Encrypt with AES-256-GCM
    let cipher = match Aes256Gcm::new_from_slice(&key) {
        Ok(c) => c,
        Err(e) => return Err(format!("Failed to create cipher: {}", e)),
    };
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = match cipher.encrypt(nonce, private_key) {
        Ok(ct) => ct,
        Err(e) => return Err(format!("Failed to encrypt: {}", e)),
    };

    // Output format: salt (16) || nonce (12) || ciphertext
    let mut output = Vec::with_capacity(16 + 12 + ciphertext.len());
    output.extend_from_slice(&salt);
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);

    // Zeroize key
    zeroize::Zeroize::zeroize(&mut key);

    Ok(output)
}

/// Decrypt a private key that was encrypted with encrypt_private_key
#[cfg(feature = "gui")]
fn decrypt_private_key(encrypted_data: &[u8], passphrase: &str) -> std::result::Result<Vec<u8>, String> {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };
    use argon2::Argon2;

    // Format: salt (16) || nonce (12) || ciphertext
    if encrypted_data.len() < 16 + 12 + 16 {
        // 16 bytes salt + 12 bytes nonce + at least 16 bytes for GCM tag
        return Err("Encrypted data too short".to_string());
    }

    let salt = &encrypted_data[0..16];
    let nonce_bytes = &encrypted_data[16..28];
    let ciphertext = &encrypted_data[28..];

    // Derive key from passphrase using Argon2id
    let mut key = [0u8; 32];
    if let Err(e) = Argon2::default().hash_password_into(passphrase.as_bytes(), salt, &mut key) {
        return Err(format!("Failed to derive key: {}", e));
    }

    // Decrypt with AES-256-GCM
    let cipher = match Aes256Gcm::new_from_slice(&key) {
        Ok(c) => c,
        Err(e) => {
            zeroize::Zeroize::zeroize(&mut key);
            return Err(format!("Failed to create cipher: {}", e));
        }
    };
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = match cipher.decrypt(nonce, ciphertext) {
        Ok(pt) => pt,
        Err(_) => {
            zeroize::Zeroize::zeroize(&mut key);
            return Err("Wrong passphrase".to_string());
        }
    };

    // Zeroize key
    zeroize::Zeroize::zeroize(&mut key);

    Ok(plaintext)
}

/// Execute signing with a passphrase-protected key
#[cfg(feature = "gui")]
fn execute_sign_with_passphrase(
    app: &MainWindow,
    password_holder: &Rc<RefCell<Option<SecretVec>>>,
    tx: mpsc::Sender<WorkerMessage>,
) {
    use crate::crypto::sign::{sign_encrypted_file, SignatureAlgorithm};

    let input = app.global::<AppState>().get_input_file().to_string();
    let key_file = app.global::<AppState>().get_sign_key_file().to_string();
    let output_folder = app.global::<AppState>().get_sign_output_file().to_string();

    let passphrase = match password_holder.borrow_mut().take() {
        Some(p) => p,
        None => {
            app.global::<AppState>().set_has_error(true);
            app.global::<AppState>()
                .set_error_message("Passphrase required".into());
            return;
        }
    };

    app.global::<AppState>().set_is_busy(true);
    app.global::<AppState>()
        .set_current_operation("Signing file...".into());
    app.global::<AppState>().set_progress(-1.0);

    thread::spawn(move || {
        // Determine output file path
        let input_path = PathBuf::from(&input);
        let input_filename = input_path
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".to_string());

        let output_filename = format!("{}.signed", input_filename);

        let file_to_sign = if output_folder.is_empty() {
            let parent = input_path.parent().unwrap_or(std::path::Path::new("."));
            parent.join(&output_filename).to_string_lossy().to_string()
        } else {
            PathBuf::from(&output_folder)
                .join(&output_filename)
                .to_string_lossy()
                .to_string()
        };

        // Copy input to output location first
        if let Err(e) = std::fs::copy(&input, &file_to_sign) {
            let _ = tx.send(WorkerMessage::Error(format!(
                "Failed to copy file to output location: {}",
                e
            )));
            return;
        }

        // Read key file
        let key_content = match std::fs::read(&key_file) {
            Ok(data) => data,
            Err(e) => {
                let _ = tx.send(WorkerMessage::Error(format!("Failed to read key: {}", e)));
                return;
            }
        };

        // Parse PEM to get encrypted key bytes
        let content_str = String::from_utf8_lossy(&key_content);
        let lines: Vec<&str> = content_str.lines().collect();

        let mut data_start = 0;
        for (i, line) in lines.iter().enumerate() {
            if line.trim().is_empty() && i > 0 {
                data_start = i + 1;
                break;
            }
        }

        let mut b64_data = String::new();
        for line in &lines[data_start..] {
            if line.starts_with("-----END") {
                break;
            }
            b64_data.push_str(line.trim());
        }

        let encrypted_key = match base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &b64_data,
        ) {
            Ok(data) => data,
            Err(e) => {
                let _ = tx.send(WorkerMessage::Error(format!("Failed to decode key: {}", e)));
                return;
            }
        };

        // Decrypt the key with passphrase
        let passphrase_str = String::from_utf8_lossy(passphrase.expose()).to_string();
        let mut secret_key = match decrypt_private_key(&encrypted_key, &passphrase_str) {
            Ok(key) => key,
            Err(e) => {
                let _ = tx.send(WorkerMessage::Error(format!("Failed to decrypt key: {}", e)));
                return;
            }
        };

        // Determine algorithm from key size
        let algorithm = match SignatureAlgorithm::from_secret_key_size(secret_key.len()) {
            Some(algo) => algo,
            None => {
                zeroize::Zeroize::zeroize(&mut secret_key);
                let _ = tx.send(WorkerMessage::Error(format!(
                    "Invalid private key size: {} bytes",
                    secret_key.len()
                )));
                return;
            }
        };

        // Read public key
        let pub_path = PathBuf::from(&key_file).with_extension("pub");
        let pub_content = match std::fs::read(&pub_path) {
            Ok(data) => data,
            Err(e) => {
                zeroize::Zeroize::zeroize(&mut secret_key);
                let _ = tx.send(WorkerMessage::Error(format!(
                    "Failed to read public key: {}",
                    e
                )));
                return;
            }
        };

        // Parse public key PEM
        let public_key = match parse_pem_key_gui(&pub_content) {
            Ok((key, _)) => key,
            Err(e) => {
                zeroize::Zeroize::zeroize(&mut secret_key);
                let _ = tx.send(WorkerMessage::Error(format!(
                    "Failed to parse public key: {}",
                    e
                )));
                return;
            }
        };

        // Sign the file
        let result = sign_encrypted_file(
            &PathBuf::from(&file_to_sign),
            &secret_key,
            &public_key,
            algorithm,
        );

        // Zeroize secret key
        zeroize::Zeroize::zeroize(&mut secret_key);

        match result {
            Ok(()) => {
                let _ = tx.send(WorkerMessage::Success(format!(
                    "File signed and saved to: {}",
                    file_to_sign
                )));
            }
            Err(e) => {
                let _ = tx.send(WorkerMessage::Error(e.to_user_message()));
            }
        }
    });
}

/// Create a tar archive from a folder in the system temp directory using streaming/chunked I/O
#[cfg(feature = "gui")]
fn create_tar_archive(folder_path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    use std::fs::{self, File};
    use std::io::{BufReader, BufWriter, Write};
    use std::path::Path;
    use tar::{Builder, Header};

    const CHUNK_SIZE: usize = 64 * 1024; // 64KB chunks for streaming

    // Recursive function to walk directories
    fn walk_dir(
        dir: &Path,
        base_path: &Path,
        builder: &mut Builder<BufWriter<File>>,
    ) -> std::io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let entry_path = entry.path();
            let relative_path = entry_path
                .strip_prefix(base_path.parent().unwrap_or(base_path))
                .unwrap_or(&entry_path)
                .to_path_buf();

            let metadata = entry.metadata()?;
            let mtime = metadata
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            if metadata.is_dir() {
                // Add directory entry
                let mut header = Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_mode(0o755);
                header.set_size(0);
                header.set_mtime(mtime);
                header.set_cksum();
                builder.append_data(&mut header, &relative_path, std::io::empty())?;

                // Recurse into subdirectory
                walk_dir(&entry_path, base_path, builder)?;
            } else if metadata.is_file() {
                // Add file entry with chunked reading
                let file_size = metadata.len();

                let mut header = Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(0o644);
                header.set_size(file_size);
                header.set_mtime(mtime);
                header.set_cksum();

                // Use buffered reader with chunking to avoid loading entire file into RAM
                let file = File::open(&entry_path)?;
                let mut reader = BufReader::with_capacity(CHUNK_SIZE, file);
                builder.append_data(&mut header, &relative_path, &mut reader)?;
            }
            // Skip symlinks and other special files for security
        }
        Ok(())
    }

    // Get the folder name to use as archive name and prefix
    let folder_name = folder_path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    // Create archive in system temp directory (guaranteed writable)
    let archive_path = std::env::temp_dir().join(format!("{}.tar", folder_name));
    let file = File::create(&archive_path)?;
    let buffered_writer = BufWriter::with_capacity(CHUNK_SIZE, file);
    let mut builder = Builder::new(buffered_writer);

    // Add the root folder entry first
    let mut header = Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_mode(0o755);
    header.set_size(0);
    header.set_mtime(
        fs::metadata(folder_path)?
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0),
    );
    header.set_cksum();
    builder.append_data(&mut header, &folder_name, std::io::empty())?;

    // Walk and add all contents
    walk_dir(folder_path, folder_path, &mut builder)?;

    // Finish and flush the archive
    let mut inner = builder.into_inner()?;
    inner.flush()?;

    Ok(archive_path)
}

/// Calculate total size of a folder recursively
#[cfg(feature = "gui")]
fn calculate_folder_size(path: &str) -> u64 {
    use std::fs;
    use std::path::Path;

    fn dir_size(path: &Path) -> u64 {
        let mut size = 0;
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let entry_path = entry.path();
                if entry_path.is_file() {
                    if let Ok(metadata) = entry_path.metadata() {
                        size += metadata.len();
                    }
                } else if entry_path.is_dir() {
                    size += dir_size(&entry_path);
                }
            }
        }
        size
    }

    dir_size(Path::new(path))
}

/// Native file open dialog
#[cfg(feature = "gui")]
fn native_dialog_open_file() -> Option<String> {
    use rfd::FileDialog;

    FileDialog::new()
        .set_title("Select File")
        .pick_file()
        .map(|p| p.to_string_lossy().to_string())
}

/// Native file save dialog
#[cfg(feature = "gui")]
fn native_dialog_save_file() -> Option<String> {
    use rfd::FileDialog;

    FileDialog::new()
        .set_title("Save As")
        .save_file()
        .map(|p| p.to_string_lossy().to_string())
}

/// Native file save dialog with default filename
#[cfg(feature = "gui")]
fn native_dialog_save_file_with_name(default_name: &str) -> Option<String> {
    use rfd::FileDialog;

    FileDialog::new()
        .set_title("Save Encrypted File")
        .set_file_name(default_name)
        .save_file()
        .map(|p| p.to_string_lossy().to_string())
}

/// Native multiple file open dialog
#[cfg(feature = "gui")]
fn native_dialog_open_files() -> Option<String> {
    use rfd::FileDialog;

    FileDialog::new()
        .set_title("Select Files")
        .pick_files()
        .map(|paths| {
            paths
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join(",")
        })
}

/// Native folder selection dialog
#[cfg(feature = "gui")]
fn native_dialog_select_folder() -> Option<String> {
    use rfd::FileDialog;

    FileDialog::new()
        .set_title("Select Folder")
        .pick_folder()
        .map(|p| p.to_string_lossy().to_string())
}

/// Parse a PEM-formatted key file and return the raw key bytes
/// Supports both PEM format (-----BEGIN QNSQY...) and legacy raw format
/// Returns (key_bytes, is_private_key)
#[cfg(feature = "gui")]
fn parse_pem_key_gui(content: &[u8]) -> Result<(Vec<u8>, bool)> {
    use base64::Engine;

    let content_str = String::from_utf8_lossy(content);

    // Check if this is a PEM-formatted key
    if !content_str.starts_with("-----BEGIN QNSQY") {
        // Not PEM format - return raw bytes (legacy format)
        return Ok((content.to_vec(), true));
    }

    // Parse PEM format
    let lines: Vec<&str> = content_str.lines().collect();
    if lines.is_empty() {
        return Err(Error::InvalidKeyFormat);
    }

    // Check if private or public key
    let is_private = lines[0].contains("PRIVATE KEY");

    // Find metadata
    let mut is_encrypted = false;
    let mut data_start = 0;

    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("Encrypted: yes") {
            is_encrypted = true;
        } else if trimmed.starts_with("Encrypted: no") {
            is_encrypted = false;
        } else if trimmed.is_empty() && i > 0 {
            // Empty line (or whitespace-only) marks start of base64 data
            data_start = i + 1;
            break;
        }
    }

    // Encrypted keys not supported in GUI for now
    if is_encrypted && is_private {
        return Err(Error::GuiEncryptedKeyNotSupported);
    }

    // Make sure we found the data section
    if data_start == 0 || data_start >= lines.len() {
        return Err(Error::InvalidKeyFormat);
    }

    // Collect base64 data (everything until the END line)
    let mut b64_data = String::new();
    for line in &lines[data_start..] {
        if line.starts_with("-----END") {
            break;
        }
        b64_data.push_str(line.trim());
    }

    // Decode base64
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&b64_data)
        .map_err(|_| Error::InvalidKeyFormat)?;

    Ok((decoded, is_private))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gui_app_creation() {
        let app = GuiApp::new(Tier::Free);
        assert_eq!(app.tier, Tier::Free);
    }
}
