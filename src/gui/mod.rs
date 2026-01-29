//! GUI implementation using Slint
//!
//! Provides a graphical user interface for QNSQY encryption operations.
//!
//! # Security Architecture
//!
//! The GUI uses an IPC (Inter-Process Communication) architecture for security:
//!
//! ```text
//! ┌─────────────────┐     stdin      ┌─────────────────┐
//! │   Slint GUI     │ ─────────────► │   CLI Backend   │
//! │   (frontend)    │   password     │   (sandboxed)   │
//! │                 │ ◄───────────── │                 │
//! │  No crypto keys │    progress    │  seccomp/mlock  │
//! └─────────────────┘                └─────────────────┘
//! ```
//!
//! ## Security Benefits
//!
//! 1. **Password isolation**: Password is piped directly to CLI stdin, never stored
//!    in Slint's internal buffers beyond the brief moment of user input.
//!
//! 2. **Sandboxed crypto**: The CLI backend runs with seccomp (Linux) or sandbox_init
//!    (macOS), blocking network access during encryption/decryption.
//!
//! 3. **Memory isolation**: GUI and backend are separate processes. A GUI crash
//!    cannot leak crypto keys or passwords from the backend's address space.
//!
//! 4. **Clean separation**: GUI handles display only; all security-critical
//!    operations happen in the sandboxed backend process.
//!
//! 5. **Wayland preferred**: Wayland provides better isolation than X11.
//!    X11 security warnings are displayed when running on X11.
//!
//! 6. **Portal file dialogs**: Uses XDG Desktop Portal for sandboxed file access.
//!
//! 7. **Clipboard security**: Auto-clear clipboard after timeout, shorter timeout
//!    for sensitive data.
//!
//! ## Mandatory CLI Backend
//!
//! The CLI backend is REQUIRED for all crypto operations. If the `qnsqy` CLI
//! is not found (in PATH or same directory as GUI), crypto operations will
//! fail with a clear error message. This ensures 10/10 security parity with
//! CLI mode - all crypto happens in a sandboxed subprocess.
//!
//! [`SecretVec`]: crate::security::SecretVec
//! [`SecurePasswordHolder`]: password::SecurePasswordHolder

pub mod accessibility;
mod app;
pub mod backend;
pub mod clipboard;
#[cfg(unix)]
pub mod ipc;
pub mod memfd_secret;
mod password;
pub mod pinentry;
pub mod portal;
mod progress;
pub mod screenshot_block;
pub mod secure_attention;
pub mod wayland;
pub mod wayland_im;

pub use accessibility::{AccessiblePasswordField, PasswordMaskMode, PasswordStrength};
pub use app::{run_gui, GuiApp};
pub use clipboard::{ClipboardGuard, ClipboardPolicy, PasswordFieldClipboardBlocker, PasteResult};
#[cfg(unix)]
pub use ipc::{IpcClient, IpcRequest, IpcResponse, IpcServer};
pub use memfd_secret::{SecretMemory, SecretString};
pub use pinentry::{PinentryConfig, PinentryDialog, PinentryResult};
pub use portal::FileFilter;
pub use screenshot_block::ScreenshotBlocker;
pub use secure_attention::SecureAttentionSequence;
pub use wayland::DisplayServer;
pub use wayland_im::InputMethodIsolation;
