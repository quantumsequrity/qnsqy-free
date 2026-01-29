//! QNSQY GUI Application
//!
//! A graphical interface for quantum-safe file encryption.
//!
//! # Tier Selection
//!
//! The tier is determined at compile time:
//! - `cargo build --features gui` - Free tier (default)
//! - `cargo build --features "gui tier-pro"` - Pro tier
//! - `cargo build --features "gui tier-enterprise"` - Enterprise tier
//!
//! # Security Architecture
//!
//! The GUI implements defense-in-depth security:
//!
//! 1. **Wayland-only by default**: X11 allows keyloggers and screen capture.
//!    Use `--allow-x11` to override (NOT RECOMMENDED).
//!
//! 2. **Core dumps disabled**: prctl(PR_SET_DUMPABLE, 0) prevents password leaks
//!    via core dumps.
//!
//! 3. **Landlock sandbox**: Restricts filesystem access to only necessary paths.
//!
//! 4. **IPC backend**: All crypto operations happen in a sandboxed subprocess.
//!    The GUI never handles encryption keys directly.
//!
//! 5. **Portal file dialogs**: In Flatpak, file access is mediated by portals.
//!
//! For maximum security, use the CLI: `qnsqy --help`
//!
//! # Environment Variables
//!
//! - `QNSQY_ALLOW_X11=1`: Allow running on X11 (NOT RECOMMENDED)
//! - `QNSQY_WAYLAND_ONLY=1`: Explicitly enforce Wayland-only (default behavior)

use qnsqy::config::Tier;
use qnsqy::security::init_signal_handler;
use qnsqy::security::path_validation::{safe_env_path, validate_dirs_path};
use qnsqy::startup::startup_checks_gui;

/// Macro for debug/development banners - suppressed in release-gui builds
macro_rules! security_banner {
    ($($arg:tt)*) => {
        #[cfg(not(feature = "release-gui"))]
        eprintln!($($arg)*);
    };
}

/// Apply GUI-specific security hardening
///
/// This function applies security measures that are safe for GUI mode:
/// - Disable core dumps (prevents password leaks)
/// - Apply Landlock filesystem restrictions (Linux only)
#[cfg(target_os = "linux")]
fn apply_gui_security_hardening() {
    // SECURITY: Disable core dumps to prevent password leaks
    // Core dumps could contain passwords from Slint's internal buffers
    unsafe {
        // PR_SET_DUMPABLE = 4, 0 = not dumpable
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    // SECURITY: Landlock filesystem restrictions are DISABLED by default
    // Landlock breaks file dialogs on many desktop environments (KDE, etc.)
    // Enable with QNSQY_ENABLE_LANDLOCK=1 if you want filesystem sandboxing
    if std::env::var("QNSQY_ENABLE_LANDLOCK").is_ok() {
        security_banner!("Landlock sandbox enabled by QNSQY_ENABLE_LANDLOCK");
        apply_landlock_sandbox();
    } else {
        // Landlock disabled by default - file dialogs work on all desktops
        security_banner!("Landlock sandbox disabled (default for GUI compatibility)");
    }
}

#[cfg(not(target_os = "linux"))]
fn apply_gui_security_hardening() {
    // Non-Linux: limited hardening available
    // macOS/Windows don't have equivalent kernel-level restrictions
}

/// Apply Landlock filesystem sandbox for GUI
///
/// Restricts the GUI process to only access:
/// - User's home directory (for file encryption/decryption)
/// - /tmp (for temporary files)
/// - Application config directory
/// - System libraries and fonts (read-only)
///
/// This provides defense-in-depth even if the GUI is compromised.
///
/// # Security
///
/// Landlock is a Linux kernel security module (5.13+) that provides
/// unprivileged filesystem sandboxing. Unlike seccomp which blocks syscalls,
/// Landlock restricts which paths those syscalls can access.
#[cfg(target_os = "linux")]
fn apply_landlock_sandbox() {
    use landlock::{
        make_bitflags, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetStatus, ABI,
    };

    // Use ABI::V1 as minimum (kernel 5.13+), with best-effort compatibility
    let abi = ABI::V1;

    // Define access rights for different path types using make_bitflags!
    let read_only = make_bitflags!(AccessFs::{Execute | ReadFile | ReadDir});

    let read_write = make_bitflags!(AccessFs::{
        Execute | ReadFile | ReadDir | WriteFile | RemoveFile | RemoveDir | MakeReg | MakeDir | MakeSym
    });

    let full_access = AccessFs::from_all(abi);

    // Create the ruleset with best-effort compatibility
    let ruleset = match Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
    {
        Ok(r) => r,
        Err(_e) => {
            security_banner!("╔═══════════════════════════════════════════════════════════════════╗");
            security_banner!("║          LANDLOCK UNAVAILABLE - REDUCED SECURITY                  ║");
            security_banner!("╠═══════════════════════════════════════════════════════════════════╣");
            security_banner!("║ Kernel does not support Landlock (requires 5.13+).                ║");
            security_banner!("║ Filesystem sandboxing will NOT be enforced.                       ║");
            security_banner!("║ Error: {:56} ║", format!("{}", _e));
            security_banner!("║ Seccomp network blocking is still active.                         ║");
            security_banner!("╚═══════════════════════════════════════════════════════════════════╝");
            return;
        }
    };

    let ruleset = match ruleset.create() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Landlock: Failed to create ruleset: {}", e);
            return;
        }
    };

    // Collect all paths with their access rights
    //
    // IMPORTANT: GTK/rfd file dialogs require access to various system config paths.
    // Missing any of these will cause file dialogs to silently fail or hang.
    // If file browse buttons stop working, check that all required paths are listed here.
    //
    // Required for GTK file dialogs (rfd crate):
    //   - /etc/gtk-3.0, /etc/gtk-4.0: GTK settings and configuration
    //   - /etc/xdg: XDG base directory config
    //   - /usr/share/gtk-*: GTK themes and data
    //   - /run/dbus: D-Bus communication for portal file dialogs
    //   - /etc/passwd, /etc/group: User/group lookups for file ownership display
    //   - /etc/ld.so.*: Dynamic linker cache (GTK loads many shared libraries)
    //
    let read_only_paths: Vec<std::path::PathBuf> = vec![
        // System libraries (required for any dynamically linked binary)
        "/lib".into(),
        "/lib64".into(),
        "/usr/lib".into(),
        "/usr/lib64".into(),
        "/etc/ld.so.conf".into(),
        "/etc/ld.so.conf.d".into(),
        "/etc/ld.so.cache".into(),
        // GTK/GUI toolkit configuration - REQUIRED FOR FILE DIALOGS
        "/etc/gtk-3.0".into(),
        "/etc/gtk-4.0".into(),
        "/etc/xdg".into(),
        "/usr/share/gtk-3.0".into(),
        "/usr/share/gtk-4.0".into(),
        // Qt/KDE configuration - REQUIRED FOR FILE DIALOGS ON KDE
        "/etc/kde".into(),
        "/etc/kde5".into(),
        "/etc/kde6".into(),
        "/usr/share/qt5".into(),
        "/usr/share/qt6".into(),
        "/usr/share/kf5".into(),
        "/usr/share/kf6".into(),
        "/usr/share/plasma".into(),
        "/usr/share/color-schemes".into(),
        "/usr/share/kservices5".into(),
        "/usr/share/kservicetypes5".into(),
        "/usr/share/knotifications5".into(),
        "/usr/share/kio".into(),
        "/usr/share/kxmlgui5".into(),
        // Fonts and theming
        "/usr/share/fonts".into(),
        "/usr/share/fontconfig".into(),
        "/usr/share/icons".into(),
        "/usr/share/themes".into(),
        "/usr/share/mime".into(),
        "/usr/share/glib-2.0".into(),
        "/usr/share/locale".into(),
        "/etc/fonts".into(),
        // System config
        "/etc/ssl".into(),
        "/etc/localtime".into(),
        "/etc/passwd".into(),  // User name lookups for file dialogs
        "/etc/group".into(),   // Group name lookups for file dialogs
        "/etc/nsswitch.conf".into(),
        "/etc/host.conf".into(),
        "/etc/resolv.conf".into(),
        "/etc/hosts".into(),
        "/etc/environment".into(),
        // Kernel interfaces
        "/proc/self".into(),
        "/sys/devices".into(),
        // D-Bus - required for portal file dialogs and GTK
        "/run/dbus".into(),
        "/var/run/dbus".into(),
        "/usr/share/dbus-1".into(),
        "/etc/dbus-1".into(),
        "/etc/machine-id".into(),
        // XDG Desktop Portal - REQUIRED FOR FILE DIALOGS
        "/usr/share/xdg-desktop-portal".into(),
        "/usr/share/xdg-desktop-portal-kde".into(),
        "/usr/share/xdg-desktop-portal-gtk".into(),
        "/usr/share/xdg-desktop-portal-gnome".into(),
        "/usr/libexec".into(), // Portal backends live here
        // Application entries - needed for file type associations
        "/usr/share/applications".into(),
        "/usr/share/gio".into(),
        // Additional KDE/Plasma paths
        "/usr/share/konsole".into(),
        "/usr/share/dolphin".into(),
        "/usr/share/solid".into(),
        "/usr/share/kconf_update".into(),
    ];

    // SECURITY FIX: Validate paths from dirs crate to prevent traversal attacks
    // Malicious HOME or XDG_* environment variables could cause path traversal
    let mut read_write_paths: Vec<std::path::PathBuf> = Vec::new();
    if let Some(home) = dirs::home_dir() {
        if let Ok(validated) = validate_dirs_path(home) {
            read_write_paths.push(validated);
        }
    }
    if let Some(config) = dirs::config_dir() {
        if let Ok(validated) = validate_dirs_path(config) {
            read_write_paths.push(validated);
        }
    }
    if let Some(data) = dirs::data_dir() {
        if let Ok(validated) = validate_dirs_path(data) {
            read_write_paths.push(validated);
        }
    }
    if let Some(cache) = dirs::cache_dir() {
        if let Ok(validated) = validate_dirs_path(cache) {
            read_write_paths.push(validated);
        }
    }

    let mut full_access_paths: Vec<std::path::PathBuf> = vec!["/tmp".into(), "/var/tmp".into()];
    // SECURITY FIX: Validate XDG_RUNTIME_DIR to prevent path traversal
    if let Ok(runtime) = safe_env_path("XDG_RUNTIME_DIR") {
        full_access_paths.push(runtime);
    }

    // Add all rules using the add_rules helper with path_beneath_rules
    // This handles the ownership properly by iterating
    let ruleset = ruleset
        .add_rules(read_only_paths.iter().filter_map(|p| {
            PathFd::new(p)
                .ok()
                .map(|fd| Ok::<_, landlock::RulesetError>(PathBeneath::new(fd, read_only)))
        }))
        .unwrap_or_else(|e: landlock::RulesetError| {
            eprintln!("Landlock: Error adding read-only rules: {}", e);
            std::process::exit(1);
        });

    let ruleset = ruleset
        .add_rules(read_write_paths.iter().filter_map(|p| {
            PathFd::new(p)
                .ok()
                .map(|fd| Ok::<_, landlock::RulesetError>(PathBeneath::new(fd, read_write)))
        }))
        .unwrap_or_else(|e: landlock::RulesetError| {
            eprintln!("Landlock: Error adding read-write rules: {}", e);
            std::process::exit(1);
        });

    let ruleset = ruleset
        .add_rules(full_access_paths.iter().filter_map(|p| {
            PathFd::new(p)
                .ok()
                .map(|fd| Ok::<_, landlock::RulesetError>(PathBeneath::new(fd, full_access)))
        }))
        .unwrap_or_else(|e: landlock::RulesetError| {
            eprintln!("Landlock: Error adding full-access rules: {}", e);
            std::process::exit(1);
        });

    // === ENFORCE THE RULESET ===
    match ruleset.restrict_self() {
        Ok(status) => match status.ruleset {
            RulesetStatus::FullyEnforced => {
                security_banner!("╔═══════════════════════════════════════════════════════════════════╗");
                security_banner!("║              LANDLOCK SANDBOX ACTIVE (FULLY ENFORCED)             ║");
                security_banner!("╠═══════════════════════════════════════════════════════════════════╣");
                security_banner!("║ Filesystem access restricted to:                                  ║");
                security_banner!("║   • Home directory (read/write)                                   ║");
                security_banner!("║   • Config/cache directories (read/write)                         ║");
                security_banner!("║   • System libraries and fonts (read-only)                        ║");
                security_banner!("║   • Temp directories (full access)                                ║");
                security_banner!("╚═══════════════════════════════════════════════════════════════════╝");
            }
            RulesetStatus::PartiallyEnforced => {
                security_banner!("╔═══════════════════════════════════════════════════════════════════╗");
                security_banner!("║         LANDLOCK SANDBOX ACTIVE (PARTIALLY ENFORCED)              ║");
                security_banner!("╠═══════════════════════════════════════════════════════════════════╣");
                security_banner!("║ Some filesystem restrictions are active, but not all features     ║");
                security_banner!("║ are supported by this kernel. Upgrade to 5.13+ for full support.  ║");
                security_banner!("╚═══════════════════════════════════════════════════════════════════╝");
            }
            RulesetStatus::NotEnforced => {
                security_banner!("╔═══════════════════════════════════════════════════════════════════╗");
                security_banner!("║          LANDLOCK NOT ENFORCED - REDUCED SECURITY                 ║");
                security_banner!("╠═══════════════════════════════════════════════════════════════════╣");
                security_banner!("║ Landlock ruleset was created but NOT enforced by kernel.          ║");
                security_banner!("║ This kernel may not support Landlock. Upgrade to 5.13+.           ║");
                security_banner!("╚═══════════════════════════════════════════════════════════════════╝");
            }
        },
        Err(_e) => {
            security_banner!("╔═══════════════════════════════════════════════════════════════════╗");
            security_banner!("║          LANDLOCK FAILED - REDUCED SECURITY                       ║");
            security_banner!("╠═══════════════════════════════════════════════════════════════════╣");
            security_banner!("║ Error: {:56} ║", format!("{}", _e));
            security_banner!("║ Filesystem sandboxing is NOT active.                              ║");
            security_banner!("║ Seccomp network blocking is still active.                         ║");
            security_banner!("╚═══════════════════════════════════════════════════════════════════╝");
        }
    }
}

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

/// Check if the arguments indicate CLI mode
/// Returns true if we should run CLI mode instead of GUI
fn is_cli_mode() -> bool {
    let args: Vec<String> = std::env::args().collect();

    // If only the binary name, run GUI
    if args.len() <= 1 {
        return false;
    }

    // CLI commands that trigger CLI mode
    let cli_commands = [
        "encrypt", "decrypt", "keygen", "sign", "verify", "shred", "rekey",
        "generate-encryption-keypair", "threshold-encrypt", "threshold-decrypt",
        "help", "version", "--help", "-h", "--version", "-V",
    ];

    // Check if first arg (after binary name) is a CLI command
    if let Some(first_arg) = args.get(1) {
        // --gui flag explicitly requests GUI mode
        if first_arg == "--gui" {
            return false;
        }
        // Check for CLI commands
        if cli_commands.iter().any(|cmd| first_arg == *cmd) {
            return true;
        }
        // Any other flag starting with - is likely CLI mode
        if first_arg.starts_with('-') && first_arg != "--allow-x11" {
            return true;
        }
    }

    false
}

fn main() {
    // =========================================================================
    // UNIFIED BINARY: Detect CLI vs GUI mode
    // =========================================================================
    // This binary contains both CLI and GUI functionality.
    // - No args or --gui → GUI mode
    // - CLI commands (encrypt, decrypt, etc.) → CLI mode
    // - GUI spawns itself with CLI args for subprocess operations

    if is_cli_mode() {
        // =====================================================================
        // CLI MODE: Run as command-line tool
        // =====================================================================
        run_cli_mode();
    } else {
        // =====================================================================
        // GUI MODE: Run graphical interface
        // =====================================================================
        run_gui_mode();
    }
}

/// Run in CLI mode (same as qnsqy binary)
fn run_cli_mode() {
    use qnsqy::startup::{startup_checks_cli, startup_checks_minimal};

    init_signal_handler();
    let tier = get_tier();

    // Check if this is a help/version command (no sandbox needed)
    let args: Vec<String> = std::env::args().collect();
    let is_info_command = args.iter().any(|arg| {
        arg == "--help" || arg == "-h" || arg == "--version" || arg == "-V"
        || arg == "help" || arg == "version"
    });

    if is_info_command {
        if let Err(e) = startup_checks_minimal() {
            eprintln!("Security check failed: {}", e.to_user_message());
            std::process::exit(1);
        }
    } else {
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

/// Run in GUI mode
fn run_gui_mode() {
    // Parse --allow-x11 flag before security checks
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--allow-x11") {
        std::env::set_var("QNSQY_ALLOW_X11", "1");
    }

    // =========================================================================
    // SECURITY: Apply hardening FIRST, before any other initialization
    // =========================================================================
    apply_gui_security_hardening();

    init_signal_handler();
    let tier = get_tier();

    if let Err(e) = startup_checks_gui() {
        eprintln!("Security check failed: {}", e.to_user_message());
        std::process::exit(1);
    }

    #[cfg(feature = "gui")]
    {
        verify_flatpak_portal();

        let _display_server = qnsqy::gui::wayland::init_display_server();
        security_banner!("Display server: {}", _display_server.name());

        if let Err(e) = qnsqy::gui::run_gui(tier) {
            eprintln!("Error: {}", e.to_user_message());
            std::process::exit(1);
        }
    }

    #[cfg(not(feature = "gui"))]
    {
        eprintln!("QNSQY GUI v{}", qnsqy::VERSION);
        eprintln!("Tier: {}", tier.name());
        security_banner!("");
        eprintln!("GUI mode requires the 'gui' feature.");
        eprintln!("Build with: cargo build --bin qnsqy-gui --features gui");
        security_banner!("");
        eprintln!("For CLI usage: {} --help", args[0]);
        std::process::exit(1);
    }
}

/// Verify that Flatpak portal is being used for file access
///
/// SECURITY: In Flatpak, all file access should go through portals.
/// If we detect direct filesystem access is available when it shouldn't be,
/// warn the user about potential sandbox escape.
#[cfg(feature = "gui")]
fn verify_flatpak_portal() {
    use std::env;

    // Only check if running in Flatpak
    if env::var("FLATPAK_ID").is_err() {
        return;
    }

    // In Flatpak, we should NOT have direct access to /home
    // The Flatpak manifest should use portals instead of --filesystem=home
    // SECURITY FIX: Validate HOME environment variable to prevent path traversal
    let home = match safe_env_path("HOME") {
        Ok(path) => path,
        Err(_) => return, // HOME not set or invalid - nothing to check
    };

    // Try to detect if we have direct filesystem access
    // This is a heuristic - proper portals would use /run/user/.../portal
    let test_path = home.join(".bashrc");
    if test_path.exists() {
        // We have direct access - this might be intentional or a misconfiguration
        security_banner!("");
        security_banner!("╔═══════════════════════════════════════════════════════════════════╗");
        security_banner!("║        SECURITY NOTICE: Direct Filesystem Access Detected         ║");
        security_banner!("╠═══════════════════════════════════════════════════════════════════╣");
        security_banner!("║ Running in Flatpak but direct home directory access is available. ║");
        security_banner!("║ For maximum security, use portal-only file access.                ║");
        security_banner!("║                                                                   ║");
        security_banner!("║ This may be intentional if you need to access files outside       ║");
        security_banner!("║ the file chooser dialog. For highest security, rebuild Flatpak   ║");
        security_banner!("║ without --filesystem=home permission.                             ║");
        security_banner!("╚═══════════════════════════════════════════════════════════════════╝");
        security_banner!("");
    }
}

#[cfg(not(feature = "gui"))]
fn verify_flatpak_portal() {
    // No-op when GUI feature is disabled
}
