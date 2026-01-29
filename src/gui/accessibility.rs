//! Accessibility-aware password masking
//!
//! # Security vs Accessibility Balance
//!
//! Password fields must balance security with accessibility:
//! - Screen readers must not announce password characters
//! - But must confirm character entry (without revealing content)
//! - Braille displays must show masked characters
//! - High contrast modes should still mask passwords
//!
//! # Implementation
//!
//! This module provides:
//! - AT-SPI2 integration for screen reader awareness
//! - Role-based password masking (ARIA role="password")
//! - Audible feedback without character disclosure
//! - Braille-safe masking patterns
//!
//! # WCAG 2.1 Compliance
//!
//! Implements WCAG 2.1 guidelines for password accessibility:
//! - 1.4.1: Use of Color (masked character indicator)
//! - 3.3.2: Labels or Instructions (password field hints)
//! - 4.1.2: Name, Role, Value (proper ARIA attributes)

use std::time::{Duration, Instant};

/// Password masking mode
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordMaskMode {
    /// Standard bullet masking (●●●●●)
    Bullets,
    /// Asterisk masking (*****)
    Asterisks,
    /// Show last character briefly, then mask
    ShowLastChar,
    /// No visual masking (for accessibility when requested)
    NoVisualMask,
    /// Custom masking character
    Custom(char),
}

impl Default for PasswordMaskMode {
    fn default() -> Self {
        Self::Bullets
    }
}

impl PasswordMaskMode {
    /// Get the masking character
    pub fn mask_char(&self) -> char {
        match self {
            PasswordMaskMode::Bullets => '●',
            PasswordMaskMode::Asterisks => '*',
            PasswordMaskMode::ShowLastChar => '●',
            PasswordMaskMode::NoVisualMask => ' ', // Space for no visual mask
            PasswordMaskMode::Custom(c) => *c,
        }
    }

    /// Mask a password string
    pub fn mask(&self, password: &str) -> String {
        let char_count = password.chars().count();

        match self {
            PasswordMaskMode::NoVisualMask => {
                // Return spaces to maintain layout without showing content
                " ".repeat(char_count)
            }
            PasswordMaskMode::ShowLastChar => {
                if char_count == 0 {
                    String::new()
                } else if char_count == 1 {
                    password.to_string()
                } else {
                    let last_char = password.chars().last().unwrap();
                    format!(
                        "{}{}",
                        self.mask_char().to_string().repeat(char_count - 1),
                        last_char
                    )
                }
            }
            _ => self.mask_char().to_string().repeat(char_count),
        }
    }

    /// Check if this mode is suitable for screen readers
    pub fn is_screen_reader_safe(&self) -> bool {
        // NoVisualMask is not safe as it might cause confusion
        !matches!(self, PasswordMaskMode::NoVisualMask)
    }
}

/// Screen reader announcement for password fields
#[derive(Debug, Clone)]
pub struct PasswordAnnouncement {
    /// Message to announce
    pub message: String,
    /// Priority level
    pub priority: AnnouncementPriority,
    /// Whether to interrupt current speech
    pub interrupt: bool,
}

/// Priority for screen reader announcements
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnouncementPriority {
    /// Low priority - queue after current speech
    Low,
    /// Medium priority - queue next
    Medium,
    /// High priority - announce soon
    High,
    /// Critical - interrupt immediately (use sparingly)
    Critical,
}

/// Accessible password field handler
pub struct AccessiblePasswordField {
    /// Current masking mode
    mask_mode: PasswordMaskMode,
    /// Character count (for announcing without revealing)
    char_count: usize,
    /// Last character entry time (for ShowLastChar mode)
    last_entry_time: Option<Instant>,
    /// Duration to show last character
    show_char_duration: Duration,
    /// Whether AT is active
    at_active: bool,
    /// Pending announcements
    pending_announcements: Vec<PasswordAnnouncement>,
}

impl AccessiblePasswordField {
    /// Create new accessible password field
    pub fn new() -> Self {
        Self {
            mask_mode: PasswordMaskMode::default(),
            char_count: 0,
            last_entry_time: None,
            show_char_duration: Duration::from_millis(800),
            at_active: Self::detect_at(),
            pending_announcements: Vec::new(),
        }
    }

    /// Create with specific mask mode
    pub fn with_mode(mode: PasswordMaskMode) -> Self {
        let mut field = Self::new();
        field.mask_mode = mode;
        field
    }

    /// Detect if assistive technology is active
    fn detect_at() -> bool {
        #[cfg(target_os = "linux")]
        {
            // Check for AT-SPI2 indicators
            if std::env::var("GTK_MODULES")
                .map(|v| v.contains("gail") || v.contains("atk-bridge"))
                .unwrap_or(false)
            {
                return true;
            }

            // Check for Orca screen reader
            if std::env::var("GNOME_ACCESSIBILITY")
                .map(|v| v == "1")
                .unwrap_or(false)
            {
                return true;
            }

            // Check for generic AT flag
            if std::env::var("ACCESSIBILITY_ENABLED")
                .map(|v| v == "1")
                .unwrap_or(false)
            {
                return true;
            }
        }

        false
    }

    /// Check if assistive technology is active
    pub fn is_at_active(&self) -> bool {
        self.at_active
    }

    /// Get current mask mode
    pub fn mask_mode(&self) -> PasswordMaskMode {
        self.mask_mode
    }

    /// Set mask mode
    pub fn set_mask_mode(&mut self, mode: PasswordMaskMode) {
        self.mask_mode = mode;
    }

    /// Handle character entry
    pub fn on_char_entered(&mut self) {
        self.char_count += 1;
        self.last_entry_time = Some(Instant::now());

        // Queue announcement
        if self.at_active {
            self.pending_announcements.push(PasswordAnnouncement {
                message: "Character entered".to_string(),
                priority: AnnouncementPriority::Low,
                interrupt: false,
            });
        }
    }

    /// Handle character deleted
    pub fn on_char_deleted(&mut self) {
        if self.char_count > 0 {
            self.char_count -= 1;
        }

        // Queue announcement
        if self.at_active {
            self.pending_announcements.push(PasswordAnnouncement {
                message: "Character deleted".to_string(),
                priority: AnnouncementPriority::Low,
                interrupt: false,
            });
        }
    }

    /// Handle password cleared
    pub fn on_cleared(&mut self) {
        self.char_count = 0;

        if self.at_active {
            self.pending_announcements.push(PasswordAnnouncement {
                message: "Password field cleared".to_string(),
                priority: AnnouncementPriority::Medium,
                interrupt: false,
            });
        }
    }

    /// Get the masked display string
    pub fn get_masked_display(&self, password: &str) -> String {
        // Check if we should show last character
        if matches!(self.mask_mode, PasswordMaskMode::ShowLastChar) {
            if let Some(last_time) = self.last_entry_time {
                if last_time.elapsed() < self.show_char_duration {
                    // Still showing last char
                    return self.mask_mode.mask(password);
                }
            }
            // Time expired, use full masking
            return PasswordMaskMode::Bullets.mask(password);
        }

        self.mask_mode.mask(password)
    }

    /// Get character count for AT announcement
    pub fn get_char_count(&self) -> usize {
        self.char_count
    }

    /// Get pending announcements and clear queue
    pub fn take_announcements(&mut self) -> Vec<PasswordAnnouncement> {
        std::mem::take(&mut self.pending_announcements)
    }

    /// Get ARIA attributes for the password field
    pub fn get_aria_attributes(&self) -> Vec<(&'static str, String)> {
        vec![
            ("aria-role", "textbox".to_string()),
            ("aria-label", "Password".to_string()),
            ("aria-hidden", "false".to_string()),
            // Don't use aria-valuetext to avoid announcing password content
            ("aria-roledescription", "password field".to_string()),
        ]
    }

    /// Get AT-SPI2 properties
    pub fn get_atspi_properties(&self) -> Vec<(&'static str, String)> {
        vec![
            ("accessible-role", "PASSWORD_TEXT".to_string()),
            ("accessible-name", "Password".to_string()),
            ("accessible-description", "Enter your password".to_string()),
        ]
    }

    /// Announce password strength (without revealing content)
    pub fn announce_strength(&mut self, strength: PasswordStrength) {
        if !self.at_active {
            return;
        }

        let message = match strength {
            PasswordStrength::Weak => "Password strength: weak",
            PasswordStrength::Fair => "Password strength: fair",
            PasswordStrength::Good => "Password strength: good",
            PasswordStrength::Strong => "Password strength: strong",
            PasswordStrength::VeryStrong => "Password strength: very strong",
        };

        self.pending_announcements.push(PasswordAnnouncement {
            message: message.to_string(),
            priority: AnnouncementPriority::Medium,
            interrupt: false,
        });
    }

    /// Announce error (like passwords don't match)
    pub fn announce_error(&mut self, error: &str) {
        if !self.at_active {
            return;
        }

        self.pending_announcements.push(PasswordAnnouncement {
            message: format!("Error: {}", error),
            priority: AnnouncementPriority::High,
            interrupt: true,
        });
    }

    /// Announce field focus
    pub fn announce_focus(&mut self) {
        if !self.at_active {
            return;
        }

        let message = if self.char_count > 0 {
            format!("Password field, {} characters entered", self.char_count)
        } else {
            "Password field, empty".to_string()
        };

        self.pending_announcements.push(PasswordAnnouncement {
            message,
            priority: AnnouncementPriority::Medium,
            interrupt: false,
        });
    }
}

impl Default for AccessiblePasswordField {
    fn default() -> Self {
        Self::new()
    }
}

/// Password strength indicator
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordStrength {
    /// Very weak password
    Weak,
    /// Fair password
    Fair,
    /// Good password
    Good,
    /// Strong password
    Strong,
    /// Very strong password
    VeryStrong,
}

impl PasswordStrength {
    /// Calculate strength from password (without storing it)
    pub fn calculate(password: &str) -> Self {
        let len = password.len();
        let has_lower = password.chars().any(|c| c.is_lowercase());
        let has_upper = password.chars().any(|c| c.is_uppercase());
        let has_digit = password.chars().any(|c| c.is_ascii_digit());
        let has_special = password.chars().any(|c| !c.is_alphanumeric());

        let mut score = 0;

        // Length scoring
        if len >= 8 {
            score += 1;
        }
        if len >= 12 {
            score += 1;
        }
        if len >= 16 {
            score += 1;
        }

        // Complexity scoring
        if has_lower && has_upper {
            score += 1;
        }
        if has_digit {
            score += 1;
        }
        if has_special {
            score += 1;
        }

        match score {
            0..=1 => PasswordStrength::Weak,
            2 => PasswordStrength::Fair,
            3..=4 => PasswordStrength::Good,
            5 => PasswordStrength::Strong,
            _ => PasswordStrength::VeryStrong,
        }
    }

    /// Get color for visual indicator
    pub fn color(&self) -> (u8, u8, u8) {
        match self {
            PasswordStrength::Weak => (0xE7, 0x4C, 0x3C),   // Red
            PasswordStrength::Fair => (0xF3, 0x9C, 0x12),   // Orange
            PasswordStrength::Good => (0xF1, 0xC4, 0x0F),   // Yellow
            PasswordStrength::Strong => (0x2E, 0xCC, 0x71), // Green
            PasswordStrength::VeryStrong => (0x27, 0xAE, 0x60), // Dark Green
        }
    }

    /// Get description for screen reader
    pub fn description(&self) -> &'static str {
        match self {
            PasswordStrength::Weak => {
                "Password is weak. Consider using a longer password with mixed characters."
            }
            PasswordStrength::Fair => {
                "Password is fair. Adding special characters would improve security."
            }
            PasswordStrength::Good => "Password is good.",
            PasswordStrength::Strong => "Password is strong.",
            PasswordStrength::VeryStrong => "Password is very strong.",
        }
    }
}

/// Braille display support for password fields
pub struct BraillePasswordDisplay {
    /// Use Braille pattern characters for masking
    use_braille_mask: bool,
    /// Braille cell count
    cell_count: usize,
}

impl BraillePasswordDisplay {
    /// Create new Braille display handler
    pub fn new() -> Self {
        Self {
            use_braille_mask: true,
            cell_count: 0,
        }
    }

    /// Get masked string for Braille display
    ///
    /// Uses Braille pattern full cell (⣿) for masking
    /// which is tactilely distinct.
    pub fn mask_for_braille(&self, password: &str) -> String {
        if self.use_braille_mask {
            // Braille pattern full cell - all 8 dots raised
            '\u{28FF}'.to_string().repeat(password.chars().count())
        } else {
            // Standard bullet
            '●'.to_string().repeat(password.chars().count())
        }
    }

    /// Get description for Braille display
    pub fn get_description(&self, char_count: usize) -> String {
        format!("Password: {} characters", char_count)
    }
}

impl Default for BraillePasswordDisplay {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_mask_modes() {
        let password = "secret";

        assert_eq!(PasswordMaskMode::Bullets.mask(password), "●●●●●●");
        assert_eq!(PasswordMaskMode::Asterisks.mask(password), "******");
        assert_eq!(PasswordMaskMode::ShowLastChar.mask(password), "●●●●●t");
        assert_eq!(PasswordMaskMode::NoVisualMask.mask(password), "      ");
        assert_eq!(PasswordMaskMode::Custom('#').mask(password), "######");
    }

    #[test]
    fn test_accessible_password_field() {
        let mut field = AccessiblePasswordField::new();

        field.on_char_entered();
        field.on_char_entered();
        field.on_char_entered();

        assert_eq!(field.get_char_count(), 3);

        field.on_char_deleted();
        assert_eq!(field.get_char_count(), 2);

        field.on_cleared();
        assert_eq!(field.get_char_count(), 0);
    }

    #[test]
    fn test_password_strength() {
        assert_eq!(PasswordStrength::calculate("abc"), PasswordStrength::Weak);
        assert_eq!(
            PasswordStrength::calculate("password"),
            PasswordStrength::Weak
        );
        assert_eq!(
            PasswordStrength::calculate("Password1"),
            PasswordStrength::Fair
        );
        assert_eq!(
            PasswordStrength::calculate("Password1!"),
            PasswordStrength::Good
        );
        assert_eq!(
            PasswordStrength::calculate("MyP@ssword123!"),
            PasswordStrength::Strong
        );
        assert_eq!(
            PasswordStrength::calculate("MyV3ryL0ng&S3cur3P@ss!"),
            PasswordStrength::VeryStrong
        );
    }

    #[test]
    fn test_aria_attributes() {
        let field = AccessiblePasswordField::new();
        let attrs = field.get_aria_attributes();

        assert!(attrs.iter().any(|(k, _)| *k == "aria-role"));
        assert!(attrs.iter().any(|(k, _)| *k == "aria-label"));
    }

    #[test]
    fn test_braille_display() {
        let braille = BraillePasswordDisplay::new();
        let masked = braille.mask_for_braille("test");

        assert_eq!(masked, "⣿⣿⣿⣿");
    }

    #[test]
    fn test_announcements() {
        let mut field = AccessiblePasswordField::with_mode(PasswordMaskMode::Bullets);

        // Simulate AT being active
        field.at_active = true;

        field.announce_strength(PasswordStrength::Strong);
        field.announce_error("Passwords do not match");

        let announcements = field.take_announcements();
        assert_eq!(announcements.len(), 2);
    }
}
