//! SIEM (Security Information and Event Management) export
//!
//! Provides audit log export in industry-standard formats:
//! - CEF (Common Event Format) for ArcSight, Splunk, QRadar
//! - JSON for Elasticsearch, custom integrations
//! - Syslog (RFC 5424) for traditional SIEM systems
//!
//! # Usage
//!
//! ```ignore
//! use qnsqy_core::audit::siem::{SiemExporter, ExportFormat};
//!
//! let exporter = SiemExporter::new(ExportFormat::Cef);
//! let entries = logger.read_all()?;
//! let output = exporter.export(&entries)?;
//! ```
//!
//! # CEF Format
//!
//! CEF (Common Event Format) is an industry standard from ArcSight.
//! Format: `CEF:Version|DeviceVendor|DeviceProduct|DeviceVersion|DeviceEventClassID|Name|Severity|Extension`
//!
//! # JSON Format
//!
//! JSON export provides detailed structured data suitable for
//! Elasticsearch, Splunk JSON input, or custom analysis.

use super::log::{AuditAction, AuditEntry};
use crate::error::Result;
use chrono::DateTime;
use serde::{Deserialize, Serialize};

/// SIEM export format
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// Common Event Format (ArcSight)
    Cef,
    /// JSON Lines format (one JSON object per line)
    JsonLines,
    /// Pretty-printed JSON array
    JsonPretty,
    /// Syslog RFC 5424 format
    Syslog,
}

/// CEF severity levels (0-10)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CefSeverity {
    /// 0-3: Low (informational)
    Low = 3,
    /// 4-6: Medium (warning)
    Medium = 5,
    /// 7-8: High (error)
    High = 8,
    /// 9-10: Very High (critical)
    VeryHigh = 10,
}

impl CefSeverity {
    /// Get severity for an audit action
    #[allow(deprecated)]
    fn for_action(action: AuditAction) -> Self {
        match action {
            // Critical security events
            AuditAction::WrongPassword
            | AuditAction::RateLimited
            | AuditAction::VerifyFailed
            | AuditAction::DebuggerDetected
            | AuditAction::IntegrityFailed => Self::High,

            // Failures
            AuditAction::EncryptFailed | AuditAction::DecryptFailed => Self::Medium,

            // Normal operations
            _ => Self::Low,
        }
    }
}

/// JSON export structure for audit entries
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonAuditEntry {
    /// Entry sequence number
    pub sequence: u64,
    /// ISO 8601 timestamp
    pub timestamp: String,
    /// Unix timestamp (seconds)
    pub timestamp_unix: u64,
    /// Action type (string)
    pub action: String,
    /// Action category
    pub category: String,
    /// Human-readable description
    pub description: String,
    /// Whether this is security-relevant
    pub security_event: bool,
    /// File identifier (hashed, hex)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_id: Option<String>,
    /// Additional details
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
    /// Previous entry hash (hex)
    pub prev_hash: String,
    /// Device/product info
    pub source: SourceInfo,
}

/// Source information for SIEM events
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceInfo {
    /// Product name
    pub product: String,
    /// Product version
    pub version: String,
    /// Vendor name
    pub vendor: String,
}

impl Default for SourceInfo {
    fn default() -> Self {
        Self {
            product: "QNSQY".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            vendor: "QNSQY".to_string(),
        }
    }
}

/// SIEM exporter
pub struct SiemExporter {
    format: ExportFormat,
    facility: u8, // Syslog facility (default: 13 = log audit)
    hostname: String,
}

impl SiemExporter {
    /// Create a new SIEM exporter
    pub fn new(format: ExportFormat) -> Self {
        let hostname = hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "localhost".to_string());

        Self {
            format,
            facility: 13, // LOG_AUDIT
            hostname,
        }
    }

    /// Set syslog facility
    pub fn with_facility(mut self, facility: u8) -> Self {
        self.facility = facility;
        self
    }

    /// Set hostname
    pub fn with_hostname(mut self, hostname: String) -> Self {
        self.hostname = hostname;
        self
    }

    /// Export audit entries to string
    pub fn export(&self, entries: &[AuditEntry]) -> Result<String> {
        match self.format {
            ExportFormat::Cef => self.export_cef(entries),
            ExportFormat::JsonLines => self.export_json_lines(entries),
            ExportFormat::JsonPretty => self.export_json_pretty(entries),
            ExportFormat::Syslog => self.export_syslog(entries),
        }
    }

    /// Export single entry
    pub fn export_entry(&self, entry: &AuditEntry) -> Result<String> {
        self.export(std::slice::from_ref(entry))
    }

    /// Export to CEF format
    fn export_cef(&self, entries: &[AuditEntry]) -> Result<String> {
        let mut output = String::new();

        for entry in entries {
            let cef_line = self.entry_to_cef(entry);
            output.push_str(&cef_line);
            output.push('\n');
        }

        Ok(output)
    }

    /// Convert single entry to CEF
    #[allow(deprecated)]
    fn entry_to_cef(&self, entry: &AuditEntry) -> String {
        let severity = CefSeverity::for_action(entry.action);
        let event_class_id = self.action_to_event_id(entry.action);
        let name = entry.action.description();

        // CEF extension fields
        let mut ext = Vec::new();

        // Timestamp
        let ts = DateTime::from_timestamp(entry.timestamp as i64, 0)
            .unwrap_or_else(|| DateTime::from_timestamp(0, 0).unwrap());
        ext.push(format!("rt={}", ts.timestamp_millis()));

        // Sequence number
        ext.push(format!("cn1={}", entry.sequence));
        ext.push("cn1Label=SequenceNumber".to_string());

        // File hash if present
        if let Some(hash) = &entry.file_hash {
            ext.push(format!("fileHash={}", hex::encode(hash)));
        }

        // Details if present
        if let Some(details) = &entry.details {
            // Escape CEF special characters
            let escaped = details
                .replace('\\', "\\\\")
                .replace('=', "\\=")
                .replace('\n', "\\n");
            ext.push(format!("msg={}", escaped));
        }

        // Previous hash for chain integrity
        ext.push(format!("cs1={}", hex::encode(entry.prev_hash)));
        ext.push("cs1Label=PrevHash".to_string());

        // Device action (outcome)
        let outcome = match entry.action {
            AuditAction::EncryptComplete | AuditAction::DecryptComplete | AuditAction::Verify => {
                "success"
            }
            AuditAction::EncryptFailed
            | AuditAction::DecryptFailed
            | AuditAction::VerifyFailed
            | AuditAction::WrongPassword => "failure",
            _ => "unknown",
        };
        ext.push(format!("outcome={}", outcome));

        // Format: CEF:Version|DeviceVendor|DeviceProduct|DeviceVersion|DeviceEventClassID|Name|Severity|Extension
        format!(
            "CEF:0|QNSQY|QNSQY|{}|{}|{}|{}|{}",
            env!("CARGO_PKG_VERSION"),
            event_class_id,
            name,
            severity as u8,
            ext.join(" ")
        )
    }

    /// Map action to CEF event class ID
    #[allow(deprecated)]
    fn action_to_event_id(&self, action: AuditAction) -> u32 {
        match action {
            AuditAction::EncryptStart => 1001,
            AuditAction::EncryptComplete => 1002,
            AuditAction::EncryptFailed => 1003,
            AuditAction::DecryptStart => 2001,
            AuditAction::DecryptComplete => 2002,
            AuditAction::DecryptFailed => 2003,
            AuditAction::WrongPassword => 3001,
            AuditAction::RateLimited => 3002,
            AuditAction::Shred => 4001,
            AuditAction::KeyGen => 5001,
            AuditAction::KeyImport => 5002,
            AuditAction::KeyExport => 5003,
            AuditAction::Sign => 6001,
            AuditAction::Verify => 6002,
            AuditAction::VerifyFailed => 6003,
            AuditAction::AppStart => 7001,
            AuditAction::AppShutdown => 7002,
            AuditAction::DebuggerDetected => 8001,
            AuditAction::IntegrityFailed => 8002,
            AuditAction::Rekey => 9001,
            AuditAction::BatchEncrypt => 1010,
            AuditAction::BatchDecrypt => 2010,
            AuditAction::SecretSplit => 5010,
            AuditAction::SecretCombine => 5011,
        }
    }

    /// Export to JSON Lines format
    fn export_json_lines(&self, entries: &[AuditEntry]) -> Result<String> {
        let mut output = String::new();

        for entry in entries {
            let json_entry = self.entry_to_json(entry);
            let line = serde_json::to_string(&json_entry)
                .map_err(|_| crate::error::Error::CryptoInternal)?;
            output.push_str(&line);
            output.push('\n');
        }

        Ok(output)
    }

    /// Export to pretty JSON format
    fn export_json_pretty(&self, entries: &[AuditEntry]) -> Result<String> {
        let json_entries: Vec<JsonAuditEntry> =
            entries.iter().map(|e| self.entry_to_json(e)).collect();

        serde_json::to_string_pretty(&json_entries).map_err(|_| crate::error::Error::CryptoInternal)
    }

    /// Convert entry to JSON structure
    fn entry_to_json(&self, entry: &AuditEntry) -> JsonAuditEntry {
        let ts = DateTime::from_timestamp(entry.timestamp as i64, 0)
            .unwrap_or_else(|| DateTime::from_timestamp(0, 0).unwrap());

        JsonAuditEntry {
            sequence: entry.sequence,
            timestamp: ts.to_rfc3339(),
            timestamp_unix: entry.timestamp,
            action: format!("{:?}", entry.action),
            category: self.action_category(entry.action),
            description: entry.action.description().to_string(),
            security_event: entry.action.is_security_relevant(),
            file_id: entry.file_hash.map(|h| hex::encode(h)),
            details: entry.details.clone(),
            prev_hash: hex::encode(entry.prev_hash),
            source: SourceInfo::default(),
        }
    }

    /// Get category for an action
    #[allow(deprecated)]
    fn action_category(&self, action: AuditAction) -> String {
        match action {
            AuditAction::EncryptStart
            | AuditAction::EncryptComplete
            | AuditAction::EncryptFailed
            | AuditAction::BatchEncrypt => "encryption",

            AuditAction::DecryptStart
            | AuditAction::DecryptComplete
            | AuditAction::DecryptFailed
            | AuditAction::BatchDecrypt => "decryption",

            AuditAction::WrongPassword
            | AuditAction::RateLimited
            | AuditAction::DebuggerDetected
            | AuditAction::IntegrityFailed => "security",

            AuditAction::KeyGen
            | AuditAction::KeyImport
            | AuditAction::KeyExport
            | AuditAction::Rekey
            | AuditAction::SecretSplit
            | AuditAction::SecretCombine => "key-management",

            AuditAction::Sign | AuditAction::Verify | AuditAction::VerifyFailed => "signature",

            AuditAction::Shred => "shred",

            AuditAction::AppStart | AuditAction::AppShutdown => "application",
        }
        .to_string()
    }

    /// Export to Syslog RFC 5424 format
    fn export_syslog(&self, entries: &[AuditEntry]) -> Result<String> {
        let mut output = String::new();

        for entry in entries {
            let syslog_line = self.entry_to_syslog(entry);
            output.push_str(&syslog_line);
            output.push('\n');
        }

        Ok(output)
    }

    /// Convert entry to Syslog RFC 5424
    fn entry_to_syslog(&self, entry: &AuditEntry) -> String {
        let severity = CefSeverity::for_action(entry.action);
        let priority = (self.facility as u16) * 8 + self.severity_to_syslog(severity);

        let ts = DateTime::from_timestamp(entry.timestamp as i64, 0)
            .unwrap_or_else(|| DateTime::from_timestamp(0, 0).unwrap());

        let msg = if let Some(details) = &entry.details {
            format!("{} - {}", entry.action.description(), details)
        } else {
            entry.action.description().to_string()
        };

        // RFC 5424 format
        // <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
        format!(
            "<{}>1 {} {} QNSQY - {} [qnsqy@0 seq=\"{}\" action=\"{:?}\"] {}",
            priority,
            ts.to_rfc3339(),
            self.hostname,
            self.action_to_event_id(entry.action),
            entry.sequence,
            entry.action,
            msg
        )
    }

    /// Map CEF severity to syslog severity
    fn severity_to_syslog(&self, severity: CefSeverity) -> u16 {
        match severity {
            CefSeverity::Low => 6,      // Informational
            CefSeverity::Medium => 4,   // Warning
            CefSeverity::High => 3,     // Error
            CefSeverity::VeryHigh => 2, // Critical
        }
    }
}

/// Export options for CLI
#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// Output format
    pub format: ExportFormat,
    /// Start timestamp (Unix seconds)
    pub since: Option<u64>,
    /// End timestamp (Unix seconds)
    pub until: Option<u64>,
    /// Only security events
    pub security_only: bool,
    /// Maximum entries
    pub limit: Option<usize>,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            format: ExportFormat::JsonLines,
            since: None,
            until: None,
            security_only: false,
            limit: None,
        }
    }
}

impl ExportOptions {
    /// Create options for CEF export
    pub fn cef() -> Self {
        Self {
            format: ExportFormat::Cef,
            ..Default::default()
        }
    }

    /// Create options for JSON export
    pub fn json() -> Self {
        Self {
            format: ExportFormat::JsonPretty,
            ..Default::default()
        }
    }

    /// Create options for syslog export
    pub fn syslog() -> Self {
        Self {
            format: ExportFormat::Syslog,
            ..Default::default()
        }
    }

    /// Set time range
    pub fn time_range(mut self, since: Option<u64>, until: Option<u64>) -> Self {
        self.since = since;
        self.until = until;
        self
    }

    /// Filter to security events only
    pub fn security_events_only(mut self) -> Self {
        self.security_only = true;
        self
    }

    /// Limit number of entries
    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Filter and export entries
    pub fn export(&self, entries: &[AuditEntry]) -> Result<String> {
        let mut filtered: Vec<AuditEntry> = entries
            .iter()
            .filter(|e| {
                // Time range filter
                if let Some(since) = self.since {
                    if e.timestamp < since {
                        return false;
                    }
                }
                if let Some(until) = self.until {
                    if e.timestamp > until {
                        return false;
                    }
                }
                // Security filter
                if self.security_only && !e.action.is_security_relevant() {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        // Apply limit
        if let Some(limit) = self.limit {
            filtered.truncate(limit);
        }

        let exporter = SiemExporter::new(self.format);
        exporter.export(&filtered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry() -> AuditEntry {
        AuditEntry {
            sequence: 1,
            timestamp: 1704067200, // 2024-01-01 00:00:00 UTC
            action: AuditAction::EncryptComplete,
            file_hash: Some([0xab; 32]),
            details: Some("test.txt".to_string()),
            prev_hash: [0; 32],
        }
    }

    #[test]
    fn test_cef_export() {
        let exporter = SiemExporter::new(ExportFormat::Cef);
        let entry = sample_entry();
        let output = exporter.export(&[entry]).unwrap();

        assert!(output.starts_with("CEF:0|QNSQY|QNSQY|"));
        assert!(output.contains("Encryption completed"));
        assert!(output.contains("outcome=success"));
    }

    #[test]
    fn test_json_export() {
        let exporter = SiemExporter::new(ExportFormat::JsonLines);
        let entry = sample_entry();
        let output = exporter.export(&[entry]).unwrap();

        assert!(output.contains("\"action\":\"EncryptComplete\""));
        assert!(output.contains("\"category\":\"encryption\""));
    }

    #[test]
    fn test_syslog_export() {
        let exporter = SiemExporter::new(ExportFormat::Syslog);
        let entry = sample_entry();
        let output = exporter.export(&[entry]).unwrap();

        assert!(output.contains("QNSQY"));
        assert!(output.contains("Encryption completed"));
    }

    #[test]
    fn test_security_filter() {
        let entries = vec![
            AuditEntry {
                sequence: 1,
                timestamp: 1704067200,
                action: AuditAction::EncryptComplete,
                file_hash: None,
                details: None,
                prev_hash: [0; 32],
            },
            AuditEntry {
                sequence: 2,
                timestamp: 1704067201,
                action: AuditAction::WrongPassword,
                file_hash: None,
                details: None,
                prev_hash: [1; 32],
            },
        ];

        let options = ExportOptions::json().security_events_only();
        let output = options.export(&entries).unwrap();

        // Should only contain the security event
        assert!(output.contains("WrongPassword"));
        assert!(!output.contains("EncryptComplete"));
    }
}
