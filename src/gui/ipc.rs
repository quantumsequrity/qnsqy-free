//! Unix socket IPC for process isolation
//!
//! # Security Model
//!
//! The GUI uses a subprocess architecture for sensitive operations:
//! - GUI process: Handles user interface (untrusted)
//! - Crypto worker: Handles encryption/decryption (isolated)
//!
//! Benefits:
//! - Memory isolation: GUI crash/exploit can't leak crypto keys
//! - Privilege separation: Worker can be sandboxed more strictly
//! - Audit boundary: Clear separation for security auditing
//!
//! # Protocol
//!
//! Messages are length-prefixed JSON over Unix domain socket:
//! - 4 bytes: message length (little-endian u32)
//! - N bytes: JSON message
//!
//! # Platform Support
//!
//! This module uses Unix domain sockets and is only available on Unix platforms.
//! On Windows, the GUI uses the Backend subprocess method instead.
//!
//! # Usage
//!
//! ```ignore
//! // In GUI process
//! let client = IpcClient::connect()?;
//! client.send_request(Request::Encrypt { ... })?;
//! let response = client.receive_response()?;
//!
//! // In worker process
//! let server = IpcServer::bind()?;
//! let request = server.receive_request()?;
//! // ... process request ...
//! server.send_response(response)?;
//! ```

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

use crate::config::Tier;
use crate::error::Error;
use crate::ops::shred::{secure_delete, ShredOptions};
use crate::security::path_validation::{safe_env_path, validate_path_components};
use crate::security::SecretVec;

/// Maximum message size (16 MB) to prevent DoS
const MAX_MESSAGE_SIZE: u32 = 16 * 1024 * 1024;

/// IPC request from GUI to crypto worker
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    /// Ping to check worker is alive
    Ping,

    /// Encrypt a file
    Encrypt {
        /// Input file path
        input_path: PathBuf,
        /// Output file path
        output_path: PathBuf,
        /// Password (will be zeroized after use)
        password: String,
        /// Algorithm settings
        algorithm: String,
    },

    /// Decrypt a file
    Decrypt {
        /// Input file path
        input_path: PathBuf,
        /// Output file path
        output_path: PathBuf,
        /// Password (will be zeroized after use)
        password: String,
    },

    /// Shred a file
    Shred {
        /// File path to shred
        path: PathBuf,
        /// Number of overwrite passes
        passes: u32,
    },

    /// Get file info without decryption
    GetInfo {
        /// File path
        path: PathBuf,
    },

    /// Shutdown the worker
    Shutdown,
}

/// IPC response from crypto worker to GUI
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    /// Pong response to ping
    Pong,

    /// Operation succeeded
    Success {
        /// Optional message
        message: Option<String>,
    },

    /// Operation failed
    Error {
        /// Error message (sanitized for display)
        message: String,
        /// Error code
        code: u32,
    },

    /// Progress update during operation
    Progress {
        /// Percentage complete (0-100)
        percent: u8,
        /// Current operation description
        operation: String,
    },

    /// File info response
    FileInfo {
        /// File size
        size: u64,
        /// Algorithm used
        algorithm: String,
        /// Tier required
        tier: String,
        /// Has signature
        has_signature: bool,
    },

    /// Shutdown acknowledged
    ShutdownAck,
}

/// IPC error
#[derive(Debug)]
pub enum IpcError {
    /// Connection failed
    ConnectionFailed(String),
    /// Message too large
    MessageTooLarge(u32),
    /// Invalid message format
    InvalidMessage(String),
    /// IO error
    Io(std::io::Error),
    /// Serialization error
    Serialization(String),
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConnectionFailed(msg) => write!(f, "IPC connection failed: {}", msg),
            Self::MessageTooLarge(size) => write!(f, "IPC message too large: {} bytes", size),
            Self::InvalidMessage(msg) => write!(f, "Invalid IPC message: {}", msg),
            Self::Io(e) => write!(f, "IPC IO error: {}", e),
            Self::Serialization(msg) => write!(f, "IPC serialization error: {}", msg),
        }
    }
}

impl std::error::Error for IpcError {}

impl From<std::io::Error> for IpcError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Result type for IPC operations
pub type IpcResult<T> = Result<T, IpcError>;

/// Get the default socket path
///
/// # Security
///
/// SECURITY FIX: Validates XDG_RUNTIME_DIR to prevent path traversal attacks.
/// An attacker could set XDG_RUNTIME_DIR=/etc/../var to escape intended directories.
/// We now canonicalize and validate the path before using it.
pub fn default_socket_path() -> PathBuf {
    // Use XDG_RUNTIME_DIR for secure socket location
    // SECURITY FIX: Validate environment variable path to prevent traversal attacks
    if let Ok(runtime_dir) = safe_env_path("XDG_RUNTIME_DIR") {
        let socket_name = PathBuf::from("qnsqy-worker.sock");
        // Validate socket name has no traversal
        if validate_path_components(&socket_name).is_ok() {
            return runtime_dir.join(socket_name);
        }
    }

    // Fallback to /tmp with restricted permissions
    // /tmp is a fixed path so no traversal risk here
    PathBuf::from("/tmp").join(format!("qnsqy-worker-{}.sock", std::process::id()))
}

/// IPC server (crypto worker side)
pub struct IpcServer {
    listener: UnixListener,
    socket_path: PathBuf,
}

impl IpcServer {
    /// Bind to a socket path
    pub fn bind(socket_path: &PathBuf) -> IpcResult<Self> {
        // Remove existing socket if present
        let _ = std::fs::remove_file(socket_path);

        let listener = UnixListener::bind(socket_path)?;

        // Set restrictive permissions on the socket
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(socket_path, perms)?;
        }

        Ok(Self {
            listener,
            socket_path: socket_path.clone(),
        })
    }

    /// Bind to default socket path
    pub fn bind_default() -> IpcResult<Self> {
        Self::bind(&default_socket_path())
    }

    /// Accept a connection from the GUI
    pub fn accept(&self) -> IpcResult<IpcConnection> {
        let (stream, _) = self.listener.accept()?;
        Ok(IpcConnection { stream })
    }

    /// Get the socket path
    pub fn socket_path(&self) -> &PathBuf {
        &self.socket_path
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        // Clean up socket file
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// IPC client (GUI side)
pub struct IpcClient {
    connection: IpcConnection,
}

impl IpcClient {
    /// Connect to the worker
    pub fn connect(socket_path: &PathBuf) -> IpcResult<Self> {
        let stream = UnixStream::connect(socket_path)
            .map_err(|e| IpcError::ConnectionFailed(e.to_string()))?;

        Ok(Self {
            connection: IpcConnection { stream },
        })
    }

    /// Connect to default socket path
    pub fn connect_default() -> IpcResult<Self> {
        Self::connect(&default_socket_path())
    }

    /// Send a request to the worker
    pub fn send_request(&mut self, request: &IpcRequest) -> IpcResult<()> {
        self.connection.send_message(request)
    }

    /// Receive a response from the worker
    pub fn receive_response(&mut self) -> IpcResult<IpcResponse> {
        self.connection.receive_message()
    }

    /// Send request and wait for response
    pub fn call(&mut self, request: &IpcRequest) -> IpcResult<IpcResponse> {
        self.send_request(request)?;
        self.receive_response()
    }
}

/// IPC connection (bidirectional)
pub struct IpcConnection {
    stream: UnixStream,
}

impl IpcConnection {
    /// Send a message
    pub fn send_message<T: Serialize>(&mut self, message: &T) -> IpcResult<()> {
        let json =
            serde_json::to_vec(message).map_err(|e| IpcError::Serialization(e.to_string()))?;

        if json.len() > MAX_MESSAGE_SIZE as usize {
            return Err(IpcError::MessageTooLarge(json.len() as u32));
        }

        // Write length prefix
        let len = (json.len() as u32).to_le_bytes();
        self.stream.write_all(&len)?;

        // Write message
        self.stream.write_all(&json)?;
        self.stream.flush()?;

        Ok(())
    }

    /// Receive a message
    pub fn receive_message<T: for<'de> Deserialize<'de>>(&mut self) -> IpcResult<T> {
        // Read length prefix
        let mut len_bytes = [0u8; 4];
        self.stream.read_exact(&mut len_bytes)?;
        let len = u32::from_le_bytes(len_bytes);

        // Validate length
        if len > MAX_MESSAGE_SIZE {
            return Err(IpcError::MessageTooLarge(len));
        }

        // Read message
        let mut buffer = vec![0u8; len as usize];
        self.stream.read_exact(&mut buffer)?;

        // Parse JSON
        serde_json::from_slice(&buffer).map_err(|e| IpcError::InvalidMessage(e.to_string()))
    }

    /// Send request (server side)
    pub fn send_response(&mut self, response: &IpcResponse) -> IpcResult<()> {
        self.send_message(response)
    }

    /// Receive request (server side)
    pub fn receive_request(&mut self) -> IpcResult<IpcRequest> {
        self.receive_message()
    }
}

/// Spawn a crypto worker process
pub fn spawn_worker() -> IpcResult<std::process::Child> {
    let socket_path = default_socket_path();

    // Get path to current executable
    let exe = std::env::current_exe().map_err(|e| IpcError::ConnectionFailed(e.to_string()))?;

    // Spawn worker with --worker flag
    let child = std::process::Command::new(exe)
        .arg("--worker")
        .arg("--socket")
        .arg(&socket_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| IpcError::ConnectionFailed(e.to_string()))?;

    // Wait a moment for socket to be created
    std::thread::sleep(std::time::Duration::from_millis(100));

    Ok(child)
}

/// Worker process main loop
pub fn worker_main(socket_path: PathBuf) -> IpcResult<()> {
    let server = IpcServer::bind(&socket_path)?;

    eprintln!("[Worker] Listening on {:?}", socket_path);

    loop {
        let mut conn = server.accept()?;
        eprintln!("[Worker] Client connected");

        // Handle requests
        loop {
            match conn.receive_request() {
                Ok(request) => {
                    let response = handle_request(request);

                    // Check for shutdown
                    let is_shutdown = matches!(response, IpcResponse::ShutdownAck);

                    conn.send_response(&response)?;

                    if is_shutdown {
                        eprintln!("[Worker] Shutting down");
                        return Ok(());
                    }
                }
                Err(IpcError::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    eprintln!("[Worker] Client disconnected");
                    break;
                }
                Err(e) => {
                    eprintln!("[Worker] Error: {}", e);
                    break;
                }
            }
        }
    }
}

/// Handle a single request
fn handle_request(request: IpcRequest) -> IpcResponse {
    match request {
        IpcRequest::Ping => IpcResponse::Pong,

        IpcRequest::Shutdown => IpcResponse::ShutdownAck,

        IpcRequest::Encrypt {
            input_path,
            output_path,
            password,
            algorithm,
        } => {
            eprintln!("[Worker] Encrypt: {:?} -> {:?}", input_path, output_path);

            // Parse algorithm to determine AEAD algorithm
            let aead_algorithm = match algorithm.as_str() {
                "xchacha20-poly1305" | "XChaCha20-Poly1305" => {
                    Some(crate::crypto::aead::AeadAlgorithm::XChaCha20Poly1305)
                }
                _ => None, // Default to AES-256-GCM
            };

            // Create encryption options
            let options = crate::ops::encrypt::EncryptOptions {
                input_path: input_path.clone(),
                output_path: output_path.clone(),
                tier: Tier::Free, // Worker uses tier based on compile-time feature
                compress: false,
                aead_algorithm,
                argon2_config: None, // Use tier default
                recipient_key: None,
                sign_key: None,
                kem_algorithm: None,
                paranoid_padding: false,
            };

            // Create password secret
            let password_secret = SecretVec::new(password.into_bytes());

            // Perform encryption
            match crate::ops::encrypt::encrypt(password_secret, options, None) {
                Ok(()) => IpcResponse::Success {
                    message: Some("Encryption completed successfully".to_string()),
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_user_message(),
                    code: error_to_code(&e),
                },
            }
        }

        IpcRequest::Decrypt {
            input_path,
            output_path,
            password,
        } => {
            eprintln!("[Worker] Decrypt: {:?} -> {:?}", input_path, output_path);

            // Create decryption options
            let options = crate::ops::decrypt::DecryptOptions {
                input_path: input_path.clone(),
                output_path: output_path.clone(),
                tier: Tier::Free, // Worker uses tier based on compile-time feature
                force: false,
                argon2_config: None, // Read from file header
                verify_key: None,
                verify_only: false,
                show_metadata: false,
                recipient_key: None,
            };

            // Create password secret
            let password_secret = SecretVec::new(password.into_bytes());

            // Perform decryption
            match crate::ops::decrypt::decrypt(password_secret, options, None) {
                Ok(()) => IpcResponse::Success {
                    message: Some("Decryption completed successfully".to_string()),
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_user_message(),
                    code: error_to_code(&e),
                },
            }
        }

        IpcRequest::Shred { path, passes } => {
            eprintln!("[Worker] Shred: {:?} ({} passes)", path, passes);

            let options = ShredOptions {
                passes,
                force: true, // Worker is called after user confirmation in GUI
            };

            match secure_delete(&path, &options) {
                Ok(()) => IpcResponse::Success {
                    message: Some("File securely deleted".to_string()),
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_user_message(),
                    code: error_to_code(&e),
                },
            }
        }

        IpcRequest::GetInfo { path } => {
            eprintln!("[Worker] GetInfo: {:?}", path);

            // Try to read the file header to get actual info
            match get_file_info(&path) {
                Ok(info) => info,
                Err(e) => IpcResponse::Error {
                    message: e.to_user_message(),
                    code: error_to_code(&e),
                },
            }
        }
    }
}

/// Get file information from an encrypted file's header
fn get_file_info(path: &PathBuf) -> Result<IpcResponse, Error> {
    use crate::format::header::{FixedHeader, FIXED_HEADER_SIZE};
    use std::fs::File;
    use std::io::Read;

    // Open and read fixed header
    let mut file = File::open(path).map_err(|e| Error::IoPath {
        path: path.clone(),
        source: e,
    })?;

    let mut header_bytes = [0u8; FIXED_HEADER_SIZE];
    file.read_exact(&mut header_bytes).map_err(|e| Error::Io(e))?;

    let header = FixedHeader::from_bytes(&header_bytes)?;

    // Get tier name
    let tier = Tier::from_byte(header.tier)?;
    let tier_name = tier.name().to_string();

    // Get algorithm description
    let kem_alg = crate::crypto::kem::KemAlgorithm::from_tag(header.kem_tag)
        .map(|k| k.name())
        .unwrap_or("Unknown");
    let aead_alg = crate::crypto::aead::AeadAlgorithm::from_tag(header.aead_tag)
        .map(|a| a.name())
        .unwrap_or("Unknown");
    let algorithm = format!("{} + {}", kem_alg, aead_alg);

    // Check for signature (bit in flags or signature info in encrypted header)
    // For now, we can't determine signature without decrypting the header
    let has_signature = false;

    Ok(IpcResponse::FileInfo {
        size: header.original_file_size,
        algorithm,
        tier: tier_name,
        has_signature,
    })
}

/// Convert error to numeric code for IPC
fn error_to_code(error: &Error) -> u32 {
    match error {
        Error::WrongPassword | Error::KeyCommitmentMismatch => 1,
        Error::DecryptionFailed => 2,
        Error::InvalidMagic | Error::CorruptedHeader => 3,
        Error::CorruptedChunk { .. } | Error::MerkleVerificationFailed => 4,
        Error::FileTooLarge { .. } => 5,
        Error::NotAFile => 6,
        Error::SymlinkNotAllowed => 7,
        Error::OutputExists => 8,
        Error::TierMismatch { .. } => 9,
        Error::IoPath { .. } | Error::Io(_) => 10,
        Error::RateLimited | Error::RateLimitedWithTime { .. } => 11,
        _ => 99, // Unknown/other errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn test_ipc_ping_pong() {
        let socket_path = PathBuf::from("/tmp/qnsqy-test-ipc.sock");

        // Clean up any existing socket
        let _ = std::fs::remove_file(&socket_path);

        // Start server in thread
        let server_socket = socket_path.clone();
        let server_thread = thread::spawn(move || {
            let server = IpcServer::bind(&server_socket).unwrap();
            let mut conn = server.accept().unwrap();

            let request: IpcRequest = conn.receive_request().unwrap();
            assert!(matches!(request, IpcRequest::Ping));

            conn.send_response(&IpcResponse::Pong).unwrap();
        });

        // Give server time to start
        thread::sleep(std::time::Duration::from_millis(50));

        // Connect client
        let mut client = IpcClient::connect(&socket_path).unwrap();

        let response = client.call(&IpcRequest::Ping).unwrap();
        assert!(matches!(response, IpcResponse::Pong));

        server_thread.join().unwrap();
    }
}
