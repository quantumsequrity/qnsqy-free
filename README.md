# QNSQY Free

Post-quantum encryption tool using ML-KEM-768 (Kyber) + X25519 hybrid key exchange.

## Features

- Hybrid post-quantum encryption (ML-KEM-768 + X25519)
- ChaCha20-Poly1305 authenticated encryption
- Argon2id key derivation
- File and folder encryption
- CLI and GUI interfaces

## Build

```bash
cargo build --release
```

## Binaries

Pre-built binaries in `binaries/`:
- Linux: CLI (`qnsqy-free`), GUI AppImage
- Windows: CLI (`qnsqy-free.exe`), GUI (`qnsqy-gui-free.exe`)

## Usage

```bash
# Encrypt with password
qnsqy encrypt -i file.txt -o file.qnsqy

# Decrypt
qnsqy decrypt -i file.qnsqy -o file.txt

# Generate keypair
qnsqy keygen -o mykey

# Encrypt with public key
qnsqy encrypt -i file.txt -o file.qnsqy -r mykey.pub
```

## License

Dual-licensed under Apache-2.0 OR MIT.
