<div align="center">

</div>

<div align="center">
  <img src="https://raw.githubusercontent.com/louislafosse/securo/refs/heads/main/docs/logo_def.png" alt="Securo Logo" width="500"/>

  <p><strong>Fully post-quantum end-to-end encryption, with classical crypto kept alongside as a hedge:
  </br>X25519 + ML-KEM-1024 (FIPS 203) key agreement, Ed25519 + ML-DSA-87 (FIPS 204) pinned server identity, ChaCha20-Poly1305 session AEAD, HKDF-SHA256 with per-direction keys, TLS 1.3 certificate pinning (SPKI based), replay protection.
  </br></br>Server and Client included using Actix &amp; Diesel Frameworks</strong></p>

  [![Crates.io](https://img.shields.io/crates/v/securo.svg)](https://crates.io/crates/securo)
  [![Documentation](https://docs.rs/securo/badge.svg)](https://docs.rs/securo)
</div>

## What it protects

A client and a server talking over a channel an attacker can record, intercept or proxy.
Every link in the handshake has a post-quantum half, so a recorded session stays
confidential against a future quantum attacker, and a live quantum attacker cannot
impersonate the server either.

Both halves of each hybrid must be broken to break the protocol. If ML-KEM or ML-DSA
turns out to be weak, X25519 and Ed25519 still stand, and the reverse also holds.

## Quick start

The client embeds the server's certificate and public identity keys at compile time, so
build the server and run it once before you build the client.

```bash
# macOS
brew install sqlite openssl
# Fedora
sudo dnf install -y sqlite-devel openssl

# 1. Build the server and generate its pinned certificate
cd securoserv
cargo build --release
bash ./scripts/gen-pinned-cert.sh

# 2. Start it. On first run it writes identity.key (private, keep it) and
#    identity.pub (the keys clients pin).
USE_TLS=true ./target/release/securoserv

# 3. Build and run the client, which bakes in cert.pem and identity.pub
cd ../securoclient
cargo build --release
./target/release/securoclient
```

Replacing `securoserv/identity.key` invalidates every client that pinned the old keys,
so back it up and ship the matching `identity.pub` with your clients.

## Handshake

**Stage 1**: the server sends its static X25519 key, a per-exchange ephemeral X25519 key
and a per-exchange ML-KEM-1024 encapsulation key, signed over a single transcript with
both Ed25519 and ML-DSA-87.

**Stage 2**: the client verifies both signatures against its pinned copies of those
identity keys, encapsulates to the ML-KEM key it just authenticated, and proves it
derived the same bootstrap key. The server replies with a short-lived token.

Session keys come from HKDF-SHA256 over two X25519 shared secrets and the ML-KEM secret,
split into separate client-to-server and server-to-client keys.

## [Crate Documentation](https://crates.io/crates/securo)

</br>

## [Security Architecture](./docs/SECURITY_ARCHITECTURE.md)

</br>

## [Authentication Architecture](./docs/AUTHENTICATION_ARCHITECTURE.md)
