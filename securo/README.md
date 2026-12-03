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

## Prelude

**Read [Securoserv](https://github.com/louislafosse/securo/tree/main/securoserv) and [Securoclient](https://github.com/louislafosse/securo/tree/main/securoclient) for exact implementation of Securo.**

**Read this [Example of Implementation](https://github.com/louislafosse/securo/blob/main/securo/examples/authentication.rs) for a short and easy way to implement Securo.**

This crate provides the **cryptographic impl** for an authentication and communication
system. Every link in the handshake has a post-quantum half: X25519 + ML-KEM-1024 for key
agreement, Ed25519 + ML-DSA-87 for server authentication, HKDF-SHA256 derivation,
ChaCha20-Poly1305 for both the bootstrap and the session channel, and certificate pinning
underneath.

## Trust anchor

The server holds a long-term hybrid signing identity and clients pin its public half:

```rust
// Server, once per deployment. Writes identity.key and identity.pub.
let identity = ServerIdentity::load_or_create("identity.key")?;
let server = SecuroServ::new(identity);

// Client, with the server's public keys compiled in.
let pinned = PinnedIdentity::from_pin_file(include_str!("../identity.pub"))?;
let mut client = SecuroClient::new(pinned);
```

Both signatures over the Stage 1 transcript must verify, so an attacker who defeats TLS
still cannot impersonate the server. There is no first-use trust and no way for a server
to tell a client which key to trust.

Forward secrecy comes from the server's per-exchange ephemeral X25519 key and the
per-exchange ML-KEM keypair, combined with the client's X25519 key. That client key is
generated per `SecuroClient` and never written to disk; persisting it would remove
forward secrecy.

## [Crate Documentation](https://crates.io/crates/securo)

</br>

## [Security Architecture](https://github.com/louislafosse/securo/blob/main/docs/SECURITY_ARCHITECTURE.md)

</br>

## [Authentication Architecture](https://github.com/louislafosse/securo/blob/main/docs/AUTHENTICATION_ARCHITECTURE.md)

</br>

## [Build instructions for Server & Client](https://github.com/louislafosse/securo/blob/main/README.md)
