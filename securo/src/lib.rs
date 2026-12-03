//! # Securo: Fully Post-Quantum Authenticated Channel
//!
//! Securo establishes an authenticated, encrypted channel between a client and a server.
//! Every link in the handshake has a post-quantum half, with classical crypto kept
//! alongside it: an attacker has to break both halves, so neither a weakness in a young
//! lattice scheme nor a quantum computer is enough on its own.
//!
//! ## Implementation Examples
//!
//! - [securoserv](https://github.com/louislafosse/securo/tree/main/securoserv): server
//! - [securoclient](https://github.com/louislafosse/securo/tree/main/securoclient): client
//! - `examples/authentication.rs`: the whole exchange in one process
//!
//! ## What each piece does
//!
//! | Purpose | Classical | Post-quantum |
//! |---|---|---|
//! | Key agreement | X25519 (static + ephemeral) | ML-KEM-1024 (FIPS 203) |
//! | Server authentication | Ed25519 | ML-DSA-87 (FIPS 204) |
//! | Derivation | HKDF-SHA256, per-direction keys | |
//! | Session AEAD | ChaCha20-Poly1305 | |
//! | Transport | TLS 1.3 with SPKI pinning | |
//!
//! ## Architecture
//!
//! - [`identity`]: the server's long-term hybrid signing identity and the pinned public half
//! - [`kdf`]: the one place both sides derive keys, so they cannot disagree
//! - [`server::crypto`] / [`client::crypto`]: handshake, session encryption, tokens
//! - [`server::pin`] / [`client::pin`]: TLS with certificate pinning
//! - [`tls::TlsMode`]: pinning modes (normal vs mutual TLS)
//!
//! ## Two-Stage Key Exchange
//!
//! **Stage 1**: the server sends its static X25519 key, a per-exchange ephemeral X25519
//! key and a per-exchange ML-KEM-1024 encapsulation key, with Ed25519 and ML-DSA-87
//! signatures over one transcript covering all three.
//!
//! **Stage 2**: the client verifies both signatures against its pinned keys, encapsulates
//! to the authenticated ML-KEM key, and proves it derived the same bootstrap key. The
//! server decapsulates, checks that proof, and returns a short-lived token.
//!
//! Security properties:
//! - The ML-KEM secret is authenticated as well as confidential, because the client
//!   encapsulates only to a key the pinned identity signed
//! - Forward secrecy from the per-exchange ephemeral X25519 and ML-KEM keypairs
//! - Stage binding through a server-held HMAC token, consumed on use so Stage 2 is one-shot
//! - Separate HKDF-derived keys per direction, so a response cannot be replayed as a request
//! - Key confirmation before a session exists, so a forged ML-KEM ciphertext creates nothing
//!
//! ## Trust anchor
//!
//! Clients pin [`identity::PinnedIdentity`] at construction and the server signs with the
//! matching [`identity::ServerIdentity`], loaded once per deployment. Nothing a server
//! sends can change which keys a client trusts, so an attacker who defeats TLS still
//! cannot impersonate the server. Keep `identity.key`: replacing it locks out every
//! client that pinned the old keys.
//!
//! Forward secrecy holds while the client's X25519 key lives and dies with the
//! `SecuroClient` instance. Persisting it to disk removes forward secrecy.
//!
//! ## Reverse engineering
//!
//! Release profiles use fat LTO, `panic = "abort"` and `strip`, and the security-critical
//! helpers are `#[inline(always)]`, so a release binary exports essentially no symbols to
//! hook by name. That raises the cost of tampering; it does not stop an attacker who
//! controls the process, since session keys necessarily exist in its memory. Session keys
//! are zeroized on drop. Treat a client as untrusted and enforce authorisation server-side.
//!
//! ## Quick Example
//!
//! ```ignore
//! // Server, once per deployment
//! let identity = ServerIdentity::load_or_create("identity.key")?;
//! let server = SecuroServ::new(identity);
//! let stage1 = server.perform_exchange_stage1()?;
//! let stage2 = server.perform_exchange_stage2(request)?;
//! let tokens = server.generate_token_pair(&session_uuid)?;
//!
//! // Client, with the server's public keys compiled in
//! let pinned = PinnedIdentity::from_pin_file(include_str!("identity.pub"))?;
//! let mut client = SecuroClient::new(pinned);
//! let material = client.verify_stage1_and_encapsulate(
//!     &stage1.server_x25519_public,
//!     &stage1.server_ephemeral_public,
//!     &stage1.server_ml_kem_public,
//!     &stage1.signature_ed25519,
//!     &stage1.signature_ml_dsa,
//! )?;
//! let temp_jwt = client.finish_stage2(&stage2.nonce, &stage2.ciphertext)?;
//! let encrypted = client.encrypt_request(&token, payload)?;
//! ```
//!
//! ## Documentation
//!
//! - `/docs/SECURITY_ARCHITECTURE.md`: cryptographic specifications
//! - `/docs/AUTHENTICATION_ARCHITECTURE.md`: protocol flow
//! - `examples/authentication.rs`: working implementation

pub mod identity;
pub mod kdf;
pub mod logger;
pub mod tls;

pub mod client {
    pub mod crypto;
    pub mod pin;
}

pub mod server {
    pub mod crypto;
    pub mod pin;
}
