//! Key derivation shared by both sides of the handshake.
//!
//! Both peers call the same functions, so they cannot disagree about labels or input
//! order. Each direction gets its own key: with a single shared key, a server response
//! can be replayed back to the server as a client request.

use hkdf::Hkdf;
use sha2::Sha256;

/// Keys protecting Stage 2, before a session exists.
///
/// `dh` is X25519(client static, server ephemeral); `pq` is the ML-KEM-1024 secret the
/// client encapsulated to the server's *signed* ephemeral key. An attacker must break
/// both X25519 and ML-KEM to recover these.
#[inline(always)]
pub fn bootstrap_keys(dh: &[u8], pq: &[u8]) -> ([u8; 32], [u8; 32]) {
    derive(b"securo-v3-bootstrap", &[dh, pq], b"bootstrap-c2s", b"bootstrap-s2c")
}

/// Session keys, mixing the long-term DH, the ephemeral DH and the ML-KEM secret.
#[inline(always)]
pub fn session_keys(static_dh: &[u8], ephemeral_dh: &[u8], pq: &[u8]) -> ([u8; 32], [u8; 32]) {
    derive(
        b"securo-v3-session",
        &[static_dh, ephemeral_dh, pq],
        b"session-c2s",
        b"session-s2c",
    )
}

#[inline(always)]
fn derive(salt: &[u8], parts: &[&[u8]], c2s_info: &[u8], s2c_info: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut ikm = Vec::new();
    for part in parts {
        // Length-prefixed, so two different splits cannot produce the same input.
        ikm.extend_from_slice(&(part.len() as u64).to_le_bytes());
        ikm.extend_from_slice(part);
    }

    let hkdf = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    // expand only fails for absurd output lengths, which 32 bytes is not.
    hkdf.expand(c2s_info, &mut c2s).expect("32 bytes is a valid HKDF length");
    hkdf.expand(s2c_info, &mut s2c).expect("32 bytes is a valid HKDF length");
    (c2s, s2c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directions_and_stages_are_separated() {
        let (c2s, s2c) = bootstrap_keys(&[1u8; 32], &[2u8; 32]);
        assert_ne!(c2s, s2c, "a shared key would allow reflection");

        let (sc2s, ss2c) = session_keys(&[1u8; 32], &[3u8; 32], &[2u8; 32]);
        assert_ne!(sc2s, ss2c);
        assert_ne!(c2s, sc2s, "bootstrap and session keys must not collide");

        // Length prefixing: moving a byte across a boundary must change the output.
        let (a, _) = session_keys(&[0u8; 32], &[0u8; 31], &[0u8; 1]);
        let (b, _) = session_keys(&[0u8; 32], &[0u8; 1], &[0u8; 31]);
        assert_ne!(a, b);
    }
}
