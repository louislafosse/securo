//! Long-term hybrid server identity: Ed25519 + ML-DSA-87 (FIPS 204).
//!
//! The server's identity keys must outlive the process. Generating them per boot, as
//! earlier versions did, leaves the client nothing to pin and makes the handshake
//! signature self-asserted, so TLS pinning becomes the only trust anchor.
//!
//! Both signatures are required. An attacker must break Ed25519 *and* ML-DSA to
//! impersonate the server, so a weakness in either scheme alone is not enough. ML-DSA
//! covers the quantum case; Ed25519 covers the case where this young ML-DSA
//! implementation turns out to be flawed.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL_SAFE};
use crypto_box::aead::{OsRng, rand_core::RngCore};
use ed25519_dalek::{Signer, Verifier};
use ml_dsa::{Keypair as _, MlDsa87, Signer as _, Verifier as _};
use sha2::{Digest, Sha256};

/// Bytes of a seed file: one 32-byte seed per scheme.
pub const IDENTITY_SEED_FILE_LEN: usize = 64;

const ED25519_PUBLIC_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;
/// ML-DSA-87 encoded verifying key length (FIPS 204).
pub const ML_DSA_87_PUBLIC_LEN: usize = 2592;

#[derive(Debug)]
pub enum IdentityError {
    BadSeedLength,
    BadKeyLength,
    BadSignatureEncoding,
    Ed25519VerifyFailed,
    MlDsaVerifyFailed,
    Io(String),
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityError::BadSeedLength => write!(f, "identity seed must be {IDENTITY_SEED_FILE_LEN} bytes"),
            IdentityError::BadKeyLength => write!(f, "pinned identity key has the wrong length"),
            IdentityError::BadSignatureEncoding => write!(f, "signature could not be decoded"),
            IdentityError::Ed25519VerifyFailed => write!(f, "Ed25519 signature verification failed"),
            IdentityError::MlDsaVerifyFailed => write!(f, "ML-DSA signature verification failed"),
            IdentityError::Io(e) => write!(f, "identity file error: {e}"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// Build the Stage 1 transcript that both signatures cover.
///
/// Every value the client must not let an attacker swap goes in here, under a version
/// tag so a signature can never be replayed into a different protocol revision.
#[inline(always)]
pub fn stage1_transcript(
    x25519_static: &[u8],
    x25519_ephemeral: &[u8],
    ml_kem_encapsulation_key: &[u8],
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"securo-v3-stage1");
    for part in [x25519_static, x25519_ephemeral, ml_kem_encapsulation_key] {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize().to_vec()
}

/// The server's secret identity. Load it once at start-up and keep it for the process.
pub struct ServerIdentity {
    ed25519: ed25519_dalek::SigningKey,
    ml_dsa: ml_dsa::SigningKey<MlDsa87>,
}

impl ServerIdentity {
    /// Derive both signing keys from a 64-byte seed (32 bytes per scheme).
    pub fn from_seed_bytes(seed: &[u8]) -> Result<Self, IdentityError> {
        if seed.len() != IDENTITY_SEED_FILE_LEN {
            return Err(IdentityError::BadSeedLength);
        }
        let mut ed_seed = [0u8; 32];
        ed_seed.copy_from_slice(&seed[..32]);
        let mut dsa_seed = ml_dsa::Seed::default();
        dsa_seed.copy_from_slice(&seed[32..]);

        Ok(Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(&ed_seed),
            ml_dsa: ml_dsa::SigningKey::<MlDsa87>::from_seed(&dsa_seed),
        })
    }

    /// Fresh random seeds. Persist them with [`ServerIdentity::load_or_create`] instead
    /// of calling this per boot, or clients have nothing stable to pin.
    pub fn generate() -> (Self, [u8; IDENTITY_SEED_FILE_LEN]) {
        let mut seed = [0u8; IDENTITY_SEED_FILE_LEN];
        OsRng.fill_bytes(&mut seed);
        let identity = Self::from_seed_bytes(&seed).expect("seed is the right length");
        (identity, seed)
    }

    /// Load the identity seed from `path`, creating it on first run with 0600 permissions.
    pub fn load_or_create(path: impl AsRef<std::path::Path>) -> Result<Self, IdentityError> {
        let path = path.as_ref();
        match std::fs::read(path) {
            Ok(seed) => Self::from_seed_bytes(&seed),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let (identity, seed) = Self::generate();
                write_private(path, &seed)?;
                let pin_path = path.with_extension("pub");
                std::fs::write(&pin_path, identity.public().to_pin_file())
                    .map_err(|e| IdentityError::Io(e.to_string()))?;
                tracing::warn!("Wrote the public keys to pin at {}", pin_path.display());
                tracing::warn!(
                    "Generated a new server identity at {}. Pin these public keys in your clients; \
                     replacing this file invalidates every pinned client.",
                    path.display()
                );
                Ok(identity)
            }
            Err(e) => Err(IdentityError::Io(e.to_string())),
        }
    }

    /// The public half, to be pinned into clients.
    pub fn public(&self) -> PinnedIdentity {
        PinnedIdentity {
            ed25519: self.ed25519.verifying_key(),
            ml_dsa: self.ml_dsa.verifying_key(),
        }
    }

    /// Sign a transcript with both schemes. Returns (Ed25519, ML-DSA).
    pub fn sign(&self, transcript: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let ed = self.ed25519.sign(transcript).to_bytes().to_vec();
        let dsa = self.ml_dsa.sign(transcript).encode().to_vec();
        (ed, dsa)
    }

    /// Sign with Ed25519 only, for session messages whose authenticity is already
    /// covered by the post-quantum session key through ChaCha20-Poly1305. Adding a
    /// 4.6 KiB ML-DSA signature to every response would buy nothing.
    pub fn sign_ed25519(&self, message: &[u8]) -> Vec<u8> {
        self.ed25519.sign(message).to_bytes().to_vec()
    }
}

fn write_private(path: &std::path::Path, seed: &[u8]) -> Result<(), IdentityError> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| IdentityError::Io(e.to_string()))?;
    file.write_all(seed).map_err(|e| IdentityError::Io(e.to_string()))?;
    file.sync_all().map_err(|e| IdentityError::Io(e.to_string()))
}

/// The server's public identity, as pinned into a client binary.
#[derive(Clone)]
pub struct PinnedIdentity {
    ed25519: ed25519_dalek::VerifyingKey,
    ml_dsa: ml_dsa::VerifyingKey<MlDsa87>,
}

impl PinnedIdentity {
    /// Rebuild from the two public keys a client has pinned.
    pub fn from_public_bytes(ed25519: &[u8], ml_dsa: &[u8]) -> Result<Self, IdentityError> {
        if ed25519.len() != ED25519_PUBLIC_LEN || ml_dsa.len() != ML_DSA_87_PUBLIC_LEN {
            return Err(IdentityError::BadKeyLength);
        }
        let ed_array: [u8; ED25519_PUBLIC_LEN] =
            ed25519.try_into().map_err(|_| IdentityError::BadKeyLength)?;
        let mut encoded = ml_dsa::EncodedVerifyingKey::<MlDsa87>::default();
        encoded.copy_from_slice(ml_dsa);

        Ok(Self {
            ed25519: ed25519_dalek::VerifyingKey::from_bytes(&ed_array)
                .map_err(|_| IdentityError::BadKeyLength)?,
            ml_dsa: ml_dsa::VerifyingKey::<MlDsa87>::decode(&encoded),
        })
    }

    /// Parse the base64 form produced by [`PinnedIdentity::to_base64`].
    pub fn from_base64(ed25519_b64: &str, ml_dsa_b64: &str) -> Result<Self, IdentityError> {
        let ed = BASE64_URL_SAFE.decode(ed25519_b64.trim()).map_err(|_| IdentityError::BadKeyLength)?;
        let dsa = BASE64_URL_SAFE.decode(ml_dsa_b64.trim()).map_err(|_| IdentityError::BadKeyLength)?;
        Self::from_public_bytes(&ed, &dsa)
    }

    /// (Ed25519, ML-DSA) public keys, base64url without padding.
    pub fn to_base64(&self) -> (String, String) {
        (
            BASE64_URL_SAFE.encode(self.ed25519.as_bytes()),
            BASE64_URL_SAFE.encode(self.ml_dsa.encode()),
        )
    }

    /// Serialise both public keys for pinning: one base64 line per scheme.
    ///
    /// Write this next to the server, ship it with the client, and `include_str!` it.
    /// Hand-copying 3.5 KiB of base64 is how pins end up wrong.
    pub fn to_pin_file(&self) -> String {
        let (ed, ml_dsa) = self.to_base64();
        format!("{ed}\n{ml_dsa}\n")
    }

    /// Parse the two-line form produced by [`PinnedIdentity::to_pin_file`].
    pub fn from_pin_file(contents: &str) -> Result<Self, IdentityError> {
        let mut lines = contents.lines().filter(|l| !l.trim().is_empty());
        let ed = lines.next().ok_or(IdentityError::BadKeyLength)?;
        let ml_dsa = lines.next().ok_or(IdentityError::BadKeyLength)?;
        Self::from_base64(ed, ml_dsa)
    }

    /// Verify both signatures over `transcript`. Both must pass.
    #[inline(always)]
    pub fn verify(
        &self,
        transcript: &[u8],
        ed25519_sig: &[u8],
        ml_dsa_sig: &[u8],
    ) -> Result<(), IdentityError> {
        if ed25519_sig.len() != ED25519_SIGNATURE_LEN {
            return Err(IdentityError::BadSignatureEncoding);
        }
        let ed_array: [u8; ED25519_SIGNATURE_LEN] = ed25519_sig
            .try_into()
            .map_err(|_| IdentityError::BadSignatureEncoding)?;
        self.ed25519
            .verify(transcript, &ed25519_dalek::Signature::from_bytes(&ed_array))
            .map_err(|_| IdentityError::Ed25519VerifyFailed)?;

        let mut encoded = ml_dsa::EncodedSignature::<MlDsa87>::default();
        if ml_dsa_sig.len() != encoded.len() {
            return Err(IdentityError::BadSignatureEncoding);
        }
        encoded.copy_from_slice(ml_dsa_sig);
        let signature = ml_dsa::Signature::<MlDsa87>::decode(&encoded)
            .ok_or(IdentityError::BadSignatureEncoding)?;
        self.ml_dsa
            .verify(transcript, &signature)
            .map_err(|_| IdentityError::MlDsaVerifyFailed)?;

        Ok(())
    }

    /// Verify an Ed25519-only signature (session responses, see
    /// [`ServerIdentity::sign_ed25519`]).
    #[inline(always)]
    pub fn verify_ed25519(&self, message: &[u8], signature: &[u8]) -> Result<(), IdentityError> {
        if signature.len() != ED25519_SIGNATURE_LEN {
            return Err(IdentityError::BadSignatureEncoding);
        }
        let array: [u8; ED25519_SIGNATURE_LEN] = signature
            .try_into()
            .map_err(|_| IdentityError::BadSignatureEncoding)?;
        self.ed25519
            .verify(message, &ed25519_dalek::Signature::from_bytes(&array))
            .map_err(|_| IdentityError::Ed25519VerifyFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_signature_round_trip() {
        let (identity, seed) = ServerIdentity::generate();
        let transcript = stage1_transcript(&[1u8; 32], &[2u8; 32], &[3u8; 1568]);
        let (ed_sig, dsa_sig) = identity.sign(&transcript);

        let (ed_b64, dsa_b64) = identity.public().to_base64();
        let pinned = PinnedIdentity::from_base64(&ed_b64, &dsa_b64).expect("parse pinned keys");
        pinned.verify(&transcript, &ed_sig, &dsa_sig).expect("both signatures verify");

        // The same seed must rebuild the same identity, or persistence is pointless.
        let reloaded = ServerIdentity::from_seed_bytes(&seed).expect("reload");
        assert_eq!(reloaded.public().to_base64(), identity.public().to_base64());
    }

    #[test]
    fn a_forged_half_is_rejected() {
        let (identity, _) = ServerIdentity::generate();
        let (other, _) = ServerIdentity::generate();
        let transcript = stage1_transcript(&[1u8; 32], &[2u8; 32], &[3u8; 1568]);

        let (good_ed, good_dsa) = identity.sign(&transcript);
        let (bad_ed, bad_dsa) = other.sign(&transcript);
        let pinned = identity.public();

        assert!(pinned.verify(&transcript, &good_ed, &good_dsa).is_ok());
        // Breaking either scheme alone must not be enough.
        assert!(pinned.verify(&transcript, &bad_ed, &good_dsa).is_err());
        assert!(pinned.verify(&transcript, &good_ed, &bad_dsa).is_err());
        // Nor may a signature move to a different transcript.
        let other_transcript = stage1_transcript(&[9u8; 32], &[2u8; 32], &[3u8; 1568]);
        assert!(pinned.verify(&other_transcript, &good_ed, &good_dsa).is_err());
    }
}
