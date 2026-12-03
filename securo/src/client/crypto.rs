use crypto_box::{
    aead::{Aead, OsRng},
    PublicKey, SecretKey,
};
use chacha20poly1305::{
    ChaCha20Poly1305,
    Nonce as ChaNonce,
    aead::{KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL_SAFE};
use ml_kem::{Encapsulate, array::Array};
use crypto_box::aead::rand_core::RngCore;
use std::time::{SystemTime, UNIX_EPOCH};
use crate::identity::{PinnedIdentity, stage1_transcript};
use crate::logger::linfo;

/// ML-KEM-1024 encapsulation key length (FIPS 203).
const ML_KEM_1024_ENCAPSULATION_KEY_SIZE: usize = 1568;
/// Must match the server's Stage 2 associated data.
const STAGE2_AAD: &[u8] = b"securo-v3-stage2";

/// Decode a 32-byte X25519 public key from base64.
fn decode_x25519(b64: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = BASE64_URL_SAFE.decode(b64)?;
    bytes
        .try_into()
        .map_err(|_| "X25519 public key must be 32 bytes".into())
}

/// Encrypted request: client includes session_id for O(1) server-side lookup
/// Used for all authenticated API calls after /api/auth
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EncryptedRequest {
    pub session_id: String,         // Client's session UUID - enables O(1) server lookup
    pub nonce: String,
    pub ciphertext: String,
    pub timestamp: i64,             // Unix timestamp (seconds) - for TTL validation
}

/// Encrypted response: all content is encrypted
/// Server responds with encrypted data that client must decrypt
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EncryptedResponse {
    pub nonce: String,
    pub ciphertext: String,
    pub signature: String,          // Ed25519 signature over (nonce || ciphertext)
    pub timestamp: i64,
}

/// Client crypto state.
///
/// The server's identity keys are pinned at construction: nothing the server sends can
/// change them, so a MITM cannot substitute its own keys even if it defeats TLS.
#[derive(Clone)]
pub struct SecuroClient {
    // X25519 keypair for the DH legs. Generated per instance and never persisted;
    // writing it to disk would cost forward secrecy.
    static_secret_key: SecretKey,
    static_public_key: PublicKey,

    // Pinned server identity (Ed25519 + ML-DSA-87).
    pinned: PinnedIdentity,

    // Established during the exchange.
    server_x25519_public: Option<PublicKey>,
    boot_c2s: Option<[u8; 32]>,
    boot_s2c: Option<[u8; 32]>,
    c2s_key: Option<[u8; 32]>,
    s2c_key: Option<[u8; 32]>,
    session_id: Option<String>,
    logger: crate::logger::LoggerHandle,
}

impl Drop for SecuroClient {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        // Leaving keys in freed memory is a gift to anyone dumping the process.
        for key in [&mut self.boot_c2s, &mut self.boot_s2c, &mut self.c2s_key, &mut self.s2c_key] {
            if let Some(bytes) = key.as_mut() {
                bytes.zeroize();
            }
        }
    }
}

/// What the client must send in Stage 2, produced by
/// [`SecuroClient::verify_stage1_and_encapsulate`].
#[derive(Debug, Clone)]
pub struct Stage2Material {
    pub ml_kem_ciphertext: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl SecuroClient {
    /// Create a client that trusts exactly this server identity.
    pub fn new(pinned: PinnedIdentity) -> Self {
        Self::new_with_logger(pinned, crate::logger::LoggerHandle::null())
    }

    /// Create a client with verbose logging enabled.
    pub fn new_with_verbose(pinned: PinnedIdentity) -> Self {
        Self::new_with_logger(pinned, crate::logger::LoggerHandle::tracing())
    }

    /// Create a client with a custom logger.
    pub fn new_with_logger(pinned: PinnedIdentity, logger: crate::logger::LoggerHandle) -> Self {
        let static_secret_key = SecretKey::generate(&mut OsRng);
        let static_public_key = static_secret_key.public_key();

        linfo!(logger, "Client X25519 keypair generated");

        Self {
            static_secret_key,
            static_public_key,
            pinned,
            server_x25519_public: None,
            boot_c2s: None,
            boot_s2c: None,
            c2s_key: None,
            s2c_key: None,
            session_id: None,
            logger,
        }
    }

    /// Set the session ID received from the exchange or from authentication.
    pub fn set_session_id(&mut self, session_id: String) {
        self.session_id = Some(session_id);
    }

    /// Get the session ID
    pub fn get_session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// Get the client's static X25519 public key as base64
    pub fn get_public_key_base64(&self) -> String {
        BASE64_URL_SAFE.encode(self.static_public_key.as_bytes())
    }

    /// Stage 2, part one: check Stage 1 against the pinned identity, then encapsulate.
    ///
    /// Both signatures must verify. The transcript covers every key in the Stage 1
    /// response, so once this returns the server's X25519 and ML-KEM keys are
    /// authenticated and the ML-KEM secret can only be recovered by the real server.
    pub fn verify_stage1_and_encapsulate(
        &mut self,
        server_x25519_public_b64: &str,
        server_ephemeral_public_b64: &str,
        server_ml_kem_public_b64: &str,
        signature_ed25519_b64: &str,
        signature_ml_dsa_b64: &str,
    ) -> Result<Stage2Material, Box<dyn std::error::Error>> {
        let server_static = decode_x25519(server_x25519_public_b64)?;
        let server_ephemeral = decode_x25519(server_ephemeral_public_b64)?;
        let server_ml_kem = BASE64_URL_SAFE.decode(server_ml_kem_public_b64)?;
        if server_ml_kem.len() != ML_KEM_1024_ENCAPSULATION_KEY_SIZE {
            return Err(format!(
                "server ML-KEM key has length {}, expected {}",
                server_ml_kem.len(),
                ML_KEM_1024_ENCAPSULATION_KEY_SIZE
            )
            .into());
        }

        let transcript = stage1_transcript(&server_static, &server_ephemeral, &server_ml_kem);
        self.pinned.verify(
            &transcript,
            &BASE64_URL_SAFE.decode(signature_ed25519_b64)?,
            &BASE64_URL_SAFE.decode(signature_ml_dsa_b64)?,
        )?;
        linfo!(self.logger, "Stage 1 verified against pinned Ed25519 + ML-DSA-87 identity");

        // POST-QUANTUM: encapsulate to the key we just authenticated.
        let encoded_ek = Array::try_from(server_ml_kem.as_slice())
            .map_err(|_| "invalid ML-KEM encapsulation key encoding")?;
        let server_ek = ml_kem::ml_kem_1024::EncapsulationKey::new(&encoded_ek)
            .map_err(|_| "invalid ML-KEM encapsulation key")?;
        let (kem_ciphertext, pq_shared_secret) = server_ek.encapsulate();

        let static_secret = x25519_dalek::StaticSecret::from(self.static_secret_key.to_bytes());
        let ephemeral_shared =
            static_secret.diffie_hellman(&x25519_dalek::PublicKey::from(server_ephemeral));
        let (boot_c2s, boot_s2c) =
            crate::kdf::bootstrap_keys(ephemeral_shared.as_bytes(), pq_shared_secret.as_slice());

        // Session keys follow from the same material, so there is nothing left to agree.
        let static_shared =
            static_secret.diffie_hellman(&x25519_dalek::PublicKey::from(server_static));
        let (c2s_key, s2c_key) = crate::kdf::session_keys(
            static_shared.as_bytes(),
            ephemeral_shared.as_bytes(),
            pq_shared_secret.as_slice(),
        );

        // Key confirmation: proves to the server that we derived the same bootstrap key.
        let cipher = ChaCha20Poly1305::new_from_slice(&boot_c2s)
            .map_err(|_| "invalid bootstrap key length")?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let confirmation = serde_json::json!({"protocol": "securo-v3"}).to_string();
        let ciphertext = cipher
            .encrypt(
                &ChaNonce::from(nonce_bytes),
                Payload { msg: confirmation.as_bytes(), aad: STAGE2_AAD },
            )
            .map_err(|_| "bootstrap encryption failed")?;

        self.server_x25519_public = Some(PublicKey::from(server_static));
        self.boot_c2s = Some(boot_c2s);
        self.boot_s2c = Some(boot_s2c);
        self.c2s_key = Some(c2s_key);
        self.s2c_key = Some(s2c_key);

        Ok(Stage2Material {
            ml_kem_ciphertext: BASE64_URL_SAFE.encode(kem_ciphertext.as_slice()),
            nonce: BASE64_URL_SAFE.encode(nonce_bytes),
            ciphertext: BASE64_URL_SAFE.encode(&ciphertext),
        })
    }

    /// Stage 2, part two: open the server's reply and keep the temporary token.
    pub fn finish_stage2(
        &mut self,
        nonce_b64: &str,
        ciphertext_b64: &str,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let boot_s2c = self
            .boot_s2c
            .ok_or("bootstrap key not derived - call verify_stage1_and_encapsulate first")?;

        let nonce_bytes = BASE64_URL_SAFE.decode(nonce_b64)?;
        let ciphertext = BASE64_URL_SAFE.decode(ciphertext_b64)?;
        if nonce_bytes.len() != 12 {
            return Err("invalid Stage 2 response nonce length".into());
        }
        let mut nonce_array = [0u8; 12];
        nonce_array.copy_from_slice(&nonce_bytes);

        let cipher = ChaCha20Poly1305::new_from_slice(&boot_s2c)
            .map_err(|_| "invalid bootstrap key length")?;
        let plaintext = cipher
            .decrypt(
                &ChaNonce::from(nonce_array),
                Payload { msg: ciphertext.as_ref(), aad: STAGE2_AAD },
            )
            .map_err(|_| "Stage 2 response decryption failed")?;

        let response: serde_json::Value = serde_json::from_slice(&plaintext)?;
        let temp_jwt = response
            .get("temp_jwt")
            .and_then(|v| v.as_str())
            .ok_or("missing temp_jwt in Stage 2 response")?
            .to_string();

        // The bootstrap keys have done their job.
        self.boot_c2s = None;
        self.boot_s2c = None;
        self.set_session_id(temp_jwt.clone());

        Ok(temp_jwt)
    }

    /// Encrypt a request with session_id sent in plaintext
    /// The session_id is not encrypted, allowing the server to route to correct session immediately
    /// The payload (including sensitive data) is encrypted
    pub fn encrypt_request(
        &self,
        session_id: &str,
        payload: serde_json::Value,
    ) -> Result<EncryptedRequest, Box<dyn std::error::Error>> {
        let c2s_key = self.c2s_key.as_ref()
            .ok_or("Session key not derived - call decapsulate_kyber first")?;
        let cipher = ChaCha20Poly1305::new_from_slice(c2s_key)
            .map_err(|_| "Invalid session key length")?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
            
        let inner_payload = serde_json::json!({
            "payload": payload
        });

        let plaintext = serde_json::to_vec(&inner_payload)?;

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = ChaNonce::from(nonce_bytes);

        let ts_aad = now.to_le_bytes();
        let ciphertext = cipher.encrypt(&nonce, Payload {
            msg: plaintext.as_ref(),
            aad: &ts_aad,
        })
            .map_err(|_| "Encryption failed")?;

        Ok(EncryptedRequest {
            session_id: session_id.to_string(),
            nonce: BASE64_URL_SAFE.encode(nonce_bytes),
            ciphertext: BASE64_URL_SAFE.encode(&ciphertext),
            timestamp: now,
        })
    }

    /// Decrypt an encrypted response from the server
    pub fn decrypt_response(
        &self,
        response: &EncryptedResponse,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error>> {        
        // Reconstruct the message that was signed: nonce || timestamp || ciphertext
        let mut sig_message = Vec::new();
        sig_message.extend_from_slice(response.nonce.as_bytes());
        sig_message.extend_from_slice(b"||");
        sig_message.extend_from_slice(response.timestamp.to_string().as_bytes());
        sig_message.extend_from_slice(b"||");
        sig_message.extend_from_slice(response.ciphertext.as_bytes());

        // Verified against the pinned identity, so a server-supplied key is never trusted.
        let signature_bytes = BASE64_URL_SAFE.decode(&response.signature)?;
        self.pinned.verify_ed25519(&sig_message, &signature_bytes)?;
        
        // Validate response timestamp freshness (TTL validation)
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        
        let time_diff = (now - response.timestamp).abs();
        const TTL_WINDOW: i64 = 60;  // 60 second window for response freshness
        if time_diff > TTL_WINDOW {
            return Err(format!(
                "Response timestamp validation failed: time difference {} seconds exceeds TTL window of {} seconds",
                time_diff, TTL_WINDOW
            ).into());
        }

        let s2c_key = self.s2c_key.as_ref()
            .ok_or("Session key not derived")?;
        let cipher = ChaCha20Poly1305::new_from_slice(s2c_key)
            .map_err(|_| "Invalid session key length")?;

        let nonce_bytes = BASE64_URL_SAFE.decode(&response.nonce)?;
        let ciphertext = BASE64_URL_SAFE.decode(&response.ciphertext)?;

        if nonce_bytes.len() != 12 {
            return Err("Invalid nonce length for ChaCha20Poly1305".into());
        }

        let mut nonce_array = [0u8; 12];
        nonce_array.copy_from_slice(&nonce_bytes);
        let nonce = ChaNonce::from(nonce_array);
        let ts_aad = response.timestamp.to_le_bytes();
        let plaintext = cipher.decrypt(&nonce, Payload {
            msg: ciphertext.as_ref(),
            aad: &ts_aad,
        })
            .map_err(|_| "Decryption failed")?;

        let plaintext_str = String::from_utf8(plaintext)?;
        let response_payload: serde_json::Value = serde_json::from_str(&plaintext_str)?;

        Ok(response_payload)
    }
}

// No Default impl: a client without a pinned server identity cannot authenticate
// anything, and silently defaulting to "trust whatever arrives" is the bug this
// version exists to remove.
