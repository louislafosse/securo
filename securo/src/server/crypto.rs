use crypto_box::{
    PublicKey, SecretKey, aead::{Aead, OsRng}
};
use chacha20poly1305::{
    ChaCha20Poly1305,
    Nonce as ChaNonce,
    aead::{KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL_SAFE};
use std::collections::HashMap;
use std::sync::{
    Arc,
    RwLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use jsonwebtoken::{encode, decode, Header, Validation, EncodingKey, DecodingKey, Algorithm};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use ml_kem::{Decapsulate, Kem, KeyExport, MlKem1024, array::Array};
use crypto_box::aead::rand_core::RngCore;
use crate::identity::{PinnedIdentity, ServerIdentity, stage1_transcript};
use hmac::Hmac;
use sha2::{
    Sha256,
    Digest,
};
use hmac::Mac;
use crate::logger::{
    linfo,
    ldebug
};

        

const ML_KEM_1024_CIPHERTEXT_SIZE: usize = 1568;  // ML-KEM-1024 ciphertext is exactly 1568 bytes
const NONCE_MAX_AGE_SECS: u64 = 120; // 2 minutes
const NONCE_CACHE_MAX_SIZE: usize = 10000;
const REQUEST_TTL_SECS: i64 = 60; // accepted clock skew on request timestamps
/// Caps on state that unauthenticated callers can create. Without them, `/exchange/stage1`
/// and session creation are a trivial memory-exhaustion vector.
const PENDING_EXCHANGE_MAX: usize = 4096;
/// Bound into the Stage 2 AEAD so a Stage 2 blob cannot be replayed as session traffic.
const STAGE2_AAD: &[u8] = b"securo-v3-stage2";
const SESSION_MAX: usize = 16384;

/// Time-windowed nonce cache with automatic cleanup
#[derive(Clone)]
pub struct NonceCache {
    nonces: std::collections::HashMap<String, Instant>,
}

impl NonceCache {
    fn new() -> Self {
        Self {
            nonces: std::collections::HashMap::new(),
        }
    }
    
    /// Check if nonce exists and is not expired, then add it
    /// Returns true if nonce is fresh (not replayed), false if replayed
    fn check_and_insert(&mut self, nonce: &str) -> bool {
        self.cleanup_expired();
        
        // Check if nonce already exists
        if self.nonces.contains_key(nonce) {
            return false; // REPLAY DETECTED
        }
        
        // Prevent unbounded growth
        if self.nonces.len() >= NONCE_CACHE_MAX_SIZE {
            tracing::warn!("Nonce cache size limit reached, forcing cleanup");
            self.cleanup_expired();
            
            // If still full after cleanup, remove oldest entries
            if self.nonces.len() >= NONCE_CACHE_MAX_SIZE {
                let mut entries: Vec<(String, Instant)> = self.nonces.iter()
                    .map(|(k, v)| (k.clone(), *v))
                    .collect();
                entries.sort_by_key(|(_, ts)| *ts);
                let to_remove: Vec<String> = entries.into_iter()
                    .take(NONCE_CACHE_MAX_SIZE / 4)
                    .map(|(k, _)| k)
                    .collect();
                for key in to_remove {
                    self.nonces.remove(&key);
                }
            }
        }
        
        self.nonces.insert(nonce.to_string(), Instant::now());
        true
    }
    
    /// Remove expired nonces
    fn cleanup_expired(&mut self) {
        let now = Instant::now();
        self.nonces.retain(|_, timestamp| {
            now.duration_since(*timestamp).as_secs() < NONCE_MAX_AGE_SECS
        });
    }
}

/// JWT Claims for session authentication (OAuth2-style)
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: String,        // Subject (user identifier / session UUID)
    pub exp: usize,         // Expiration time (Unix timestamp)
    pub iat: usize,         // Issued at (Unix timestamp)
    pub token_type: String, // "access" or "refresh"
}

/// Token pair response (OAuth2 pattern)
#[derive(Debug, Serialize, Deserialize)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,     // "Bearer"
    pub expires_in: u64,        // seconds until access_token expires
}

/// Used for all authenticated API calls after /api/auth
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EncryptedRequest {
    pub session_id: String,         // Client's session UUID - for O(1) lookup
    pub nonce: String,              // 12 random bytes (ChaCha20Poly1305)
    pub ciphertext: String,         // contains encrypted JSON payload
    pub timestamp: i64,
}

/// Server responds with encrypted data that client must decrypt
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EncryptedResponse {
    pub nonce: String,              // 12 random bytes (ChaCha20Poly1305)
    pub ciphertext: String,         // contains encrypted JSON response
    pub signature: String,          // Ed25519 signature over (nonce || ciphertext)
    pub timestamp: i64,
}

/// Internal result of completing an exchange.
pub struct ExchangeOutcome {
    pub session_uuid: Uuid,
    pub temp_jwt: String,
    pub token_type: String,
    pub expires_in: u64,
}

/// Stage 1 of the two-stage key exchange: the server speaks first.
///
/// Everything a client must not let an attacker swap is covered by both signatures,
/// which the client checks against the identity keys it has pinned. That is what makes
/// the exchange authenticated without relying on the TLS layer.
#[derive(Debug, Serialize, Deserialize)]
pub struct ExchangeStage1Response {
    pub server_x25519_public: String,      // X25519 static (base64)
    pub server_ephemeral_public: String,   // X25519 ephemeral for this exchange (base64)
    pub server_ml_kem_public: String,      // ML-KEM-1024 ephemeral encapsulation key (base64)
    pub signature_ed25519: String,         // over stage1_transcript(), pinned key
    pub signature_ml_dsa: String,          // over stage1_transcript(), pinned key (FIPS 204)
    pub stage_token: String,               // binds Stage 1 to Stage 2
}

/// Stage 2: the client encapsulates to the server's signed ML-KEM key and confirms the
/// resulting bootstrap key. No client public keys travel here any more: the only one the
/// server needs is the static X25519 key, which is required in the clear for the DH.
#[derive(Debug, Serialize, Deserialize)]
pub struct ExchangeStage2Request {
    pub stage_token: String,
    pub client_public_key_b64: String,    // client's static X25519 public key
    pub ml_kem_ciphertext: String,        // encapsulation to server_ml_kem_public (base64)
    pub nonce: String,                    // 12 bytes, ChaCha20-Poly1305
    pub ciphertext: String,               // key-confirmation payload under the bootstrap key
}

/// Stage 2 response: the temporary token, under the server-to-client bootstrap key.
#[derive(Debug, Serialize, Deserialize)]
pub struct ExchangeStage2Response {
    pub nonce: String,                    // 12 bytes, ChaCha20-Poly1305
    pub ciphertext: String,
}

/// Stage 1 state, held until the matching Stage 2 arrives. Both ephemeral secrets are
/// dropped with it, which is what gives the exchange forward secrecy.
pub struct PendingExchange {
    pub ephemeral_secret: [u8; 32],   // server X25519 ephemeral private key
    pub ml_kem_decapsulation_key: ml_kem::DecapsulationKey<MlKem1024>,
    pub created_at: u64,              // Unix timestamp, for cleanup
}

/// Session data including public key and heartbeat tracking
#[derive(Clone)]
pub struct SessionData {
    pub public_key: PublicKey,
    pub last_heartbeat: u64,  // Unix timestamp in seconds
    pub used_nonces: NonceCache,  // Time-windowed nonce cache to prevent replay attacks
    // Separate keys per direction: with one shared key the server accepts its own
    // responses as client requests (reflection), and a nonce collision across
    // directions would be keystream reuse.
    pub c2s_key: [u8; 32],        // client -> server ChaCha20Poly1305 key
    pub s2c_key: [u8; 32],        // server -> client ChaCha20Poly1305 key
}

impl Drop for SessionData {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        // Leaving keys in freed memory is a gift to anyone dumping the process.
        self.c2s_key.zeroize();
        self.s2c_key.zeroize();
    }
}


#[derive(Debug, Clone)]
pub enum ServerError {
    InvalidKey,
    InvalidNonce,
    InvalidCiphertext,
    EncryptionFailed,
    DecryptionFailed,
    InvalidSession,
    SessionNotFound,
    InvalidSignature,
    InvalidProof,
    Overloaded,
}

impl std::fmt::Display for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerError::InvalidKey => write!(f, "Invalid key format"),
            ServerError::InvalidNonce => write!(f, "Invalid nonce format"),
            ServerError::InvalidCiphertext => write!(f, "Invalid ciphertext format"),
            ServerError::EncryptionFailed => write!(f, "Encryption operation failed"),
            ServerError::DecryptionFailed => write!(f, "Decryption operation failed"),
            ServerError::InvalidSession => write!(f, "Invalid session format"),
            ServerError::SessionNotFound => write!(f, "Session not found or expired"),
            ServerError::InvalidSignature => write!(f, "Invalid signature"),
            ServerError::InvalidProof => write!(f, "Invalid proof of possession"),
            ServerError::Overloaded => write!(f, "Server busy, try again later"),
        }
    }
}

impl std::error::Error for ServerError {}

impl ServerError {
    pub fn status_code(&self) -> u16 {
        match self {
            ServerError::InvalidKey |
            ServerError::InvalidNonce |
            ServerError::InvalidCiphertext => 400, // Bad Request
            ServerError::EncryptionFailed |
            ServerError::DecryptionFailed => 500, // Internal Server Error
            ServerError::InvalidSession |
            ServerError::SessionNotFound => 401, // Unauthorized
            ServerError::InvalidSignature |
            ServerError::InvalidProof => 403, // Forbidden - authentication failed
            ServerError::Overloaded => 503, // Service Unavailable - state caps reached
        }
    }

    /// Log the error with appropriate security context
    pub fn log_security_event(&self) {
        match self {
            ServerError::DecryptionFailed => {
                tracing::warn!("Decryption failed - possible tampering attempt or wrong key pair");
            }
            ServerError::InvalidKey => {
                tracing::warn!("Invalid key format received");
            }
            ServerError::InvalidSession => {
                tracing::error!("Invalid session ID format");
            }
            ServerError::SessionNotFound => {
                tracing::error!("Session not found - unknown or expired UUID");
            }
            ServerError::InvalidSignature => {
                tracing::warn!("SECURITY: Invalid signature detected - possible MITM attack!");
            }
            ServerError::InvalidProof => {
                tracing::warn!("SECURITY: Invalid proof of possession - possible MITM attack!");
            }
            _ => {
                tracing::error!("Crypto error: {}", self);
            }
        }
    }
}

/// Server crypto state: long-term signing identity, session table, JWT material.
#[allow(unused)]
pub struct SecuroServ {
    // Per-boot X25519 keypair for the static DH leg. It is covered by the Stage 1
    // signature, so it needs no persistence: regenerating it each boot is better for
    // forward secrecy, and clients pin the signing identity instead.
    secret_key: SecretKey,
    public_key: PublicKey,
    // Long-term hybrid identity (Ed25519 + ML-DSA-87). This is what clients pin.
    identity: ServerIdentity,
    // Map of session ID (UUID) to session data
    sessions: RwLock<HashMap<Uuid, SessionData>>,
    // JWT secret for signing tokens
    jwt_secret: String,
    // Stage 1 state awaiting its Stage 2
    pending_exchanges: RwLock<HashMap<String, PendingExchange>>,
    // Guard to ensure housekeeping loop starts only once per SecuroServ instance.
    cleanup_started: AtomicBool,
    logger: crate::logger::LoggerHandle,
}

impl SecuroServ {
    /// Create a new SecuroServ with no logging.
    ///
    /// `identity` must be the same across restarts, or pinned clients will reject this
    /// server. Use [`ServerIdentity::load_or_create`].
    pub fn new(identity: ServerIdentity) -> Self {
        Self::new_with_logger(identity, crate::logger::LoggerHandle::null())
    }

    /// Create a new SecuroServ with verbose logging
    pub fn new_with_verbose(identity: ServerIdentity) -> Self {
        Self::new_with_logger(identity, crate::logger::LoggerHandle::tracing())
    }

    /// Create a verbose SecuroServ and immediately start periodic housekeeping.
    /// Returns `Arc<Self>` for easy integration with runtime frameworks.
    pub fn new_with_verbose_housekeeping(identity: ServerIdentity, interval: Duration) -> Arc<Self> {
        let server = Arc::new(Self::new_with_verbose(identity));
        server.start_periodic_housekeeping(interval);
        server
    }

    /// Create a new SecuroServ with a custom logger
    pub fn new_with_logger(identity: ServerIdentity, logger: crate::logger::LoggerHandle) -> Self {
        let secret_key = SecretKey::generate(&mut OsRng);
        let public_key = secret_key.public_key();

        let mut random_bytes: [u8; 16] = [0u8; 16];
        OsRng.fill_bytes(&mut random_bytes);

        let random_string = BASE64_URL_SAFE.encode(random_bytes);
        let jwt_secret = format!("{}{}", random_string, Uuid::new_v4().simple());

        let (ed_b64, ml_dsa_b64) = identity.public().to_base64();
        linfo!(logger, "Server keys ready (ML-KEM-1024 + X25519, Ed25519 + ML-DSA-87)");
        linfo!(logger, "Pin this Ed25519 identity key in clients: {}", ed_b64);
        linfo!(logger, "Pin this ML-DSA-87 identity key in clients: {}", ml_dsa_b64);

        Self {
            secret_key,
            public_key,
            identity,
            sessions: RwLock::new(HashMap::new()),
            jwt_secret,
            pending_exchanges: RwLock::new(HashMap::new()),
            cleanup_started: AtomicBool::new(false),
            logger,
        }
    }

    /// The public identity clients must pin.
    pub fn pinned_identity(&self) -> PinnedIdentity {
        self.identity.public()
    }

    /// Start background housekeeping for pending exchanges and stale sessions.
    /// Safe to call multiple times; only the first call starts the worker.
    pub fn start_periodic_housekeeping(self: &Arc<Self>, interval: Duration) {
        if self.cleanup_started.swap(true, Ordering::AcqRel) {
            return;
        }

        let sleep_interval = if interval.is_zero() {
            Duration::from_secs(1)
        } else {
            interval
        };

        let cleanup_crypto = Arc::clone(self);
        if let Err(err) = std::thread::Builder::new()
            .name("securo-housekeeping".to_string())
            .spawn(move || loop {
                cleanup_crypto.cleanup_expired_pending_exchanges();
                cleanup_crypto.cleanup_expired_sessions();
                std::thread::sleep(sleep_interval);
            }) {
            self.cleanup_started.store(false, Ordering::Release);
            tracing::error!("Failed to start securo housekeeping thread: {}", err);
        }
    }

    /// Get the server's X25519 public key as base64 (for encryption)
    pub fn get_public_key_base64(&self) -> String {
        BASE64_URL_SAFE.encode(self.public_key.as_bytes())
    }

    /// Stage 1: the server speaks first, offering an X25519 ephemeral key and an ML-KEM
    /// encapsulation key, both signed with the pinned hybrid identity.
    pub fn perform_exchange_stage1(&self) -> Result<ExchangeStage1Response, ServerError> {
        linfo!(self.logger, "Exchange Stage 1: offering signed ephemeral keys");

        let mut ephemeral_secret_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut ephemeral_secret_bytes);
        let server_ephemeral_secret = StaticSecret::from(ephemeral_secret_bytes);
        let server_ephemeral_public = X25519PublicKey::from(&server_ephemeral_secret);

        // Per-exchange ML-KEM keypair. The decapsulation key dies with the pending
        // exchange, so a later compromise of the identity cannot open past sessions.
        let (ml_kem_decapsulation_key, ml_kem_encapsulation_key) = MlKem1024::generate_keypair();
        let ml_kem_public_bytes = ml_kem_encapsulation_key.to_bytes();

        let transcript = stage1_transcript(
            self.public_key.as_bytes(),
            server_ephemeral_public.as_bytes(),
            ml_kem_public_bytes.as_slice(),
        );
        let (signature_ed25519, signature_ml_dsa) = self.identity.sign(&transcript);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Unforgeable, unguessable handle for this exchange.
        let mut token_seed = [0u8; 32];
        OsRng.fill_bytes(&mut token_seed);
        let mut hmac = <Hmac<Sha256> as Mac>::new_from_slice(self.jwt_secret.as_bytes())
            .map_err(|_| ServerError::EncryptionFailed)?;
        hmac.update(&token_seed);
        hmac.update(&transcript);
        hmac.update(&now.to_le_bytes());
        let stage_token = BASE64_URL_SAFE.encode(hmac.finalize().into_bytes());

        let pending = PendingExchange {
            ephemeral_secret: ephemeral_secret_bytes,
            ml_kem_decapsulation_key,
            created_at: now,
        };

        {
            let mut exchanges = self.pending_exchanges.write().unwrap();
            if exchanges.len() >= PENDING_EXCHANGE_MAX {
                drop(exchanges);
                self.cleanup_expired_pending_exchanges();
                exchanges = self.pending_exchanges.write().unwrap();
                if exchanges.len() >= PENDING_EXCHANGE_MAX {
                    tracing::warn!(
                        "Pending exchange cap reached ({}), rejecting Stage 1 request",
                        PENDING_EXCHANGE_MAX
                    );
                    return Err(ServerError::Overloaded);
                }
            }
            exchanges.insert(stage_token.clone(), pending);
        }

        ldebug!(self.logger, "Stage 1 signed with Ed25519 and ML-DSA-87");

        Ok(ExchangeStage1Response {
            server_x25519_public: self.get_public_key_base64(),
            server_ephemeral_public: BASE64_URL_SAFE.encode(server_ephemeral_public.as_bytes()),
            server_ml_kem_public: BASE64_URL_SAFE.encode(ml_kem_public_bytes.as_slice()),
            signature_ed25519: BASE64_URL_SAFE.encode(&signature_ed25519),
            signature_ml_dsa: BASE64_URL_SAFE.encode(&signature_ml_dsa),
            stage_token,
        })
    }

    /// Stage 2: decapsulate the client's ML-KEM ciphertext, confirm the bootstrap key,
    /// and create the session.
    pub fn perform_exchange_stage2(
        &self,
        req: ExchangeStage2Request,
    ) -> Result<ExchangeStage2Response, ServerError> {
        linfo!(self.logger, "Exchange Stage 2: completing key agreement");
        const STAGE2_TOKEN_MAX_AGE_SECS: u64 = 300;

        // One shot: removing the pending exchange here also prevents replay of Stage 2.
        let pending = {
            let mut exchanges = self.pending_exchanges.write().unwrap();
            exchanges.remove(&req.stage_token).ok_or_else(|| {
                tracing::warn!(
                    "SECURITY: Stage 2 with unknown stage_token - replay or session fixation attempt"
                );
                ServerError::InvalidProof
            })?
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token_age = now.saturating_sub(pending.created_at);
        if token_age > STAGE2_TOKEN_MAX_AGE_SECS {
            tracing::warn!(
                "SECURITY: Expired stage_token rejected (age: {}s, max: {}s)",
                token_age,
                STAGE2_TOKEN_MAX_AGE_SECS
            );
            return Err(ServerError::InvalidProof);
        }

        // Client's static X25519 public key, needed in the clear for the DH legs.
        let client_public_bytes = BASE64_URL_SAFE
            .decode(&req.client_public_key_b64)
            .map_err(|_| ServerError::InvalidKey)?;
        if client_public_bytes.len() != 32 {
            return Err(ServerError::InvalidKey);
        }
        let mut client_key_array = [0u8; 32];
        client_key_array.copy_from_slice(&client_public_bytes);
        let client_public_key = PublicKey::from(client_key_array);
        let client_x25519_pub = X25519PublicKey::from(client_key_array);

        // POST-QUANTUM: decapsulate with the ephemeral key the client saw signed.
        let kem_ciphertext_bytes = BASE64_URL_SAFE
            .decode(&req.ml_kem_ciphertext)
            .map_err(|_| ServerError::InvalidCiphertext)?;
        if kem_ciphertext_bytes.len() != ML_KEM_1024_CIPHERTEXT_SIZE {
            tracing::warn!(
                "SECURITY: invalid ML-KEM ciphertext length: {} (expected {})",
                kem_ciphertext_bytes.len(),
                ML_KEM_1024_CIPHERTEXT_SIZE
            );
            return Err(ServerError::InvalidCiphertext);
        }
        let encoded_ct = Array::try_from(kem_ciphertext_bytes.as_slice())
            .map_err(|_| ServerError::InvalidCiphertext)?;
        // ML-KEM uses implicit rejection: a forged ciphertext yields a pseudorandom
        // secret, which then fails the key-confirmation check below.
        let pq_shared_secret = pending.ml_kem_decapsulation_key.decapsulate(&encoded_ct);

        let ephemeral_secret = StaticSecret::from(pending.ephemeral_secret);
        let ephemeral_shared = ephemeral_secret.diffie_hellman(&client_x25519_pub);
        let (boot_c2s, boot_s2c) =
            crate::kdf::bootstrap_keys(ephemeral_shared.as_bytes(), pq_shared_secret.as_slice());

        // Key confirmation: proves the peer really derived this bootstrap key, so a
        // forged ML-KEM ciphertext or a swapped DH key cannot create a session.
        let nonce_bytes = BASE64_URL_SAFE
            .decode(&req.nonce)
            .map_err(|_| ServerError::InvalidNonce)?;
        let ciphertext = BASE64_URL_SAFE
            .decode(&req.ciphertext)
            .map_err(|_| ServerError::InvalidCiphertext)?;
        if nonce_bytes.len() != 12 {
            return Err(ServerError::InvalidNonce);
        }
        let mut nonce_array = [0u8; 12];
        nonce_array.copy_from_slice(&nonce_bytes);

        let cipher = ChaCha20Poly1305::new_from_slice(&boot_c2s)
            .map_err(|_| ServerError::DecryptionFailed)?;
        cipher
            .decrypt(
                &ChaNonce::from(nonce_array),
                Payload { msg: ciphertext.as_ref(), aad: STAGE2_AAD },
            )
            .map_err(|_| {
                tracing::warn!("SECURITY: Stage 2 key confirmation failed");
                ServerError::DecryptionFailed
            })?;

        ldebug!(self.logger, "Bootstrap key confirmed by client");

        let outcome = self.establish_session(
            &client_public_key,
            &client_x25519_pub,
            &ephemeral_shared,
            pq_shared_secret.as_slice(),
            now,
        )?;

        let response_payload = serde_json::json!({
            "temp_jwt": outcome.temp_jwt,
            "expires_in": outcome.expires_in,
            "token_type": outcome.token_type,
        });

        let mut response_nonce = [0u8; 12];
        OsRng.fill_bytes(&mut response_nonce);
        let response_cipher = ChaCha20Poly1305::new_from_slice(&boot_s2c)
            .map_err(|_| ServerError::EncryptionFailed)?;
        let response_ciphertext = response_cipher
            .encrypt(
                &ChaNonce::from(response_nonce),
                Payload { msg: response_payload.to_string().as_bytes(), aad: STAGE2_AAD },
            )
            .map_err(|_| ServerError::EncryptionFailed)?;

        linfo!(self.logger, "Session created: {}", outcome.session_uuid);

        Ok(ExchangeStage2Response {
            nonce: BASE64_URL_SAFE.encode(response_nonce),
            ciphertext: BASE64_URL_SAFE.encode(&response_ciphertext),
        })
    }

    /// Derive the session keys and register the session.
    fn establish_session(
        &self,
        client_public_key: &PublicKey,
        client_x25519_pub: &X25519PublicKey,
        ephemeral_shared: &x25519_dalek::SharedSecret,
        pq_shared_secret: &[u8],
        now: u64,
    ) -> Result<ExchangeOutcome, ServerError> {
        let static_secret = StaticSecret::from(self.secret_key.to_bytes());
        let static_shared = static_secret.diffie_hellman(client_x25519_pub);

        let (c2s_key, s2c_key) = crate::kdf::session_keys(
            static_shared.as_bytes(),
            ephemeral_shared.as_bytes(),
            pq_shared_secret,
        );

        let mut hasher = Sha256::new();
        hasher.update(b"securo-v3-session-id");
        hasher.update(client_public_key.as_bytes());
        let mut random_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut random_nonce);
        hasher.update(random_nonce);
        hasher.update(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                .to_le_bytes(),
        );
        let session_hash = hasher.finalize();
        let session_uuid =
            Uuid::from_slice(&session_hash[..16]).map_err(|_| ServerError::InvalidSession)?;

        let session_data = SessionData {
            public_key: client_public_key.clone(),
            last_heartbeat: now,
            used_nonces: NonceCache::new(),
            c2s_key,
            s2c_key,
        };

        let mut sessions = self.sessions.write().unwrap();
        if sessions.len() >= SESSION_MAX && !sessions.contains_key(&session_uuid) {
            drop(sessions);
            self.cleanup_expired_sessions();
            sessions = self.sessions.write().unwrap();
            if sessions.len() >= SESSION_MAX {
                tracing::warn!("Session cap reached ({}), rejecting exchange", SESSION_MAX);
                return Err(ServerError::Overloaded);
            }
        }
        sessions.insert(session_uuid, session_data);
        drop(sessions);

        let temp_jwt = self.generate_temp_jwt(&session_uuid)?;

        Ok(ExchangeOutcome {
            session_uuid,
            temp_jwt,
            token_type: "Bearer".to_string(),
            expires_in: 600,
        })
    }

    /// Generate access token (short-lived, 15 minutes)
    fn generate_access_token(&self, session_id: &Uuid) -> Result<String, ServerError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize;
        
        let claims = Claims {
            sub: session_id.to_string(),
            exp: now + 900, // 15 minutes
            iat: now,
            token_type: "access".to_string(),
        };

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.jwt_secret.as_bytes())
                .map_err(|_| ServerError::EncryptionFailed)?,
        )
        .map_err(|_| ServerError::InvalidSession)
    }

    /// Generate refresh token (long-lived, 7 days)
    fn generate_refresh_token(&self, session_id: &Uuid) -> Result<String, ServerError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize;
        
        let claims = Claims {
            sub: session_id.to_string(),
            exp: now + 604800, // 7 days
            iat: now,
            token_type: "refresh".to_string(),
        };

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.jwt_secret.as_bytes())
                .map_err(|_| ServerError::EncryptionFailed)?,
        )
        .map_err(|_| ServerError::InvalidSession)
    }

    /// Generate token pair (OAuth2 pattern)
    pub fn generate_token_pair(&self, session_id: &Uuid) -> Result<TokenPair, ServerError> {
        let access_token = self.generate_access_token(session_id)?;
        let refresh_token = self.generate_refresh_token(session_id)?;
        // Never log the tokens themselves: they are bearer credentials.
        linfo!(self.logger, "Generated token pair for session {}", session_id);

        Ok(TokenPair {
            access_token,
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in: 900, // 15 minutes
        })
    }

    /// Generate temporary token for key exchange phase (10 minutes)
    pub fn generate_temp_jwt(&self, session_id: &Uuid) -> Result<String, ServerError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        
        let claims = Claims {
            sub: session_id.to_string(),
            exp: (now + 600) as usize,  // 10 minutes
            iat: now as usize,
            token_type: "exchange".to_string(),
        };

        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.jwt_secret.as_bytes())
                .map_err(|_| ServerError::EncryptionFailed)?,
        )
        .map_err(|_| ServerError::InvalidSession)
    }

    /// Generic token validator
    /// silent: if true, suppresses warnings (used when trying multiple token types)
    fn validate_token(&self, token: &str, expected_type: &str, silent: bool) -> Result<Uuid, ServerError> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;  // Validate expiration time
        validation.leeway = 30;  // Allow 30 seconds leeway for clock skew
        
        let token_data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.jwt_secret.as_bytes())
                .map_err(|_| ServerError::InvalidSession)?,
            &validation,
        )
        .map_err(|e| {
            if !silent {
                tracing::warn!("Token validation failed for type '{}': {:?}", expected_type, e);
            }
            ServerError::InvalidSession
        })?;

        // Verify token type matches expected
        if token_data.claims.token_type != expected_type {
            if !silent {
                tracing::warn!("Token type mismatch: expected '{}', got '{}'", expected_type, token_data.claims.token_type);
            }
            return Err(ServerError::InvalidSession);
        }

        Uuid::parse_str(&token_data.claims.sub)
            .map_err(|_| ServerError::InvalidSession)
    }

    /// Validate access token (15 min) and extract session ID
    pub fn validate_access_token(&self, token: &str) -> Result<Uuid, ServerError> {
        self.validate_token(token, "access", false)
    }

    /// Validate exchange token (10 min) and extract session ID
    pub fn validate_exchange_token(&self, token: &str) -> Result<Uuid, ServerError> {
        self.validate_token(token, "exchange", false)
    }

    /// Validate refresh token (7 days) and extract session ID
    pub fn validate_refresh_token(&self, token: &str) -> Result<Uuid, ServerError> {
        self.validate_token(token, "refresh", false)
    }

    /// Try multiple token types silently - only warn if all fail
    fn validate_any_token(&self, token: &str, types: &[&str]) -> Result<Uuid, ServerError> {
        for token_type in types {
            if let Ok(uuid) = self.validate_token(token, token_type, true) {
                return Ok(uuid);
            }
        }
        
        tracing::warn!("Token validation failed for all types {:?}", types);
        Err(ServerError::InvalidSession)
    }

    /// Unauth a client session
    pub fn unauth(&self, session_id: &str) -> Result<(), ServerError> {
        let uuid = Uuid::parse_str(session_id)
            .map_err(|_| ServerError::InvalidSession)?;
        
        let mut sessions = self.sessions.write().unwrap();
        match sessions.remove(&uuid) {
            Some(_) => {
                linfo!(self.logger, "Client unauthenticated: {}", session_id);
                linfo!(self.logger, "Total active sessions: {}", sessions.len());
                Ok(())
            }
            None => Err(ServerError::SessionNotFound)
        }
    }

    /// Get total number of active sessions
    pub fn get_active_sessions_count(&self) -> usize {
        self.sessions.read().unwrap().len()
    }

    /// Decrypt an encrypted request, accepting only the given token types.
    /// Shared by every endpoint so the AEAD, replay and freshness checks exist once.
    fn decrypt_request_as(
        &self,
        req: &EncryptedRequest,
        allowed_token_types: &[&str],
    ) -> Result<(String, serde_json::Value), ServerError> {
        let session_uuid = self.validate_any_token(&req.session_id, allowed_token_types)?;

        // Check timestamp freshness (TTL validation)
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        if (now - req.timestamp).abs() > REQUEST_TTL_SECS {
            tracing::warn!("Request timestamp outside TTL window (timestamp: {}, now: {}, ttl: {})",
                req.timestamp, now, REQUEST_TTL_SECS);
            return Err(ServerError::InvalidProof);
        }

        // Decode nonce and ciphertext
        let nonce_bytes = BASE64_URL_SAFE.decode(&req.nonce)
            .map_err(|_| ServerError::InvalidNonce)?;
        let ciphertext = BASE64_URL_SAFE.decode(&req.ciphertext)
            .map_err(|_| ServerError::InvalidCiphertext)?;

        if nonce_bytes.len() != 12 {
            return Err(ServerError::InvalidNonce);
        }

        let mut sessions = self.sessions.write()
            .map_err(|_| ServerError::InvalidSession)?;

        let session_data = sessions.get_mut(&session_uuid)
            .ok_or(ServerError::SessionNotFound)?;

        // Client -> server direction only: a server response must not decrypt here.
        let cipher = ChaCha20Poly1305::new_from_slice(&session_data.c2s_key)
            .map_err(|_| ServerError::DecryptionFailed)?;
        let mut nonce_array = [0u8; 12];
        nonce_array.copy_from_slice(&nonce_bytes);
        let nonce = ChaNonce::from(nonce_array);
        let ts_aad = req.timestamp.to_le_bytes();
        let plaintext = cipher.decrypt(&nonce, Payload {
            msg: ciphertext.as_ref(),
            aad: &ts_aad,
        })
            .map_err(|_| ServerError::DecryptionFailed)?;

        // Record the nonce only once the message is authenticated: the session id travels
        // in cleartext, so anyone who reads it could otherwise fill or poison this cache.
        if !session_data.used_nonces.check_and_insert(&req.nonce) {
            tracing::warn!("SECURITY: Nonce reuse detected - possible replay attack!");
            return Err(ServerError::InvalidNonce);
        }

        // An authenticated request is proof of life: without this every session is dropped
        // one hour after creation regardless of activity.
        session_data.last_heartbeat = now.max(0) as u64;
        drop(sessions);

        let plaintext_str = String::from_utf8(plaintext)
            .map_err(|_| ServerError::DecryptionFailed)?;
        let payload: serde_json::Value = serde_json::from_str(&plaintext_str)
            .map_err(|_| ServerError::DecryptionFailed)?;

        // Extract the actual payload
        let inner_payload = payload.get("payload")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));

        Ok((req.session_id.clone(), inner_payload))
    }

    /// Decrypt an encrypted request
    /// ONLY accepts access tokens, so license checks cannot be bypassed with an
    /// exchange token.
    pub fn decrypt_request(
        &self,
        req: &EncryptedRequest,
    ) -> Result<(String, serde_json::Value), ServerError> {
        self.decrypt_request_as(req, &["access"])
    }

    /// Decrypt a request for the AUTH endpoint ONLY
    /// This is the ONLY endpoint that should accept exchange tokens
    /// Regular endpoints must use access tokens (see decrypt_request)
    pub fn decrypt_auth_request(
        &self,
        req: &EncryptedRequest,
    ) -> Result<(String, serde_json::Value), ServerError> {
        self.decrypt_request_as(req, &["access", "exchange"])
    }

    /// Encrypt a response
    /// Takes a payload and encrypts it for the client
    pub fn encrypt_response(
        &self,
        session_id: &str,
        response_payload: serde_json::Value,
    ) -> Result<EncryptedResponse, ServerError> {
        let session_uuid = self.validate_any_token(session_id, &["access", "exchange"])?;
        let sessions = self.sessions.read()
            .map_err(|_| ServerError::InvalidSession)?;
        let session_data = sessions.get(&session_uuid)
            .ok_or(ServerError::SessionNotFound)?;

        let cipher = ChaCha20Poly1305::new_from_slice(&session_data.s2c_key)
            .map_err(|_| ServerError::EncryptionFailed)?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = ChaNonce::from(nonce_bytes);

        // Encrypt response payload as JSON
        let plaintext = serde_json::to_vec(&response_payload)
            .map_err(|_| ServerError::EncryptionFailed)?;

        let ts_aad = timestamp.to_le_bytes();
        let ciphertext = cipher
            .encrypt(&nonce, Payload {
                msg: plaintext.as_ref(),
                aad: &ts_aad,
            })
            .map_err(|_| ServerError::EncryptionFailed)?;

        // Sign the response: nonce || timestamp || ciphertext (all serialized text)
        let nonce_b64 = BASE64_URL_SAFE.encode(nonce_bytes);
        let ciphertext_b64 = BASE64_URL_SAFE.encode(&ciphertext);
        let timestamp_s = timestamp.to_string();
        let mut sig_message = Vec::new();
        sig_message.extend_from_slice(nonce_b64.as_bytes());
        sig_message.extend_from_slice(b"||");
        sig_message.extend_from_slice(timestamp_s.as_bytes());
        sig_message.extend_from_slice(b"||");
        sig_message.extend_from_slice(ciphertext_b64.as_bytes());
        let sig_bytes = self.identity.sign_ed25519(&sig_message);
        let signature = BASE64_URL_SAFE.encode(&sig_bytes);

        ldebug!(self.logger, "Response encrypted and signed successfully with timestamp: {}", timestamp);

        Ok(EncryptedResponse {
            nonce: nonce_b64,
            ciphertext: ciphertext_b64,
            signature,
            timestamp,
        })
    }
    
    /// Clean up expired pending exchanges (older than 5 minutes)
    /// Should be called periodically by the server
    pub fn cleanup_expired_pending_exchanges(&self) {
        const PENDING_EXCHANGE_TTL_SECS: u64 = 300; // 5 minutes
        
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        
        let mut exchanges = self.pending_exchanges.write().unwrap();
        let initial_count = exchanges.len();
        
        exchanges.retain(|_token, pending| {
            let age = now.saturating_sub(pending.created_at);
            age < PENDING_EXCHANGE_TTL_SECS
        });
        
        let removed = initial_count - exchanges.len();
        if removed > 0 {
            linfo!(self.logger, "Cleaned up {} expired pending exchanges", removed);
        }
    }
    
    /// Get count of pending exchanges (for monitoring)
    pub fn get_pending_exchanges_count(&self) -> usize {
        self.pending_exchanges.read().unwrap().len()
    }
    
    /// Clean up expired sessions (no heartbeat for > 1 hour)
    /// Should be called periodically by the server
    pub fn cleanup_expired_sessions(&self) {
        const SESSION_TIMEOUT_SECS: u64 = 3600; // 1 hour
        
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        
        let mut sessions = self.sessions.write().unwrap();
        let initial_count = sessions.len();
        
        sessions.retain(|_uuid, session| {
            let age = now.saturating_sub(session.last_heartbeat);
            age < SESSION_TIMEOUT_SECS
        });
        
        let removed = initial_count - sessions.len();
        if removed > 0 {
            linfo!(self.logger, "Cleaned up {} expired sessions", removed);
        }
    }
}

