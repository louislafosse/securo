
# Security Architecture

## Encryption Algorithm Details

### ChaCha20-Poly1305 (Bootstrap and Session AEAD)

One AEAD covers both the Stage 2 bootstrap and session traffic. The bootstrap key is
derived from the hybrid exchange, so the bootstrap channel is already post-quantum.

```
Encryption:
  ciphertext = ChaCha20Poly1305_encrypt(plaintext, session_key, nonce)
  - Session key: 32 bytes (256-bit)
  - Nonce: 12 bytes (96-bit) - random and unique per message
  - Plaintext: arbitrary length
  - Ciphertext: Same length + 16-byte authentication tag

Decryption:
  plaintext = ChaCha20Poly1305_decrypt(ciphertext, session_key, nonce)
  - Automatically verifies authentication tag
  - Returns error if authentication fails (tampering detected)
```

### Ed25519 + ML-DSA-87 Hybrid Signatures

The server's pinned identity is a pair of signing keys. Stage 1 is signed with both over
one transcript, and a client accepts it only if both verify, so forging it means breaking
both schemes.

```
Transcript:
  transcript = SHA256("securo-v3-stage1" || len(static_x25519) || static_x25519
                                         || len(ephemeral_x25519) || ephemeral_x25519
                                         || len(ml_kem_ek) || ml_kem_ek)
  - Every field is length-prefixed, so no two different inputs collide

Ed25519:
  Signing key 32 bytes, verifying key 32 bytes, signature 64 bytes
  Deterministic, EUF-CMA secure, no RNG dependency at signing time

ML-DSA-87 (FIPS 204, security category 5):
  Verifying key 2592 bytes, signature 4627 bytes

Verification:
  Both must pass. Either failing rejects the handshake.
```

Session responses are signed with Ed25519 only: their authenticity already rests on the
session AEAD key, which is hybrid, and an ML-DSA signature would add ~4.6 KB per response.

### HMAC-SHA256

```
Generation:
  hmac = HMAC-SHA256(message, key)
  - Key: 32 bytes (256-bit)
  - Message: arbitrary length
  - HMAC: 32 bytes

Verification:
  constant_time_compare(computed_hmac, received_hmac)
  - Uses constant-time comparison to prevent timing attacks
  - Returns true only if values are identical
```

### ML-KEM-1024 (FIPS 203)

The client encapsulates to a per-exchange server key that the pinned identity signed, so
the post-quantum secret is authenticated as well as confidential.

```
Encapsulation (Client, to the signed server key):
  (ciphertext, shared_secret) = encaps(encapsulation_key)
  - Encapsulation key: 1568 bytes
  - Ciphertext: 1568 bytes
  - Shared secret: 32 bytes

Decapsulation (Server):
  shared_secret = decaps(ciphertext, decapsulation_key)
  - Ciphertext: 1568 bytes
  - Shared secret: 32 bytes
  - Implicit rejection: a forged ciphertext returns a pseudorandom secret rather than an
    error, so Stage 2 carries an explicit key-confirmation payload to catch it
```

### X25519 Diffie-Hellman

```
Key Generation:
  (secret_key, public_key) = X25519_keygen()
  - Secret key: 32 bytes (256-bit)
  - Public key: 32 bytes (256-bit)

Shared Secret:
  shared_secret = X25519(other_public_key, own_secret_key)
  - Produces 32 bytes of key material
  - Result independent of operation order: X25519(A_sk, B_pk) == X25519(B_sk, A_pk)
```

---

## Cryptographic Stack & Operations

| Operation | Algorithm | Keys/Parameters | Purpose |
|-----------|-----------|-----------------|---------|
| **Stage-1 Server Auth** | Ed25519 + ML-DSA-87 | pinned identity keys | Signs the transcript over all three Stage-1 keys |
| **Post-Quantum KEM** | ML-KEM-1024 | per-exchange server keypair, signed in Stage 1 | Authenticated post-quantum secret |
| **Ephemeral DH** | X25519 | client_static_sk, server_ephemeral_pk | Forward secrecy |
| **Static DH** | X25519 | client_static_sk, server_static_pk | Second independent classical secret |
| **Bootstrap Derivation** | HKDF-SHA256 | IKM=`ephemeral_dh \|\| ml_kem_ss`, salt=`securo-v3-bootstrap`, info=`bootstrap-c2s` / `bootstrap-s2c` | Stage-2 keys, per direction |
| **Session Derivation** | HKDF-SHA256 | IKM=`static_dh \|\| ephemeral_dh \|\| ml_kem_ss`, salt=`securo-v3-session`, info=`session-c2s` / `session-s2c` | Session keys, per direction |
| **Stage-2 Key Confirmation** | ChaCha20Poly1305 | bootstrap_c2s, nonce(12), AAD=`securo-v3-stage2` | Proves the peer derived the same hybrid secret |
| **Stage Binding** | HMAC-SHA256 | server `jwt_secret` | `stage_token`, consumed on use |
| **Token Sign** | HMAC-SHA256 | server `jwt_secret` | Signs JWTs (`exchange`/`access`/`refresh`) |
| **Request Encryption** | ChaCha20Poly1305 | session c2s key, nonce(12), AAD=timestamp | Encrypt request payload |
| **Response Encryption** | ChaCha20Poly1305 | session s2c key, nonce(12), AAD=timestamp | Encrypt response payload |
| **Response Auth** | Ed25519 | pinned identity key | Signs `nonce_b64 \|\| "||" \|\| ciphertext_b64` |

Every HKDF input is length-prefixed, so no reordering or re-splitting of the inputs can
produce the same key material.

### Why This Stack?

Each job is done by a classical algorithm and a post-quantum one together. Breaking the
protocol means breaking both halves of the same pair.

- **X25519**: fast, well-audited classical DH, used for two independent legs
- **ML-KEM-1024**: NIST-standardised post-quantum KEM (FIPS 203), the confidentiality hedge
- **Ed25519**: deterministic signatures, no RNG dependency
- **ML-DSA-87**: NIST-standardised post-quantum signatures (FIPS 204), the authentication hedge
- **ChaCha20-Poly1305**: one AEAD for bootstrap and session traffic, keyed from the hybrid secret
- **HKDF-SHA256**: one shared derivation module, so client and server cannot disagree
- **Key Pinning**: the trust anchor is a long-term identity the server cannot talk a client out of
- **Certificate Pinning**: defence in depth under the protocol, so a CA compromise is not enough

The post-quantum halves are young. ML-KEM and ML-DSA are standardised but their Rust
implementations have far less review than curve25519, which is the reason for keeping the
classical half rather than going post-quantum only.

---

## Authentication & Key Exchange Flow

### Routes Details

#### `GET /api/exchange/stage1`
**Server speaks first, offering signed keys**

**Request:**
- Empty body (no authentication required)

**Response:**
| Field | Type | Purpose |
|-------|------|---------|
| `server_x25519_public` | string | Server's X25519 key for the static DH leg |
| `server_ephemeral_public` | string | Per-exchange X25519 key, for forward secrecy |
| `server_ml_kem_public` | string | Per-exchange ML-KEM-1024 encapsulation key (1568 bytes) |
| `signature_ed25519` | string | Ed25519 signature over the transcript of all three keys |
| `signature_ml_dsa` | string | ML-DSA-87 signature over the same transcript |
| `stage_token` | string | HMAC handle for the server-side state, consumed by Stage 2 |

The client verifies both signatures against its pinned copies of the identity keys. No
key in this response is trusted until both pass, and nothing here can change which
identity the client trusts.

---

#### `POST /api/exchange/stage2`
**Client encapsulates to the authenticated key and confirms**

**Request:**
| Field | Type | Purpose |
|-------|------|---------|
| `stage_token` | string | From Stage 1, consumed here so Stage 2 is one-shot |
| `client_public_key_b64` | string | Client's static X25519 public key, in the clear for the DH legs |
| `ml_kem_ciphertext` | string | Base64 ML-KEM-1024 ciphertext (1568 bytes) |
| `nonce` | string | Base64 12 random bytes |
| `ciphertext` | string | Key confirmation under the bootstrap key, AAD `securo-v3-stage2` |

**Response:** *(encrypted under the server-to-client bootstrap key)*
| Field | Type | Purpose |
|-------|------|---------|
| `nonce` | string | Base64 12 random bytes |
| `ciphertext` | string | Encrypted `temp_jwt`, `token_type` and `expires_in` |

The temporary JWT is valid 10 minutes and accepted only by `/api/auth`. Decrypting this
response is itself proof the server holds the ML-KEM decapsulation key it signed.

---

#### `POST /api/auth`
**Authenticate client with license — returns permanent tokens**

**Request:** *(encrypted with shared secret from Stage 2)*
| Field | Type | Purpose |
|-------|------|---------|
| `session_id` | string | `temp_jwt` from Exchange Stage 2 — proves key exchange completion |
| `license_key` | string | UUID license from admin — client must have valid license |
| `nonce` | string | Base64 12 random bytes for ChaCha20-Poly1305 encryption |
| `ciphertext` | string | Base64 encrypted `license_key` |

**Response:** *(encrypted with shared secret)*
| Field | Type | Purpose |
|-------|------|---------|
| `access_token` | string | JWT valid 15 minutes — use as `session_id` for `/api/encrypted` |
| `refresh_token` | string | JWT valid 7 days — use to refresh `access_token` |
| `token_type` | string | `Bearer` |
| `expires_in` | number | `900` seconds |

---

## HTTP Routes Configuration

### Protocol Flow by HTTP Method

| Endpoint | Method | Auth | Encryption | Purpose |
|----------|--------|------|-----------|---------|
| `/api/exchange/stage1` | GET | No | Plain JSON | Server initiates key exchange |
| `/api/exchange/stage2` | POST | No | ChaCha20Poly1305 (bootstrap key) | Client completes key agreement |
| `/api/auth` | POST | exchange/access token | ChaCha20Poly1305 | Client authenticates with license |
| `/api/unauth` | POST | access_token | ChaCha20Poly1305 | Client logs out (session deleted) |
| `/api/refresh` | POST | refresh_token | ChaCha20Poly1305 | Client refreshes access token |
| `/api/encrypted` | POST | access_token | ChaCha20Poly1305 | Receive messages |
| `/api/encrypted/get` | POST | access_token | ChaCha20Poly1305 | Get pending messages |
| `/api/encrypted/send` | POST | access_token | ChaCha20Poly1305 | Send encrypted message |
| `/api/check` | POST | access_token | ChaCha20Poly1305 | Verify license validity |
| `/api/report` | POST | access_token | ChaCha20Poly1305 | Report user for abuse |
| `/api/admin/create_license` | POST | access_token (admin) | ChaCha20Poly1305 | Create new license |
| `/api/admin/remove_license` | POST | access_token (admin) | ChaCha20Poly1305 | Revoke license |

---

## Security Features

### Cryptographic Protections
- **Pinned Hybrid Identity**: clients pin Ed25519 + ML-DSA-87 public keys at construction. Both
  signatures must verify, so an attacker who defeats TLS still cannot impersonate the server, and
  a quantum attacker cannot either. There is no trust-on-first-use path and no way for a server to
  nominate the key a client should trust.
- **Authenticated Post-Quantum Secret**: the client encapsulates only to an ML-KEM key covered by
  those signatures, so the post-quantum secret is authenticated rather than merely confidential
- **Key Confirmation**: Stage 2 carries a payload under the bootstrap key, which catches a forged
  ML-KEM ciphertext that implicit rejection would otherwise turn into a silent mismatch
- **One-Shot Stage 2**: the pending exchange is removed when Stage 2 is received, so it cannot be replayed
- **TLS Signature Verification**: certificate signatures validated using webpki (ECDSA, Ed25519,
  RSA-PKCS#1 and RSA-PSS). TLS 1.3 forbids PKCS#1 v1.5 in CertificateVerify, so an RSA certificate
  always takes the RSA-PSS path.
- **Forward Secrecy**: per-exchange ephemeral X25519 and ML-KEM keypairs, both discarded with the
  pending exchange. The client side is its *static* X25519 key, so forward secrecy holds only while
  that key lives with one `SecuroClient`. Persisting it to disk removes it.
- **Directional Keys**: HKDF derives separate client->server and server->client keys for both the
  bootstrap and the session, so a server response cannot be replayed back as a request
- **End-to-End Session Encryption**: ChaCha20-Poly1305 (AEAD) with validated 12-byte nonces
- **Cryptographic Session Binding**: stage_token plus hybrid derivation bind Stage 1, Stage 2 and
  session traffic
- **Zeroized Key Material**: session and bootstrap keys are wiped on drop

### Session Security
- **Certificate Pinning**: Hardcoded certificate validation with full signature verification
- **License-Based Access**: UUID tokens with expiration
- **Dual-Ban System**: Ban by session UUID OR machine_id, both bound to the session at
  authentication time (a request body cannot nominate someone else's machine)
- **Session Fixation Protection**: stage_token cryptographically binds Stage 1 & Stage 2 of key exchange
- **Stage-2 Token Freshness**: stage_token older than 300 seconds is rejected
- **Time-Windowed Nonce Cache**: 2-minute expiration window prevents replay attacks with automatic cleanup
- **Bounded Nonce Cache Eviction**: oldest entries are removed first under saturation
- **High-Entropy Session IDs**: Session UUIDs are derived from hashed entropy inputs to prevent practical collisions
- **JWT Validation**: Claims verification (expiration with 30s leeway, token_type checking)
- **TTL Validation**: 60-second window on incoming requests
- **Periodic Housekeeping**: pending exchanges and stale sessions cleaned every 60 seconds

---

## Binary Hardening

Release profiles use fat LTO, `panic = "abort"`, `strip` and a single codegen unit, and
the security-critical helpers in `kdf` and `identity` are `#[inline(always)]`. A release
client exports one symbol and keeps about 170 in total, none of them named after a Securo
function, so there is nothing for a symbol-based hooking tool to attach to by name. The
example client also masks its embedded pin, which keeps the key out of `strings` output
and out of a search for a known key.

These measures raise the cost of tampering. They do not stop an attacker who controls the
process: session keys necessarily exist in its memory, and a patient analyst can read the
unmasking loop. Treat every client as untrusted and enforce authorisation server-side.

---

## References & Resources

### Cryptographic Algorithms & Security Standards

| Algorithm | Reference | Use Case |
|-----------|-----------|----------|
| **X25519** | [RFC 7748](https://tools.ietf.org/html/rfc7748) | Elliptic Curve Diffie-Hellman key agreement |
| **Ed25519** | [RFC 8032](https://tools.ietf.org/html/rfc8032) | Digital signatures, server identity verification |
| **ML-KEM-1024** | [NIST FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) | Post-quantum key encapsulation mechanism |
| **ML-DSA-87** | [NIST FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) | Post-quantum digital signatures |
| **HKDF** | [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) | Key derivation with domain separation |
| **ChaCha20-Poly1305** | [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) | Bootstrap and session AEAD |
| **SHA-256** | [FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/FIPS180-4.pdf) | Cryptographic hashing |
| **HMAC-SHA256** | [RFC 2104](https://tools.ietf.org/html/rfc2104) | Message authentication codes |
| **Certificate Pinning Guide** | [Certificate and Public Key Pinning](https://owasp.org/www-community/controls/Certificate_and_Public_Key_Pinning) | Security Analysis |


### Libraries & Implementations

| Library | Language | Purpose | Link |
|---------|----------|---------|------|
| **Rustls** | Rust | TLS 1.3 implementation | [github.com/rustls/rustls](https://github.com/rustls/rustls) |
| **curve25519-dalek** | Rust | X25519 & Ed25519 cryptography | [github.com/dalek-cryptography/curve25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek) |
| **ml-kem** | Rust | ML-KEM-1024 (FIPS 203) | [github.com/RustCrypto/KEMs/tree/master/ml-kem](https://github.com/RustCrypto/KEMs/tree/master/ml-kem) |
| **ml-dsa** | Rust | ML-DSA-87 (FIPS 204) | [github.com/RustCrypto/signatures/tree/master/ml-dsa](https://github.com/RustCrypto/signatures/tree/master/ml-dsa) |
| **chacha20poly1305** | Rust | Session AEAD encryption/decryption | [github.com/RustCrypto/AEADs/tree/master/chacha20poly1305](https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305) |
| **jsonwebtoken** | Rust | JWT creation & validation | [github.com/Keats/jsonwebtoken](https://github.com/Keats/jsonwebtoken) |
| **actix-web** | Rust | Web framework | [actix.rs](https://actix.rs/) |

### Related Resources

- **Perfect Forward Secrecy**: [Understanding PFS](https://en.wikipedia.org/wiki/Forward_secrecy)
- **AEAD Encryption**: [Authenticated Encryption](https://en.wikipedia.org/wiki/Authenticated_encryption)
- **TLS 1.3 Specification**: [RFC 8446](https://tools.ietf.org/html/rfc8446)
