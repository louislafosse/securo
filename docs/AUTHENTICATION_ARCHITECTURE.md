# Securoserv Authentication & Communication Flow

## Complete Cryptographic Protocol Overview

## Stage 1: Server Offers Signed Keys (GET Request)

```mermaid
sequenceDiagram
    participant Client as 🔐 CLIENT
    participant Server as 🖥️ SERVER

    Note over Client: Client holds the pinned identity keys, compiled in
    Client->>Server: GET /api/exchange/stage1 (no parameters)

    Note over Server: Fresh key material per exchange
    Server->>Server: Generate X25519 ephemeral keypair:<br/>  server_ephemeral_secret (random 32 bytes)<br/>  server_ephemeral_public = PUBLIC(secret)
    Server->>Server: Generate ML-KEM-1024 keypair:<br/>  ml_kem_decapsulation_key (kept server-side)<br/>  ml_kem_encapsulation_key (1568 bytes, sent)

    Note over Server: One transcript, two signatures
    Server->>Server: transcript = SHA256("securo-v3-stage1"<br/>  || len+static_x25519<br/>  || len+ephemeral_x25519<br/>  || len+ml_kem_encapsulation_key)
    Server->>Server: signature_ed25519 = Ed25519_sign(transcript, identity.ed25519)
    Server->>Server: signature_ml_dsa = ML-DSA-87_sign(transcript, identity.ml_dsa)

    Note over Server: Create stage binding token
    Server->>Server: stage_token = HMAC-SHA256(random_seed || transcript || timestamp, jwt_secret)
    Server->>Server: Store pending exchange under stage_token:<br/>  ephemeral_secret<br/>  ml_kem_decapsulation_key<br/>  created_at (freshness + cleanup)

    Server->>Client: ExchangeStage1Response {<br/>  server_x25519_public,<br/>  server_ephemeral_public,<br/>  server_ml_kem_public,<br/>  signature_ed25519,<br/>  signature_ml_dsa,<br/>  stage_token<br/>}
```

The signing keys are long-term and loaded from disk, so they are the same across restarts.
Nothing in this response tells the client which key to trust.

---

## Stage 2: Client Verifies, Encapsulates and Confirms (POST Request)

```mermaid
sequenceDiagram
    participant Client as 🔐 CLIENT
    participant Server as 🖥️ SERVER

    Note over Client: Validate shapes before any crypto
    Client->>Client: ✓ Base64URL decode all fields
    Client->>Client: ✓ X25519 keys are 32 bytes, ML-KEM key is 1568 bytes

    Note over Client: Authenticate the server against the pin
    Client->>Client: transcript = SHA256("securo-v3-stage1" || len+each key)
    Client->>Client: ✓ Ed25519_verify(transcript, signature_ed25519, pinned.ed25519)
    Client->>Client: ✓ ML-DSA-87_verify(transcript, signature_ml_dsa, pinned.ml_dsa)
    Client->>Client: ✓ If either fails: ABORT (impersonation detected)

    Note over Client: Encapsulate to the key just authenticated
    Client->>Client: (ml_kem_ciphertext, pq_secret) = ML-KEM_encaps(server_ml_kem_public)
    Client->>Client: ephemeral_dh = X25519(server_ephemeral_public, client_static_secret)
    Client->>Client: static_dh = X25519(server_x25519_public, client_static_secret)
    Client->>Client: (boot_c2s, boot_s2c) = HKDF-SHA256(<br/>  IKM=ephemeral_dh || pq_secret,<br/>  salt="securo-v3-bootstrap")
    Client->>Client: (c2s_key, s2c_key) = HKDF-SHA256(<br/>  IKM=static_dh || ephemeral_dh || pq_secret,<br/>  salt="securo-v3-session")
    Client->>Client: nonce = random[12]<br/>ciphertext = ChaCha20Poly1305_encrypt(<br/>  confirmation, boot_c2s, nonce, AAD="securo-v3-stage2")

    Client->>Server: POST /api/exchange/stage2<br/>ExchangeStage2Request {<br/>  stage_token,<br/>  client_public_key_b64,<br/>  ml_kem_ciphertext,<br/>  nonce,<br/>  ciphertext<br/>}

    Note over Server: Validate and consume the pending exchange
    Server->>Server: ✓ Remove PendingExchange by stage_token (one-shot)
    Server->>Server: ✓ If not found: REJECT (replay or session fixation)
    Server->>Server: ✓ Reject if age > 300s
    Server->>Server: ✓ client_public_key is 32 bytes, ciphertext is 1568 bytes

    Note over Server: Recover the same secrets
    Server->>Server: pq_secret = ML-KEM_decaps(ml_kem_ciphertext, decapsulation_key)
    Server->>Server: ephemeral_dh = X25519(client_public_key, ephemeral_secret)
    Server->>Server: (boot_c2s, boot_s2c) = HKDF-SHA256(same inputs, same salt)

    Note over Server: Key confirmation catches implicit rejection
    Server->>Server: ✓ ChaCha20Poly1305_decrypt(ciphertext, boot_c2s, nonce, AAD)
    Server->>Server: ✓ If it fails: REJECT (forged ciphertext or wrong peer)

    Note over Server: Create the session
    Server->>Server: static_dh = X25519(client_public_key, server_static_secret)
    Server->>Server: (c2s_key, s2c_key) = HKDF-SHA256(<br/>  IKM=static_dh || ephemeral_dh || pq_secret,<br/>  salt="securo-v3-session")
    Server->>Server: session_uuid = SHA256("securo-v3-session-id"<br/>  || client_public_key || random[16] || nanos)[..16]
    Server->>Server: temp_jwt = JWT_sign({sub: session_uuid, exp: now+600s,<br/>  iat: now, token_type: "exchange"})
    Server->>Server: response_nonce = random[12]<br/>response_ciphertext = ChaCha20Poly1305_encrypt(<br/>  {temp_jwt, token_type, expires_in}, boot_s2c, nonce, AAD)

    Server->>Client: ExchangeStage2Response {<br/>  nonce, ciphertext<br/>}

    Note left of Client: Finish
    Client->>Client: ✓ Nonce length validation (12 bytes)
    Client->>Client: plaintext = ChaCha20Poly1305_decrypt(ciphertext, boot_s2c, nonce, AAD)
    Client->>Client: Extract temp_jwt, discard bootstrap keys
    Client->>Client: ✅ Exchange complete. Both DH legs and the ML-KEM secret<br/>feed the session keys, so no link is classical-only.
```

Decrypting that response proves the server held the ML-KEM decapsulation key it signed,
which is the point: the post-quantum secret is authenticated, not just confidential.

---

## Phase 2: Authentication (Encrypted with Shared Secret)

```mermaid
sequenceDiagram
    participant Client as 🔐 CLIENT
    participant Server as 🖥️ SERVER
    
    Note over Client: Prepare authentication request
    Client->>Client: Have: session_id=temp_jwt, directional hybrid session keys
    Client->>Client: payload = {<br/>  license_key: "user_provided_license"<br/>}
    Client->>Client: auth_message = {<br/>  payload: payload<br/>}
    Client->>Client: request_nonce = random[12]
    Client->>Client: request_ciphertext = ChaCha20Poly1305_encrypt(auth_message, c2s_key, nonce, AAD=timestamp)
    
    Client->>Server: POST /api/auth<br/>EncryptedRequest {<br/>  session_id: temp_jwt,<br/>  nonce: request_nonce_b64,<br/>  ciphertext: request_ciphertext_b64,<br/>  timestamp: now_unix<br/>}
    
    Note over Server: Server decrypts & validates auth request
    Server->>Server: ✓ Validate timestamp (±60 seconds) - replay protection
    Server->>Server: ✓ Validate nonce length (12 bytes)
    Server->>Server: request_plaintext = ChaCha20Poly1305_decrypt(ciphertext, c2s_key, nonce, AAD=timestamp)
    Server->>Server: ✓ Extract/validate temp_jwt from session_id field
    Server->>Server: ✓ Decode & validate JWT:<br/>  - Verify HMAC-SHA256 signature<br/>  - Check expiration (not past now)<br/>  - Verify token_type = "exchange"<br/>  - Extract session_uuid from sub
    Server->>Server: ✓ Extract license_key from payload
    
    Note over Server: Validate license
    Server->>Server: ✓ Check license_key exists in database
    Server->>Server: ✓ Check license not expired
    Server->>Server: ✓ Check license not revoked/banned
    Server->>Server: ✓ Check client UUID not banned
    
    Note over Server: Issue permanent tokens
    Server->>Server: access_token = HMAC-SHA256_sign({<br/>  sub: session_uuid,<br/>  exp: now + 900s (15 min),<br/>  iat: now,<br/>  token_type: "access"<br/>})
    Server->>Server: refresh_token = HMAC-SHA256_sign({<br/>  sub: session_uuid,<br/>  exp: now + 604800s (7 days),<br/>  iat: now,<br/>  token_type: "refresh"<br/>})
    Server->>Server: Update session state:<br/>  - Store license/session metadata<br/>  - Keep the directional session keys for encryption
    
    Note over Server: Encrypt authentication response
    Server->>Server: auth_response = {<br/>  access_token: access_token,<br/>  refresh_token: refresh_token,<br/>  token_type: "Bearer",<br/>  expires_in: 900<br/>}
    Server->>Server: response_nonce = random[12]
    Server->>Server: response_ciphertext = ChaCha20Poly1305_encrypt(auth_response, s2c_key, response_nonce, AAD=timestamp)
    Server->>Server: response_signature = Ed25519_sign(response_nonce_b64 || "||" || response_ciphertext_b64, identity.ed25519)
    
    Server->>Client: EncryptedResponse {<br/>  nonce: response_nonce_b64,<br/>  ciphertext: response_ciphertext_b64,<br/>  signature: response_signature_b64,<br/>  timestamp: now_unix<br/>}
    
    Note over Client: Decrypt & store authentication response
    Client->>Client: ✓ Validate timestamp (±60 seconds)
    Client->>Client: ✓ Verify Ed25519 signature against the PINNED identity key
    Client->>Client: ✓ Validate signature format (64 bytes)
    Client->>Client: response_plaintext = ChaCha20Poly1305_decrypt(ciphertext, s2c_key, response_nonce, AAD=timestamp)
    Client->>Client: Extract access_token & refresh_token
    Client->>Client: Store both tokens securely (memory/keyring)
    Client->>Client: Store session_uuid for future requests
    Client->>Client: ✅ Authentication successful!<br/>Ready for encrypted operations with access_token
```

---

## Logout/Unauthentication Flow

```mermaid
sequenceDiagram
    participant Client as 🔐 CLIENT
    participant Server as 🖥️ SERVER
    
    Note over Client: User requests logout
    Client->>Client: payload = {} (empty)
    Client->>Client: nonce = random[12]
    Client->>Client: ciphertext = ChaCha20Poly1305_encrypt({}, c2s_key, nonce, AAD=timestamp)
    
    Client->>Server: POST /api/unauth<br/>EncryptedRequest {session_id, nonce, ciphertext, timestamp}
    
    Note over Server: Validate & decrypt
    Server->>Server: ✓ Decrypt request
    Server->>Server: ✓ Extract session_id (access_token)
    Server->>Server: ✓ Validate token (not expired)
    
    Note over Server: Encrypt response BEFORE removing session
    Server->>Server: response = {status: "unauthenticated"}
    Server->>Server: response_nonce = random[12]
    Server->>Server: response_ciphertext = ChaCha20Poly1305_encrypt(response, s2c_key, response_nonce, AAD=timestamp)
    Server->>Server: response_signature = Ed25519_sign(nonce_b64 || "||" || ciphertext_b64)
    
    Note over Server: Remove session from store
    Server->>Server: Delete session from sessions map
    Server->>Server: ✅ Session fully removed
    
    Server->>Client: EncryptedResponse {nonce, ciphertext, signature, timestamp}
    
    Note over Client: Verify & clear local session
    Client->>Client: ✓ Verify signature
    Client->>Client: ✓ Decrypt response
    Client->>Client: Clear stored tokens
    Client->>Client: Clear stored session keys (zeroized on drop)
    Client->>Client: ✅ Session logged out
```
