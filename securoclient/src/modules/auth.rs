use securo::client::crypto::{EncryptedResponse, SecuroClient};

/// Stage 1 response from server: every key here is covered by both signatures.
#[derive(serde::Deserialize, Debug)]
pub struct ExchangeStage1Response {
    pub server_x25519_public: String,
    pub server_ephemeral_public: String,
    pub server_ml_kem_public: String,
    pub signature_ed25519: String,
    pub signature_ml_dsa: String,
    pub stage_token: String,
}

/// Stage 2 request: ML-KEM encapsulation plus bootstrap key confirmation.
#[derive(serde::Serialize)]
pub struct ExchangeStage2Request {
    pub stage_token: String,
    pub client_public_key_b64: String,
    pub ml_kem_ciphertext: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// Stage 2 response - Server completes exchange
#[derive(serde::Deserialize, Debug)]
pub struct ExchangeStage2Response {
    pub nonce: String,
    pub ciphertext: String,
}

/// What the client keeps after a completed exchange.
#[allow(dead_code)]
#[derive(Debug)]
pub struct ExchangeResponse {
    pub temp_jwt: String,
    pub token_type: String,
    pub expires_in: u64,
}

#[allow(dead_code)]
#[derive(serde::Deserialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
}

/// Client requests server's ephemeral key
#[allow(dead_code)]
pub async fn exchange_keys_stage1(
    client: &reqwest::Client,
) -> Result<ExchangeStage1Response, Box<dyn std::error::Error>> {
    tracing::info!("Exchange Stage 1: Requesting server ephemeral key...");
    
    let resp = client
        .get("https://127.0.0.1:8443/api/exchange/stage1")
        .send()
        .await?;
    
    if !resp.status().is_success() {
        let error_msg = format!("Exchange Stage 1 failed: Status {}", resp.status());
        tracing::error!("{}", error_msg);
        return Err(error_msg.into());
    }
    
    let stage1_resp: ExchangeStage1Response = resp.json().await?;
    
    Ok(stage1_resp)
}

/// Client verifies Stage 1 against its pinned identity, encapsulates, and completes.
pub async fn exchange_keys_stage2(
    client: &reqwest::Client,
    crypto: &mut SecuroClient,
    stage1_response: ExchangeStage1Response,
) -> Result<ExchangeResponse, Box<dyn std::error::Error>> {
    tracing::info!("Exchange Stage 2: verifying pinned identity and encapsulating...");

    // CRYPTO: both signatures must verify against the compiled-in identity keys, then
    // we encapsulate to the ML-KEM key they cover. A MITM cannot pass this step.
    let material = crypto.verify_stage1_and_encapsulate(
        &stage1_response.server_x25519_public,
        &stage1_response.server_ephemeral_public,
        &stage1_response.server_ml_kem_public,
        &stage1_response.signature_ed25519,
        &stage1_response.signature_ml_dsa,
    )?;
    tracing::info!("Server identity verified (Ed25519 + ML-DSA-87)");

    let stage2_req = ExchangeStage2Request {
        stage_token: stage1_response.stage_token,
        client_public_key_b64: crypto.get_public_key_base64(),
        ml_kem_ciphertext: material.ml_kem_ciphertext,
        nonce: material.nonce,
        ciphertext: material.ciphertext,
    };

    let resp = client
        .post("https://127.0.0.1:8443/api/exchange/stage2")
        .json(&stage2_req)
        .send()
        .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        tracing::error!("Exchange Stage 2 failed: Status {} - {}", status, body);
        return Err(format!("Exchange Stage 2 failed: Status {status}").into());
    }

    let stage2_resp: ExchangeStage2Response = resp.json().await?;
    let temp_jwt = crypto.finish_stage2(&stage2_resp.nonce, &stage2_resp.ciphertext)?;

    Ok(ExchangeResponse {
        temp_jwt,
        token_type: "Bearer".to_string(),
        expires_in: 600,
    })
}

/// Step 2: Send encrypted authentication with license key
/// Returns permanent access & refresh tokens
pub async fn auth(
    client: &reqwest::Client,
    crypto: &mut SecuroClient,
    license_key: &str,
    hwid: &str,
) -> Result<AuthResponse, Box<dyn std::error::Error>> {
    tracing::info!("Sending encrypted authentication with license key");
    
    let session_id = crypto.get_session_id()
        .ok_or("Session ID not set")?;
    
    // Bind this machine to the session once, here: later requests cannot change it.
    let auth_payload = serde_json::json!({
        "license_key": license_key,
        "hwid": hwid,
    });

    let encrypted_req = crypto.encrypt_request(session_id, auth_payload)?;

    let resp = client
        .post("https://127.0.0.1:8443/api/auth")
        .json(&encrypted_req)
        .send()
        .await?;
    
    if !resp.status().is_success() {
        let error_msg = format!("Authentication failed: Status {}", resp.status());
        tracing::error!("{}", error_msg);
        return Err(error_msg.into());
    }
    
    let encrypted_resp: EncryptedResponse = resp.json().await?;
    let decrypted_value = crypto.decrypt_response(&encrypted_resp)?;
    let auth_resp: AuthResponse = serde_json::from_value(decrypted_value)?;
    
    tracing::info!("Authentication successful!");
    tracing::info!("Access Token: {}...", &auth_resp.access_token[..std::cmp::min(30, auth_resp.access_token.len())]);
    tracing::info!("Refresh Token: {}...", &auth_resp.refresh_token[..std::cmp::min(30, auth_resp.refresh_token.len())]);
    
    Ok(auth_resp)
}

/// Unauth session when done - plain JSON format
pub async fn unauth(
    client: &reqwest::Client,
    crypto: &SecuroClient,
) -> Result<(), Box<dyn std::error::Error>> {
    tracing::info!("Unauthenticaticlientng session...");

    let session_id = crypto.get_session_id()
        .ok_or("Session ID not set")?;

    let unauth_payload = serde_json::json!({});
    
    let encrypted_req = crypto.encrypt_request(session_id, unauth_payload)?;
    
    let resp = client
        .post("https://127.0.0.1:8443/api/unauth")
        .json(&encrypted_req)
        .send()
        .await?;
    
    if !resp.status().is_success() {
        tracing::error!("Failed to unauthenticate: Status {}", resp.status());
        return Err(format!("Unauthentication failed: Status {}", resp.status()).into());
    }
    
    let encrypted_resp: EncryptedResponse = resp.json().await?;
    let decrypted_value = crypto.decrypt_response(&encrypted_resp)?;
    
    tracing::info!("✅ Session unauthenticated successfully!");
    tracing::info!("Server response: {}", decrypted_value);
    
    Ok(())
}
