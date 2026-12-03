//! Two-stage hybrid post-quantum exchange, end to end, in one process.
//!
//! Run with: cargo run --example authentication

use securo::client::crypto::SecuroClient;
use securo::identity::ServerIdentity;
use securo::server::crypto::{ExchangeStage2Request, SecuroServ};

fn main() {
    println!("\nSecuro Authentication Example\n");

    // In a real deployment the server loads this once from disk and the client has the
    // public half compiled in. Generating it here keeps the example self-contained.
    let (identity, _seed) = ServerIdentity::generate();
    let pinned = identity.public();
    let (ed_b64, ml_dsa_b64) = pinned.to_base64();
    println!("Server identity to pin:");
    println!("  Ed25519:    {ed_b64}");
    println!("  ML-DSA-87:  {}...{}", &ml_dsa_b64[..24], &ml_dsa_b64[ml_dsa_b64.len() - 8..]);

    let server = SecuroServ::new(identity);
    let mut client = SecuroClient::new(pinned);

    println!("\nStage 1: server sends signed ephemeral X25519 + ML-KEM-1024 keys");
    let stage1 = server.perform_exchange_stage1().expect("Stage 1 failed");

    println!("Stage 2: client verifies both signatures, then encapsulates");
    let material = client
        .verify_stage1_and_encapsulate(
            &stage1.server_x25519_public,
            &stage1.server_ephemeral_public,
            &stage1.server_ml_kem_public,
            &stage1.signature_ed25519,
            &stage1.signature_ml_dsa,
        )
        .expect("Stage 1 verification failed");

    let stage2 = server
        .perform_exchange_stage2(ExchangeStage2Request {
            stage_token: stage1.stage_token,
            client_public_key_b64: client.get_public_key_base64(),
            ml_kem_ciphertext: material.ml_kem_ciphertext,
            nonce: material.nonce,
            ciphertext: material.ciphertext,
        })
        .expect("Stage 2 failed");

    let temp_jwt = client
        .finish_stage2(&stage2.nonce, &stage2.ciphertext)
        .expect("Stage 2 response failed");
    println!("Exchange complete, temporary token issued\n");

    let session_uuid = server
        .validate_exchange_token(&temp_jwt)
        .expect("Failed to validate exchange token");
    let token_pair = server
        .generate_token_pair(&session_uuid)
        .expect("Failed to generate tokens");
    println!("Access token generated\n");

    println!("Client encrypts a request");
    let plaintext = serde_json::json!({"message": "Hello, Securo"});
    let encrypted_req = client
        .encrypt_request(&token_pair.access_token, plaintext.clone())
        .expect("Encryption failed");

    let server_encrypted_req = securo::server::crypto::EncryptedRequest {
        session_id: encrypted_req.session_id,
        nonce: encrypted_req.nonce,
        ciphertext: encrypted_req.ciphertext,
        timestamp: encrypted_req.timestamp,
    };
    let (session_id, decrypted) = server
        .decrypt_request(&server_encrypted_req)
        .expect("Decryption failed");
    assert_eq!(decrypted, plaintext, "Decryption mismatch");
    println!("Server decrypted it\n");

    println!("Server replies");
    let response_data = serde_json::json!({"status": "success", "role": "admin"});
    let encrypted_resp = server
        .encrypt_response(&session_id, response_data.clone())
        .expect("Server encryption failed");

    let decrypted_resp = client
        .decrypt_response(&securo::client::crypto::EncryptedResponse {
            nonce: encrypted_resp.nonce,
            ciphertext: encrypted_resp.ciphertext,
            signature: encrypted_resp.signature,
            timestamp: encrypted_resp.timestamp,
        })
        .expect("Response decryption failed");
    assert_eq!(decrypted_resp, response_data, "Response mismatch");
    println!("Client verified and decrypted it\n");

    println!("Done: X25519 + ML-KEM-1024 key agreement, Ed25519 + ML-DSA-87 authentication");
}
