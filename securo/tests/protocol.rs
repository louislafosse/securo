//! Protocol-level regression tests for the request/response channel.

use securo::client::crypto::SecuroClient;
use securo::server::crypto::{EncryptedRequest, ExchangeStage2Request, SecuroServ, ServerError};

/// Run the two-stage exchange and return the parties plus a usable access token.
fn handshake() -> (SecuroServ, SecuroClient, String) {
    let server = SecuroServ::new();
    let mut client = SecuroClient::new();

    let stage1 = server.perform_exchange_stage1().expect("stage 1");
    client
        .set_server_public_key(&stage1.server_x25519_public)
        .expect("server public key");

    let server_ephemeral = client
        .verify_server_signature_stage2(
            &stage1.server_verifying_key,
            &stage1.server_ephemeral_public,
            &stage1.server_signature,
        )
        .expect("stage 1 signature");

    let (nonce, ciphertext) = client
        .encrypt_client_keys_stage2(&server_ephemeral)
        .expect("client keys");

    let stage2 = server
        .perform_exchange_stage2(ExchangeStage2Request {
            stage_token: stage1.stage_token,
            client_public_key_b64: client.get_public_key_base64(),
            nonce,
            ciphertext,
        })
        .expect("stage 2");

    let response_json = client
        .decrypt_stage2_response(&stage2.nonce, &stage2.ciphertext, &server_ephemeral)
        .expect("stage 2 response");
    let temp_jwt = client
        .process_stage2_response(&response_json)
        .expect("process stage 2");

    let session_uuid = server.validate_exchange_token(&temp_jwt).expect("exchange token");
    let tokens = server.generate_token_pair(&session_uuid).expect("token pair");

    (server, client, tokens.access_token)
}

fn as_server_request(req: securo::client::crypto::EncryptedRequest) -> EncryptedRequest {
    EncryptedRequest {
        session_id: req.session_id,
        nonce: req.nonce,
        ciphertext: req.ciphertext,
        timestamp: req.timestamp,
    }
}

#[test]
fn round_trip_works_in_both_directions() {
    let (server, client, token) = handshake();

    let payload = serde_json::json!({"message": "hello"});
    let req = as_server_request(client.encrypt_request(&token, payload.clone()).expect("encrypt"));
    let (session_id, decrypted) = server.decrypt_request(&req).expect("decrypt");
    assert_eq!(decrypted, payload);

    let response = serde_json::json!({"status": "ok"});
    let resp = server.encrypt_response(&session_id, response.clone()).expect("encrypt response");
    let decrypted_resp = client
        .decrypt_response(&securo::client::crypto::EncryptedResponse {
            nonce: resp.nonce,
            ciphertext: resp.ciphertext,
            signature: resp.signature,
            timestamp: resp.timestamp,
        })
        .expect("decrypt response");
    assert_eq!(decrypted_resp, response);
}

/// A server-to-client message must not be accepted as a client-to-server request.
/// With a single bidirectional session key it was, which is a reflection attack.
#[test]
fn server_response_is_not_accepted_as_a_request() {
    let (server, client, token) = handshake();

    // Establish the session key on the server side, then capture a response.
    let req = as_server_request(
        client.encrypt_request(&token, serde_json::json!({"message": "hi"})).expect("encrypt"),
    );
    let (session_id, _) = server.decrypt_request(&req).expect("decrypt");
    let resp = server
        .encrypt_response(&session_id, serde_json::json!({"payload": {"admin": true}}))
        .expect("encrypt response");

    let reflected = EncryptedRequest {
        session_id: token,
        nonce: resp.nonce,
        ciphertext: resp.ciphertext,
        timestamp: resp.timestamp,
    };

    match server.decrypt_request(&reflected) {
        Err(ServerError::DecryptionFailed) => {}
        other => panic!("reflected response was accepted: {:?}", other.map(|(_, p)| p)),
    }
}

/// Replaying a genuine request must still be rejected now that the nonce is recorded
/// after the AEAD check rather than before it.
#[test]
fn replayed_request_is_rejected() {
    let (server, client, token) = handshake();

    let req = as_server_request(
        client.encrypt_request(&token, serde_json::json!({"message": "once"})).expect("encrypt"),
    );

    server.decrypt_request(&req).expect("first delivery");
    match server.decrypt_request(&req) {
        Err(ServerError::InvalidNonce) => {}
        other => panic!("replay was accepted: {:?}", other.map(|(_, p)| p)),
    }
}
