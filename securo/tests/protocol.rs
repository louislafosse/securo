//! Protocol-level regression tests for the v3 handshake and the session channel.

use securo::client::crypto::SecuroClient;
use securo::identity::ServerIdentity;
use securo::server::crypto::{EncryptedRequest, ExchangeStage2Request, SecuroServ, ServerError};

/// Run the two-stage exchange and return the parties plus a usable access token.
fn handshake() -> (SecuroServ, SecuroClient, String) {
    let (identity, _) = ServerIdentity::generate();
    let client = SecuroClient::new(identity.public());
    let server = SecuroServ::new(identity);
    let (client, token) = complete_exchange(&server, client);
    (server, client, token)
}

fn complete_exchange(server: &SecuroServ, mut client: SecuroClient) -> (SecuroClient, String) {
    let stage1 = server.perform_exchange_stage1().expect("stage 1");
    let material = client
        .verify_stage1_and_encapsulate(
            &stage1.server_x25519_public,
            &stage1.server_ephemeral_public,
            &stage1.server_ml_kem_public,
            &stage1.signature_ed25519,
            &stage1.signature_ml_dsa,
        )
        .expect("stage 1 verifies against the pinned identity");

    let stage2 = server
        .perform_exchange_stage2(ExchangeStage2Request {
            stage_token: stage1.stage_token,
            client_public_key_b64: client.get_public_key_base64(),
            ml_kem_ciphertext: material.ml_kem_ciphertext,
            nonce: material.nonce,
            ciphertext: material.ciphertext,
        })
        .expect("stage 2");

    let temp_jwt = client
        .finish_stage2(&stage2.nonce, &stage2.ciphertext)
        .expect("stage 2 response");

    let session_uuid = server.validate_exchange_token(&temp_jwt).expect("exchange token");
    let tokens = server.generate_token_pair(&session_uuid).expect("token pair");
    (client, tokens.access_token)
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

/// The point of pinning: a server with a different identity cannot complete Stage 1,
/// however well-formed its response is. This is what stops a MITM that has defeated TLS.
#[test]
fn a_server_with_another_identity_is_rejected() {
    let (real_identity, _) = ServerIdentity::generate();
    let (impostor_identity, _) = ServerIdentity::generate();

    let mut client = SecuroClient::new(real_identity.public());
    let impostor = SecuroServ::new(impostor_identity);

    let stage1 = impostor.perform_exchange_stage1().expect("stage 1");
    let result = client.verify_stage1_and_encapsulate(
        &stage1.server_x25519_public,
        &stage1.server_ephemeral_public,
        &stage1.server_ml_kem_public,
        &stage1.signature_ed25519,
        &stage1.signature_ml_dsa,
    );
    assert!(result.is_err(), "a client accepted an unpinned server identity");
}

/// Swapping any signed key invalidates the transcript, so an attacker cannot keep the
/// genuine signatures and substitute its own ML-KEM key.
#[test]
fn tampered_stage1_keys_are_rejected() {
    let (identity, _) = ServerIdentity::generate();
    let mut client = SecuroClient::new(identity.public());
    let server = SecuroServ::new(identity);

    let stage1 = server.perform_exchange_stage1().expect("stage 1");
    let (attacker_identity, _) = ServerIdentity::generate();
    let attacker_server = SecuroServ::new(attacker_identity);
    let attacker_stage1 = attacker_server.perform_exchange_stage1().expect("attacker stage 1");

    let result = client.verify_stage1_and_encapsulate(
        &stage1.server_x25519_public,
        &stage1.server_ephemeral_public,
        &attacker_stage1.server_ml_kem_public, // swapped, signatures left genuine
        &stage1.signature_ed25519,
        &stage1.signature_ml_dsa,
    );
    assert!(result.is_err(), "a swapped ML-KEM key passed verification");
}

/// Key confirmation: a forged ML-KEM ciphertext yields a different secret under
/// implicit rejection, so Stage 2 must fail rather than create a session.
#[test]
fn forged_ml_kem_ciphertext_fails_key_confirmation() {
    let (identity, _) = ServerIdentity::generate();
    let mut client = SecuroClient::new(identity.public());
    let server = SecuroServ::new(identity);

    let stage1 = server.perform_exchange_stage1().expect("stage 1");
    let material = client
        .verify_stage1_and_encapsulate(
            &stage1.server_x25519_public,
            &stage1.server_ephemeral_public,
            &stage1.server_ml_kem_public,
            &stage1.signature_ed25519,
            &stage1.signature_ml_dsa,
        )
        .expect("stage 1");

    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    let forged = B64.encode([0xABu8; 1568]);

    match server.perform_exchange_stage2(ExchangeStage2Request {
        stage_token: stage1.stage_token,
        client_public_key_b64: client.get_public_key_base64(),
        ml_kem_ciphertext: forged,
        nonce: material.nonce,
        ciphertext: material.ciphertext,
    }) {
        Err(ServerError::DecryptionFailed) => {}
        other => panic!("forged ML-KEM ciphertext was accepted: {:?}", other.map(|_| ())),
    }
}

/// Stage 2 is one-shot: the pending exchange is consumed, so it cannot be replayed.
#[test]
fn stage2_cannot_be_replayed() {
    let (identity, _) = ServerIdentity::generate();
    let mut client = SecuroClient::new(identity.public());
    let server = SecuroServ::new(identity);

    let stage1 = server.perform_exchange_stage1().expect("stage 1");
    let material = client
        .verify_stage1_and_encapsulate(
            &stage1.server_x25519_public,
            &stage1.server_ephemeral_public,
            &stage1.server_ml_kem_public,
            &stage1.signature_ed25519,
            &stage1.signature_ml_dsa,
        )
        .expect("stage 1");

    let request = ExchangeStage2Request {
        stage_token: stage1.stage_token,
        client_public_key_b64: client.get_public_key_base64(),
        ml_kem_ciphertext: material.ml_kem_ciphertext,
        nonce: material.nonce,
        ciphertext: material.ciphertext,
    };
    let replay = ExchangeStage2Request {
        stage_token: request.stage_token.clone(),
        client_public_key_b64: request.client_public_key_b64.clone(),
        ml_kem_ciphertext: request.ml_kem_ciphertext.clone(),
        nonce: request.nonce.clone(),
        ciphertext: request.ciphertext.clone(),
    };

    server.perform_exchange_stage2(request).expect("first stage 2");
    match server.perform_exchange_stage2(replay) {
        Err(ServerError::InvalidProof) => {}
        other => panic!("Stage 2 replay was accepted: {:?}", other.map(|_| ())),
    }
}
