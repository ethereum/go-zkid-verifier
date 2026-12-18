/// Full ZK proof pipeline e2e test: generate inputs → setup keys → prove → verify → link-verify.
///
/// The card is zkID's synthetic RS4096 test card, so it can sign each new
/// session message. Its CA is not MOICA, so every test but `test_enforced_*`
/// needs a server with `SMT_ROOT_ENFORCE=disabled ISSUER_CERT_ENFORCE=disabled`,
/// and `test_enforced_*` needs one with both checks on (see e2e.yml).
///
/// Keys are downloaded from the release, or copied from `ZKID_KEYS_DIR` if set.
///
/// Run:
///   cargo test --release --features proof-e2e -- --test-threads=1 --nocapture
#[cfg(feature = "proof-e2e")]
mod proof_e2e {

    const BASE_URL: &str = "http://localhost:8080";

    // Proving / verifying key download URLs.
    const CERT_CHAIN_RS4096_PROVING_KEY_URL: &str =
        "https://github.com/privacy-ethereum/zkID/releases/download/RSA-X.509-Cert-v3.0.0/cert_chain_rs4096_proving.key.gz";
    const CERT_CHAIN_RS4096_VERIFYING_KEY_URL: &str =
        "https://github.com/privacy-ethereum/zkID/releases/download/RSA-X.509-Cert-v3.0.0/cert_chain_rs4096_verifying.key.gz";
    const USER_SIG_RS2048_PROVING_KEY_URL: &str =
        "https://github.com/privacy-ethereum/zkID/releases/download/RSA-X.509-Cert-v3.0.0/user_sig_rs2048_proving.key.gz";
    const USER_SIG_RS2048_VERIFYING_KEY_URL: &str =
        "https://github.com/privacy-ethereum/zkID/releases/download/RSA-X.509-Cert-v3.0.0/user_sig_rs2048_verifying.key.gz";

    // Test fixtures, at the zkID commit pinned in Cargo.toml.
    const CARD_RESPONSE_URL: &str =
        "https://raw.githubusercontent.com/ethereum/zkID/261ee5fdac038a77ca7e86d172e605815132989f/wallet-unit-poc/ecdsa-spartan2/tests/testdata/rs4096_response_sign.json";
    const ISSUER_CERT_URL: &str =
        "https://raw.githubusercontent.com/ethereum/zkID/261ee5fdac038a77ca7e86d172e605815132989f/wallet-unit-poc/ecdsa-spartan2/tests/testdata/test_ca_rs4096.der";
    // Seed of the test card's key, as in zkID's examples/generate_fixtures.rs.
    const CARD_KEY_SEED: [u8; 32] = *b"zkID_test_fixtures_seed_v1\0\0\0\0\0\x05";

    use std::path::PathBuf;

    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use ecdsa_spartan2::DEFAULT_TBS;
    use openac_mobile_app::{
        generate_cert_chain_rs4096_input, link_verify, prove_cert_chain_rs4096,
        prove_user_sig_rs2048, verify_cert_chain_rs4096, verify_user_sig_rs2048,
    };
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
    use rsa::{
        pkcs1v15::SigningKey,
        signature::{SignatureEncoding, Signer},
        RsaPrivateKey,
    };
    use std::sync::OnceLock;
    use std::time::Duration;

    // ── Shared types ────────────────────────────────────────────────────────────

    #[derive(serde::Deserialize)]
    struct ChallengeResponse {
        challenge: String,
        app_id: String,
        expires_at: chrono::DateTime<chrono::Utc>,
    }

    #[derive(serde::Deserialize)]
    struct CardResponse {
        result: CardResult,
    }

    #[derive(serde::Deserialize)]
    struct CardResult {
        cert: String,
        signed_response: String,
    }

    // ── Helpers ─────────────────────────────────────────────────────────────────

    fn client() -> reqwest::blocking::Client {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("build HTTP client")
    }

    fn fresh_challenge() -> ChallengeResponse {
        client()
            .post(format!("{BASE_URL}/challenge"))
            .send()
            .expect("POST /challenge")
            .json()
            .expect("parse ChallengeResponse JSON")
    }

    fn submit_proofs(cc_proof: &[u8], ds_proof: &[u8]) -> reqwest::blocking::Response {
        let body = serde_json::json!({
            "cert_chain_type": "rs4096",
            "cert_chain_proof": STANDARD.encode(cc_proof),
            "user_sig_proof": STANDARD.encode(ds_proof),
        });
        reqwest::blocking::Client::new()
            .post(format!("{BASE_URL}/link-verify"))
            .header("ngrok-skip-browser-warning", "true")
            .json(&body)
            .send()
            .expect("POST /link-verify failed")
    }

    /// Assert that a response is rejected with the expected status and body fragment.
    fn assert_rejected(
        resp: reqwest::blocking::Response,
        expected_status: reqwest::StatusCode,
        expected_fragment: &str,
    ) {
        let status = resp.status();
        let raw = resp.text().unwrap_or_else(|e| format!("<failed to read body: {e}>"));
        assert_eq!(status, expected_status, "got {status}: {raw}");
        assert!(raw.contains(expected_fragment), "expected {expected_fragment:?} in body: {raw}");
    }

    // Retries when GitHub returns an error or a body that is not gzip.
    fn download_and_gunzip(url: &str, dest: &std::path::Path) {
        let mut last = String::new();
        for attempt in 1..=3u64 {
            match reqwest::blocking::get(url)
                .and_then(|r| r.error_for_status())
                .and_then(|r| r.bytes())
            {
                Ok(bytes) if bytes.starts_with(&[0x1f, 0x8b]) => {
                    let mut decoder = flate2::read::GzDecoder::new(bytes.as_ref());
                    let mut file = std::fs::File::create(dest)
                        .unwrap_or_else(|e| panic!("create {}: {e}", dest.display()));
                    std::io::copy(&mut decoder, &mut file)
                        .unwrap_or_else(|e| panic!("decompress {url}: {e}"));
                    return;
                }
                Ok(bytes) => {
                    last = format!("not gzip: {:?}", String::from_utf8_lossy(&bytes[..bytes.len().min(200)]))
                }
                Err(e) => last = e.to_string(),
            }
            std::thread::sleep(Duration::from_secs(5 * attempt));
        }
        panic!("GET {url} failed after 3 attempts: {last}");
    }

    fn card() -> &'static SigningKey<sha2::Sha256> {
        static CARD: OnceLock<SigningKey<sha2::Sha256>> = OnceLock::new();
        CARD.get_or_init(|| {
            let mut rng = ChaCha20Rng::from_seed(CARD_KEY_SEED);
            SigningKey::new(RsaPrivateKey::new(&mut rng, 2048).expect("derive test card key"))
        })
    }

    /// The test card's base64 RSA-SHA256 signature over `message`.
    fn card_sign(message: &str) -> String {
        STANDARD.encode(card().sign(message.as_bytes()).to_bytes())
    }

    fn get_bytes(url: &str) -> Vec<u8> {
        reqwest::blocking::get(url)
            .and_then(|r| r.error_for_status())
            .and_then(|r| r.bytes())
            .unwrap_or_else(|e| panic!("GET {url} failed: {e}"))
            .to_vec()
    }

    // ── ProofRequest builder ─────────────────────────────────────────────────────

    struct ProofRequest {
        challenge: String,
        app_id: String,
    }

    impl ProofRequest {
        fn new(challenge: impl Into<String>) -> Self {
            Self {
                challenge: challenge.into(),
                app_id: std::str::from_utf8(DEFAULT_TBS).unwrap().to_string(),
            }
        }

        fn app_id(mut self, id: impl Into<String>) -> Self {
            self.app_id = id.into();
            self
        }

        /// Generate ZK proofs locally; return raw cert-chain and user-sig proof bytes.
        fn prove(self) -> (Vec<u8>, Vec<u8>) {
            let tmp = tempfile::tempdir().unwrap();
            let documents_path = tmp.path().to_string_lossy().to_string();
            std::fs::create_dir_all(tmp.path().join("keys")).unwrap();

            let card_response: CardResponse = serde_json::from_slice(&get_bytes(CARD_RESPONSE_URL))
                .expect("parse the test card response");
            // Fails if the derived key is not the one in the card's certificate.
            let default_tbs = std::str::from_utf8(DEFAULT_TBS).unwrap();
            assert_eq!(card_sign(default_tbs), card_response.result.signed_response);
            let issuer_cert = tmp.path().join("issuer.der");
            std::fs::write(&issuer_cert, get_bytes(ISSUER_CERT_URL)).expect("write issuer cert");

            let result = generate_cert_chain_rs4096_input(
                card_response.result.cert,
                card_sign(&self.app_id),
                self.app_id,
                issuer_cert.to_string_lossy().to_string(),
                None,
                documents_path.clone(),
                self.challenge.clone(),
                card_sign(&self.challenge),
            )
            .unwrap();
            assert!(result.contains("cert_chain"));
            assert!(result.contains("user_sig"));

            let keys_dir = tmp.path().join("keys");
            for (url, filename) in [
                (CERT_CHAIN_RS4096_PROVING_KEY_URL, "cert_chain_rs4096_proving.key"),
                (CERT_CHAIN_RS4096_VERIFYING_KEY_URL, "cert_chain_rs4096_verifying.key"),
                (USER_SIG_RS2048_PROVING_KEY_URL, "user_sig_rs2048_proving.key"),
                (USER_SIG_RS2048_VERIFYING_KEY_URL, "user_sig_rs2048_verifying.key"),
            ] {
                match std::env::var_os("ZKID_KEYS_DIR") {
                    Some(dir) => {
                        std::fs::copy(PathBuf::from(dir).join(filename), keys_dir.join(filename))
                            .unwrap_or_else(|e| panic!("copy {filename}: {e}"));
                    }
                    None => download_and_gunzip(url, &keys_dir.join(filename)),
                }
            }

            let cc_result = prove_cert_chain_rs4096(documents_path.clone()).unwrap();
            println!("cert_chain proved in {}ms", cc_result.prove_ms);
            let cc_ok = verify_cert_chain_rs4096(documents_path.clone()).unwrap();
            assert!(cc_ok, "cert_chain_rs4096 verification failed");

            let ds_result = prove_user_sig_rs2048(documents_path.clone()).unwrap();
            println!("user_sig proved in {}ms", ds_result.prove_ms);
            let ds_ok = verify_user_sig_rs2048(documents_path.clone()).unwrap();
            assert!(ds_ok, "user_sig_rs2048 verification failed");

            let linked = link_verify(documents_path.clone()).unwrap();
            assert!(linked, "link verification failed");

            let cc_proof = std::fs::read(tmp.path().join("keys/cert_chain_rs4096_proof.bin")).unwrap();
            let ds_proof = std::fs::read(tmp.path().join("keys/user_sig_rs2048_proof.bin")).unwrap();
            (cc_proof, ds_proof)
        }

        /// Prove then submit to the server; return the HTTP response.
        fn run(self) -> reqwest::blocking::Response {
            let (cc_proof, ds_proof) = self.prove();
            submit_proofs(&cc_proof, &ds_proof)
        }
    }

    // ── Tests ────────────────────────────────────────────────────────────────────

    #[test]
    fn test_generate_cert_chain_rs4096_input_e2e() {
        let body = fresh_challenge();
        let (cc_proof, ds_proof) = ProofRequest::new(&body.challenge)
            .app_id(&body.app_id)
            .prove();

        // First submission must succeed. If the nullifier was already registered by a
        // prior run the duplicate check still confirms correct server behavior.
        let resp = submit_proofs(&cc_proof, &ds_proof);
        let status = resp.status();
        let raw = resp.text().unwrap_or_else(|e| format!("<failed to read body: {e}>"));
        if status == reqwest::StatusCode::CONFLICT && raw.contains("nullifier already registered") {
            println!("nullifier already registered from a prior run — duplicate detection confirmed");
        }
        assert!(status.is_success(), "/link-verify returned {status}: {raw}");
        let resp_body: serde_json::Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("/link-verify response is not valid JSON ({e}): {raw}"));
        assert_eq!(resp_body["verified"], true, "/link-verify body: {resp_body}");
        println!("nullifier: {}", resp_body["nullifier"]);

        // Resubmitting the same proof must fail: challenge already consumed.
        assert_rejected(
            submit_proofs(&cc_proof, &ds_proof),
            reqwest::StatusCode::GONE,
            "challenge already consumed",
        );

        // A fresh proof from the same cert embeds the same nullifier and must be rejected.
        let body2 = fresh_challenge();
        let (cc_proof2, ds_proof2) = ProofRequest::new(&body2.challenge)
            .app_id(&body.app_id)
            .prove();
        assert_rejected(
            submit_proofs(&cc_proof2, &ds_proof2),
            reqwest::StatusCode::CONFLICT,
            "nullifier already registered",
        );
    }

    // Precondition: test_generate_cert_chain_rs4096_input_e2e ran and recorded
    // the nullifier. The server is then stopped and restarted with the same DB
    // file (see the "Restart server" step in e2e.yml). A fresh proof from the
    // same certificate must still be rejected — confirming that duplicate
    // rejection relies on persisted DB state, not in-memory state.
    #[test]
    fn test_nullifier_persisted_after_restart() {
        let body = fresh_challenge();
        assert_rejected(
            ProofRequest::new(&body.challenge)
                .app_id(&body.app_id)
                .run(),
            reqwest::StatusCode::CONFLICT,
            "nullifier already registered",
        );
    }

    // Needs a server with trust-anchor enforcement on. The test card's CA is not
    // MOICA and its revocation tree is empty, so both checks must fail.
    #[test]
    fn test_enforced_server_rejects_the_test_card() {
        let body = fresh_challenge();
        let resp = ProofRequest::new(&body.challenge)
            .app_id(&body.app_id)
            .run();
        assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
        let json: serde_json::Value = resp.json().expect("parse response JSON");
        assert_eq!(json["reason"], "smt_root_mismatch", "{json}");
        assert_eq!(json["smt_root"]["match"], false, "{json}");
        assert_eq!(json["issuer_modulus"]["match"], false, "{json}");
    }

    #[test]
    fn test_tampered_certificate() {
        let body = fresh_challenge();
        let (mut cc_proof, ds_proof) = ProofRequest::new(&body.challenge)
            .app_id(&body.app_id)
            .prove();

        // Flip a byte in the proof binary — the ZK verifier will reject it.
        cc_proof[0] ^= 0xFF;

        assert_rejected(
            submit_proofs(&cc_proof, &ds_proof),
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            "proof verification failed",
        );
    }

    #[test]
    fn test_invalid_challenge() {
        assert_rejected(
            ProofRequest::new("zkid-s:neverIssuedSessionMsg000").run(),
            reqwest::StatusCode::NOT_FOUND,
            "challenge not found or already consumed",
        );
    }

    #[test]
    fn test_wrong_app_id() {
        let body = fresh_challenge();
        assert_rejected(
            ProofRequest::new(&body.challenge)
                .app_id("0000000000000000000000000000000")
                .run(),
            reqwest::StatusCode::CONFLICT,
            "app_id_mismatch",
        );
    }

    #[test]
    fn test_expired_challenge() {
        let body = fresh_challenge();

        let wait = (body.expires_at - chrono::Utc::now())
            .to_std()
            .unwrap_or(Duration::ZERO)
            + Duration::from_secs(1);
        println!("waiting {wait:?} for challenge to expire…");
        std::thread::sleep(wait);

        assert_rejected(
            ProofRequest::new(&body.challenge).run(),
            reqwest::StatusCode::BAD_REQUEST,
            "challenge expired",
        );
    }

    #[test]
    fn test_malformed_json_body() {
        assert_rejected(
            client()
                .post(format!("{BASE_URL}/link-verify"))
                .header("Content-Type", "application/json")
                .body("{not valid json}")
                .send()
                .expect("POST /link-verify"),
            reqwest::StatusCode::BAD_REQUEST,
            "invalid request body",
        );
    }

    #[test]
    fn test_missing_proof_fields() {
        assert_rejected(
            client()
                .post(format!("{BASE_URL}/link-verify"))
                .json(&serde_json::json!({ "cert_chain_type": "rs4096" }))
                .send()
                .expect("POST /link-verify"),
            reqwest::StatusCode::BAD_REQUEST,
            "cert_chain_proof and user_sig_proof are required",
        );
    }

    #[test]
    fn test_invalid_cert_chain_type() {
        assert_rejected(
            client()
                .post(format!("{BASE_URL}/link-verify"))
                .json(&serde_json::json!({
                    "cert_chain_type": "rs1024",
                    "cert_chain_proof": STANDARD.encode(b"dummy"),
                    "user_sig_proof": STANDARD.encode(b"dummy"),
                }))
                .send()
                .expect("POST /link-verify"),
            reqwest::StatusCode::BAD_REQUEST,
            "invalid cert_chain_type",
        );
    }
}
