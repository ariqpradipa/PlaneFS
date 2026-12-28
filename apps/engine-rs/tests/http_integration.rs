use base64::Engine as _;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use planefs_engine::auth::{AuthConfig, JwksVerifier, VerifiedClaims};
use planefs_engine::crypto::{
    decrypt_chunk_range_pfenc1, encrypt_chunk_pfenc1, PfencContext, PFENC1_FRAME_SIZE,
};
use planefs_engine::routes::{build_router, AppState};
use planefs_engine::telegram::{EngineMode, TelegramEngine};

async fn spawn_test_server(verifier: JwksVerifier) -> String {
    let telegram = Arc::new(TelegramEngine::new(
        EngineMode::Memory,
        "https://api.telegram.org".to_string(),
    ));
    let state = AppState::new(Arc::new(verifier), telegram, 64 * 1024 * 1024);
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    format!("http://{addr}")
}

#[tokio::test]
async fn health_endpoint_reports_capabilities() {
    let base = spawn_test_server(JwksVerifier::new(AuthConfig::dev_bypass())).await;
    let client = reqwest::Client::new();

    let resp = client
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("GET /health");
    assert_eq!(resp.status(), 200);

    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["ok"], true);
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["capabilities"]["mtproto_ready"], true);
    assert_eq!(body["capabilities"]["range_seek"], true);
    assert_eq!(body["capabilities"]["reed_solomon"], true);
    assert_eq!(body["capabilities"]["thumbnails"], true);
    assert_eq!(body["capabilities"]["memory_mode"], true);
    assert_eq!(body["security_posture"]["pqc_ready"], true);
    assert_eq!(body["security_posture"]["aes_256_gcm_pq_128bit"], true);
    assert!(body["uptime_secs"].is_u64());
}

#[tokio::test]
async fn chunks_put_get_range_206_and_delete() {
    let base = spawn_test_server(JwksVerifier::new(AuthConfig::dev_bypass())).await;
    let client = reqwest::Client::new();

    let payload: Vec<u8> = (0..256u16).map(|i| (i & 0xff) as u8).collect();
    let chat_id = "-1001999888777";

    // 1. PUT /v1/chunks
    let put_resp = client
        .put(format!("{base}/v1/chunks"))
        .header("x-planefs-bot-token", "123456:TEST_BOT_TOKEN")
        .header("x-planefs-chat-id", chat_id)
        .header("x-planefs-filename", "chunk_0000.pfe1")
        .body(payload.clone())
        .send()
        .await
        .expect("PUT /v1/chunks");
    assert_eq!(put_resp.status(), 200);
    let receipt: Value = put_resp.json().await.expect("receipt json");
    let msg_id = receipt["message_id"].as_i64().expect("message_id");
    let file_id = receipt["file_id"].as_str().expect("file_id");
    assert!(receipt["file_unique_id"].as_str().is_some());

    // 2. Full GET /v1/chunks/:chat_id/:message_id -> 200 OK
    let full_resp = client
        .get(format!("{base}/v1/chunks/{chat_id}/{msg_id}"))
        .header("x-planefs-bot-token", "123456:TEST_BOT_TOKEN")
        .header("x-planefs-file-id", file_id)
        .send()
        .await
        .expect("GET full chunk");
    assert_eq!(full_resp.status(), 200);
    assert_eq!(full_resp.headers().get("accept-ranges").unwrap(), "bytes");
    let full_bytes = full_resp.bytes().await.expect("full bytes");
    assert_eq!(full_bytes.as_ref(), payload.as_slice());

    // 3. Partial GET with Range: bytes=10-49 -> 206 Partial Content
    let range_resp = client
        .get(format!("{base}/v1/chunks/{chat_id}/{msg_id}"))
        .header("x-planefs-bot-token", "123456:TEST_BOT_TOKEN")
        .header("x-planefs-file-id", file_id)
        .header("Range", "bytes=10-49")
        .send()
        .await
        .expect("GET range chunk");
    assert_eq!(range_resp.status(), 206);
    assert_eq!(
        range_resp.headers().get("content-range").unwrap(),
        "bytes 10-49/256"
    );
    let slice = range_resp.bytes().await.expect("range bytes");
    assert_eq!(slice.len(), 40);
    assert_eq!(slice.as_ref(), &payload[10..=49]);

    // 4. Out-of-bounds Range -> 416 Range Not Satisfiable
    let bad_range = client
        .get(format!("{base}/v1/chunks/{chat_id}/{msg_id}"))
        .header("Range", "bytes=500-600")
        .send()
        .await
        .expect("GET bad range");
    assert_eq!(bad_range.status(), 416);

    // 5. DELETE /v1/chunks/:chat_id/:message_id
    let del_resp = client
        .delete(format!("{base}/v1/chunks/{chat_id}/{msg_id}"))
        .header("x-planefs-bot-token", "123456:TEST_BOT_TOKEN")
        .send()
        .await
        .expect("DELETE chunk");
    assert_eq!(del_resp.status(), 200);
    let del_body: Value = del_resp.json().await.expect("del json");
    assert_eq!(del_body["ok"], true);
    assert_eq!(del_body["deleted"], true);

    // 6. GET after DELETE -> 404 Not Found
    let after_del = client
        .get(format!("{base}/v1/chunks/{chat_id}/{msg_id}"))
        .send()
        .await
        .expect("GET after delete");
    assert_eq!(after_del.status(), 404);
}

#[tokio::test]
async fn erasure_bot_probe_thumbnails_and_pfenc1_over_http() {
    let base = spawn_test_server(JwksVerifier::new(AuthConfig::dev_bypass())).await;
    let client = reqwest::Client::new();

    // Test bot endpoint
    let bot_resp = client
        .post(format!("{base}/v1/bots/test"))
        .header("x-planefs-bot-token", "777888:SECRET_TOKEN")
        .send()
        .await
        .expect("POST /v1/bots/test");
    assert_eq!(bot_resp.status(), 200);
    let bot_json: Value = bot_resp.json().await.expect("bot json");
    assert_eq!(bot_json["ok"], true);
    assert_eq!(bot_json["bot_id"], "777888");

    // Erasure encode RS(4, 2) + reconstruct after losing 2 shards
    let original = b"Cross-channel Reed-Solomon RS(4,2) durable PlaneFS stripe payload!!";
    let enc_resp = client
        .post(format!("{base}/v1/erasure/encode"))
        .json(&json!({
            "data_base64": base64::engine::general_purpose::STANDARD.encode(original),
            "data_shards": 4,
            "parity_shards": 2
        }))
        .send()
        .await
        .expect("POST /v1/erasure/encode");
    assert_eq!(enc_resp.status(), 200);
    let enc_json: Value = enc_resp.json().await.expect("enc json");
    let mut shards: Vec<Option<String>> = enc_json["shards_base64"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| Some(v.as_str().unwrap().to_string()))
        .collect();
    assert_eq!(shards.len(), 6);

    // Drop shards 1 and 3
    shards[1] = None;
    shards[3] = None;

    let rec_resp = client
        .post(format!("{base}/v1/erasure/reconstruct"))
        .json(&json!({
            "data_shards": 4,
            "parity_shards": 2,
            "original_size": original.len(),
            "shards_base64": shards
        }))
        .send()
        .await
        .expect("POST /v1/erasure/reconstruct");
    assert_eq!(rec_resp.status(), 200);
    let rec_json: Value = rec_resp.json().await.expect("rec json");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(rec_json["data_base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded.as_slice(), original);

    // Thumbnails SVG & PNG
    let svg_resp = client
        .post(format!("{base}/v1/thumbnails"))
        .json(&json!({
            "filename": "archive-clip.mp4",
            "content_type": "video/mp4",
            "width": 320,
            "height": 180,
            "format": "svg"
        }))
        .send()
        .await
        .expect("POST /v1/thumbnails svg");
    assert_eq!(svg_resp.status(), 200);
    assert!(svg_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("image/svg+xml"));
    let svg_text = svg_resp.text().await.unwrap();
    assert!(svg_text.contains("<svg"));
    assert!(svg_text.contains("archive-clip.mp4"));

    let png_resp = client
        .post(format!("{base}/v1/thumbnails"))
        .json(&json!({
            "filename": "still.png",
            "content_type": "image/png",
            "width": 64,
            "height": 64,
            "format": "png"
        }))
        .send()
        .await
        .expect("POST /v1/thumbnails png");
    assert_eq!(png_resp.status(), 200);
    let png_bytes = png_resp.bytes().await.unwrap();
    assert_eq!(&png_bytes[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);

    // End-to-end PFENC1 encrypt -> upload -> fetch -> range decrypt
    let dek = [0x33u8; 32];
    let ctx = PfencContext {
        tenant_id: "t1".into(),
        bucket_id: "b1".into(),
        object_id: "o1".into(),
        chunk_index: 0,
    };
    let plain: Vec<u8> = (0..90_000usize).map(|i| (i % 251) as u8).collect();
    let encrypted = encrypt_chunk_pfenc1(&dek, &plain, &ctx, PFENC1_FRAME_SIZE).unwrap();

    let up = client
        .put(format!("{base}/v1/chunks"))
        .header("x-planefs-bot-token", "1:tok")
        .header("x-planefs-chat-id", "-1001")
        .body(encrypted.ciphertext.clone())
        .send()
        .await
        .unwrap();
    let up_json: Value = up.json().await.unwrap();
    let mid = up_json["message_id"].as_i64().unwrap();

    let fetched = client
        .get(format!("{base}/v1/chunks/-1001/{mid}"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let range_plain =
        decrypt_chunk_range_pfenc1(&dek, &fetched, &ctx, 65_500, Some(65_600)).unwrap();
    assert_eq!(range_plain, &plain[65_500..=65_600]);
}

#[tokio::test]
async fn jwks_auth_middleware_enforces_bearer_jwt() {
    let pkcs8_prefix = hex::decode("302e020100300506032b657004220420").unwrap();
    let seed =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
    let mut pkcs8_der = pkcs8_prefix;
    pkcs8_der.extend_from_slice(&seed);
    let pub_bytes =
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
    let x_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pub_bytes);

    let jwks: JwkSet = serde_json::from_value(json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "kid": "k1",
            "x": x_b64
        }]
    }))
    .unwrap();

    let verifier = JwksVerifier::from_static_jwks(
        jwks,
        AuthConfig {
            jwks_url: None,
            dev_no_auth: false,
            issuer: None,
            audience: None,
            jwks_cache_ttl: Duration::from_secs(300),
        },
    );
    let base = spawn_test_server(verifier).await;
    let client = reqwest::Client::new();

    // /health stays open
    let health = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health.status(), 200);

    // /v1/* without Authorization fails with 401
    let unauth = client
        .post(format!("{base}/v1/bots/test"))
        .header("x-planefs-bot-token", "1:tok")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    // Valid EdDSA JWT passes
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("k1".to_string());
    let token = encode(
        &header,
        &VerifiedClaims {
            sub: Some("worker".into()),
            iss: None,
            exp: Some(now + 300),
            email: None,
            role: Some("admin".into()),
        },
        &EncodingKey::from_ed_der(&pkcs8_der),
    )
    .unwrap();

    let authed = client
        .post(format!("{base}/v1/bots/test"))
        .header("Authorization", format!("Bearer {token}"))
        .header("x-planefs-bot-token", "1:tok")
        .send()
        .await
        .unwrap();
    assert_eq!(authed.status(), 200);
}

#[tokio::test]
async fn stream_object_reassembles_multi_chunk_pfenc1_in_one_request() {
    let base = spawn_test_server(JwksVerifier::new(AuthConfig::dev_bypass())).await;
    let client = reqwest::Client::new();

    let dek = [0x5Au8; 32];
    let dek_b64 = base64::engine::general_purpose::STANDARD.encode(dek);
    let chat_id = "-1009000001";

    // Upload 3 distinct encrypted PFENC1 chunks simulating a multi-GB sharded object
    let mut expected_full = Vec::new();
    let mut chunk_specs = Vec::new();
    for idx in 0..3u32 {
        let plain: Vec<u8> = (0..70_000usize)
            .map(|i| ((i + (idx as usize) * 131) % 251) as u8)
            .collect();
        expected_full.extend_from_slice(&plain);

        let ctx = PfencContext {
            tenant_id: "user:u1".into(),
            bucket_id: "bkt_stream".into(),
            object_id: "v_stream_1".into(),
            chunk_index: idx,
        };
        let enc = encrypt_chunk_pfenc1(&dek, &plain, &ctx, PFENC1_FRAME_SIZE).unwrap();
        let up = client
            .put(format!("{base}/v1/chunks"))
            .header("x-planefs-bot-token", "1:tok")
            .header("x-planefs-chat-id", chat_id)
            .body(enc.ciphertext)
            .send()
            .await
            .unwrap();
        assert_eq!(up.status(), 200);
        let receipt: Value = up.json().await.unwrap();
        let msg_id = receipt["message_id"].as_i64().unwrap();
        let file_id = receipt["file_id"].as_str().unwrap().to_string();

        chunk_specs.push(json!({
            "replicas": [{
                "bot_token": "1:tok",
                "chat_id": chat_id,
                "message_id": msg_id,
                "file_id": file_id
            }],
            "cipher_spec": "PFENC1-AES256GCM",
            "dek_b64": dek_b64,
            "tenant_id": "user:u1",
            "bucket_id": "bkt_stream",
            "object_id": "v_stream_1",
            "chunk_index": idx,
            "slice_start": 0,
            "slice_end_inclusive": plain.len() - 1
        }));
    }

    // 1. Stream the ENTIRE 3-chunk object in ONE HTTP request!
    let full_resp = client
        .post(format!("{base}/v1/stream-object"))
        .json(&json!({ "chunks": chunk_specs }))
        .send()
        .await
        .unwrap();
    assert_eq!(full_resp.status(), 200);
    let streamed = full_resp.bytes().await.unwrap();
    assert_eq!(streamed.len(), expected_full.len());
    assert_eq!(streamed.as_ref(), expected_full.as_slice());

    // 2. Stream a cross-chunk partial range spanning tail of chunk 0 + all of chunk 1 + head of chunk 2
    let mut range_specs = chunk_specs.clone();
    range_specs[0]["slice_start"] = json!(65_000);
    range_specs[2]["slice_end_inclusive"] = json!(4_999);
    let range_resp = client
        .post(format!("{base}/v1/stream-object"))
        .json(&json!({ "chunks": range_specs }))
        .send()
        .await
        .unwrap();
    assert_eq!(range_resp.status(), 200);
    let range_bytes = range_resp.bytes().await.unwrap();
    assert_eq!(range_bytes.as_ref(), &expected_full[65_000..145_000]);

    // 3. Partial-frame seek decryption on a large >256 KiB chunk with `plaintext_size` set!
    let big_plain: Vec<u8> = (0..320_000usize).map(|i| ((i * 23 + 11) % 251) as u8).collect();
    let big_ctx = PfencContext {
        tenant_id: "user:u1".into(),
        bucket_id: "bkt_stream".into(),
        object_id: "v_seek_big".into(),
        chunk_index: 0,
    };
    let big_enc = encrypt_chunk_pfenc1(&dek, &big_plain, &big_ctx, PFENC1_FRAME_SIZE).unwrap();
    let up_big = client
        .put(format!("{base}/v1/chunks"))
        .header("x-planefs-bot-token", "1:tok")
        .header("x-planefs-chat-id", chat_id)
        .body(big_enc.ciphertext)
        .send()
        .await
        .unwrap();
    assert_eq!(up_big.status(), 200);
    let big_receipt: Value = up_big.json().await.unwrap();
    let seek_resp = client
        .post(format!("{base}/v1/stream-object"))
        .json(&json!({
            "chunks": [{
                "replicas": [{
                    "bot_token": "1:tok",
                    "chat_id": chat_id,
                    "message_id": big_receipt["message_id"],
                    "file_id": big_receipt["file_id"]
                }],
                "cipher_spec": "PFENC1-AES256GCM",
                "dek_b64": dek_b64,
                "tenant_id": "user:u1",
                "bucket_id": "bkt_stream",
                "object_id": "v_seek_big",
                "chunk_index": 0,
                "plaintext_size": big_plain.len(),
                "slice_start": 135_000,
                "slice_end_inclusive": 205_000
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(seek_resp.status(), 200);
    let seek_bytes = seek_resp.bytes().await.unwrap();
    assert_eq!(seek_bytes.as_ref(), &big_plain[135_000..=205_000]);
}
