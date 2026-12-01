use axum::routing::post;
use axum::{Json, Router};
use gw_core::{DetectionSource, EntityKind, SessionVault, SurrogateStyle};
use gw_presidio::{AsyncDetector, DetectorConfig, HybridDetector, SidecarConfig};
use serde_json::{json, Value};

#[tokio::test]
async fn hybrid_detector_merges_stage1_and_stage2_utf8_offsets() {
    async fn mock_analyze(Json(req): Json<Value>) -> Json<Value> {
        let text = req["text"].as_str().unwrap();
        let name = "David Lin";
        let char_start = text[..text.find(name).unwrap()].chars().count();
        let char_end = char_start + name.chars().count();
        let byte_start = text.find(name).unwrap();
        let byte_end = byte_start + name.len();

        let email = "alice@example.org";
        let e_byte_start = text.find(email).unwrap();
        let e_byte_end = e_byte_start + email.len();

        Json(json!({
            "spans": [
                {
                    "start": char_start,
                    "end": char_end,
                    "byte_start": byte_start,
                    "byte_end": byte_end,
                    "entity_type": "PERSON",
                    "score": 0.85
                },
                {
                    // Lower score than Stage-1 Email (0.92), overlap resolution must keep Stage-1
                    "start": 0,
                    "end": 1,
                    "byte_start": e_byte_start,
                    "byte_end": e_byte_end,
                    "entity_type": "EMAIL_ADDRESS",
                    "score": 0.75
                }
            ],
            "elapsed_ms": 1.2
        }))
    }

    let app = Router::new().route("/analyze", post(mock_analyze));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let cfg = DetectorConfig {
        sidecar: SidecarConfig {
            enabled: true,
            endpoint: format!("http://{addr}"),
            timeout_ms: 1500,
            ..Default::default()
        },
        ..Default::default()
    };

    let detector = HybridDetector::from_config(cfg);
    let text = "負責人 David Lin 回報 alice@example.org 異常";
    let spans = detector.detect_async(text).await;

    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].kind, EntityKind::Person);
    assert_eq!(spans[0].source, DetectionSource::Stage2Presidio);
    assert_eq!(&text[spans[0].start..spans[0].end], "David Lin");

    assert_eq!(spans[1].kind, EntityKind::Email);
    assert_eq!(spans[1].source, DetectionSource::Stage1Rule);
    assert_eq!(&text[spans[1].start..spans[1].end], "alice@example.org");

    let mut vault = SessionVault::new("hybrid-test", SurrogateStyle::Token);
    let masked = vault.mask_text(text, &spans).unwrap();
    assert_eq!(masked, "負責人 __PII_PERSON_1__ 回報 __PII_EMAIL_1__ 異常");
    assert_eq!(vault.unmask_text(&masked), text);
}

#[tokio::test]
async fn hybrid_detector_fails_open_to_stage1_when_sidecar_down() {
    let cfg = DetectorConfig {
        sidecar: SidecarConfig {
            enabled: true,
            endpoint: "http://127.0.0.1:9".to_owned(),
            timeout_ms: 100,
            ..Default::default()
        },
        ..Default::default()
    };

    let detector = HybridDetector::from_config(cfg);
    let text = "David Lin reported 10.24.8.15";
    let spans = detector.detect_async(text).await;

    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].kind, EntityKind::IpV4);
    assert_eq!(&text[spans[0].start..spans[0].end], "10.24.8.15");
}
