use gw_core::{EntityKind, SessionVault, SurrogateStyle};
use gw_presidio::{is_valid_luhn, CompositeDetector, Detector, DetectorConfig, Stage1Detector};

#[test]
fn detects_all_fifteen_entity_kinds_with_synthetic_fixtures() {
    let cfg = DetectorConfig {
        custom_terms: vec!["ProjectPhoenix".to_owned(), "ModemTitan".to_owned()],
        ..Default::default()
    };
    let detector = Stage1Detector::new(cfg);

    let pem = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8w\n-----END PRIVATE KEY-----";
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890";
    let text = format!(
        "email=alice.chen@corp-demo.example\n\
         phone=+886-912-345-678\n\
         ipv4=10.24.8.15\n\
         ipv6=2001:db8:85a3::8a2e:370:7334\n\
         api=sk-ant-demoKey0123456789abcdef\n\
         auth=Bearer demoBearerToken_1234567890\n\
         jwt={jwt}\n\
         {pem}\n\
         db=postgres://svc_user:Sup3rSecretPass!@db.internal:5432/app\n\
         IMSI: 466920123456789 IMEI: 490154203237518 MSISDN: 886912345678\n\
         Cell_ID=0x1A2B3C4D TAC=12345\n\
         codename=ProjectPhoenix and ModemTitan\n"
    );

    let spans = detector.detect(&text);
    let kinds: Vec<EntityKind> = spans.iter().map(|s| s.kind).collect();

    for expected in [
        EntityKind::Email,
        EntityKind::Phone,
        EntityKind::IpV4,
        EntityKind::IpV6,
        EntityKind::ApiKey,
        EntityKind::BearerToken,
        EntityKind::Jwt,
        EntityKind::PrivateKey,
        EntityKind::DbPassword,
        EntityKind::Imsi,
        EntityKind::Imei,
        EntityKind::Msisdn,
        EntityKind::CellId,
        EntityKind::Tac,
        EntityKind::CustomTerm,
    ] {
        assert!(
            kinds.contains(&expected),
            "missing expected entity kind {expected:?} in {kinds:?}"
        );
    }

    // Verify label preservation for telecom fields and Bearer prefix
    let mut vault = SessionVault::new("s1", SurrogateStyle::Token);
    let masked = vault.mask_text(&text, &spans).unwrap();
    assert!(masked.contains("Bearer __PII_BEARER_1__"));
    assert!(masked.contains("IMSI: __PII_IMSI_1__"));
    assert!(masked.contains("IMEI: __PII_IMEI_1__"));
    assert!(masked.contains("Cell_ID=__PII_CELL_ID_1__"));
    assert!(masked.contains("TAC=__PII_TAC_1__"));
    assert!(masked.contains("postgres://svc_user:__PII_DB_PASSWORD_1__@db.internal:5432/app"));
    assert!(!masked.contains("alice.chen@corp-demo.example"));
    assert!(!masked.contains("466920123456789"));
    assert!(!masked.contains("ProjectPhoenix"));
    assert_eq!(vault.unmask_text(&masked), text);
}

#[test]
fn low_false_positives_on_code_versions_rfc5737_and_bad_imei() {
    let cfg = DetectorConfig {
        custom_terms: vec!["Titan".to_owned()],
        ..Default::default()
    };
    let detector = Stage1Detector::new(cfg);

    let code_snippet = r#"
        // Version v1.2.3.4 and timestamp 12:34:56
        let host = "127.0.0.1";
        let doc_ip = "198.51.100.42";
        let placeholder_mail = "pii-1@example.invalid";
        let already_masked = "__PII_EMAIL_1__";
        let titanium_alloy = "TitanEngine"; // word-boundary guard should skip TitanEngine
        let bad_imei = "IMEI: 490154203237519"; // invalid Luhn
    "#;

    let spans = detector.detect(code_snippet);
    assert!(
        spans.is_empty(),
        "expected zero false positives, got {spans:?}"
    );
    assert!(is_valid_luhn("490154203237518"));
    assert!(!is_valid_luhn("490154203237519"));
}

#[test]
fn composite_detector_and_allow_list_work() {
    let mut cfg = DetectorConfig::default();
    cfg.allow_list.push("10.0.0.1".to_owned());
    let d1 = Box::new(Stage1Detector::new(cfg));
    let composite = CompositeDetector::new(vec![d1]);

    let spans = composite.detect("allow 10.0.0.1 block 10.0.0.2");
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].kind, EntityKind::IpV4);
    assert_eq!(
        &"allow 10.0.0.1 block 10.0.0.2"[spans[0].start..spans[0].end],
        "10.0.0.2"
    );

    // Regression: prefixed telecom field `ue_imsi=` and sentence-final IPv4 `10.12.0.5.`
    let reg = composite.detect("ue_imsi=466920123456789 rotated on 10.12.0.5.");
    assert_eq!(reg.len(), 2);
    assert_eq!(reg[0].kind, EntityKind::Imsi);
    assert_eq!(reg[1].kind, EntityKind::IpV4);
}

#[test]
fn detects_mac_address_and_excludes_zero_broadcast_and_ipv6() {
    let detector = Stage1Detector::new(DetectorConfig::default());
    let text = "eth0=AA:BB:CC:DD:EE:01 wlan0=12-34-56-78-9a-bc zero=00:00:00:00:00:00 bcast=FF:FF:FF:FF:FF:FF v6=2001:0db8:85a3:0000:0000:8a2e:0370:7334";
    let spans = detector.detect(text);

    let macs: Vec<&str> = spans
        .iter()
        .filter(|s| s.kind == EntityKind::MacAddress)
        .map(|s| &text[s.start..s.end])
        .collect();
    assert_eq!(macs, vec!["AA:BB:CC:DD:EE:01", "12-34-56-78-9a-bc"]);
    assert!(spans.iter().any(|s| s.kind == EntityKind::IpV6));
}
