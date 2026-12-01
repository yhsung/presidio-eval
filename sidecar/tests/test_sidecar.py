from fastapi.testclient import TestClient

from presidio_sidecar import SidecarSettings, create_app


def test_health_and_ner_with_utf8_byte_offsets():
    settings = SidecarSettings(
        custom_terms=["ProjectAurora"],
        threshold=0.5,
        allow=["127.0.0.1", "localhost"],
    )
    app = create_app(settings)
    client = TestClient(app)

    h = client.get("/health")
    assert h.status_code == 200
    body = h.json()
    assert body["status"] == "ok"
    assert body["recognizers"] >= 10

    # Mixed CJK + English + Telecom + NER
    text = (
        "負責人 David Lin 在 Taipei 回報："
        "IMSI: 466920123456789 "
        "IMEI: 490154203237518 "
        "BAD_IMEI: 490154203237519 "
        "代號 ProjectAurora，本機 127.0.0.1 與 __PII_EMAIL_1__"
    )
    resp = client.post(
        "/analyze",
        json={
            "text": text,
            "entities": ["PERSON", "LOCATION", "IMSI", "IMEI", "IP_ADDRESS", "CUSTOM_TERM"],
            "score_threshold": 0.5,
        },
    )
    assert resp.status_code == 200
    spans = resp.json()["spans"]
    raw_bytes = text.encode("utf-8")

    extracted = []
    for s in spans:
        sliced = raw_bytes[s["byte_start"] : s["byte_end"]].decode("utf-8")
        assert sliced == text[s["start"] : s["end"]]
        extracted.append((s["entity_type"], sliced))

    assert ("PERSON", "David Lin") in extracted
    assert ("IMSI", "466920123456789") in extracted
    assert ("IMEI", "490154203237518") in extracted
    assert ("CUSTOM_TERM", "ProjectAurora") in extracted
    assert not any(val == "490154203237519" for _, val in extracted)
    assert not any(val == "127.0.0.1" for _, val in extracted)
    assert not any("__PII_EMAIL_1__" in val for _, val in extracted)


def test_allow_list_and_threshold_filter():
    app = create_app(SidecarSettings(threshold=0.85))
    client = TestClient(app)
    resp = client.post(
        "/analyze",
        json={
            "text": "Contact Sarah Connor at alice@example.org",
            "entities": ["PERSON", "EMAIL_ADDRESS"],
            "allow_list": ["Sarah Connor"],
            "score_threshold": 0.5,
        },
    )
    assert resp.status_code == 200
    spans = resp.json()["spans"]
    assert any(s["entity_type"] == "EMAIL_ADDRESS" for s in spans)
    assert not any(
        "Sarah Connor" == "Contact Sarah Connor at alice@example.org"[s["start"] : s["end"]]
        for s in spans
    )


def test_mac_address_recognizer_and_negative_controls():
    app = create_app(SidecarSettings(threshold=0.5))
    client = TestClient(app)
    text = "mac1=AA:BB:CC:DD:EE:01 mac2=12-34-56-78-9a-bc zero=00:00:00:00:00:00 bcast=FF:FF:FF:FF:FF:FF"
    resp = client.post(
        "/analyze",
        json={"text": text, "entities": ["MAC_ADDRESS"], "score_threshold": 0.5},
    )
    assert resp.status_code == 200
    found = [text[s["start"] : s["end"]] for s in resp.json()["spans"]]
    assert found == ["AA:BB:CC:DD:EE:01", "12-34-56-78-9a-bc"]
