"""Automated test suite for CSV Doctor Micro-API."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.security import reset_rate_limits

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("API_KEYS", raising=False)
    monkeypatch.delenv("RAPIDAPI_PROXY_SECRET", raising=False)
    monkeypatch.delenv("PAY_TO_BASE_ADDRESS", raising=False)
    monkeypatch.delenv("RATE_LIMIT_RPM", raising=False)
    monkeypatch.delenv("DEMO_RATE_LIMIT_RPM", raising=False)
    monkeypatch.delenv("MAX_UPLOAD_BYTES", raising=False)
    reset_rate_limits()


def test_health_and_landing_page():
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["auth_mode"] == "open-dev"

    home = client.get("/")
    assert home.status_code == 200
    assert "CSV Doctor Micro-API" in home.text


def test_clean_messy_semicolon_eu_currencies_and_dupes():
    messy = (
        " First Name ; Order-Date ; Amount (EUR) ; Amount (EUR) ; Active \n"
        " Alice ; 25/12/2026 ; 1.234,50 € ; N/A ; yes \n"
        " Alice ; 25/12/2026 ; 1.234,50 € ; N/A ; yes \n"
        " ; ; ; ; \n"
        " Bob ; 01.02.2026 ; (45.20) ; 15% ; No \n"
    )
    r = client.post("/v1/clean", json={"csv_text": messy, "date_order": "EU"})
    assert r.status_code == 200
    data = r.json()

    assert data["delimiter_detected"] == ";"
    assert data["headers"] == ["first_name", "order_date", "amount_eur", "amount_eur_2", "active"]
    assert data["stats"]["output_rows"] == 2
    assert data["stats"]["duplicate_rows_dropped"] == 1
    assert data["stats"]["empty_rows_dropped"] == 1

    rec0, rec1 = data["records"]
    assert rec0["first_name"] == "Alice"
    assert rec0["order_date"] == "2026-12-25"
    assert rec0["amount_eur"] == 1234.5
    assert rec0["amount_eur_2"] is None
    assert rec0["active"] is True

    assert rec1["first_name"] == "Bob"
    assert rec1["order_date"] == "2026-02-01"
    assert rec1["amount_eur"] == -45.2
    assert rec1["amount_eur_2"] == 0.15
    assert rec1["active"] is False


def test_ragged_rows_and_pii_redaction():
    messy = (
        "Name,Contact,Notes\n"
        "Jane Doe,jane@example.com,Call 555-234-5678,extra col\n"
        "John Smith,123-45-6789\n"
    )
    r = client.post("/v1/clean", json={"csv_text": messy, "redact_pii": True})
    assert r.status_code == 200
    data = r.json()

    assert data["stats"]["ragged_rows_repaired"] == 2
    assert data["stats"]["pii_redactions"] == 3
    assert data["records"][0]["contact"] == "[REDACTED_EMAIL]"
    assert "[REDACTED_PHONE]" in data["records"][0]["notes"]
    assert "extra col" in data["records"][0]["notes"]
    assert data["records"][1]["contact"] == "[REDACTED_SSN]"
    assert data["records"][1]["notes"] is None


def test_file_upload_windows_1252_and_csv_export():
    raw_semi = b"Item;Price\r\nCaf\xe9;\x80 12,50\r\n"
    r = client.post(
        "/v1/clean/file?output_format=csv",
        files={"file": ("vendor.csv", raw_semi, "text/csv")},
    )
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert "item,price\nCafé,12.5\n" == r.text


def test_inspect_endpoint():
    messy = "Email|Spend\nuser@test.com|$1,500.00\n"
    r = client.post("/v1/inspect", json={"csv_text": messy})
    assert r.status_code == 200
    body = r.json()
    assert body["delimiter_detected"] == "|"
    assert body["stats"]["pii_redactions"] == 1
    assert "records" not in body


def test_auth_rapidapi_apikey_and_http_402_base_usdc(monkeypatch):
    monkeypatch.setenv("API_KEYS", "secret-key-123")
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "rapid-proxy-xyz")

    # Without PAY_TO_BASE_ADDRESS -> 401
    r_fail = client.post("/v1/clean", json={"csv_text": "a,b\n1,2\n"})
    assert r_fail.status_code == 401

    # With PAY_TO_BASE_ADDRESS -> 402 Payment Required with Base USDC details
    monkeypatch.setenv("PAY_TO_BASE_ADDRESS", "0x314DA6322525A9fD545bA43f06c5e71fC32c061f")
    r_402 = client.post("/v1/clean", json={"csv_text": "a,b\n1,2\n"})
    assert r_402.status_code == 402
    assert r_402.json()["detail"]["payment"]["crypto_x402"]["chain_id"] == 8453

    # Discovery manifest advertises Base USDC
    x402 = client.get("/.well-known/x402.json")
    assert x402.status_code == 200
    assert x402.json()["payment"]["crypto_x402"]["pay_to"] == "0x314DA6322525A9fD545bA43f06c5e71fC32c061f"

    # Valid API key -> 200
    r_ok1 = client.post(
        "/v1/clean",
        json={"csv_text": "a,b\n1,2\n"},
        headers={"X-API-Key": "secret-key-123"},
    )
    assert r_ok1.status_code == 200

    # Valid RapidAPI secret -> 200
    r_ok2 = client.post(
        "/v1/clean",
        json={"csv_text": "a,b\n1,2\n"},
        headers={"X-RapidAPI-Proxy-Secret": "rapid-proxy-xyz", "X-RapidAPI-User": "buyer1"},
    )
    assert r_ok2.status_code == 200


def test_demo_endpoint_bounds_and_auth_bypass_isolation(monkeypatch):
    # Even when production auth is locked down, homepage demo works within 8 KB & strict rate limit
    monkeypatch.setenv("API_KEYS", "prod-secret")
    monkeypatch.setenv("DEMO_RATE_LIMIT_RPM", "2")

    ok = client.post("/v1/demo/clean", json={"csv_text": "a;b\n1;2\n"})
    assert ok.status_code == 200
    assert ok.json()["records"] == [{"a": 1, "b": 2}]

    too_big = client.post("/v1/demo/clean", json={"csv_text": "a,b\n" + ("x,y\n" * 3000)})
    assert too_big.status_code == 413

    # 3rd call within minute -> 429
    throttled = client.post("/v1/demo/clean", json={"csv_text": "a,b\n1,2\n"})
    assert throttled.status_code == 429


def test_rate_limit_and_payload_cap(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_RPM", "2")
    monkeypatch.setenv("MAX_UPLOAD_BYTES", "64")

    r_big = client.post("/v1/clean", json={"csv_text": "a,b\n" + "x,y\n" * 40})
    assert r_big.status_code == 413

    r2 = client.post("/v1/clean", json={"csv_text": "a,b\n1,2\n"})
    assert r2.status_code == 200
    r3 = client.post("/v1/clean", json={"csv_text": "a,b\n1,2\n"})
    assert r3.status_code == 429
