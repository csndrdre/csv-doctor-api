"""Automated test suite for CSV Doctor Micro-API (including PayPal $10 checkout & signed API keys)."""

from __future__ import annotations

import io
import json
import pytest
from fastapi.testclient import TestClient

from app import billing
from app.main import app
from app.security import reset_rate_limits

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for var in (
        "API_KEYS",
        "RAPIDAPI_PROXY_SECRET",
        "PAY_TO_BASE_ADDRESS",
        "PAYPAL_CLIENT_ID",
        "PAYPAL_CLIENT_SECRET",
        "PAYPAL_ENVIRONMENT",
        "PAYPAL_PACK_PRICE_USD",
        "TOKEN_SIGNING_SECRET",
        "RATE_LIMIT_RPM",
        "DEMO_RATE_LIMIT_RPM",
        "MAX_UPLOAD_BYTES",
    ):
        monkeypatch.delenv(var, raising=False)
    reset_rate_limits()


def test_health_and_landing_page():
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["auth_mode"] == "open-dev"
    assert body["paypal_checkout_enabled"] is False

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

    r_fail = client.post("/v1/clean", json={"csv_text": "a,b\n1,2\n"})
    assert r_fail.status_code == 401

    monkeypatch.setenv("PAY_TO_BASE_ADDRESS", "0x314DA6322525A9fD545bA43f06c5e71fC32c061f")
    monkeypatch.setenv("PAY_TO_SOLANA_ADDRESS", "Bdtmoydvkpxjf3Prn87YAr9eCWc7b36DpnWWUrSPf2bp")
    monkeypatch.setenv("X402_SOLANA_FEE_PAYER", "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww")

    # Empty POST probe returns official x402 v2 402 (header + JSON body + Bazaar metadata)
    r_402 = client.post("/v1/clean", json={})
    assert r_402.status_code == 402
    assert "payment-required" in {k.lower() for k in r_402.headers}
    body_402 = r_402.json()
    assert body_402["x402Version"] == 2
    assert {a["network"] for a in body_402["accepts"]} == {"eip155:8453", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"}
    assert "bazaar" in body_402["extensions"]

    # /.well-known/x402 discovery document lists paid resources
    disc = client.get("/.well-known/x402")
    assert disc.status_code == 200
    assert any(u.endswith("/v1/clean") for u in disc.json()["resources"])

    # Mock x402 facilitator verify + settle -> PAYMENT-SIGNATURE unlocks /v1/clean with PAYMENT-RESPONSE
    import base64
    from app import x402 as x402_mod
    monkeypatch.setattr(
        x402_mod,
        "_facilitator_post",
        lambda path, payload: {"isValid": True, "payer": "0xBuyer"} if path == "/verify" else {"success": True, "transaction": "0xtx123", "payer": "0xBuyer"},
    )
    fake_sig = base64.b64encode(json.dumps({"x402Version": 2, "accepted": {"network": "eip155:8453"}}).encode()).decode()
    r_paid = client.post("/v1/clean", json={"csv_text": "a,b\n1,2\n"}, headers={"PAYMENT-SIGNATURE": fake_sig})
    assert r_paid.status_code == 200
    assert "payment-response" in {k.lower() for k in r_paid.headers}

    x402 = client.get("/.well-known/x402.json")
    assert x402.status_code == 200
    assert x402.json()["payment"]["crypto_x402"]["pay_to"] == "0x314DA6322525A9fD545bA43f06c5e71fC32c061f"

    r_ok1 = client.post(
        "/v1/clean",
        json={"csv_text": "a,b\n1,2\n"},
        headers={"X-API-Key": "secret-key-123"},
    )
    assert r_ok1.status_code == 200

    r_ok2 = client.post(
        "/v1/clean",
        json={"csv_text": "a,b\n1,2\n"},
        headers={"X-RapidAPI-Proxy-Secret": "rapid-proxy-xyz", "X-RapidAPI-User": "buyer1"},
    )
    assert r_ok2.status_code == 200


def test_signed_key_verification_and_tamper_rejection(monkeypatch):
    monkeypatch.setenv("TOKEN_SIGNING_SECRET", "super-secret-hmac-key")
    key = billing.issue_signed_api_key("ORDER12345", tier="pro10k", ttl_days=30)
    assert key.startswith("csvdoc_v1.")
    claims = billing.verify_signed_api_key(key)
    assert claims is not None and claims["ord"] == "ORDER12345"

    # Tampered signature rejected
    tampered = key[:-1] + ("A" if key[-1] != "A" else "B")
    assert billing.verify_signed_api_key(tampered) is None

    # Expired key rejected
    expired = billing.issue_signed_api_key("OLDORDER", ttl_days=-1)
    assert billing.verify_signed_api_key(expired) is None

    # Valid signed key authenticates /v1/clean directly
    r_ok = client.post("/v1/clean", json={"csv_text": "a,b\n1,2\n"}, headers={"X-API-Key": key})
    assert r_ok.status_code == 200


def test_paypal_checkout_e2e_mocked(monkeypatch):
    # Unconfigured -> 503
    assert client.post("/v1/billing/paypal/create-order").status_code == 503

    monkeypatch.setenv("PAYPAL_CLIENT_ID", "sandbox-client-id")
    monkeypatch.setenv("PAYPAL_CLIENT_SECRET", "sandbox-client-secret")
    monkeypatch.setenv("PAYPAL_ENVIRONMENT", "SANDBOX")
    monkeypatch.setenv("PAYPAL_PACK_PRICE_USD", "10.00")

    # Homepage now shows the $10 PayPal button
    home = client.get("/")
    assert "Buy Instant API Key — $10.00 via PayPal (Sandbox Test Mode)" in home.text

    # Mock PayPal HTTP calls (token, create-order, capture-order)
    class FakeResp:
        def __init__(self, obj):
            self._buf = io.BytesIO(json.dumps(obj).encode("utf-8"))
        def read(self):
            return self._buf.read()
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=15):
        u = req.full_url
        if u.endswith("/v1/oauth2/token"):
            return FakeResp({"access_token": "A21AA_FAKE_SANDBOX_TOKEN"})
        if u.endswith("/v2/checkout/orders"):
            return FakeResp({
                "id": "PAYPAL_ORD_999",
                "status": "PAYER_ACTION_REQUIRED",
                "links": [{"rel": "payer-action", "href": "https://www.sandbox.paypal.com/checkoutnow?token=PAYPAL_ORD_999"}],
            })
        if u.endswith("/v2/checkout/orders/PAYPAL_ORD_999/capture"):
            return FakeResp({
                "id": "PAYPAL_ORD_999",
                "status": "COMPLETED",
                "purchase_units": [{"payments": {"captures": [{"status": "COMPLETED", "amount": {"currency_code": "USD", "value": "10.00"}}]}}],
            })
        if u.endswith("/v2/checkout/orders/UNDERPAID_ORD/capture"):
            return FakeResp({
                "id": "UNDERPAID_ORD",
                "status": "COMPLETED",
                "purchase_units": [{"payments": {"captures": [{"status": "COMPLETED", "amount": {"currency_code": "USD", "value": "1.00"}}]}}],
            })
        raise AssertionError(f"Unexpected URL: {u}")

    monkeypatch.setattr(billing.urllib.request, "urlopen", fake_urlopen)

    # 1. Create $10 order
    c_res = client.post("/v1/billing/paypal/create-order")
    assert c_res.status_code == 200
    c_body = c_res.json()
    assert c_body["order_id"] == "PAYPAL_ORD_999"
    assert c_body["amount_usd"] == "10.00"
    assert "sandbox.paypal.com" in c_body["approve_url"]

    # 2. Capture underpaid order -> rejected 400
    bad_cap = client.post("/v1/billing/paypal/capture-order", json={"order_id": "UNDERPAID_ORD"})
    assert bad_cap.status_code == 400

    # 3. Capture real $10 order -> returns signed API key
    cap_res = client.post("/v1/billing/paypal/capture-order", json={"order_id": "PAYPAL_ORD_999"})
    assert cap_res.status_code == 200
    issued_key = cap_res.json()["api_key"]
    assert issued_key.startswith("csvdoc_v1.")

    # 4. Issued key immediately unlocks POST /v1/clean!
    clean_res = client.post(
        "/v1/clean",
        json={"csv_text": "Item,Price\nWidget,$10.00\n"},
        headers={"X-API-Key": issued_key},
    )
    assert clean_res.status_code == 200
    assert clean_res.json()["records"] == [{"item": "Widget", "price": 10.0}]


def test_demo_endpoint_bounds_and_auth_bypass_isolation(monkeypatch):
    monkeypatch.setenv("API_KEYS", "prod-secret")
    monkeypatch.setenv("DEMO_RATE_LIMIT_RPM", "2")

    ok = client.post("/v1/demo/clean", json={"csv_text": "a;b\n1;2\n"})
    assert ok.status_code == 200
    assert ok.json()["records"] == [{"a": 1, "b": 2}]

    too_big = client.post("/v1/demo/clean", json={"csv_text": "a,b\n" + ("x,y\n" * 3000)})
    assert too_big.status_code == 413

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


def test_base_usdc_autonomous_claim_and_unlock(monkeypatch):
    pay_to = "0x314DA6322525A9fD545bA43f06c5e71fC32c061f"
    monkeypatch.setenv("PAY_TO_BASE_ADDRESS", pay_to)
    monkeypatch.setenv("TOKEN_SIGNING_SECRET", "base-hmac-secret-test")

    to_topic = "0x" + pay_to.lower().removeprefix("0x").rjust(64, "0")
    from_topic = "0x" + "aa" * 32
    valid_tx = "0x" + "11" * 32
    wrong_tok_tx = "0x" + "22" * 32
    failed_tx = "0x" + "33" * 32

    class FakeResp:
        def __init__(self, obj):
            self._buf = io.BytesIO(json.dumps(obj).encode("utf-8"))
        def read(self):
            return self._buf.read()
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    def fake_rpc(req, timeout=15):
        body = json.loads(req.data.decode("utf-8"))
        txh = body["params"][0]
        if txh == valid_tx:
            return FakeResp({
                "result": {
                    "status": "0x1",
                    "logs": [{
                        "address": billing.BASE_USDC_CONTRACT,
                        "topics": [billing.ERC20_TRANSFER_TOPIC, from_topic, to_topic],
                        "data": hex(10_000_000),  # 10.00 USDC (6 decimals)
                    }],
                }
            })
        if txh == wrong_tok_tx:
            return FakeResp({
                "result": {
                    "status": "0x1",
                    "logs": [{
                        "address": "0x000000000000000000000000000000000000dead",
                        "topics": [billing.ERC20_TRANSFER_TOPIC, from_topic, to_topic],
                        "data": hex(10_000_000),
                    }],
                }
            })
        if txh == failed_tx:
            return FakeResp({"result": {"status": "0x0", "logs": []}})
        return FakeResp({"result": None})

    monkeypatch.setattr(billing.urllib.request, "urlopen", fake_rpc)

    # Reject bad format, spoofed token contract, and reverted tx
    assert client.post("/v1/billing/usdc/claim", json={"tx_hash": "not-a-hash"}).status_code == 400
    assert client.post("/v1/billing/usdc/claim", json={"tx_hash": wrong_tok_tx}).status_code == 400
    assert client.post("/v1/billing/usdc/claim", json={"tx_hash": failed_tx}).status_code == 400

    # Valid 10 USDC transfer on Base -> instant Pro signed API key!
    ok = client.post("/v1/billing/usdc/claim", json={"tx_hash": valid_tx})
    assert ok.status_code == 200
    body = ok.json()
    assert body["tier"] == "usdc_pro"
    assert body["amount_usdc"] == "10.00"
    assert body["api_key"].startswith("csvdoc_v1.")

    # Signed key immediately unlocks /v1/clean
    clean_ok = client.post("/v1/clean", json={"csv_text": "k,v\nx,1\n"}, headers={"X-API-Key": body["api_key"]})
    assert clean_ok.status_code == 200
