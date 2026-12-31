"""
CSV Doctor Micro-API v0.3.0 (Phase 3 High-Margin Active Income).

FastAPI service that repairs broken CSV/TSV files into clean RFC-4180 CSV or typed JSON
with automatic encoding detection, delimiter sniffing, currency/date normalization,
header standardization, ragged-row repair, optional PII redaction, interactive demo
playground, and self-serve $10 PayPal Checkout + RapidAPI + Base USDC payment discovery.
"""

from __future__ import annotations

import os
import urllib.error
from typing import Literal
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from app.billing import (
    capture_paypal_order,
    create_paypal_order,
    get_pack_price_usd,
    get_paypal_env,
    is_paypal_configured,
    verify_base_usdc_tx_and_issue_key,
)
from app.cleaner import CleanOptions, DateOrder, HeaderStyle, clean_csv_bytes
from app.security import (
    DEMO_MAX_BYTES,
    MAX_UPLOAD_BYTES,
    get_auth_mode,
    get_payment_info,
    has_valid_alt_auth,
    verify_access,
    verify_demo_access,
)
from app.mcp_http import McpPromptDef, McpToolDef, mount_mcp_http
from app.x402 import X402PaymentMiddleware, X402RouteSpec, openapi_x_payment_info

app = FastAPI(
    title="CSV Doctor Micro-API",
    version="0.8.0",
    description=(
        "Deterministically normalize and repair messy CSV/TSV files into clean RFC-4180 CSV and typed JSON. "
        "Takes raw csv_text (or file upload) with options for delimiter, date_order, header_style, and redact_pii. "
        "Fixes broken encodings, mixed delimiters, EU/US currencies, dates, ragged rows, and duplicates. "
        "For pure schema validation without repair, use a CSV validator instead."
    ),
)

X402_ROUTES = {
    ("POST", "/v1/clean"): X402RouteSpec(
        method="POST",
        path="/v1/clean",
        description=(
            "Normalize and repair messy CSV/TSV into clean RFC-4180 CSV, typed JSON records, and column schema. "
            "Takes csv_text plus optional date_order (US/EU), header_style, and redact_pii. "
            "For schema-only validation without data repair, use a CSV validator instead."
        ),
        input_example={"csv_text": "First Name;Amount;Date\nAlice;1.234,50 €;25/12/2026\n", "date_order": "EU"},
        output_example={"headers": ["first_name", "amount", "date"], "records": [{"first_name": "Alice", "amount": 1234.5, "date": "2026-12-25"}]},
        input_schema={"type": "object", "properties": {"csv_text": {"type": "string"}, "date_order": {"type": "string", "enum": ["US", "EU"]}, "redact_pii": {"type": "boolean"}}, "required": ["csv_text"]},
    ),
    ("POST", "/v1/inspect"): X402RouteSpec(
        method="POST",
        path="/v1/inspect",
        description=(
            "Audit messy CSV/TSV encoding, delimiter, ragged rows, duplicates, PII count, and inferred schema without returning rows. "
            "Takes csv_text. For full cleaned CSV/JSON output, use POST /v1/clean instead."
        ),
        input_example={"csv_text": "Email|Spend\nuser@test.com|$1,500.00\n"},
        output_example={"delimiter_detected": "|", "stats": {"pii_redactions": 1, "output_rows": 1}},
        input_schema={"type": "object", "properties": {"csv_text": {"type": "string"}}, "required": ["csv_text"]},
    ),
}
app.add_middleware(X402PaymentMiddleware, routes=X402_ROUTES, has_alt_auth=has_valid_alt_auth)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["PAYMENT-REQUIRED", "PAYMENT-RESPONSE", "Mcp-Session-Id"],
)

STOREFRONT_URL = "https://csndrdre.github.io/agent-toolbox-mcp/"
ALLOWED_CHECKOUT_BASES = ("https://csndrdre.github.io/agent-toolbox-mcp",)


def _resolve_checkout_base(request: Request, return_base: str | None) -> str:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    if return_base:
        rb = return_base.strip().rstrip("/")
        if any(rb == allowed or rb.startswith(allowed + "/") for allowed in ALLOWED_CHECKOUT_BASES) or rb == origin:
            return rb
    return origin


class CleanRequest(BaseModel):
    csv_text: str = Field(..., description="Raw messy CSV/TSV content as a string")
    delimiter: str | None = Field(default=None, description="Force delimiter (',', ';', '\\t', '|') or omit to auto-detect")
    header_style: HeaderStyle = Field(default="snake_case", description="snake_case | camelCase | keep")
    trim_whitespace: bool = True
    drop_empty_rows: bool = True
    deduplicate_rows: bool = True
    normalize_nulls: bool = True
    coerce_numbers: bool = True
    coerce_dates: bool = True
    coerce_booleans: bool = True
    date_order: DateOrder = Field(default="US", description="US (MM/DD/YYYY) or EU (DD/MM/YYYY)")
    redact_pii: bool = Field(default=False, description="Mask emails, phone numbers, SSNs, and card numbers")
    has_header: bool = True
    include_clean_csv: bool = True


class CaptureOrderRequest(BaseModel):
    order_id: str = Field(..., description="PayPal order ID returned after buyer approval")


class ClaimUsdcRequest(BaseModel):
    tx_hash: str = Field(..., description="Confirmed Base Mainnet Native USDC transfer transaction hash (0x...)")


def _build_landing_html() -> str:
    pp_enabled = is_paypal_configured()
    pp_env = get_paypal_env()
    pack_price = get_pack_price_usd()
    env_badge = " (Sandbox Test Mode)" if pp_env == "SANDBOX" else ""
    buy_btn_html = (
        '<div style="display:flex;flex-wrap:wrap;gap:8px;">'
        '<button class="btn" style="background:#0ea5e9;" onclick="buyWithPayPal(\'starter\')">$3 Starter (30d)</button>'
        f'<button class="btn paypal" id="buyBtn" onclick="buyWithPayPal(\'pro\')">'
        f'Buy Instant API Key — ${pack_price} via PayPal{env_badge}</button>'
        '<button class="btn" style="background:#8b5cf6;" onclick="buyWithPayPal(\'agency\')">$29 Agency (5x RPM)</button>'
        '</div>'
        if pp_enabled
        else '<a class="btn sec" href="/pricing">View Pricing &amp; USDC / RapidAPI Access</a>'
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CSV Doctor Micro-API — Messy CSV/TSV Normalizer</title>
  <style>
    :root {{ --bg: #0b1020; --card: #131a2e; --border: #253052; --text: #e6ecf8; --muted: #93a3c7; --accent: #3b82f6; --ok: #10b981; --pp: #0070ba; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }}
    .wrap {{ max-width: 980px; margin: 0 auto; padding: 36px 20px 64px; }}
    h1 {{ margin: 0 0 8px; font-size: 2rem; letter-spacing: -0.02em; }}
    .sub {{ color: var(--muted); margin: 0 0 22px; max-width: 740px; }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 24px; }}
    a.btn, button.btn {{ display: inline-block; background: var(--accent); color: #fff; border: 0; text-decoration: none; padding: 10px 16px; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 0.95rem; }}
    a.btn.sec {{ background: var(--card); border: 1px solid var(--border); color: var(--text); }}
    button.btn.paypal {{ background: var(--pp); }}
    .banner {{ display: none; background: rgba(16,185,129,0.14); border: 1px solid rgba(16,185,129,0.4); color: #d1fae5; padding: 16px; border-radius: 10px; margin-bottom: 22px; }}
    .banner.err {{ background: rgba(239,68,68,0.14); border-color: rgba(239,68,68,0.4); color: #fecaca; }}
    .keybox {{ background: #090d1a; border: 1px solid var(--border); padding: 10px 12px; border-radius: 6px; font-family: ui-monospace, Consolas, monospace; font-size: 13px; word-break: break-all; margin-top: 8px; color: #fde68a; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }}
    @media (max-width: 820px) {{ .grid {{ grid-template-columns: 1fr; }} }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }}
    .card h2 {{ margin: 0 0 10px; font-size: 1.05rem; }}
    textarea {{ width: 100%; min-height: 210px; background: #090d1a; color: #dbeafe; border: 1px solid var(--border); border-radius: 8px; padding: 12px; font-family: ui-monospace, Consolas, monospace; font-size: 13px; resize: vertical; }}
    pre {{ margin: 0; background: #090d1a; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; max-height: 270px; font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; color: #d1fae5; }}
    .opts {{ display: flex; flex-wrap: wrap; gap: 14px; align-items: center; margin: 12px 0; font-size: 0.9rem; color: var(--muted); }}
    select {{ background: #090d1a; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 8px; }}
    .pills {{ display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }}
    .pill {{ font-size: 12px; background: rgba(16,185,129,0.14); color: #6ee7b7; border: 1px solid rgba(16,185,129,0.3); padding: 3px 8px; border-radius: 999px; }}
    .buycard {{ margin-top: 22px; background: linear-gradient(135deg, #131a2e, #182342); border: 1px solid #2d3e6e; border-radius: 12px; padding: 20px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px; }}
    .foot {{ margin-top: 24px; color: var(--muted); font-size: 0.9rem; }}
    code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; color: #93c5fd; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div style="background:linear-gradient(90deg,#172554,#1e1b4b);border:1px solid #3b82f6;border-radius:10px;padding:10px 14px;margin-bottom:18px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;font-size:0.9rem;">
      <span><strong>One Key = All 45 Tools:</strong> Your CSV Doctor key also unlocks Agent Toolbox (20), Data Forge (20), Page2MD (1) &amp; LogStruct (2).</span>
      <a href="{STOREFRONT_URL}" style="color:#93c5fd;font-weight:700;text-decoration:none;">Browse Full 45-Tool Storefront &rarr;</a>
    </div>
    <h1>CSV Doctor Micro-API</h1>
    <p class="sub">Deterministic, sub-10ms API that repairs broken vendor CSV/TSV exports into clean RFC-4180 CSV + typed JSON: encoding repair, delimiter sniffing, US/EU currency &amp; accounting negatives, ISO-8601 dates, ragged-row recovery, and optional PII redaction.</p>
    <div class="actions">
      <a class="btn" href="/docs">OpenAPI Docs (/docs)</a>
      <a class="btn sec" href="/pricing">Pricing &amp; USDC Rails (/pricing)</a>
      <a class="btn sec" href="/health">Health (/health)</a>
    </div>

    <div id="payBanner" class="banner"></div>

    <div class="grid">
      <div class="card">
        <h2>1. Paste Messy CSV / TSV (Free Live Demo &le; 8 KB)</h2>
        <textarea id="inp"> First Name ; Order-Date ; Amount (EUR) ; Contact ; Active
 Alice ; 25/12/2026 ; 1.234,50 € ; alice@example.com ; yes
 Alice ; 25/12/2026 ; 1.234,50 € ; alice@example.com ; yes
 ; ; ; ;
 Bob ; 01.02.2026 ; (45.20) ; 555-234-5678 ; No</textarea>
        <div class="opts">
          <label>Date order:
            <select id="dateOrder"><option value="EU" selected>EU (DD/MM/YYYY)</option><option value="US">US (MM/DD/YYYY)</option></select>
          </label>
          <label>Headers:
            <select id="headerStyle"><option value="snake_case" selected>snake_case</option><option value="camelCase">camelCase</option><option value="keep">keep</option></select>
          </label>
          <label><input type="checkbox" id="redactPii" checked /> Redact PII</label>
        </div>
        <button class="btn" id="runBtn" onclick="runDemo()">Clean CSV Now</button>
      </div>

      <div class="card">
        <h2>2. Cleaned Output &amp; Applied Fixes</h2>
        <div id="fixes" class="pills"></div>
        <pre id="out">Click "Clean CSV Now" to test the live API...</pre>
      </div>
    </div>

    <div class="buycard">
      <div>
        <strong style="font-size:1.05rem;">Need Production Access (up to 5 MB files + All 45 Suite Tools)?</strong>
        <div style="color:#93a3c7; font-size:0.92rem; margin-top:4px;">Instant signed API key issued automatically via PayPal (<strong>$3</strong> Starter &middot; <strong>$10</strong> 1yr Pro &middot; <strong>$29</strong> Agency 5x RPM) or Base Mainnet USDC (<strong>$1 / $10 / $25</strong>) or <strong>$0.01/call</strong> x402.</div>
      </div>
      <div>{buy_btn_html}</div>
    </div>

    <div class="card" style="margin-top:16px;">
      <h2>Instant Self-Serve Base Mainnet USDC Unlock (No Account Needed)</h2>
      <div style="color:#93a3c7; font-size:0.9rem; margin-bottom:10px;">
        Send <strong>1+ USDC</strong> (Starter, 30d), <strong>10+ USDC</strong> (Pro, 1 yr), or <strong>25+ USDC</strong> (Agency, 1 yr 5x RPM) on <strong>Base Mainnet</strong> to
        <code>{os.getenv("PAY_TO_BASE_ADDRESS", "0xAe2FA2aFd29b4d080BcA71D19e956931be45d136")}</code>, then paste your transaction hash below for an immediate all-45-tools <code>X-API-Key</code>:
      </div>
      <div style="display:flex; flex-wrap:wrap; gap:8px;">
        <input id="usdcTx" type="text" placeholder="0x... Base Mainnet USDC transaction hash" style="flex:1; min-width:260px; background:#090d1a; color:#e6ecf8; border:1px solid #253052; border-radius:8px; padding:10px 12px; font-family:ui-monospace,Consolas,monospace; font-size:13px;" />
        <button class="btn" id="claimUsdcBtn" onclick="claimUsdc()">Verify Tx &amp; Get API Key</button>
      </div>
    </div>

    <div class="foot">
      <strong>Production Endpoints:</strong>
      <code>POST /v1/clean</code> &middot;
      <code>POST /v1/clean/file</code> &middot;
      <code>POST /v1/inspect</code> &middot;
      <code>GET /.well-known/x402.json</code>
    </div>
  </div>
  <script>
    async function runDemo() {{
      const btn = document.getElementById('runBtn');
      const out = document.getElementById('out');
      const fixes = document.getElementById('fixes');
      btn.disabled = true; btn.textContent = 'Cleaning...';
      try {{
        const res = await fetch('/v1/demo/clean', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{
            csv_text: document.getElementById('inp').value,
            date_order: document.getElementById('dateOrder').value,
            header_style: document.getElementById('headerStyle').value,
            redact_pii: document.getElementById('redactPii').checked
          }})
        }});
        const data = await res.json();
        if (!res.ok) {{ out.textContent = JSON.stringify(data, null, 2); fixes.innerHTML = ''; return; }}
        fixes.innerHTML = (data.fixes_applied || []).map(f => '<span class="pill">' + f + '</span>').join('');
        out.textContent = JSON.stringify({{ stats: data.stats, records: data.records, clean_csv: data.clean_csv }}, null, 2);
      }} catch (e) {{
        out.textContent = 'Error: ' + e;
      }} finally {{
        btn.disabled = false; btn.textContent = 'Clean CSV Now';
      }}
    }}

    async function buyWithPayPal(tier='pro') {{
      const btn = document.getElementById('buyBtn');
      const banner = document.getElementById('payBanner');
      if (btn) {{ btn.disabled = true; btn.textContent = 'Creating PayPal Checkout...'; }}
      try {{
        const res = await fetch('/v1/billing/paypal/create-order?tier=' + encodeURIComponent(tier), {{ method: 'POST' }});
        const data = await res.json();
        if (!res.ok || !data.approve_url) {{
          banner.className = 'banner err'; banner.style.display = 'block';
          banner.textContent = 'PayPal checkout error: ' + JSON.stringify(data);
          return;
        }}
        window.location.href = data.approve_url;
      }} catch (e) {{
        banner.className = 'banner err'; banner.style.display = 'block';
        banner.textContent = 'Network error: ' + e;
      }} finally {{
        if (btn) btn.disabled = false;
      }}
    }}

    async function claimUsdc() {{
      const tx = document.getElementById('usdcTx').value.trim();
      const btn = document.getElementById('claimUsdcBtn');
      const banner = document.getElementById('payBanner');
      if (!tx) return;
      btn.disabled = true; btn.textContent = 'Verifying on Base...';
      try {{
        const res = await fetch('/v1/billing/usdc/claim', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ tx_hash: tx }})
        }});
        const data = await res.json();
        banner.style.display = 'block';
        if (!res.ok) {{
          banner.className = 'banner err';
          banner.textContent = 'Base USDC verification failed: ' + (data.detail || JSON.stringify(data));
          return;
        }}
        banner.className = 'banner';
        banner.innerHTML = '<strong>Verified ' + data.amount_usdc + ' USDC on Base (' + data.tier + ', ' + data.valid_days + ' days)!</strong> Save your production <code>X-API-Key</code>:<div class="keybox">' + data.api_key + '</div>';
      }} catch (e) {{
        banner.className = 'banner err'; banner.style.display = 'block';
        banner.textContent = 'Network error: ' + e;
      }} finally {{
        btn.disabled = false; btn.textContent = 'Verify Tx & Get API Key';
      }}
    }}

    (async function handlePayPalReturn() {{
      const params = new URLSearchParams(window.location.search);
      const orderId = params.get('token');
      if (params.get('paypal_return') === '1' && orderId) {{
        const banner = document.getElementById('payBanner');
        banner.style.display = 'block';
        banner.textContent = 'Finalizing PayPal payment and issuing your API key...';
        try {{
          const res = await fetch('/v1/billing/paypal/capture-order', {{
            method: 'POST',
            headers: {{ 'Content-Type': 'application/json' }},
            body: JSON.stringify({{ order_id: orderId }})
          }});
          const data = await res.json();
          if (!res.ok) {{
            banner.className = 'banner err';
            banner.textContent = 'Payment capture error: ' + JSON.stringify(data);
            return;
          }}
          banner.innerHTML = '<strong>Payment confirmed ($' + data.amount_usd + ' USD, Order ' + data.order_id + ')!</strong> Save your production <code>X-API-Key</code> now:<div class="keybox">' + data.api_key + '</div>';
          window.history.replaceState({{}}, document.title, '/');
        }} catch (e) {{
          banner.className = 'banner err';
          banner.textContent = 'Capture error: ' + e;
        }}
      }}
    }})();
  </script>
</body>
</html>"""


@app.head("/", include_in_schema=False)
def landing_head() -> Response:
    return Response(status_code=200)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def landing() -> str:
    return _build_landing_html()


@app.get("/llms.txt", response_class=PlainTextResponse, include_in_schema=False)
def llms_txt(request: Request) -> str:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    pay_base = os.getenv("PAY_TO_BASE_ADDRESS", "0xAe2FA2aFd29b4d080BcA71D19e956931be45d136")
    pay_sol = os.getenv("PAY_TO_SOLANA_ADDRESS", "Bdtmoydvkpxjf3Prn87YAr9eCWc7b36DpnWWUrSPf2bp")
    return (
        f"# CSV Doctor Micro-API (v{app.version})\n\n"
        "> Deterministic RFC-4180 CSV/TSV normalizer & auditor for AI agents and ETL pipelines.\n\n"
        "## Paid Endpoints ($0.01 USDC/call via x402 v2 on Base & Solana Mainnet)\n"
        f"- POST {origin}/v1/clean — Repair encoding, mixed delimiters, EU/US currencies, dates, ragged rows, duplicates & optional PII redaction.\n"
        f"- POST {origin}/v1/inspect — Fast schema, encoding, delimiter & data-quality audit without returning rows.\n\n"
        "## Discovery & Payment\n"
        f"- Full 45-Tool Storefront & Unified Key Checkout: {STOREFRONT_URL}\n"
        f"- OpenAPI 3.1: {origin}/openapi.json\n"
        f"- x402 Discovery: {origin}/.well-known/x402\n"
        f"- Base Mainnet USDC payTo: {pay_base}\n"
        f"- Solana Mainnet USDC payTo: {pay_sol}\n"
        f"- Self-Serve Unified 45-Tool Pass: PayPal ($3 Starter / $10 Pro / $29 Agency) or Base USDC ($1 / $10 / $25) at {origin}/\n"
        f"- Remote Streamable HTTP MCP Endpoint: {origin}/mcp\n"
        "- Local stdio MCP Server (all 45 suite tools): npx -y github:csndrdre/agent-toolbox-mcp\n"
    )


@app.head("/health", include_in_schema=False)
def health_head() -> Response:
    return Response(status_code=200)


@app.get("/health")
def health() -> dict[str, str | int | bool]:
    return {
        "status": "ok",
        "service": "csv-doctor-api",
        "version": app.version,
        "auth_mode": get_auth_mode(),
        "paypal_checkout_enabled": is_paypal_configured(),
        "paypal_environment": get_paypal_env() if is_paypal_configured() else "disabled",
        "max_upload_bytes": int(os.getenv("MAX_UPLOAD_BYTES", str(MAX_UPLOAD_BYTES))),
    }


@app.get("/pricing")
def pricing() -> dict:
    return get_payment_info()


@app.get("/.well-known/x402", include_in_schema=False)
def x402_discovery(request: Request) -> dict:
    origin = str(request.base_url).rstrip("/")
    if origin.startswith("http://") and not any(h in origin for h in ("127.0.0.1", "localhost", "testserver")):
        origin = "https://" + origin.removeprefix("http://")
    return {
        "version": 1,
        "resources": [f"{origin}/v1/clean", f"{origin}/v1/inspect"],
    }


@app.get("/.well-known/x402.json")
def x402_manifest() -> dict:
    info = get_payment_info()
    return {
        "service": "CSV Doctor Micro-API",
        "version": app.version,
        "endpoints": [
            {"method": "POST", "path": "/v1/clean", "description": "Clean CSV/TSV string to typed JSON + RFC-4180 CSV"},
            {"method": "POST", "path": "/v1/clean/file", "description": "Upload raw CSV/TSV file (auto-encoding repair)"},
            {"method": "POST", "path": "/v1/inspect", "description": "Fast schema, messiness, and PII audit"},
        ],
        "payment": info,
    }


@app.post("/v1/billing/usdc/claim")
def usdc_claim_endpoint(payload: ClaimUsdcRequest) -> dict:
    """Autonomously verify a Base Mainnet Native USDC payment tx and issue an instant API key."""
    try:
        return verify_base_usdc_tx_and_issue_key(payload.tx_hash)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Base RPC verification error: {exc}") from exc


@app.post("/v1/billing/paypal/create-order")
def paypal_create_order_endpoint(
    request: Request,
    tier: str = Query(default="pro"),
    return_base: str | None = Query(default=None),
) -> dict:
    if not is_paypal_configured():
        raise HTTPException(status_code=503, detail="PayPal checkout is not configured on this server yet.")
    base_url = _resolve_checkout_base(request, return_base)
    return_url = f"{base_url}/?paypal_return=1"
    cancel_url = f"{base_url}/?paypal_cancel=1"
    try:
        return create_paypal_order(return_url=return_url, cancel_url=cancel_url, tier=tier)
    except urllib.error.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"PayPal API error ({exc.code}).") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"PayPal checkout error: {exc}") from exc


@app.post("/v1/billing/paypal/capture-order")
def paypal_capture_order_endpoint(payload: CaptureOrderRequest) -> dict:
    if not is_paypal_configured():
        raise HTTPException(status_code=503, detail="PayPal checkout is not configured on this server yet.")
    try:
        return capture_paypal_order(payload.order_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except urllib.error.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"PayPal capture failed ({exc.code}).") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"PayPal capture error: {exc}") from exc


def _check_size(raw: bytes, limit_override: int | None = None) -> None:
    limit = limit_override if limit_override is not None else int(os.getenv("MAX_UPLOAD_BYTES", str(MAX_UPLOAD_BYTES)))
    if len(raw) > limit:
        raise HTTPException(
            status_code=413,
            detail=f"Payload exceeds maximum allowed size of {limit} bytes.",
        )


def _run_clean(payload: CleanRequest, raw: bytes) -> dict:
    opts = CleanOptions(
        delimiter=payload.delimiter,
        header_style=payload.header_style,
        trim_whitespace=payload.trim_whitespace,
        drop_empty_rows=payload.drop_empty_rows,
        deduplicate_rows=payload.deduplicate_rows,
        normalize_nulls=payload.normalize_nulls,
        coerce_numbers=payload.coerce_numbers,
        coerce_dates=payload.coerce_dates,
        coerce_booleans=payload.coerce_booleans,
        date_order=payload.date_order,
        redact_pii=payload.redact_pii,
        has_header=payload.has_header,
    )
    res = clean_csv_bytes(raw, opts)
    out = {
        "encoding_detected": res.encoding_detected,
        "delimiter_detected": res.delimiter_detected,
        "headers": res.headers,
        "schema": res.schema,
        "stats": res.stats,
        "fixes_applied": res.fixes_applied,
        "records": res.records,
    }
    if payload.include_clean_csv:
        out["clean_csv"] = res.clean_csv
    return out


@app.post("/v1/demo/clean", include_in_schema=False)
def demo_clean_endpoint(payload: CleanRequest, _caller: str = Depends(verify_demo_access)) -> dict:
    raw = payload.csv_text.encode("utf-8")
    _check_size(raw, limit_override=DEMO_MAX_BYTES)
    return _run_clean(payload, raw)


X402_RESPONSES = {402: {"description": "Payment Required — x402 v2 USDC offer on Base Mainnet & Solana Mainnet ($0.01/call)"}}


@app.post("/v1/clean", openapi_extra=openapi_x_payment_info("0.01"), responses=X402_RESPONSES)
def clean_json_endpoint(payload: CleanRequest, _caller: str = Depends(verify_access)) -> dict:
    raw = payload.csv_text.encode("utf-8")
    _check_size(raw)
    return _run_clean(payload, raw)


@app.post("/v1/inspect", openapi_extra=openapi_x_payment_info("0.01"), responses=X402_RESPONSES)
def inspect_json_endpoint(payload: CleanRequest, _caller: str = Depends(verify_access)) -> dict:
    raw = payload.csv_text.encode("utf-8")
    _check_size(raw)
    opts = CleanOptions(
        delimiter=payload.delimiter,
        header_style=payload.header_style,
        date_order=payload.date_order,
        redact_pii=True,
        has_header=payload.has_header,
    )
    res = clean_csv_bytes(raw, opts)
    return {
        "encoding_detected": res.encoding_detected,
        "delimiter_detected": res.delimiter_detected,
        "headers": res.headers,
        "schema": res.schema,
        "stats": res.stats,
        "recommended_fixes": res.fixes_applied,
    }


@app.post("/v1/clean/file")
async def clean_file_endpoint(
    file: UploadFile = File(...),
    output_format: Literal["json", "csv"] = Query(default="json"),
    header_style: HeaderStyle = Query(default="snake_case"),
    date_order: DateOrder = Query(default="US"),
    redact_pii: bool = Query(default=False),
    deduplicate_rows: bool = Query(default=True),
    delimiter: str | None = Query(default=None),
    _caller: str = Depends(verify_access),
):
    raw = await file.read()
    _check_size(raw)
    opts = CleanOptions(
        delimiter=delimiter,
        header_style=header_style,
        date_order=date_order,
        redact_pii=redact_pii,
        deduplicate_rows=deduplicate_rows,
    )
    res = clean_csv_bytes(raw, opts)
    if output_format == "csv":
        return PlainTextResponse(
            content=res.clean_csv,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="cleaned.csv"'},
        )
    return {
        "filename": file.filename,
        "encoding_detected": res.encoding_detected,
        "delimiter_detected": res.delimiter_detected,
        "headers": res.headers,
        "schema": res.schema,
        "stats": res.stats,
        "fixes_applied": res.fixes_applied,
        "records": res.records,
        "clean_csv": res.clean_csv,
    }


def _mcp_csv_clean(a: dict, max_bytes: int | None = None) -> dict:
    req = CleanRequest(**a)
    raw = req.csv_text.encode("utf-8")
    _check_size(raw, limit_override=max_bytes)
    return _run_clean(req, raw)


def _mcp_csv_inspect(a: dict) -> dict:
    req = CleanRequest(**a)
    raw = req.csv_text.encode("utf-8")
    _check_size(raw)
    res = clean_csv_bytes(raw, CleanOptions(delimiter=req.delimiter, header_style=req.header_style, date_order=req.date_order, redact_pii=True, has_header=req.has_header))
    return {"encoding_detected": res.encoding_detected, "delimiter_detected": res.delimiter_detected, "headers": res.headers, "schema": res.schema, "stats": res.stats, "recommended_fixes": res.fixes_applied}


mount_mcp_http(
    app,
    server_name="csv-doctor-api",
    server_version=app.version,
    price_label="$0.01",
    tools=[
        McpToolDef("list_payment_options", "List Payment & Unified Key Options", "Return $3/$10/$29 unified 45-tool checkout, x402 Base/Solana USDC pricing, and RapidAPI details.", {"type": "object", "properties": {}}, lambda _a: get_payment_info(), x402_path=None),
        McpToolDef("demo_csv_clean", "Free CSV Cleaner Sandbox (<=8 KB)", "Deterministically repair messy CSV/TSV snippets (<=8 KB) into clean RFC-4180 CSV + typed JSON for free without an API key.", X402_ROUTES[("POST", "/v1/clean")].input_schema, lambda a: _mcp_csv_clean(a, max_bytes=DEMO_MAX_BYTES), x402_path=None),
        McpToolDef("csv_clean", "Clean & Normalize Messy CSV/TSV (Up to 5 MB)", X402_ROUTES[("POST", "/v1/clean")].description, X402_ROUTES[("POST", "/v1/clean")].input_schema, _mcp_csv_clean, x402_path="/v1/clean"),
        McpToolDef("csv_inspect", "Audit CSV/TSV Schema & Data Quality", X402_ROUTES[("POST", "/v1/inspect")].description, X402_ROUTES[("POST", "/v1/inspect")].input_schema, _mcp_csv_inspect, x402_path="/v1/inspect"),
    ],
    x402_routes=X402_ROUTES,
    prompts=[
        McpPromptDef("clean_and_audit_vendor_csv", "Inspect and clean a messy vendor CSV export with EU/US currency and PII redaction.", [{"name": "csv_text", "description": "Raw messy CSV text", "required": True}], lambda a: f"Call csv_inspect and csv_clean (redact_pii=true) on this CSV and report all applied fixes:\n\n{a.get('csv_text', '')}"),
    ],
    llms_builder=llms_txt,
)
