"""
CSV Doctor Micro-API (Phase 3 High-Margin Active Income).

FastAPI service that repairs broken CSV/TSV files into clean RFC-4180 CSV or typed JSON
with automatic encoding detection, delimiter sniffing, currency/date normalization,
header standardization, ragged-row repair, optional PII redaction, interactive demo
playground, and RapidAPI + Base USDC payment discovery.
"""

from __future__ import annotations

import os
from typing import Literal
from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.cleaner import CleanOptions, DateOrder, HeaderStyle, clean_csv_bytes
from app.security import (
    DEMO_MAX_BYTES,
    MAX_UPLOAD_BYTES,
    get_auth_mode,
    get_payment_info,
    verify_access,
    verify_demo_access,
)

app = FastAPI(
    title="CSV Doctor Micro-API",
    version="0.2.0",
    description=(
        "Deterministic normalization for messy CSV/TSV exports: auto-detect encoding & delimiter, "
        "repair ragged rows, parse US/EU currencies & accounting negatives, standardize dates to ISO-8601, "
        "deduplicate rows & headers, infer column schema, and optionally redact PII."
    ),
)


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


LANDING_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CSV Doctor Micro-API — Messy CSV/TSV Normalizer</title>
  <style>
    :root { --bg: #0b1020; --card: #131a2e; --border: #253052; --text: #e6ecf8; --muted: #93a3c7; --accent: #3b82f6; --ok: #10b981; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }
    .wrap { max-width: 980px; margin: 0 auto; padding: 36px 20px 64px; }
    h1 { margin: 0 0 8px; font-size: 2rem; letter-spacing: -0.02em; }
    .sub { color: var(--muted); margin: 0 0 24px; max-width: 720px; }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 28px; }
    a.btn, button.btn { display: inline-block; background: var(--accent); color: #fff; border: 0; text-decoration: none; padding: 10px 16px; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 0.95rem; }
    a.btn.sec { background: var(--card); border: 1px solid var(--border); color: var(--text); }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
    @media (max-width: 820px) { .grid { grid-template-columns: 1fr; } }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }
    .card h2 { margin: 0 0 10px; font-size: 1.05rem; }
    textarea { width: 100%; min-height: 210px; background: #090d1a; color: #dbeafe; border: 1px solid var(--border); border-radius: 8px; padding: 12px; font-family: ui-monospace, Consolas, monospace; font-size: 13px; resize: vertical; }
    pre { margin: 0; background: #090d1a; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; max-height: 270px; font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; color: #d1fae5; }
    .opts { display: flex; flex-wrap: wrap; gap: 14px; align-items: center; margin: 12px 0; font-size: 0.9rem; color: var(--muted); }
    select { background: #090d1a; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 8px; }
    .pills { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
    .pill { font-size: 12px; background: rgba(16,185,129,0.14); color: #6ee7b7; border: 1px solid rgba(16,185,129,0.3); padding: 3px 8px; border-radius: 999px; }
    .foot { margin-top: 28px; color: var(--muted); font-size: 0.9rem; }
    code { background: #1e293b; padding: 2px 6px; border-radius: 4px; color: #93c5fd; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>CSV Doctor Micro-API</h1>
    <p class="sub">Deterministic, sub-10ms API that repairs broken vendor CSV/TSV exports into clean RFC-4180 CSV + typed JSON: encoding repair, delimiter sniffing, US/EU currency &amp; accounting negatives, ISO-8601 dates, ragged-row recovery, and optional PII redaction.</p>
    <div class="actions">
      <a class="btn" href="/docs">OpenAPI Docs (/docs)</a>
      <a class="btn sec" href="/pricing">Pricing &amp; USDC Rails (/pricing)</a>
      <a class="btn sec" href="/health">Health (/health)</a>
    </div>

    <div class="grid">
      <div class="card">
        <h2>1. Paste Messy CSV / TSV (Live Free Demo &le; 8 KB)</h2>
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

    <div class="foot">
      <strong>Production Endpoints:</strong>
      <code>POST /v1/clean</code> &middot;
      <code>POST /v1/clean/file</code> (handles Windows-1252 &amp; UTF-8 BOM uploads up to 5 MB) &middot;
      <code>POST /v1/inspect</code> &middot;
      <code>GET /.well-known/x402.json</code>
    </div>
  </div>
  <script>
    async function runDemo() {
      const btn = document.getElementById('runBtn');
      const out = document.getElementById('out');
      const fixes = document.getElementById('fixes');
      btn.disabled = true; btn.textContent = 'Cleaning...';
      try {
        const res = await fetch('/v1/demo/clean', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            csv_text: document.getElementById('inp').value,
            date_order: document.getElementById('dateOrder').value,
            header_style: document.getElementById('headerStyle').value,
            redact_pii: document.getElementById('redactPii').checked
          })
        });
        const data = await res.json();
        if (!res.ok) { out.textContent = JSON.stringify(data, null, 2); fixes.innerHTML = ''; return; }
        fixes.innerHTML = (data.fixes_applied || []).map(f => '<span class="pill">' + f + '</span>').join('');
        out.textContent = JSON.stringify({ stats: data.stats, records: data.records, clean_csv: data.clean_csv }, null, 2);
      } catch (e) {
        out.textContent = 'Error: ' + e;
      } finally {
        btn.disabled = false; btn.textContent = 'Clean CSV Now';
      }
    }
  </script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def landing() -> str:
    return LANDING_HTML


@app.get("/health")
def health() -> dict[str, str | int]:
    return {
        "status": "ok",
        "service": "csv-doctor-api",
        "version": app.version,
        "auth_mode": get_auth_mode(),
        "max_upload_bytes": int(os.getenv("MAX_UPLOAD_BYTES", str(MAX_UPLOAD_BYTES))),
    }


@app.get("/pricing")
def pricing() -> dict:
    return get_payment_info()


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


@app.post("/v1/clean")
def clean_json_endpoint(payload: CleanRequest, _caller: str = Depends(verify_access)) -> dict:
    raw = payload.csv_text.encode("utf-8")
    _check_size(raw)
    return _run_clean(payload, raw)


@app.post("/v1/inspect")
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
