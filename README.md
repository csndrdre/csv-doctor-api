# CSV Doctor Micro-API

Fast, deterministic FastAPI microservice that turns messy vendor/client CSV & TSV exports into clean RFC-4180 CSV, typed JSON records, and a column schema report—with zero heavy ML or browser dependencies (~25 MB RAM).

## What It Fixes Automatically
- **Broken encodings:** Auto-decodes UTF-8 BOM, UTF-8, Windows-1252 (`€`, smart quotes), and Latin-1 uploads.
- **Mixed delimiters:** Auto-sniffs `,`, `;`, `\t`, and `|` (or honors an explicit `delimiter`).
- **Dirty & duplicate headers:** Converts to `snake_case`, `camelCase`, or `keep` and deduplicates repeated headers (`amount`, `amount_2`).
- **Messy numbers & currencies:** Parses US/EU currencies (`$1,234.50`, `1.234,50 €`), accounting negatives (`(45.20)` → `-45.2`), and percentages (`15%` → `0.15`).
- **Inconsistent dates & nulls:** Standardizes US/EU date strings to ISO-8601 (`YYYY-MM-DD`) and normalizes `N/A`, `null`, `-`, `None`, `NaN` to `null`.
- **Ragged & duplicate rows:** Pads short rows, preserves overflow columns safely, drops blank lines, and deduplicates exact rows.
- **Optional PII redaction:** Masks emails, phone numbers, SSNs, and 13–19 digit card numbers before data enters LLM/RAG pipelines.

## Endpoints
| Method & Path | Purpose |
| :--- | :--- |
| `GET /` | Interactive in-browser Try-It sandbox (bounded to 8 KB / 10 req/min) |
| `POST /v1/clean` | Clean raw CSV/TSV text → typed JSON records + clean CSV + quality/fix report |
| `POST /v1/clean/file` | Upload `.csv`/`.tsv` file (handles raw Windows-1252/UTF-8 BOM bytes) → JSON or `text/csv` |
| `POST /v1/inspect` | Fast schema, delimiter, messiness & PII audit without returning records |
| `GET /pricing` | Subscription tiers & Base Mainnet USDC credit-pack metadata |
| `GET /.well-known/x402.json` | Machine-readable payment discovery manifest for AI agents |
| `GET /health` | Health check and active auth mode |

## Quick Example
```bash
curl -X POST http://127.0.0.1:8080/v1/clean \
  -H "Content-Type: application/json" \
  -d '{
    "csv_text": "First Name;Order-Date;Amount (EUR);Contact\nAlice;25/12/2026;1.234,50 €;alice@example.com\n",
    "date_order": "EU",
    "redact_pii": true
  }'
```

## Run Locally
```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -v
uvicorn app.main:app --reload --port 8080
```
Open `http://127.0.0.1:8080` for the interactive playground or `/docs` for Swagger UI.

## One-Click Cloud Deployment ($0/mo Scale-to-Zero)
- **Render Blueprint:** Click **New → Blueprint** in Render, connect this repo, and Render reads `render.yaml` + `Dockerfile` automatically. Set `RAPIDAPI_PROXY_SECRET` and/or `API_KEYS` in the Render dashboard.
- **Fly.io:** `fly launch --copy-config` (uses `fly.toml` with `min_machines_running = 0`).
- **Google Cloud Run:** Deploy directly from `Dockerfile` (2M requests/month free tier).
- **RapidAPI Studio:** Upload `openapi.json` (generated via `python export_openapi.py`) to populate all endpoints automatically.

## Auth & Payment Modes
- **Local Dev:** When neither `RAPIDAPI_PROXY_SECRET` nor `API_KEYS` is set, endpoints run in `open-dev` mode.
- **Production:** Set `RAPIDAPI_PROXY_SECRET` (for RapidAPI proxy verification) and/or comma-separated `API_KEYS` (`X-API-Key`).
- **HTTP 402 / Base USDC Discovery:** When `PAY_TO_BASE_ADDRESS` is set alongside auth, unauthenticated requests receive `HTTP 402` with Base Mainnet Native USDC payment details (`chainId: 8453`).

## License
MIT
