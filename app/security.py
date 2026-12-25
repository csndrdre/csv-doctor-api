"""
Auth (RapidAPI proxy secret + direct API keys), HTTP 402 Base USDC payment discovery,
payload caps, and sliding-window rate limiters for CSV Doctor Micro-API.
"""

from __future__ import annotations

import hmac
import os
import time
from collections import defaultdict, deque
from typing import Any
from fastapi import Header, HTTPException, Request

MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024)))  # 5 MB default
DEMO_MAX_BYTES = 8 * 1024  # 8 KB cap for public homepage playground
RATE_LIMIT_RPM = int(os.getenv("RATE_LIMIT_RPM", "60"))
DEMO_RATE_LIMIT_RPM = int(os.getenv("DEMO_RATE_LIMIT_RPM", "10"))

BASE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"

_buckets: dict[str, deque[float]] = defaultdict(deque)


def get_auth_mode() -> str:
    has_rapid = bool(os.getenv("RAPIDAPI_PROXY_SECRET", "").strip())
    has_keys = bool(os.getenv("API_KEYS", "").strip())
    if has_rapid and has_keys:
        return "rapidapi+apikey"
    if has_rapid:
        return "rapidapi"
    if has_keys:
        return "apikey"
    return "open-dev"


def get_payment_info() -> dict[str, Any]:
    pay_to_base = os.getenv("PAY_TO_BASE_ADDRESS", "").strip()
    rapidapi_url = os.getenv("RAPIDAPI_LISTING_URL", "").strip()
    price_usd = os.getenv("PRICE_PER_CALL_USD", "0.005")
    info: dict[str, Any] = {
        "pricing_model": "subscription_or_usdc_credits",
        "rapidapi_url": rapidapi_url or None,
        "tiers": [
            {"name": "Basic (Free)", "price_usd_month": 0, "requests_per_month": 100},
            {"name": "Pro", "price_usd_month": 9, "requests_per_month": 10000},
            {"name": "Ultra", "price_usd_month": 29, "requests_per_month": 100000},
        ],
    }
    if pay_to_base:
        info["crypto_x402"] = {
            "scheme": "exact",
            "network": "base-mainnet",
            "chain_id": 8453,
            "asset": "USDC",
            "token_contract": BASE_USDC_CONTRACT,
            "decimals": 6,
            "pay_to": pay_to_base,
            "price_per_call_usd": price_usd,
            "credit_pack_example": "Send 5 USDC on Base Mainnet for 5,000 API calls (email or open issue with tx hash for key provisioning).",
        }
    return info


def reset_rate_limits() -> None:
    _buckets.clear()


def _enforce_rate_limit(bucket_key: str, rpm: int) -> None:
    if rpm <= 0:
        return
    now = time.monotonic()
    bucket = _buckets[bucket_key]
    while bucket and (now - bucket[0]) > 60.0:
        bucket.popleft()
    if len(bucket) >= rpm:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded ({rpm} requests/minute). Please retry shortly.",
        )
    bucket.append(now)


def verify_demo_access(request: Request) -> str:
    """Strictly bounded public access for the interactive homepage playground (8 KB, 10 req/min)."""
    client_host = request.client.host if request.client else "local"
    caller_id = f"demo:{client_host}"
    rpm = int(os.getenv("DEMO_RATE_LIMIT_RPM", str(DEMO_RATE_LIMIT_RPM)))
    _enforce_rate_limit(caller_id, rpm)
    return caller_id


def verify_access(
    request: Request,
    x_api_key: str | None = Header(default=None),
    x_rapidapi_proxy_secret: str | None = Header(default=None),
    x_rapidapi_user: str | None = Header(default=None),
) -> str:
    rapid_secret = os.getenv("RAPIDAPI_PROXY_SECRET", "").strip()
    valid_keys = [k.strip() for k in os.getenv("API_KEYS", "").split(",") if k.strip()]

    caller_id: str | None = None

    if rapid_secret or valid_keys:
        authorized = False
        if rapid_secret and x_rapidapi_proxy_secret and hmac.compare_digest(x_rapidapi_proxy_secret, rapid_secret):
            authorized = True
            caller_id = f"rapidapi:{x_rapidapi_user or 'anon'}"
        if not authorized and valid_keys and x_api_key:
            for vk in valid_keys:
                if hmac.compare_digest(x_api_key, vk):
                    authorized = True
                    caller_id = f"apikey:{vk[:8]}"
                    break
        if not authorized:
            pay_to_base = os.getenv("PAY_TO_BASE_ADDRESS", "").strip()
            if pay_to_base:
                raise HTTPException(
                    status_code=402,
                    detail={
                        "error": "Payment or API key required",
                        "hint": "Provide X-API-Key, subscribe via RapidAPI, or purchase credits with Base Mainnet USDC.",
                        "payment": get_payment_info(),
                    },
                )
            raise HTTPException(
                status_code=401,
                detail="Unauthorized. Provide a valid X-API-Key or route through RapidAPI.",
            )
    else:
        client_host = request.client.host if request.client else "local"
        caller_id = f"dev:{client_host}"

    rpm = int(os.getenv("RATE_LIMIT_RPM", str(RATE_LIMIT_RPM)))
    _enforce_rate_limit(caller_id, rpm)
    return caller_id
