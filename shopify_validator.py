"""shopify-webhook-validator.

Verify Shopify webhook HMAC signatures (SHA256, base64) — the exact scheme
Shopify uses. Dependency-free, with a small helper to read the raw body.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Optional


def compute_hmac(raw_body: bytes, secret: str) -> str:
    """Return the base64 SHA256 HMAC that Shopify expects in X-Shopify-Hmac-SHA256."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("utf-8")


def is_valid(raw_body: bytes, secret: str, header_value: Optional[str]) -> bool:
    """Constant-time compare the computed HMAC against Shopify's header."""
    if not header_value:
        return False
    expected = compute_hmac(raw_body, secret)
    return hmac.compare_digest(expected, header_value)


def validate_request(headers: dict, raw_body: bytes, secret: str) -> bool:
    """Convenience: pulls the HMAC from common header casings."""
    hmac_header = (
        headers.get("X-Shopify-Hmac-SHA256")
        or headers.get("x-shopify-hmac-sha256")
        or headers.get("HTTP_X_SHOPIFY_HMAC_SHA256")
    )
    return is_valid(raw_body, secret, hmac_header)
