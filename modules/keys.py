"""
Supabase API key helpers.

Supports both legacy JWT keys (anon/service_role) and the current
sb_publishable_/sb_secret_ key formats.
"""

import base64
import json
from typing import Optional


def decode_jwt_payload(token: str) -> dict:
    """Decode JWT payload without verifying the signature."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return {}
        payload = parts[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return {}


def classify_supabase_key(key: str) -> Optional[dict]:
    """Classify a Supabase key and return normalized metadata."""
    if not key:
        return None

    if key.startswith("sb_publishable_"):
        return {
            "format": "publishable",
            "role": "anon",
            "legacy": False,
            "elevated": False,
        }

    if key.startswith("sb_secret_"):
        return {
            "format": "secret",
            "role": "service_role",
            "legacy": False,
            "elevated": True,
        }

    payload = decode_jwt_payload(key)
    if payload.get("iss", "").startswith("supabase"):
        role = payload.get("role", "")
        return {
            "format": "jwt",
            "role": role,
            "legacy": True,
            "elevated": role == "service_role",
            "ref": payload.get("ref", ""),
            "claims": payload,
        }

    return None


def is_legacy_jwt_key(key: str) -> bool:
    meta = classify_supabase_key(key)
    return bool(meta and meta.get("format") == "jwt")
