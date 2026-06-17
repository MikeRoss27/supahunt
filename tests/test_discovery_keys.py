import base64
import json

from modules.discovery import (
    SupabaseTarget,
    classify_supabase_key,
    decode_jwt_payload,
    validate_supabase_key,
)


def make_jwt(payload):
    header = {"alg": "HS256", "typ": "JWT"}

    def encode(part):
        raw = json.dumps(part, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{encode(header)}.{encode(payload)}.signature"


def test_decode_and_validate_legacy_supabase_anon_key():
    key = make_jwt({"iss": "supabase", "ref": "abcdefghijklmnopqrst", "role": "anon"})

    assert decode_jwt_payload(key)["role"] == "anon"
    assert validate_supabase_key(key)["claims"] == {
        "iss": "supabase",
        "ref": "abcdefghijklmnopqrst",
        "role": "anon",
    }
    assert classify_supabase_key(key) == {
        "format": "jwt",
        "role": "anon",
        "legacy": True,
        "elevated": False,
        "ref": "abcdefghijklmnopqrst",
        "claims": {
            "iss": "supabase",
            "ref": "abcdefghijklmnopqrst",
            "role": "anon",
        },
    }


def test_classify_legacy_service_role_key_as_secret():
    key = make_jwt({"iss": "supabase", "ref": "abcdefghijklmnopqrst", "role": "service_role"})

    classification = classify_supabase_key(key)

    assert classification["format"] == "jwt"
    assert classification["role"] == "service_role"
    assert classification["elevated"] is True


def test_classify_new_supabase_key_formats():
    assert classify_supabase_key("sb_publishable_0123456789abcdef") == {
        "format": "publishable",
        "role": "anon",
        "legacy": False,
        "elevated": False,
    }
    assert classify_supabase_key("sb_secret_0123456789abcdef") == {
        "format": "secret",
        "role": "service_role",
        "legacy": False,
        "elevated": True,
    }


def test_invalid_key_is_not_validated():
    assert decode_jwt_payload("not-a-jwt") == {}
    assert validate_supabase_key("not-a-jwt") is None
    assert classify_supabase_key("not-a-jwt") is None


def test_supabase_target_header_generation():
    target = SupabaseTarget()
    target.anon_key = "sb_publishable_0123456789abcdef"

    assert target.api_headers == {
        "apikey": "sb_publishable_0123456789abcdef",
        "Content-Type": "application/json",
    }
    assert target.auth_headers("user-jwt") == {
        "apikey": "sb_publishable_0123456789abcdef",
        "Authorization": "Bearer user-jwt",
        "Content-Type": "application/json",
    }
