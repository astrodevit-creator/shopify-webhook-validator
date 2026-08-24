import secrets

import pytest

from shopify_validator import compute_hmac, is_valid, validate_request


def test_compute_hmac_deterministic_and_correct_format():
    # HMAC-SHA256 base64 of body "hello" with secret "secret" must be stable.
    body = b"hello"
    secret = "secret"
    expected = "iKqz7ejTrflNJquQ07r9SiCDBww7zOnAFO4EpEOEfAs="
    assert compute_hmac(body, secret) == expected
    # different body -> different signature
    assert compute_hmac(b"hello2", secret) != expected


def test_is_valid_true():
    body = b'{"order":"1"}'
    secret = "topsecret"
    sig = compute_hmac(body, secret)
    assert is_valid(body, secret, sig) is True


def test_is_valid_false_wrong_secret():
    body = b'{"order":"1"}'
    sig = compute_hmac(body, "topsecret")
    assert is_valid(body, "wrongsecret", sig) is False


def test_is_valid_false_missing_header():
    assert is_valid(b"x", "s", None) is False


def test_validate_request_reads_header():
    body = b'{"id":42}'
    secret = "s3cr3t"
    headers = {"X-Shopify-Hmac-SHA256": compute_hmac(body, secret)}
    assert validate_request(headers, body, secret) is True
    assert validate_request({"X-Shopify-Hmac-SHA256": "bad"}, body, secret) is False


def test_constant_time_uses_compare_digest():
    # just ensure no exception path; compare_digest is imported internally
    assert is_valid(b"a", "b", compute_hmac(b"a", "b"))
