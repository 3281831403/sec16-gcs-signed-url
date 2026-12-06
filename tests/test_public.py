"""Public acceptance tests for the GCS V4 signed URL exercise."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from gcssign import (
    STAGES,
    audit,
    canonical_request,
    parse_url,
    profile,
    run_signed_url,
    scope,
    sign,
    signing_key,
)

SECRET = "bXktZ29vZy1obWFjLXNlY3JldC0wMDE="
ACCESS = "GOOG1EXAMPLEACCESSKEY"
STAMP = "20261119T101500Z"
NOW = "20261119T101500Z"


def sign_url(bucket="photos", obj="cat.jpg", expires=3600, stamp=STAMP, location="auto", service="storage"):
    day = stamp[:8]
    uri = "/%s/%s" % (bucket, obj)
    query = {
        "x-goog-algorithm": "GOOG4-HMAC-SHA256",
        "x-goog-credential": "%s%%2F%s%%2F%s%%2F%s%%2Fgoog4_request"
        % (ACCESS, day, location, service),
        "x-goog-date": stamp,
        "x-goog-expires": str(expires),
        "x-goog-signedheaders": "host",
    }
    canonical_query = "&".join("%s=%s" % (name, query[name]) for name in sorted(query))
    canonical = "GET\n%s\n%s\nhost:storage.googleapis.com\n\nhost\nUNSIGNED-PAYLOAD" % (
        uri,
        canonical_query,
    )
    string_to_sign = "GOOG4-HMAC-SHA256\n%s\n%s/%s/%s/%s/goog4_request\n%s" % (
        stamp,
        ACCESS,
        day,
        location,
        service,
        hashlib.sha256(canonical.encode()).hexdigest(),
    )
    key = hmac.new(("GOOG4" + SECRET).encode(), day.encode(), hashlib.sha256).digest()
    key = hmac.new(key, location.encode(), hashlib.sha256).digest()
    key = hmac.new(key, service.encode(), hashlib.sha256).digest()
    key = hmac.new(key, b"goog4_request", hashlib.sha256).digest()
    signature = hmac.new(key, string_to_sign.encode(), hashlib.sha256).hexdigest()
    return "https://storage.googleapis.com%s?%s&x-goog-signature=%s" % (
        uri,
        canonical_query,
        signature,
    )


def bundle(url=None, secret=SECRET, now=NOW):
    return {"url": sign_url() if url is None else url, "secret": secret, "now": now}


def test_profile_and_url_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["algorithm"] == "GOOG4-HMAC-SHA256"
    assert front["host"] == "storage.googleapis.com"
    assert front["expires"] == {"min": 1, "max": 604800}
    assert front["scope"] == ["auto", "storage"]

    parsed = parse_url(sign_url())
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    assert parsed["bucket"] == "photos" and parsed["object"] == "cat.jpg"
    assert parsed["query"]["x-goog-signedheaders"] == "host"

    with pytest.raises(ValueError):
        parse_url(sign_url().replace("https://", "http://", 1))
    with pytest.raises(ValueError):
        parse_url(sign_url().replace("storage.googleapis.com", "evil.googleapis.com", 1))


def test_bucket_and_object_rules():
    with pytest.raises(ValueError):
        parse_url(sign_url(bucket="Photos"))
    with pytest.raises(ValueError):
        parse_url(sign_url(bucket="ph"))
    with pytest.raises(ValueError):
        parse_url(sign_url(obj="a/../b"))
    with pytest.raises(ValueError):
        parse_url(sign_url(obj="a//b"))
    with pytest.raises(ValueError):
        parse_url(sign_url(obj="cat jpg"))
    assert parse_url(sign_url(obj="dir/cat.jpg"))["object"] == "dir/cat.jpg"


def test_canonical_uri_and_lowercase_parameters():
    canonical = canonical_request(parse_url(sign_url()))
    assert canonical["uri"] == "/photos/cat.jpg"
    assert canonical["canonical"].split("\n")[1] == "/photos/cat.jpg"
    assert canonical["canonical_query"].startswith("x-goog-algorithm=GOOG4-HMAC-SHA256&x-goog-credential=")
    assert "x-goog-signature" not in canonical["canonical"]
    assert canonical["canonical"].endswith("host\nUNSIGNED-PAYLOAD")
    assert canonical["expires"] == 3600

    mixed = sign_url().replace("x-goog-date", "X-Goog-Date", 1)
    assert parse_url(mixed)["query"]["x-goog-date"] == STAMP
    assert canonical_request(parse_url(mixed))["canonical"] == canonical["canonical"]


def test_valid_url_is_accepted():
    out = run_signed_url(bundle())
    assert out["state"] == "valid" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert out["audit"][0]["bucket"] == "photos"
    assert out["audit"][0]["object"] == "cat.jpg"
    assert out["audit"][0]["access"] == ACCESS
    assert len(out["audit"][0]["signature"]) == 64

    canonical = canonical_request(parse_url(sign_url()))
    scoped = scope(canonical)
    assert scoped["stage"] == "scope" and scoped["stages"] == list(STAGES[:3])
    assert scoped["scope"] == {"access": ACCESS, "date": "20261119", "location": "auto", "service": "storage"}
    signed = sign(scoped, SECRET)
    assert signed["stage"] == "sign" and len(signing_key(SECRET, scoped)) == 32
    assert out["audit"][0]["signature"] == signed["signature"]

    with pytest.raises(ValueError):
        canonical_request(parse_url(sign_url(expires=604801)))


def test_expiry_window_and_scope_binding():
    assert run_signed_url(bundle(now="20261119T111501Z"))["reason"] == "expired"
    assert run_signed_url(bundle(now="20261119T101459Z"))["reason"] == "not_yet_valid"
    assert run_signed_url(bundle(now="20261119T111500Z"))["state"] == "valid"

    wrong_secret = run_signed_url(bundle(secret=SECRET + "x"))
    assert wrong_secret["reason"] == "signature_mismatch"
    assert wrong_secret["stages"] == list(STAGES[:4]) and wrong_secret["audit"] == []

    skewed = sign_url().replace("%2F20261119%2F", "%2F20261120%2F", 1)
    assert run_signed_url(bundle(url=skewed))["stage"] == "scope"

    wrong_service = sign_url(service="s3")
    assert run_signed_url(bundle(url=wrong_service))["stage"] == "scope"

    fabricated = audit(
        {
            "state": "valid",
            "stage": "sign",
            "stages": list(STAGES[:4]),
            "bucket": "photos",
            "object": "cat.jpg",
            "uri": "/photos/cat.jpg",
            "scope": {"access": ACCESS, "date": "20261119", "location": "auto", "service": "storage"},
            "stamp": STAMP,
            "expires": 3600,
            "signature": "0" * 64,
            "audit": [],
        }
    )
    assert fabricated["stage"] == "emit" and fabricated["audit"][0]["object"] == "cat.jpg"