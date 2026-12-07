"""GCS V4 signed URL validation: parse, canonical, scope, sign, emit."""

from __future__ import annotations

import hashlib
import hmac
import re
from datetime import datetime, timedelta

ERROR = "invalid signed url"
STAGES = ("parse", "canonical", "scope", "sign", "emit")
ALGORITHM = "GOOG4-HMAC-SHA256"
PAYLOAD = "UNSIGNED-PAYLOAD"
HOST = "storage.googleapis.com"
MAX_EXPIRES = 604800
MIN_EXPIRES = 1
MAX_URL = 2048
MAX_OBJECT = 1024
TERMINATOR = "goog4_request"
LOCATION = "auto"
SERVICE = "storage"
REQUIRED = (
    "x-goog-algorithm",
    "x-goog-credential",
    "x-goog-date",
    "x-goog-expires",
    "x-goog-signedheaders",
)
OPTIONAL = ("x-goog-signature",)
BUCKET = re.compile(r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$")
OBJECT = re.compile(r"^[A-Za-z0-9._~/-]{1,1024}$")
ACCESS = re.compile(r"^[A-Za-z0-9._-]{16,64}$")
REGION = re.compile(r"^[a-z0-9-]{1,20}$")
STAMP = re.compile(r"^\d{8}T\d{6}Z$")
DAY = re.compile(r"^\d{8}$")
HEX = re.compile(r"^[0-9a-f]{64}$")
BUNDLE_KEYS = ("url", "secret", "now")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def profile():
    """Report the signing vocabulary and the signed URL budgets."""
    return {
        "stages": list(STAGES),
        "algorithm": ALGORITHM,
        "payload": PAYLOAD,
        "host": HOST,
        "terminator": TERMINATOR,
        "expires": {"min": MIN_EXPIRES, "max": MAX_EXPIRES},
        "scope": [LOCATION, SERVICE],
        "required": list(REQUIRED),
        "optional": list(OPTIONAL),
    }


def _rejected(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "bucket": None,
        "audit": [],
    }


def parse_url(url):
    """Split a signed URL into its bucket, object and lowercase query."""
    if not isinstance(url, str) or len(url) > MAX_URL:
        _fail()
    if not url.startswith("https://"):
        _fail()
    rest = url[len("https://") :]
    if "?" not in rest:
        _fail()
    target, _, query_text = rest.partition("?")
    if not target or not query_text:
        _fail()
    host, _, raw_path = target.partition("/")
    if host != HOST:
        _fail()
    trimmed = raw_path[:-1] if raw_path.endswith("/") else raw_path
    bucket, _, obj = trimmed.partition("/")
    if not bucket or not obj:
        _fail()
    if BUCKET.match(bucket) is None or ".." in bucket:
        _fail()
    if len(obj) > MAX_OBJECT or OBJECT.match(obj) is None:
        _fail()
    if any(segment in ("", ".", "..") for segment in obj.split("/")):
        _fail()
    query = {}
    for chunk in query_text.split("&"):
        if not chunk:
            _fail()
        name, sep, value = chunk.partition("=")
        if not sep or not name:
            _fail()
        lowered = name.lower()
        if lowered in query:
            _fail()
        if lowered not in REQUIRED + OPTIONAL:
            _fail()
        query[lowered] = value
    for name in REQUIRED:
        if name not in query:
            _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": [STAGES[0]],
        "bucket": bucket,
        "object": obj,
        "host": host,
        "query": query,
        "audit": [],
    }


def canonical_request(parsed):
    """Build the canonical request with lowercase parameter names."""
    if parsed.get("stage") != "parse":
        return parsed
    query = parsed["query"]
    if query["x-goog-algorithm"] != ALGORITHM:
        _fail()
    if query["x-goog-signedheaders"] != "host":
        _fail()
    expires_text = query["x-goog-expires"]
    if not expires_text.isdigit():
        _fail()
    expires = _int(int(expires_text), MIN_EXPIRES, MAX_EXPIRES)
    pairs = [(name, value) for name, value in query.items() if name not in OPTIONAL]
    pairs.sort()
    canonical_query = "&".join("%s=%s" % (name, value) for name, value in pairs)
    uri = "/%s/%s" % (parsed["bucket"], parsed["object"])
    text = "GET\n%s\n%s\nhost:%s\n\nhost\n%s" % (uri, canonical_query, parsed["host"], PAYLOAD)
    return {
        "state": "canonical",
        "stage": "canonical",
        "stages": list(STAGES[:2]),
        "bucket": parsed["bucket"],
        "object": parsed["object"],
        "host": parsed["host"],
        "uri": uri,
        "query": dict(query),
        "expires": expires,
        "canonical_query": canonical_query,
        "canonical": text,
        "audit": [],
    }


def scope(canonical):
    """Validate the credential scope and bind it to the request date."""
    if canonical.get("stage") != "canonical":
        return canonical
    parts = canonical["query"]["x-goog-credential"].split("%2F")
    if len(parts) != 5:
        _fail()
    access, day, location, service, terminator = parts
    if ACCESS.match(access) is None or DAY.match(day) is None:
        _fail()
    if location != LOCATION or service != SERVICE or terminator != TERMINATOR:
        _fail()
    stamp = canonical["query"]["x-goog-date"]
    if STAMP.match(stamp) is None:
        _fail()
    if stamp[:8] != day:
        _fail()
    return {
        "state": "scoped",
        "stage": "scope",
        "stages": list(STAGES[:3]),
        "bucket": canonical["bucket"],
        "object": canonical["object"],
        "host": canonical["host"],
        "uri": canonical["uri"],
        "query": canonical["query"],
        "expires": canonical["expires"],
        "canonical": canonical["canonical"],
        "canonical_query": canonical["canonical_query"],
        "scope": {"access": access, "date": day, "location": location, "service": service},
        "stamp": stamp,
        "audit": [],
    }


def signing_key(secret, scoped):
    """Derive the V4 signing key for the credential scope."""
    if not isinstance(secret, str) or not 8 <= len(secret) <= 128:
        _fail()
    seed = ("GOOG4" + secret).encode("utf-8")
    day_key = hmac.new(seed, scoped["scope"]["date"].encode("ascii"), hashlib.sha256).digest()
    location_key = hmac.new(day_key, scoped["scope"]["location"].encode("ascii"), hashlib.sha256).digest()
    service_key = hmac.new(location_key, scoped["scope"]["service"].encode("ascii"), hashlib.sha256).digest()
    return hmac.new(service_key, TERMINATOR.encode("ascii"), hashlib.sha256).digest()


def sign(scoped, secret):
    """Produce the string to sign and the request signature."""
    if scoped.get("stage") != "scope":
        return scoped
    digest = hashlib.sha256(scoped["canonical"].encode("utf-8")).hexdigest()
    string_to_sign = "%s\n%s\n%s/%s/%s/%s/%s\n%s" % (
        ALGORITHM,
        scoped["stamp"],
        scoped["scope"]["access"],
        scoped["scope"]["date"],
        scoped["scope"]["location"],
        scoped["scope"]["service"],
        TERMINATOR,
        digest,
    )
    key = signing_key(secret, scoped)
    signature = hmac.new(key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    state = dict(scoped)
    state["stage"] = "sign"
    state["stages"] = list(STAGES[:4])
    state["string_to_sign"] = string_to_sign
    state["signature"] = signature
    return state


def verify(signed, now):
    """Compare the presented signature and enforce the validity window."""
    if signed.get("stage") != "sign":
        return signed
    presented = signed["query"].get("x-goog-signature")
    if not isinstance(presented, str) or HEX.match(presented) is None:
        _fail()
    if not hmac.compare_digest(signed["signature"], presented):
        return _rejected("sign", "signature_mismatch")
    if not isinstance(now, str) or STAMP.match(now) is None:
        _fail()
    issued = datetime.strptime(signed["stamp"], "%Y%m%dT%H%M%SZ")
    current = datetime.strptime(now, "%Y%m%dT%H%M%SZ")
    if current < issued:
        return _rejected("sign", "not_yet_valid")
    if current > issued + timedelta(seconds=signed["expires"]):
        return _rejected("sign", "expired")
    return {
        "state": "valid",
        "stage": "verify",
        "stages": list(STAGES),
        "reason": "signature_verified",
        "bucket": signed["bucket"],
        "object": signed["object"],
        "uri": signed["uri"],
        "scope": signed["scope"],
        "stamp": signed["stamp"],
        "expires": signed["expires"],
        "signature": presented,
        "audit": [],
    }


def audit(valid):
    """Emit the audit record for a verified signed URL."""
    if valid.get("state") != "valid":
        return valid
    state = dict(valid)
    state["stage"] = "emit"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "bucket": valid["bucket"],
            "object": valid["object"],
            "access": valid["scope"]["access"],
            "date": valid["scope"]["date"],
            "expires": valid["expires"],
            "signature": valid["signature"],
        }
    ]
    return state


def run_signed_url(bundle):
    """Drive parse, canonical, scope, sign and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    try:
        parsed = parse_url(bundle["url"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_url")
    try:
        canonical = canonical_request(parsed)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("canonical", "malformed_canonical")
    try:
        scoped = scope(canonical)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("scope", "malformed_scope")
    try:
        signed = sign(scoped, bundle["secret"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("sign", "malformed_secret")
    try:
        valid = verify(signed, bundle["now"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("sign", "malformed_signature")
    if valid.get("state") != "valid":
        return valid
    return audit(valid)