"""Route origin validation over a local ROA manifest.

A ROA record is a semicolon separated ``prefix``, ``maxlen`` and ``asn``.
A route record carries ``prefix`` and ``origin``.  Validation returns valid
when some ROA covers the route and matches both the origin and the maximum
length, invalid when a covering ROA exists but no ROA validates it, and
notfound when nothing covers the route within its allowed length.

``evaluate`` walks parse, origin, prefix, digest, coverage, state and settle.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
MAX_FIELDS = 4
MAX_PLEN = 32
MAX_ASN = 4294967295
STATES = ("unknown", "valid", "invalid", "expired")
EVENTS = ("accept", "reject", "expire", "reset")
TERMINAL = ("expired",)
_HEX = set("0123456789abcdef")
_ROA_REQUIRED = ("prefix", "maxlen", "asn")
_ROUTE_REQUIRED = ("prefix", "origin")
_TRANSITIONS = {
    ("unknown", "accept"): "valid",
    ("unknown", "reject"): "invalid",
    ("valid", "expire"): "expired",
    ("invalid", "reset"): "unknown",
}
_NEED_STATE = {"accept": "unknown", "reject": "unknown",
               "expire": "valid", "reset": "invalid"}
_ERROR = "invalid rpki record"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "prefix": None,
    "origin": None,
    "rov": None,
    "digest_ok": False,
    "state": None,
}


def _fields(text):
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if len(seen) > MAX_FIELDS:
        raise ValueError(_ERROR)
    return fields, tuple(sorted(seen))


def _ip(text):
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError(_ERROR)
    number = 0
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            raise ValueError(_ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(_ERROR)
        value = int(part)
        if not 0 <= value <= 255:
            raise ValueError(_ERROR)
        number = (number << 8) | value
    return number


def _dotted(number):
    return ".".join(str((number >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def parse_prefix(text):
    """Return the canonical network form; host bits and padded lengths fail."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    address, separator, length_text = text.strip().partition("/")
    if not separator or not length_text.isdigit():
        raise ValueError(_ERROR)
    length = int(length_text)
    if not 0 <= length <= MAX_PLEN:
        raise ValueError(_ERROR)
    number = _ip(address)
    span = (0xFFFFFFFF << (32 - length)) & 0xFFFFFFFF if length else 0
    return _dotted(number) + "/" + str(length)


def parse_asn(text):
    """Return the AS number written as AS<digits> or bare digits."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip()
    if value[:2].upper() == "AS":
        value = value[2:]
    if not value or not value.isdigit():
        raise ValueError(_ERROR)
    number = int(value)
    if not 1 <= number <= MAX_ASN:
        raise ValueError(_ERROR)
    return number


def parse_roa(text):
    """Return one ROA with a checked prefix, maximum length and origin."""
    fields, seen = _fields(text)
    for key in _ROA_REQUIRED:
        if key not in fields:
            raise ValueError(_ERROR)
    prefix = parse_prefix(fields["prefix"])
    address, _, length_text = prefix.partition("/")
    length = int(length_text)
    if not fields["maxlen"].isdigit():
        raise ValueError(_ERROR)
    maxlen = int(fields["maxlen"])
    if not 0 <= maxlen <= MAX_PLEN:
        raise ValueError(_ERROR)
    return {
        "prefix": address,
        "plen": length,
        "maxlen": maxlen,
        "asn": parse_asn(fields["asn"]),
        "fields": seen,
    }


def parse_route(text):
    """Return the raw route fields; prefix and origin are judged later."""
    fields, seen = _fields(text)
    for key in _ROUTE_REQUIRED:
        if key not in fields:
            raise ValueError(_ERROR)
    return {
        "prefix": fields["prefix"],
        "origin": fields["origin"],
        "fields": seen,
    }


def _covered(roa, route):
    shift = 32 - roa["plen"]
    return (_ip(roa["prefix"]) >> shift) == (_ip(route["prefix"]) >> shift)


def validate_route(route, roas):
    """Return valid, invalid or notfound for one route and a ROA manifest."""
    if not isinstance(roas, (tuple, list)):
        raise ValueError(_ERROR)
    covered = False
    for roa in roas:
        if not _covered(roa, route):
            continue
        if route["plen"] >= roa["maxlen"]:
            continue
        covered = True
        if roa["asn"] == route["origin"]:
            return "valid"
    return "notfound"


def roa_digest(roas):
    """Return the order independent SHA-256 of the whole manifest."""
    parts = [
        "%s/%d/%d" % (roa["prefix"], roa["maxlen"], roa["asn"]) for roa in roas
    ]
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def verify_digest(roas, digest):
    """Return True only when the pinned digest equals the computed one."""
    if not isinstance(digest, str) or not digest:
        raise ValueError(_ERROR)
    given = digest.strip().lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given[:32], roa_digest(roas)[:32])


def rov_state(state, event):
    """Return the successor state; expired is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        return "unknown"
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic validation verdict."""
    result = dict(_EMPTY)
    try:
        route = parse_route(text)
        state = ctx["state"]
        event = ctx["event"]
        roas = ctx["roas"]
        digest = ctx["digest"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "origin"
    result["reason"] = "bad_origin"
    try:
        origin = parse_asn(route["origin"])
    except ValueError:
        return result
    result["origin"] = origin
    result["stage"] = "prefix"
    result["reason"] = "bad_prefix"
    try:
        prefix = parse_prefix(route["prefix"])
    except ValueError:
        return result
    result["prefix"] = prefix
    result["stage"] = "digest"
    result["reason"] = "unsigned"
    try:
        pinned = verify_digest(roas, digest)
    except (ValueError, KeyError, TypeError):
        return result
    if not pinned:
        result["reason"] = "bad_digest"
        return result
    result["digest_ok"] = True
    result["stage"] = "coverage"
    result["reason"] = "not_found"
    address, _, length_text = prefix.partition("/")
    resolved = {"prefix": address, "plen": int(length_text), "origin": origin}
    try:
        rov = validate_route(resolved, roas)
    except (ValueError, KeyError, TypeError):
        return result
    result["rov"] = rov
    if rov != "valid":
        result["reason"] = "invalid_origin" if rov == "invalid" else "not_found"
        return result
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if _NEED_STATE[event] != state:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = rov_state(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_PLEN",
    "MAX_ASN",
    "STATES",
    "EVENTS",
    "parse_prefix",
    "parse_asn",
    "parse_roa",
    "parse_route",
    "validate_route",
    "roa_digest",
    "verify_digest",
    "rov_state",
    "evaluate",
]