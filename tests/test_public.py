"""Public smoke tests for route origin validation."""

from __future__ import annotations

import hashlib

import pytest

from rpki import (
    evaluate,
    parse_asn,
    parse_prefix,
    parse_roa,
    parse_route,
    roa_digest,
    rov_state,
    validate_route,
    verify_digest,
)

ROA_TEXT = (
    "prefix=10.0.0.0/8; maxlen=16; asn=AS64500",
    "prefix=192.0.2.0/24; maxlen=24; asn=AS64501",
)


def manifest(texts=ROA_TEXT):
    return tuple(parse_roa(text) for text in texts)


def digest_for(roas):
    parts = sorted("%s/%d/%d" % (roa["prefix"], roa["maxlen"], roa["asn"]) for roa in roas)
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def route(prefix, origin):
    address, _, length = prefix.partition("/")
    return {"prefix": address, "plen": int(length), "origin": origin}


CTX = {"state": "unknown", "event": "accept"}


def test_roa_structure_and_route_surface() -> None:
    roa = parse_roa(ROA_TEXT[0])
    assert (roa["prefix"], roa["plen"], roa["maxlen"], roa["asn"]) == ("10.0.0.0", 8, 16, 64500)
    assert roa["fields"] == ("asn", "maxlen", "prefix")
    with pytest.raises(ValueError):
        parse_roa(ROA_TEXT[0] + "; maxlen=20")
    with pytest.raises(ValueError):
        parse_roa("prefix=10.0.0.0/8; maxlen=7; asn=AS64500")
    with pytest.raises(ValueError):
        parse_roa("prefix=10.0.0.0/8; maxlen=16")
    with pytest.raises(ValueError):
        parse_roa("prefix=10.0.0.0/8; maxlen=33; asn=AS64500")
    parsed = parse_route("prefix=10.1.0.0/16; origin=AS64500")
    assert (parsed["prefix"], parsed["origin"]) == ("10.1.0.0/16", "AS64500")
    with pytest.raises(ValueError):
        parse_route("prefix=10.1.0.0/24")
    with pytest.raises(ValueError):
        parse_route("prefix=10.1.0.0/24; origin=AS1; extra=1; more=2; last=3")


def test_prefix_requires_canonical_network_and_length() -> None:
    assert parse_prefix("10.1.0.0/16") == "10.1.0.0/16"
    assert parse_prefix("0.0.0.0/0") == "0.0.0.0/0"
    assert parse_prefix("203.0.113.7/32") == "203.0.113.7/32"
    for bad in ("10.1.2.3/8", "10.1.0.0/08", "10.1.0.0/33", "010.1.0.0/8",
                "10.1.0/8", "10.1.0.0", "10.1.0.256/24", "10.1.0.0/-1"):
        with pytest.raises(ValueError):
            parse_prefix(bad)


def test_asn_is_a_bounded_integer() -> None:
    assert parse_asn("AS64500") == 64500
    assert parse_asn("64500") == 64500
    assert parse_asn("as64500") == 64500
    assert parse_asn("4294967295") == 4294967295
    for bad in ("AS0064500", "0", "4294967296", "AS", "AS-1", "AS64500AS"):
        with pytest.raises(ValueError):
            parse_asn(bad)


def test_origin_validation_three_way() -> None:
    roas = manifest()
    assert validate_route(route("10.1.0.0/16", 64500), roas) == "valid"
    assert validate_route(route("10.1.0.0/16", 64999), roas) == "invalid"
    assert validate_route(route("10.2.0.0/16", 64500), roas) == "valid"
    assert validate_route(route("10.1.0.0/24", 64999), roas) == "notfound"
    assert validate_route(route("10.1.0.0/17", 64500), roas) == "notfound"
    assert validate_route(route("10.0.0.0/4", 64500), roas) == "notfound"
    assert validate_route(route("203.0.113.0/24", 64500), roas) == "notfound"
    assert validate_route(route("192.0.2.0/24", 64501), roas) == "valid"


def test_digest_and_pipeline() -> None:
    roas = manifest()
    swapped = manifest(tuple(reversed(ROA_TEXT)))
    assert roa_digest(roas) == roa_digest(swapped)
    assert verify_digest(roas, digest_for(roas)) is True
    flipped = digest_for(roas)[:-1] + ("0" if digest_for(roas)[-1] != "0" else "1")
    assert verify_digest(roas, flipped) is False
    assert rov_state("unknown", "accept") == "valid"
    with pytest.raises(ValueError):
        rov_state("expired", "reset")
    out = evaluate("prefix=10.1.0.0/16; origin=AS64500",
                   dict(CTX, roas=roas, digest=digest_for(roas)))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "prefix": "10.1.0.0/16",
        "origin": 64500,
        "rov": "valid",
        "digest_ok": True,
        "state": "valid",
    }