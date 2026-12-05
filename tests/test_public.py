"""Public smoke tests for the SecOC receiver."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from cansecoc import (
    DEFAULT_WINDOW,
    MAC_BITS,
    MAX_PAYLOAD,
    STAGES,
    accept_freshness,
    freshness_value,
    normalize_freshness,
    parse_frame,
    profile,
    run_secoc_rx,
    truncate_mac,
    verify_frame,
)

KEY = "00112233445566778899aabbccddeeff"


def _frame(payload="aabbccdd", trip=1, reset=2, counter=300, ident="123", key=KEY, width=32):
    packed = freshness_value(trip, reset, counter)
    message = int(ident, 16).to_bytes(2, "big") + bytes.fromhex(payload) + bytes.fromhex(packed)
    mac = hmac.new(bytes.fromhex(key), message, hashlib.sha256).hexdigest()[: width // 4]
    return "%s|%s|%d.%d.%d|%s" % (ident, payload, trip, reset, counter, mac)


def _flip(text):
    return "%s%x" % (text[:-1], int(text[-1], 16) ^ 1)


def test_profile_and_frame_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["mac_bits"] == list(MAC_BITS)
    assert front["max_payload"] == MAX_PAYLOAD
    assert front["default_window"] == DEFAULT_WINDOW
    assert front["fields"] == 4
    frame = parse_frame(_frame())
    assert frame["id"] == 0x123
    assert frame["payload"] == "aabbccdd"
    assert frame["freshness"] == {"trip": 1, "reset": 2, "counter": 300}
    assert len(frame["mac"]) == 8
    upper = parse_frame(_frame(ident="1A2", payload="AABB"))
    assert upper["id"] == 0x1A2
    assert upper["payload"] == "aabb"
    with pytest.raises(ValueError):
        parse_frame(_frame(ident="12"))
    with pytest.raises(ValueError):
        parse_frame(_frame(ident="800"))
    with pytest.raises(ValueError):
        parse_frame("123|aabbc|1.2.300|00112233")
    with pytest.raises(ValueError):
        parse_frame("123|aabb|1.2.300|0011223")
    with pytest.raises(ValueError):
        parse_frame("123|" + "ab" * (MAX_PAYLOAD + 1) + "|1.2.300|00112233")
    with pytest.raises(ValueError):
        parse_frame("123|aabb|1.2.300|00112233|")


def test_freshness_text_matrix():
    assert normalize_freshness("0.0.0") == {"trip": 0, "reset": 0, "counter": 0}
    assert normalize_freshness("15.65535.4294967295") == {
        "trip": 15,
        "reset": 65535,
        "counter": 4294967295,
    }
    with pytest.raises(ValueError):
        normalize_freshness("01.2.3")
    with pytest.raises(ValueError):
        normalize_freshness("1.02.3")
    with pytest.raises(ValueError):
        normalize_freshness("16.0.1")
    with pytest.raises(ValueError):
        normalize_freshness("1.65536.1")
    with pytest.raises(ValueError):
        normalize_freshness("1.2.4294967296")
    with pytest.raises(ValueError):
        normalize_freshness("1.2")
    with pytest.raises(ValueError):
        normalize_freshness("1.2.3.4")
    with pytest.raises(ValueError):
        normalize_freshness("1.-2.3")


def test_freshness_packing_and_mac_truncation():
    assert freshness_value(0, 0, 0) == "00000000000000"
    assert freshness_value(1, 2, 300) == "%014x" % ((1 << 48) | (2 << 32) | 300)
    assert freshness_value(15, 65535, 4294967295) == "0fffffffffffff"
    digest = "0123456789abcdef" * 4
    assert truncate_mac(digest, 24) == "012345"
    assert truncate_mac(digest, 32) == "01234567"
    assert truncate_mac(digest, 48) == "0123456789ab"
    assert truncate_mac(digest, 64) == "0123456789abcdef"
    assert truncate_mac(digest.upper(), 32) == "01234567"
    with pytest.raises(ValueError):
        truncate_mac("01234567", 20)
    with pytest.raises(ValueError):
        truncate_mac("01234567", 48)


def test_authenticator_binding():
    frame = parse_frame(_frame())
    verdict = verify_frame(frame, KEY)
    assert verdict["state"] == "ok"
    assert verdict["mac"] == frame["mac"]
    assert verify_frame(frame, KEY.upper())["state"] == "ok"
    tampered = dict(frame, payload="aabbccde")
    assert verify_frame(tampered, KEY)["reason"] == "mac_mismatch"
    shifted = dict(frame, freshness={"trip": 1, "reset": 2, "counter": 301})
    assert verify_frame(shifted, KEY)["reason"] == "mac_mismatch"
    moved = dict(frame, id=0x124)
    assert verify_frame(moved, KEY)["reason"] == "mac_mismatch"
    with pytest.raises(ValueError):
        verify_frame(frame, "00112233")
    with pytest.raises(ValueError):
        verify_frame(frame, KEY, 20)


def test_receiver_walk_and_state_rollback():
    document = {"frame": _frame(), "key": KEY, "last": "0.0.0", "window": DEFAULT_WINDOW}
    accepted = run_secoc_rx(document)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["payload"] == "aabbccdd"
    assert accepted["next"] == {"trip": 1, "reset": 2, "counter": 300}
    assert accepted["mac"] == parse_frame(document["frame"])["mac"]
    replay = run_secoc_rx(dict(document, last="1.2.300"))
    assert replay["state"] == "rejected"
    assert replay["stage"] == "replay"
    assert replay["reason"] == "stale_counter"
    assert replay["next"] == {"trip": 1, "reset": 2, "counter": 300}
    gap = run_secoc_rx(dict(document, frame=_frame(counter=309), last="1.2.300"))
    assert gap["reason"] == "outside_window"
    rolled = run_secoc_rx(
        dict(document, frame=_flip(_frame(counter=305)), last="1.2.300")
    )
    assert rolled["stage"] == "mac"
    assert rolled["reason"] == "mac_mismatch"
    assert rolled["payload"] == ""
    assert rolled["mac"] == ""
    assert rolled["next"] == {"trip": 1, "reset": 2, "counter": 300}
    assert accept_freshness(None, {"trip": 0, "reset": 0, "counter": 1})["state"] == "ok"