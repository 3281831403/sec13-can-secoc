"""SecOC secured PDU receiver for one CAN channel.

A secured frame is four vertical bar separated fields: the eleven bit
identifier, the payload, the freshness value written as trip, reset and message
counter, and the truncated authenticator.  The freshness value is packed as one
byte of trip, two bytes of reset and four bytes of counter, the authenticator is
an HMAC over the identifier, the payload and that packed value, and the receiver
keeps the last accepted freshness value per channel.  A frame walks decode,
freshness, replay, mac and emit; a refusal stops at its own stage, keeps the
stages already walked and leaves the accepted freshness value untouched.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid secured pdu"
STAGES = ("decode", "freshness", "replay", "mac", "emit")
MAC_BITS = (24, 32, 48, 64)
FRESHNESS_MAX = (15, 65535, 0xFFFFFFFF)
MAX_PAYLOAD = 32
DEFAULT_WINDOW = 8
HEX_PATTERN = re.compile(r"[0-9a-f]+")
FIELD_COUNT = 4


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit).lower()
    if not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def _composite(fresh):
    return (fresh["trip"] << 48) | (fresh["reset"] << 32) | fresh["counter"]


def profile():
    """Report the channel vocabulary and the replay window in force."""
    return {
        "stages": list(STAGES),
        "mac_bits": list(MAC_BITS),
        "freshness_max": list(FRESHNESS_MAX),
        "max_payload": MAX_PAYLOAD,
        "default_window": DEFAULT_WINDOW,
        "fields": FIELD_COUNT,
    }


def normalize_freshness(text):
    """Read a freshness value written as trip, reset and counter."""
    body = _text(text, 24)
    parts = body.split(".")
    if len(parts) != 3:
        raise ValueError(ERROR)
    values = []
    for part, limit in zip(parts, FRESHNESS_MAX):
        if not part.isdigit():
            raise ValueError(ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(ERROR)
        number = int(part)
        if number > limit:
            raise ValueError(ERROR)
        values.append(number)
    return {"trip": values[0], "reset": values[1], "counter": values[2]}


def parse_frame(text):
    """Decode one secured frame into its fields."""
    body = _text(text, 300)
    parts = body.split("|")
    if len(parts) != FIELD_COUNT:
        raise ValueError(ERROR)
    ident, payload, freshness, mac = parts
    if len(ident) != 3 or not HEX_PATTERN.fullmatch(ident.lower()):
        raise ValueError(ERROR)
    number = int(ident, 16)
    if number > 0x7FF:
        raise ValueError(ERROR)
    payload = payload.lower()
    if (
        not HEX_PATTERN.fullmatch(payload)
        or len(payload) % 2 != 0
        or not 2 <= len(payload) <= MAX_PAYLOAD * 2
    ):
        raise ValueError(ERROR)
    mac = mac.lower()
    if len(mac) != 8 or not HEX_PATTERN.fullmatch(mac):
        raise ValueError(ERROR)
    return {
        "id": number,
        "payload": payload,
        "freshness": normalize_freshness(freshness),
        "mac": mac,
    }


def freshness_value(trip, reset, counter):
    """Pack one freshness triple into its fourteen digit wire form."""
    numbers = (trip, reset, counter)
    values = []
    for number, limit in zip(numbers, FRESHNESS_MAX):
        if not isinstance(number, int) or isinstance(number, bool):
            raise ValueError(ERROR)
        if not 0 <= number <= limit:
            raise ValueError(ERROR)
        values.append(number)
    packed = (values[0] << 48) | (values[1] << 32) | values[2]
    return "%014x" % packed


def truncate_mac(mac, bits):
    """Cut an authenticator down to the requested width from the front."""
    body = _hex(mac, 128)
    if bits not in MAC_BITS:
        raise ValueError(ERROR)
    chars = bits // 4
    if len(body) < chars:
        raise ValueError(ERROR)
    return body[:chars]


def verify_frame(frame, key, width=32):
    """Recompute the authenticator over identifier, payload and freshness."""
    material = _hex(key, 64)
    if len(material) % 2 or len(material) < 32:
        raise ValueError(ERROR)
    if width not in MAC_BITS:
        raise ValueError(ERROR)
    fresh = frame["freshness"]
    packed = freshness_value(fresh["trip"], fresh["reset"], fresh["counter"])
    message = (
        frame["id"].to_bytes(2, "big")
        + bytes.fromhex(frame["payload"])
        + bytes.fromhex(packed)
    )
    digest = hmac.new(bytes.fromhex(material), message, hashlib.sha256).hexdigest()
    expected = truncate_mac(digest, width)
    if not hmac.compare_digest(expected, frame["mac"]):
        return {"state": "rejected", "reason": "mac_mismatch", "mac": ""}
    return {"state": "ok", "reason": "", "mac": expected}


def accept_freshness(last, incoming, window=DEFAULT_WINDOW):
    """Decide whether one freshness value may follow the accepted one."""
    if not isinstance(incoming, dict):
        raise ValueError(ERROR)
    if not isinstance(window, int) or isinstance(window, bool) or not 1 <= window <= 4096:
        raise ValueError(ERROR)
    if last is None:
        return {"state": "ok", "reason": "", "value": _composite(incoming)}
    if not isinstance(last, dict):
        raise ValueError(ERROR)
    value = _composite(incoming)
    previous = _composite(last)
    if value <= previous:
        return {"state": "rejected", "reason": "stale_counter", "value": value}
    if incoming["trip"] == last["trip"] and incoming["reset"] == last["reset"]:
        gap = incoming["counter"] - last["counter"]
        if gap > window:
            return {"state": "rejected", "reason": "outside_window", "value": value}
    return {"state": "ok", "reason": "", "value": value}


def _reject(result, stage, reason, carried):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["payload"] = ""
    result["freshness"] = {}
    result["mac"] = ""
    result["next"] = dict(carried)
    return result


def run_secoc_rx(document):
    """Walk decode, freshness, replay, mac and emit for one secured frame."""
    result = {
        "state": "rejected",
        "stage": "decode",
        "reason": "",
        "stages": [],
        "payload": "",
        "freshness": {},
        "mac": "",
        "next": {},
    }
    if not isinstance(document, dict) or set(document) != {"frame", "key", "last", "window"}:
        return _reject(result, "decode", "malformed_document", {})
    try:
        frame = parse_frame(document["frame"])
    except (TypeError, ValueError):
        return _reject(result, "decode", "malformed_frame", {})
    last = document["last"]
    try:
        accepted = normalize_freshness(last) if last is not None else None
    except (TypeError, ValueError):
        return _reject(result, "freshness", "malformed_last", {})
    # The receive state only advances on a fully accepted frame; while a frame
    # is being walked the state carried into every refusal is the previous
    # accepted freshness, so a rejection never moves the window forward.
    carried = dict(accepted) if accepted is not None else {}
    decision = accept_freshness(accepted, frame["freshness"], document["window"])
    if decision["state"] != "ok":
        return _reject(result, "replay", decision["reason"], carried)
    try:
        verdict = verify_frame(frame, document["key"])
    except (TypeError, ValueError):
        return _reject(result, "mac", "bad_key_material", carried)
    if verdict["state"] != "ok":
        return _reject(result, "mac", "mac_mismatch", carried)
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        payload=frame["payload"],
        freshness=dict(frame["freshness"]),
        mac=verdict["mac"],
        next=dict(frame["freshness"]),
    )
    return result
