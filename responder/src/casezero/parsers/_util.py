from __future__ import annotations

import json
from typing import Any

MAX_DETAIL_BYTES = 64 * 1024
# json.dumps builds a new encoder on every call when given options; one shared encoder gives the same output.
_ENCODE = json.JSONEncoder(default=str).encode


def name_value_pairs(items: Any) -> dict[str, Any]:
    """Turn [{"Name": k, "Value": v}, ...] (or key/value) lists into a dict."""
    result: dict[str, Any] = {}
    if not isinstance(items, list):
        return result
    for item in items:
        if not isinstance(item, dict):
            continue
        key = item.get("Name", item.get("name", item.get("key", item.get("Key"))))
        if key is None:
            continue
        result[str(key)] = item.get("Value", item.get("value"))
    return result


def bounded(value: Any) -> Any:
    """Keep a structure only if it serializes under the detail size cap."""
    try:
        size = len(_ENCODE(value))
    except (TypeError, ValueError, OverflowError):
        return {"_omitted": "unserializable"}
    if size > MAX_DETAIL_BYTES:
        return {"_omitted": f"{size} bytes exceeds {MAX_DETAIL_BYTES}"}
    return value


def first(record: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = record.get(key)
        if value not in (None, ""):
            return value
    return None
