"""Payload-based identity of a normalized log event.

Two log lines that describe the same attack must collapse into one AI cache entry, even though their
Event_ID, Timestamp, ephemeral ports, byte counters and message IDs differ on every collection run.
The identity is built only from Vendor, Source_IP, Action and the attack-defining Details values.
"""

import hashlib
import json
from typing import Any

HASH_SCHEME_VERSION = 1

# Details values that define *what* happened, per vendor. Everything else (ports, bytes, IDs, scores) is noise.
PAYLOAD_CORE_FIELDS: dict[str, tuple[str, ...]] = {
    "FortiGate": ("threat_name", "threat_category", "severity", "action_reason", "app", "protocol", "dest_ip", "dest_port"),
    "Apache": ("method", "uri", "request_body"),
    "MS-Exchange": ("direction", "sender", "subject", "attachment_name", "filter_verdict"),
}
# Vendors without a core-field list fall back to "all Details except these per-event values".
VOLATILE_DETAIL_FIELDS = frozenset(
    {
        "src_port",
        "sentbyte",
        "rcvdbyte",
        "session_time",
        "policyid",
        "vd",
        "message_id",
        "message_size_kb",
        "spam_score",
        "response_size",
        "response_time_ms",
        "user_agent",
        "referer",
    }
)
# Mirrors frontend/src/utils/payload.js so the server derives the same "suspicious payload" the analyst sees.
SUSPICIOUS_PAYLOAD_FIELDS: dict[str, tuple[str, ...]] = {
    "Apache": ("request_body", "uri"),
    "MS-Exchange": ("attachment_name", "subject", "sender"),
}


def _as_text(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return str(value).strip()


def _details_of(log_event: Any) -> dict:
    details = log_event.get("Details") if isinstance(log_event, dict) else None
    return details if isinstance(details, dict) else {}


def build_payload_signature(log_event: Any) -> dict[str, str]:
    """Human-readable, flat view of everything that feeds the hash (also stored next to cached briefings)."""
    log = log_event if isinstance(log_event, dict) else {}
    vendor = _as_text(log.get("Vendor", ""))
    details = _details_of(log)

    core_fields = PAYLOAD_CORE_FIELDS.get(vendor)
    if core_fields is None:
        detail_items = [(key, value) for key, value in details.items() if key not in VOLATILE_DETAIL_FIELDS]
    else:
        detail_items = [(key, details[key]) for key in core_fields if key in details]

    signature = {
        "vendor": vendor,
        "source_ip": _as_text(log.get("Source_IP", "")),
        "action": _as_text(log.get("Action", "")).lower(),
    }
    for key, value in detail_items:
        if text := _as_text(value):
            signature[f"details.{key}"] = text
    return signature


def generate_payload_hash(log_event: Any) -> str:
    """SHA-256 hex digest identifying one event's payload. Never raises, whatever shape the log has."""
    canonical = json.dumps(
        {"scheme": HASH_SCHEME_VERSION, "signature": build_payload_signature(log_event)},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def generate_analysis_key(payload_hash: str, timeline: list[dict]) -> str:
    """Cache/job key of a correlated analysis: the trigger's payload hash plus *what* happened around it.

    Only the distinct event signatures of the timeline count, never timestamps or repeat counts, so replaying the
    same incident hits the cache while a new stage (another vendor, a new URI) forces a fresh analysis.
    """
    distinct_signatures = sorted(
        {
            json.dumps(build_payload_signature(event), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            for event in timeline
        }
    )
    canonical = json.dumps(
        {"scheme": HASH_SCHEME_VERSION, "payload": payload_hash, "timeline": distinct_signatures},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def scope_key_to_engine(analysis_key: str, engine_scope: str | None) -> str:
    """Keeps results of a composite engine (e.g. "hybrid") apart from stand-alone engine results in the cache and
    job tracker. No scope returns the key unchanged, so existing engines keep their exact keys (and cache entries)."""
    if engine_scope is None:
        return analysis_key
    return hashlib.sha256(f"{analysis_key}:engine={engine_scope}".encode("utf-8")).hexdigest()


def extract_suspicious_payload(log_event: Any) -> str:
    details = _details_of(log_event)
    vendor = log_event.get("Vendor") if isinstance(log_event, dict) else None
    for field in SUSPICIOUS_PAYLOAD_FIELDS.get(vendor, ()):
        if details.get(field):
            return str(details[field])
    return json.dumps(details, ensure_ascii=False, separators=(",", ":"), default=str)
