"""Cross-vendor evidence collection for correlated (kill-chain) AI analysis.

A single log line rarely tells the whole story: the same attacker IP may probe the firewall, hit the web server
and mail the user within minutes. These helpers pull every vendor's events for one Source_IP out of the already
normalized log window and return them as a chronological timeline.

The time window is anchored on the attacker's most recent event instead of the wall clock, so a replayed or
slightly old incident is still analyzed with its full context.
"""

import ipaddress
from datetime import datetime, timedelta
from typing import Any

DEFAULT_WINDOW_MINUTES = 10
MAX_TIMELINE_EVENTS = 200


def parse_event_time(event: Any) -> datetime | None:
    """Timezone-aware datetime of a normalized event, or None when the Timestamp is missing or malformed."""
    if not isinstance(event, dict):
        return None
    try:
        parsed = datetime.fromisoformat(str(event["Timestamp"]))
        return parsed if parsed.tzinfo else parsed.astimezone()
    except (KeyError, ValueError, OverflowError, OSError):
        return None


def canonical_ip(raw_ip: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(raw_ip).strip()))
    except ValueError:
        return None


def collect_correlated_events(
    events: list[dict],
    source_ip: str,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    max_events: int = MAX_TIMELINE_EVENTS,
) -> list[dict]:
    """Events of `source_ip` from every vendor within `window_minutes` of its latest event, oldest first.

    At most `max_events` are kept (the most recent ones). Events without a usable Timestamp are skipped.
    """
    target_ip = canonical_ip(source_ip)
    if target_ip is None:
        return []

    dated_events = [
        (event_time, event)
        for event in events
        if isinstance(event, dict)
        and canonical_ip(event.get("Source_IP")) == target_ip
        and (event_time := parse_event_time(event)) is not None
    ]
    if not dated_events:
        return []

    window_start = max(event_time for event_time, _ in dated_events) - timedelta(minutes=window_minutes)
    in_window = sorted(
        (item for item in dated_events if item[0] >= window_start),
        key=lambda item: item[0],
    )
    return [event for _, event in in_window[-max_events:]]


def include_trigger_event(timeline: list[dict], trigger_event: Any) -> list[dict]:
    """Make sure the event that started the analysis is part of its own timeline (it may have left the tail)."""
    trigger_time = parse_event_time(trigger_event)
    if trigger_time is None:
        return timeline
    trigger_id = trigger_event.get("Event_ID")
    if trigger_id and any(event.get("Event_ID") == trigger_id for event in timeline):
        return timeline
    merged = [*timeline, trigger_event]
    merged.sort(key=lambda event: parse_event_time(event) or trigger_time)
    return merged[-MAX_TIMELINE_EVENTS:]
