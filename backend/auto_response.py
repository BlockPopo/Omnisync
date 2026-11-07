"""When may the analysis pipeline block a source IP without a human click?

Pure policy only; the actual SOAR call stays in main.py. Auto-blocking is opt-in per request.
"""

from typing import Any

AUTO_BLOCK_RISK_LEVELS = frozenset({"HIGH", "CRITICAL"})
HIGH_SEVERITIES = frozenset({"high", "critical"})
MITIGATED_FIREWALL_ACTIONS = frozenset({"blocked", "dropped"})


def is_obvious_block_target(log_event: Any) -> bool:
    """A security control already judged this event malicious: no AI verdict needed to act on it."""
    if not isinstance(log_event, dict):
        return False
    action = str(log_event.get("Action", "")).lower()
    details = log_event.get("Details") if isinstance(log_event.get("Details"), dict) else {}

    if log_event.get("Vendor") == "FortiGate":
        severity = str(details.get("severity", "")).lower()
        return action in MITIGATED_FIREWALL_ACTIONS and severity in HIGH_SEVERITIES
    if log_event.get("Vendor") == "MS-Exchange":
        return action == "dropped"
    return False


def decide_auto_block(log_event: Any, risk_level: str | None) -> str | None:
    """Return the reason to block, or None to leave the IP alone."""
    if risk_level in AUTO_BLOCK_RISK_LEVELS:
        return f"AI 판정 {risk_level}"
    if is_obvious_block_target(log_event):
        return "보안 장비가 이미 고위험으로 차단한 이벤트"
    return None
