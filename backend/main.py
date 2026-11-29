"""OmniSync backend API.

Run the API server (from backend/ with the venv activated):
    uvicorn main:app --reload

Run the live log generator in another terminal:
    python log_generator.py

Endpoints:
    GET  http://127.0.0.1:8000/api/logs                -> {"logs": [...], "metrics": {...}}
    POST   http://127.0.0.1:8000/api/response/block-ip   -> SOAR response: block an alert IP once (409 if already blocked)
    DELETE http://127.0.0.1:8000/api/soar/block/{ip}   -> remove that IP from the block list (404 if it is not blocked)
    GET    http://127.0.0.1:8000/api/response/history  -> SOAR response history (newest first)
    POST http://127.0.0.1:8000/api/analyze-threat      -> two-track correlated (kill-chain) AI briefing: cache hit -> 200 now, miss -> 202 + background Gemini
    GET  http://127.0.0.1:8000/api/analyze-threat/{h}  -> poll a background analysis by its analysis key (200 done / 202 pending)
    GET  http://127.0.0.1:8000/api/settings            -> runtime settings + selectable options + which Gemini key is in use (source/hint only, never the key)
    PUT  http://127.0.0.1:8000/api/settings            -> persist to runtime_config.json (thresholds, Gemini model/API key, AI engine, Ollama model) and apply immediately
    GET  http://127.0.0.1:8000/api/ollama/tags         -> installed Ollama models, whether the chosen one is installed, and its download progress (503 if Ollama is not running)
    POST http://127.0.0.1:8000/api/ollama/pull         -> start downloading a missing Ollama model in the background (202; progress is read via /api/ollama/tags)
    GET  http://127.0.0.1:8000/docs                    -> Swagger UI

Environment (backend/.env is loaded automatically, see .env.example):
    OMNISYNC_ALLOWED_ORIGINS   comma-separated CORS origins (default: Vite dev server on :5173)
    OMNISYNC_ALLOWED_HOSTS     comma-separated Host headers the API answers to (default: localhost,127.0.0.1)
    GEMINI_API_KEY             Google Gemini API key for /api/analyze-threat (cloud engine, masked data only); a key saved in Settings takes priority
    GEMINI_MODEL               initial Gemini model until one is saved from Settings (default: gemini-3.5-flash-lite)
    OLLAMA_BASE_URL            on-premise Ollama endpoint (default: http://localhost:11434)
    OLLAMA_MODEL               initial Ollama model until one is saved from Settings (default: llama3.1)
    OMNISYNC_INTERNAL_DOMAINS  comma-separated internal domains to mask before cloud analysis (default: omnisync.io,omnisync.local)
"""

import hashlib
import ipaddress
import json
import logging
import os
import re
import threading
from collections import Counter, OrderedDict
from collections.abc import Callable, Hashable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Annotated, Any

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request, Response
from fastapi import Path as PathParam
from fastapi import Query
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, IPvAnyAddress, field_validator

BACKEND_DIR = Path(__file__).resolve().parent
try:
    from dotenv import load_dotenv

    load_dotenv(BACKEND_DIR / ".env")
except ImportError:
    pass

from analysis_jobs import MAX_PENDING_JOBS, AnalysisJobTracker  # noqa: E402
from auto_response import decide_auto_block  # noqa: E402
from llm_provider import BaseLLMProvider, create_llm_provider, local_llm_info  # noqa: E402
from log_collector import DEFAULT_WINDOW_MINUTES, collect_correlated_events, include_trigger_event  # noqa: E402
from ollama_models import (  # noqa: E402
    MODEL_NAME_PATTERN,
    OllamaAdminError,
    OllamaPullTracker,
    is_model_installed,
    list_installed_models,
    ollama_base_url,
    run_pull,
)
from payload_hash import generate_analysis_key, generate_payload_hash, scope_key_to_engine  # noqa: E402
from runtime_config import RUNTIME_CONFIG_PATH, RuntimeConfigStore, RuntimeSettingsUpdate  # noqa: E402
from soar_registry import (  # noqa: E402
    BLOCK_POLICY,
    SOAR_STORE_PATH,
    AlreadyBlockedError,
    NotBlockedError,
    SoarBlockRegistry,
    ensure_blockable,
)
from threat_briefing import (  # noqa: E402
    BriefingError,
    CachedBriefing,
    find_cached_briefing,
    generate_briefing,
)

LOG_DIR = BACKEND_DIR / "logs"
RAW_LOG_PATH = LOG_DIR / "dummy_raw.log"
RECENT_LINE_LIMIT = 1000
TAIL_READ_CHUNK_BYTES = 64 * 1024
MAX_TAIL_READ_BYTES = 8 * 1024 * 1024
MAX_LINE_BYTES = 16 * 1024
WARNED_LINE_MEMORY = 2048
LOGGED_LINE_MAX_CHARS = 120
APP_LOG_MAX_BYTES = 5 * 1024 * 1024
APP_LOG_BACKUP_COUNT = 3
NOT_AVAILABLE = "N/A"
DEFAULT_ALLOWED_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
FRONTEND_ORIGINS = [
    origin.strip()
    for origin in os.getenv("OMNISYNC_ALLOWED_ORIGINS", DEFAULT_ALLOWED_ORIGINS).split(",")
    if origin.strip()
]
SECRET_REQUEST_FIELDS = frozenset({"gemini_api_key"})
DEFAULT_ALLOWED_HOSTS = "localhost,127.0.0.1"
ALLOWED_HOSTS = [
    host.strip()
    for host in os.getenv("OMNISYNC_ALLOWED_HOSTS", DEFAULT_ALLOWED_HOSTS).split(",")
    if host.strip()
] or DEFAULT_ALLOWED_HOSTS.split(",")
BLOCKED_ACTIONS = frozenset({"blocked", "dropped", "quarantined"})
TRAFFIC_TREND_SECONDS = 60
logger = logging.getLogger("omnisync")

QUOTED = r'"(?:[^"\\]|\\.)*"'
KEY_VALUE_PATTERN = re.compile(rf"(\w+)=({QUOTED}|\S+)")
ESCAPED_CHAR_PATTERN = re.compile(r"\\(.)")

FORTIGATE_PATTERN = re.compile(r"^date=(?P<date>\d{4}-\d{2}-\d{2})\s+time=(?P<time>\d{2}:\d{2}:\d{2})\s")
EXCHANGE_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+MS-Exchange:\s+(?P<fields>.+)$"
)
APACHE_PATTERN = re.compile(
    r"^(?P<client_ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+"
    rf"(?P<request>{QUOTED})\s+(?P<status>\d{{3}})"
    r"(?:\s+(?P<size>\d+|-))?"
    rf"(?:\s+(?P<referer>{QUOTED})\s+(?P<user_agent>{QUOTED}))?"
    r"(?:\s+(?P<duration_us>\d+))?"
    rf"(?:\s+(?P<request_body>{QUOTED}))?\s*$"
)
REQUEST_LINE_PATTERN = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<uri>\S+)(?:\s+(?P<protocol>HTTP/[\d.]+))?$")

FORTIGATE_ACTION_ALIASES = {
    "accept": "allowed",
    "close": "allowed",
    "timeout": "allowed",
    "client-rst": "allowed",
    "server-rst": "allowed",
    "deny": "blocked",
}
IP_PROTOCOL_NAMES = {"1": "ICMP", "6": "TCP", "17": "UDP"}
FORTIGATE_ACTION_REASONS = {"botnet": "Botnet C&C Detection", "ips": "IPS Detection", "forward": "Policy Block"}


def to_int(raw: str) -> int:
    return int(raw)


def to_float(raw: str) -> float:
    return float(raw)


def protocol_name(raw: str) -> str:
    return IP_PROTOCOL_NAMES.get(raw, raw.upper())


FieldSpec = tuple[str, str, Callable[[str], Any]]

FORTIGATE_TRAFFIC_FIELDS: list[FieldSpec] = [
    ("app", "app", str),
    ("protocol", "proto", protocol_name),
    ("src_port", "srcport", to_int),
    ("dest_ip", "dstip", str),
    ("dest_port", "dstport", to_int),
    ("policyid", "policyid", to_int),
    ("vd", "vd", str),
    ("sentbyte", "sentbyte", to_int),
    ("rcvdbyte", "rcvdbyte", to_int),
    ("session_time", "duration", to_int),
]
FORTIGATE_THREAT_FIELDS: list[FieldSpec] = [
    ("threat_name", "attack", str),
    ("threat_category", "threatcat", str),
    ("severity", "severity", str.title),
    ("app", "app", str),
    ("protocol", "proto", protocol_name),
    ("src_port", "srcport", to_int),
    ("dest_port", "dstport", to_int),
    ("policyid", "policyid", to_int),
    ("vd", "vd", str),
]
EXCHANGE_FIELDS: list[FieldSpec] = [
    ("message_id", "MessageId", str),
    ("direction", "Direction", str),
    ("sender", "Sender", str),
    ("recipient", "Recipient", str),
    ("subject", "Subject", str),
    ("attachment_name", "AttachmentName", str),
    ("spam_score", "SpamScore", to_float),
    ("filter_verdict", "Verdict", str),
    ("message_size_kb", "SizeKB", to_int),
]


def unquote(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return ESCAPED_CHAR_PATTERN.sub(r"\1", raw[1:-1])
    return raw


def parse_key_values(text: str) -> dict[str, str]:
    return {key: unquote(value) for key, value in KEY_VALUE_PATTERN.findall(text)}


def pick_fields(raw_fields: dict[str, str], specs: list[FieldSpec]) -> dict[str, Any]:
    """Flat Details in spec order; absent keys are skipped and unconvertible values kept as text."""
    details: dict[str, Any] = {}
    for detail_key, raw_key, convert in specs:
        if (raw_value := raw_fields.get(raw_key)) in (None, ""):
            continue
        try:
            details[detail_key] = convert(raw_value)
        except (ValueError, TypeError):
            details[detail_key] = raw_value
    return details


def generate_event_id(byte_offset: int, line: str) -> str:
    digest = hashlib.sha1(f"{byte_offset}:{line}".encode("utf-8")).hexdigest()
    return f"EVT-{digest[:12].upper()}"


def to_local_isoformat(timestamp: datetime) -> str:
    return timestamp.astimezone().isoformat()


def normalize_ip(raw_ip: str | None) -> str:
    try:
        return str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return NOT_AVAILABLE


def build_cef_fields(
    vendor: str,
    timestamp: datetime,
    source_ip: str | None,
    action: str,
    details: dict,
) -> dict:
    return {
        "Timestamp": to_local_isoformat(timestamp),
        "Vendor": vendor,
        "Source_IP": normalize_ip(source_ip),
        "Action": action.lower(),
        "Details": details,
    }


def http_status_to_action(status_code: int) -> str:
    if status_code in (401, 403):
        return "blocked"
    if 200 <= status_code < 400:
        return "allowed"
    return f"http_{status_code}"


class BoundedKeySet:
    """Thread-safe set that remembers only the most recent `capacity` keys."""

    def __init__(self, capacity: int) -> None:
        self._capacity = capacity
        self._keys: OrderedDict[Hashable, None] = OrderedDict()
        self._lock = threading.Lock()

    def add(self, key: Hashable) -> bool:
        """Return True if the key was not seen before."""
        with self._lock:
            if key in self._keys:
                self._keys.move_to_end(key)
                return False
            self._keys[key] = None
            if len(self._keys) > self._capacity:
                self._keys.popitem(last=False)
            return True

    def snapshot(self) -> frozenset:
        with self._lock:
            return frozenset(self._keys)


warned_lines = BoundedKeySet(WARNED_LINE_MEMORY)


def loggable_line(line: str) -> str:
    """Raw log lines may carry internal IPs, mail addresses and payloads: only a short head may reach the app log."""
    if len(line) <= LOGGED_LINE_MAX_CHARS:
        return line
    return f"{line[:LOGGED_LINE_MAX_CHARS]}...(+{len(line) - LOGGED_LINE_MAX_CHARS} chars)"


def warn_once(byte_offset: int, line: str, message: str, *args: object) -> None:
    """Log a per-line warning only once; the same tail is re-parsed on every poll."""
    if warned_lines.add((byte_offset, hash(line))):
        logger.warning(message, *args)


def read_recent_lines(log_path: Path, max_lines: int) -> list[tuple[int, bytes]]:
    """Return up to `max_lines` complete lines from the end of the file as (byte_offset, raw_bytes).

    - Reads backwards in chunks and never more than MAX_TAIL_READ_BYTES, so a huge file or a
      newline-free blob cannot exhaust memory.
    - A trailing line without a newline is skipped because a writer may still be appending to it.
    - If the file shrinks while being read (truncated/rotated), an empty result is returned and the
      next poll reads the new contents.
    """
    with log_path.open("rb") as log_file:
        file_size = log_file.seek(0, os.SEEK_END)
        read_floor = max(0, file_size - MAX_TAIL_READ_BYTES)
        chunks: list[bytes] = []
        newline_count = 0
        read_start = file_size
        while read_start > read_floor and newline_count <= max_lines:
            chunk_start = max(read_floor, read_start - TAIL_READ_CHUNK_BYTES)
            log_file.seek(chunk_start)
            chunk = log_file.read(read_start - chunk_start)
            if len(chunk) != read_start - chunk_start:
                logger.info("Log file %s changed size during read; skipping this poll", log_path.name)
                return []
            chunks.append(chunk)
            newline_count += chunk.count(b"\n")
            read_start = chunk_start

    buffer = b"".join(reversed(chunks))
    if not buffer.endswith(b"\n"):
        buffer = buffer[: buffer.rfind(b"\n") + 1]

    raw_lines = buffer.split(b"\n")[:-1]
    offsets = []
    cursor = read_start
    for raw_line in raw_lines:
        offsets.append(cursor)
        cursor += len(raw_line) + 1

    is_first_line_partial = read_start > 0
    start_index = 1 if is_first_line_partial else 0
    return list(zip(offsets, raw_lines))[start_index:][-max_lines:]


class LogParser:
    def __init__(self, log_path: Path):
        self.log_path = log_path
        self.vendor_parsers: list[tuple[re.Pattern, Callable[[re.Match], dict]]] = [
            (FORTIGATE_PATTERN, self._parse_fortigate),
            (EXCHANGE_PATTERN, self._parse_exchange),
            (APACHE_PATTERN, self._parse_apache),
        ]

    @staticmethod
    def _parse_fortigate(match: re.Match) -> dict:
        timestamp = datetime.strptime(f"{match['date']} {match['time']}", "%Y-%m-%d %H:%M:%S")
        fields = parse_key_values(match.string)
        raw_action = fields["action"].lower()
        action = FORTIGATE_ACTION_ALIASES.get(raw_action, raw_action)
        is_threat = "attack" in fields or action in BLOCKED_ACTIONS

        details = pick_fields(fields, FORTIGATE_THREAT_FIELDS if is_threat else FORTIGATE_TRAFFIC_FIELDS)
        if is_threat:
            action_reason = FORTIGATE_ACTION_REASONS.get(fields.get("eventtype")) or FORTIGATE_ACTION_REASONS.get(
                fields.get("subtype"), "Policy Block"
            )
            details = {
                **{key: details.pop(key) for key in ("threat_name", "threat_category", "severity") if key in details},
                "action_reason": action_reason,
                **details,
            }
        return build_cef_fields(
            vendor="FortiGate",
            timestamp=timestamp,
            source_ip=fields["srcip"],
            action=action,
            details=details or {"device_name": fields.get("devname", NOT_AVAILABLE)},
        )

    @staticmethod
    def _parse_exchange(match: re.Match) -> dict:
        timestamp = datetime.strptime(match["timestamp"], "%Y-%m-%d %H:%M:%S")
        fields = parse_key_values(match["fields"])
        return build_cef_fields(
            vendor="MS-Exchange",
            timestamp=timestamp,
            source_ip=fields.get("ClientIp"),
            action=fields["Status"],
            details=pick_fields(fields, EXCHANGE_FIELDS),
        )

    @staticmethod
    def _parse_apache(match: re.Match) -> dict:
        timestamp = datetime.strptime(match["timestamp"], "%d/%b/%Y:%H:%M:%S %z")
        status_code = int(match["status"])
        request_line = unquote(match["request"])
        request = REQUEST_LINE_PATTERN.match(request_line)

        details: dict[str, Any] = {
            "method": request["method"] if request else "-",
            "uri": request["uri"] if request else request_line,
            "status_code": status_code,
        }
        if match["size"] is not None:
            details["response_size"] = 0 if match["size"] == "-" else int(match["size"])
        if match["user_agent"] is not None:
            details["user_agent"] = unquote(match["user_agent"])
            details["referer"] = unquote(match["referer"])
        if request and request["protocol"]:
            details["protocol"] = request["protocol"]
        if match["duration_us"] is not None:
            details["response_time_ms"] = round(int(match["duration_us"]) / 1000, 1)
        if match["request_body"] is not None:
            details["request_body"] = unquote(match["request_body"])

        return build_cef_fields(
            vendor="Apache",
            timestamp=timestamp,
            source_ip=match["client_ip"],
            action=http_status_to_action(status_code),
            details=details,
        )

    def parse_line(self, line: str, byte_offset: int) -> dict | None:
        for pattern, parse_match in self.vendor_parsers:
            match = pattern.search(line)
            if not match:
                continue
            try:
                return {"Event_ID": generate_event_id(byte_offset, line), **parse_match(match)}
            except (ValueError, KeyError, TypeError, OverflowError, OSError) as error:
                # OSError/OverflowError: Windows rejects pre-1970 or out-of-range dates in astimezone().
                warn_once(byte_offset, line, "Offset %d: malformed field (%s) -> %r", byte_offset, error, loggable_line(line))
                return None
        warn_once(byte_offset, line, "Offset %d: unknown log format -> %r", byte_offset, loggable_line(line))
        return None

    def _read_lines(self, max_lines: int) -> Iterator[tuple[int, str]]:
        try:
            recent_lines = read_recent_lines(self.log_path, max_lines)
        except FileNotFoundError:
            logger.debug("Log file %s does not exist yet", self.log_path)
            return
        except OSError as error:
            logger.error("Cannot read log file %s: %s", self.log_path, error)
            return

        for byte_offset, raw_line in recent_lines:
            if len(raw_line) > MAX_LINE_BYTES:
                warn_once(byte_offset, "", "Offset %d: line exceeds %d bytes, skipped", byte_offset, MAX_LINE_BYTES)
                continue
            line = raw_line.decode("utf-8", errors="replace").strip().lstrip("\ufeff")
            if line:
                yield byte_offset, line

    def parse_recent(self, max_lines: int = RECENT_LINE_LIMIT) -> list[dict]:
        events = []
        for byte_offset, line in self._read_lines(max_lines):
            try:
                if event := self.parse_line(line, byte_offset):
                    events.append(event)
            except Exception:
                if warned_lines.add((byte_offset, hash(line))):
                    logger.exception("Offset %d: unexpected parser failure -> %r", byte_offset, loggable_line(line))
        return events



class RecentEventsCache:
    """Parsing the recent-log window costs tens of milliseconds and every poll repeats it; reuse the result while the
    file is unchanged (same modification time and size). Events are shared read-only between callers."""

    def __init__(self, log_path: Path):
        self._log_path = log_path
        self._lock = threading.Lock()
        self._signature: tuple[int, int] | None = None
        self._events: list[dict] = []

    def _current_signature(self) -> tuple[int, int] | None:
        try:
            stat = self._log_path.stat()
        except OSError:
            return None
        return stat.st_mtime_ns, stat.st_size

    def get(self) -> list[dict]:
        signature = self._current_signature()
        if signature is None:
            return LogParser(self._log_path).parse_recent()
        with self._lock:
            if signature == self._signature:
                return list(self._events)
        events = LogParser(self._log_path).parse_recent()
        with self._lock:
            self._signature, self._events = signature, events
        return list(events)


recent_events = RecentEventsCache(RAW_LOG_PATH)


def get_correlated_logs_by_ip(ip: str, window_minutes: int = DEFAULT_WINDOW_MINUTES) -> list[dict]:
    """Chronological timeline of every vendor's events from `ip` within `window_minutes` of its latest event.

    Reads the same recent-log window as /api/logs. Never raises: an unreadable or empty log yields [].
    """
    try:
        return collect_correlated_events(recent_events.get(), ip, window_minutes)
    except Exception:
        logger.exception("Correlated log collection failed for %s", ip)
        return []


def collect_analysis_timeline(log_event: dict[str, Any]) -> list[dict]:
    """Timeline that contains the triggering event itself, even if it already left the recent-log window."""
    timeline = get_correlated_logs_by_ip(str(log_event.get("Source_IP", "")))
    try:
        return include_trigger_event(timeline, log_event)
    except Exception:
        logger.exception("Could not merge the triggering event into its timeline")
        return timeline


def compute_metrics(events: list[dict], excluded_alert_ips: frozenset[str], alert_threshold: int) -> dict:
    blocked_events = [event for event in events if event.get("Action") in BLOCKED_ACTIONS]
    blocked_count_by_ip = Counter(
        source_ip
        for event in blocked_events
        if (source_ip := event.get("Source_IP", NOT_AVAILABLE)) != NOT_AVAILABLE
    )
    active_alerts = sum(
        1
        for ip, count in blocked_count_by_ip.items()
        if count >= alert_threshold and ip not in excluded_alert_ips
    )
    return {
        "total_events": len(events),
        "blocked_threats": len(blocked_events),
        "active_alerts": active_alerts,
        "alert_threshold": alert_threshold,
        "window_line_limit": RECENT_LINE_LIMIT,
        "traffic_trend": compute_traffic_trend(events),
    }


def empty_metrics(alert_threshold: int) -> dict:
    return {
        "total_events": 0,
        "blocked_threats": 0,
        "active_alerts": 0,
        "alert_threshold": alert_threshold,
        "window_line_limit": RECENT_LINE_LIMIT,
        "traffic_trend": [],
    }


def compute_traffic_trend(events: list[dict], window_seconds: int = TRAFFIC_TREND_SECONDS) -> list[dict]:
    """Per-second total/blocked counts for the last `window_seconds` complete seconds (zero-filled)."""
    window_end = datetime.now().astimezone().replace(microsecond=0) - timedelta(seconds=1)
    window_start = window_end - timedelta(seconds=window_seconds - 1)

    totals: Counter[datetime] = Counter()
    blocked: Counter[datetime] = Counter()
    for event in events:
        try:
            event_second = datetime.fromisoformat(event["Timestamp"]).replace(microsecond=0)
            if event_second.tzinfo is None:
                event_second = event_second.astimezone()
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            continue
        if not window_start <= event_second <= window_end:
            continue
        totals[event_second] += 1
        if event.get("Action") in BLOCKED_ACTIONS:
            blocked[event_second] += 1

    trend = []
    for offset in range(window_seconds):
        second = window_start + timedelta(seconds=offset)
        trend.append({"time": second.strftime("%H:%M:%S"), "total": totals[second], "blocked": blocked[second]})
    return trend


VendorName = Annotated[str, Field(min_length=1, max_length=32, pattern=r"^[\w .-]+$")]


class BlockIpRequest(BaseModel):
    ip: IPvAnyAddress
    peak_count: int | None = Field(default=None, ge=0, le=1_000_000)
    vendors: list[VendorName] = Field(default_factory=list, max_length=8)

    @field_validator("ip")
    @classmethod
    def reject_non_blockable(cls, ip: ipaddress.IPv4Address | ipaddress.IPv6Address):
        ensure_blockable(ip)
        return ip


MAX_ANALYSIS_LOG_CHARS = 8_000


class ThreatAnalysisRequest(BaseModel):
    log: dict[str, Any]
    # Kept for older clients: the server derives the payload from `log` itself (it must match the cache key).
    payload: str | None = Field(default=None, max_length=4_000)
    auto_block: bool = False

    @field_validator("log")
    @classmethod
    def limit_log_size(cls, log: dict[str, Any]):
        if not log:
            raise ValueError("log must not be empty")
        if len(json.dumps(log, ensure_ascii=False, default=str)) > MAX_ANALYSIS_LOG_CHARS:
            raise ValueError(f"log JSON must be at most {MAX_ANALYSIS_LOG_CHARS} characters")
        return log


def configure_logging() -> None:
    LOG_DIR.mkdir(exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(),
            RotatingFileHandler(
                LOG_DIR / "omnisync.log",
                maxBytes=APP_LOG_MAX_BYTES,
                backupCount=APP_LOG_BACKUP_COUNT,
                encoding="utf-8",
            ),
        ],
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)


configure_logging()
soar_registry = SoarBlockRegistry(SOAR_STORE_PATH)
runtime_config = RuntimeConfigStore(RUNTIME_CONFIG_PATH)
analysis_jobs = AnalysisJobTracker()
analysis_executor = ThreadPoolExecutor(max_workers=MAX_PENDING_JOBS, thread_name_prefix="omnisync-analysis")
ollama_pulls = OllamaPullTracker()

app = FastAPI(title="OmniSync API", version="0.3.0")


@app.exception_handler(RequestValidationError)
async def redact_secret_validation_errors(request: Request, error: RequestValidationError) -> JSONResponse:
    """FastAPI echoes the rejected `input` in its 422 body; a mistyped API key must never be sent back."""
    details = [
        {key: value for key, value in detail.items() if key not in ("input", "ctx")}
        if SECRET_REQUEST_FIELDS.intersection(str(part) for part in detail.get("loc", ()))
        else detail
        for detail in error.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(details)})


# Rejects requests whose Host header is not the local API (DNS rebinding: a hostile site pointing its own name at 127.0.0.1).
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type"],
)


@app.get("/api/logs")
def get_normalized_logs() -> dict:
    events = recent_events.get()
    blocked_ips = soar_registry.snapshot()
    alert_threshold = runtime_config.settings.alert_threshold
    try:
        metrics = compute_metrics(events, blocked_ips, alert_threshold)
    except Exception:
        logger.exception("Metric aggregation failed; serving logs with empty metrics")
        metrics = empty_metrics(alert_threshold)
    blocked_in_window = sorted({event.get("Source_IP") for event in events} & blocked_ips)
    logger.debug("Served %d normalized event(s) from %s", len(events), RAW_LOG_PATH.name)
    return {"logs": events, "metrics": metrics, "blocked_ips": blocked_in_window}


@app.post("/api/response/block-ip")
def block_ip(request: BlockIpRequest) -> dict:
    try:
        record = soar_registry.block(str(request.ip), request.peak_count, request.vendors)
    except AlreadyBlockedError as error:
        logger.info("Duplicate block request rejected for %s (already %s)", error.ip, error.response_id)
        raise HTTPException(
            status_code=409,
            detail=f"이미 차단된 IP입니다: {error.ip} (대응 ID {error.response_id})",
        ) from error
    logger.info("SOAR response %s: %s policy updated for %s", record["response_id"], BLOCK_POLICY, record["ip"])
    return record


@app.delete("/api/soar/block/{ip}")
def unblock_ip(ip: str) -> dict:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError as error:
        raise HTTPException(status_code=400, detail="유효하지 않은 IP 주소입니다.") from error
    try:
        record = soar_registry.unblock(str(address))
    except NotBlockedError as error:
        raise HTTPException(status_code=404, detail=f"차단된 IP가 아닙니다: {error.ip}") from error
    except OSError as error:
        logger.error("Could not persist SOAR unblock for %s: %s", address, error)
        raise HTTPException(status_code=500, detail="차단 해제 내용을 저장하지 못해 변경을 적용하지 않았습니다.") from error
    logger.info("SOAR unblock %s: %s removed from %s policy", record.get("response_id"), record.get("ip"), BLOCK_POLICY)
    return record


@app.get("/api/response/history")
def get_response_history() -> dict:
    return {"history": soar_registry.history()}


UNEXPECTED_ANALYSIS_MESSAGE = "AI 위협 분석 중 알 수 없는 오류가 발생했습니다."
PENDING_MESSAGE = "분석 진행 중입니다. 완료되면 결과가 자동으로 표시됩니다."
QUEUE_FULL_MESSAGE = "AI 분석 대기열이 가득 찼습니다. 잠시 후 다시 시도하세요."


def apply_auto_block(log_event: dict[str, Any], reason: str) -> dict:
    """Run the SOAR block for the event's Source_IP. Never raises: the outcome is reported to the caller."""
    try:
        address = ipaddress.ip_address(str(log_event.get("Source_IP", "")))
        ensure_blockable(address)
    except ValueError:
        return {"action": "skipped", "reason": "차단할 수 없는 Source IP입니다."}

    vendor = log_event.get("Vendor")
    try:
        record = soar_registry.block(str(address), None, [vendor] if isinstance(vendor, str) and vendor else [])
    except AlreadyBlockedError as error:
        return {"action": "already_blocked", "reason": reason, "response_id": error.response_id}
    except Exception:
        logger.exception("Auto-block failed for %s", address)
        return {"action": "failed", "reason": "자동 차단을 실행하지 못했습니다."}

    logger.info("SOAR auto-block %s: %s (%s)", record["response_id"], record["ip"], reason)
    return {"action": "blocked", "reason": reason, "response_id": record["response_id"]}


def completed_analysis_body(
    payload_hash: str, cached: CachedBriefing, served_from_cache: bool, auto_response: dict | None
) -> dict:
    body = {
        "status": "completed",
        "payload_hash": payload_hash,
        "briefing": cached.briefing.model_dump(),
        "context": cached.context.model_dump() if cached.context else None,
        "model": cached.model,
        "provider": cached.provider,
        "masked_item_count": cached.masked_item_count,
        "cached": served_from_cache,
    }
    if auto_response:
        body["response"] = auto_response
    return body


def pending_analysis_body(payload_hash: str, auto_response: dict | None, max_wait_seconds: float | None = None) -> dict:
    body = {"status": "pending", "payload_hash": payload_hash, "message": PENDING_MESSAGE}
    if max_wait_seconds is not None:
        body["max_wait_seconds"] = max_wait_seconds  # slow engines tell the client how long polling may take
    if auto_response:
        body["response"] = auto_response
    return body


def run_analysis_job(
    log_event: dict[str, Any],
    payload_hash: str,
    provider: BaseLLMProvider,
    fast_path_response: dict | None,
    auto_block: bool,
    timeline: list[dict],
) -> None:
    """Slow Path worker (runs on `analysis_executor`). Whatever happens, the job leaves "pending" so that a polling
    client always learns the outcome and the worker slot is released."""
    try:
        record = generate_briefing(log_event, payload_hash, provider, timeline)
        auto_response = fast_path_response
        if auto_response is None and auto_block and (reason := decide_auto_block(log_event, record.briefing.risk_level)):
            auto_response = apply_auto_block(log_event, reason)
        analysis_jobs.mark_done(payload_hash, auto_response)
    except BriefingError as error:
        logger.warning("Background analysis %.12s failed: %s", payload_hash, error.message)
        analysis_jobs.mark_failed(payload_hash, error.status_code, error.message)
    except Exception:
        logger.exception("Background analysis %.12s failed unexpectedly", payload_hash)
        analysis_jobs.mark_failed(payload_hash, 500, UNEXPECTED_ANALYSIS_MESSAGE)
    finally:
        if analysis_jobs.fail_if_pending(payload_hash, 500, UNEXPECTED_ANALYSIS_MESSAGE):
            logger.error("Background analysis %.12s ended without recording an outcome", payload_hash)


def schedule_slow_path(
    log_event: dict[str, Any],
    payload_hash: str,
    provider: BaseLLMProvider,
    fast_path_response: dict | None,
    auto_block: bool,
    timeline: list[dict],
) -> None:
    provider.ensure_ready()
    start_result = analysis_jobs.try_start(payload_hash, provider.max_analysis_seconds)
    if start_result == "full":
        raise BriefingError(429, QUEUE_FULL_MESSAGE)
    if start_result == "started":
        try:
            # Submitted directly (not via BackgroundTasks, which only run after the response was fully sent): a client
            # that disconnects mid-response can no longer leave a job pending that nobody is working on.
            analysis_executor.submit(
                run_analysis_job, log_event, payload_hash, provider, fast_path_response, auto_block, timeline
            )
        except RuntimeError as error:
            logger.error("Could not queue analysis %.12s: %s", payload_hash, error)
            analysis_jobs.fail_if_pending(payload_hash, 503, QUEUE_FULL_MESSAGE)
            raise BriefingError(503, QUEUE_FULL_MESSAGE) from error


def get_llm_provider() -> BaseLLMProvider:
    """FastAPI dependency: the engine currently selected in Settings (read per request, so changes apply at once)."""
    try:
        return create_llm_provider(runtime_config.settings)
    except BriefingError as error:
        raise HTTPException(status_code=error.status_code, detail=error.message) from error


@app.post("/api/analyze-threat")
def analyze_threat_event(
    request: ThreatAnalysisRequest,
    response: Response,
    provider: Annotated[BaseLLMProvider, Depends(get_llm_provider)],
) -> dict:
    try:
        # The analysis key covers the trigger's payload *and* the attacker's multi-vendor timeline: a new stage of
        # the same attack is a cache miss, while a replay of the same incident is a hit.
        timeline = collect_analysis_timeline(request.log)
        payload_hash = scope_key_to_engine(
            generate_analysis_key(generate_payload_hash(request.log), timeline), provider.cache_scope
        )
        cached = find_cached_briefing(payload_hash)
        if cached and not provider.accepts_cached(cached.provider):
            cached = None

        # Fast Path: a cache hit or an obvious target is acted on synchronously, before any AI call.
        auto_response = None
        if request.auto_block and (reason := decide_auto_block(request.log, cached.briefing.risk_level if cached else None)):
            auto_response = apply_auto_block(request.log, reason)
        if cached:
            return completed_analysis_body(payload_hash, cached, True, auto_response)

        # Slow Path: answer "in progress" right away; the selected LLM engine runs after the response is sent.
        try:
            schedule_slow_path(request.log, payload_hash, provider, auto_response, request.auto_block, timeline)
        except BriefingError as error:
            if auto_response is None:
                raise
            return {"status": "analysis_unavailable", "payload_hash": payload_hash, "message": error.message, "response": auto_response}
        response.status_code = 202
        return pending_analysis_body(payload_hash, auto_response, provider.max_analysis_seconds)
    except BriefingError as error:
        raise HTTPException(status_code=error.status_code, detail=error.message) from error
    except HTTPException:
        raise
    except Exception as error:
        logger.exception("Threat analysis request failed unexpectedly")
        raise HTTPException(status_code=500, detail=UNEXPECTED_ANALYSIS_MESSAGE) from error


@app.get("/api/analyze-threat/{payload_hash}")
def get_threat_analysis(payload_hash: Annotated[str, PathParam(pattern=r"^[0-9a-f]{64}$")], response: Response) -> dict:
    job = analysis_jobs.get(payload_hash)
    if job and job.status == "pending":
        response.status_code = 202
        return pending_analysis_body(payload_hash, None)

    cached = find_cached_briefing(payload_hash)
    if cached is None:
        if job and job.status == "failed":
            raise HTTPException(status_code=job.error_status or 500, detail=job.error_message or UNEXPECTED_ANALYSIS_MESSAGE)
        raise HTTPException(status_code=404, detail="분석 결과를 찾을 수 없습니다. 다시 분석을 요청하세요.")
    just_generated = job is not None and job.status == "done"
    return completed_analysis_body(payload_hash, cached, not just_generated, job.response if job else None)


def with_local_llm_info(description: dict) -> dict:
    """Read-only Ollama endpoint/model (from environment variables) so Settings can show what 'Local' means."""
    return {**description, "options": {**description["options"], "local_llm": local_llm_info()}}


@app.get("/api/settings")
def get_runtime_settings() -> dict:
    return with_local_llm_info(runtime_config.describe())


@app.put("/api/settings")
def update_runtime_settings(change: RuntimeSettingsUpdate) -> dict:
    try:
        return with_local_llm_info(runtime_config.update(change))
    except OSError as error:
        logger.error("Could not persist runtime config: %s", error)
        raise HTTPException(status_code=500, detail="설정 파일을 저장하지 못해 변경을 적용하지 않았습니다.") from error


class OllamaPullRequest(BaseModel):
    model: str | None = Field(default=None, pattern=MODEL_NAME_PATTERN.pattern)


def fetch_installed_ollama_models(base_url: str) -> list[str]:
    try:
        return list_installed_models(base_url)
    except OllamaAdminError as error:
        raise HTTPException(status_code=error.status_code, detail=error.message) from error


def ollama_model_body(base_url: str, model: str, installed_models: list[str]) -> dict:
    pull = ollama_pulls.get(model)
    return {
        "base_url": base_url,
        "model": model,
        "installed_models": installed_models,
        "model_installed": is_model_installed(installed_models, model),
        "pull": pull.to_body() if pull else None,
    }


@app.get("/api/ollama/tags")
def get_ollama_tags(model: Annotated[str | None, Query(pattern=MODEL_NAME_PATTERN.pattern)] = None) -> dict:
    """Installed models plus the state of `model` (default: the one saved in Settings), including a running download."""
    base_url = ollama_base_url()
    return ollama_model_body(base_url, model or runtime_config.settings.ollama_model, fetch_installed_ollama_models(base_url))


@app.post("/api/ollama/pull")
def start_ollama_pull(request: OllamaPullRequest, background_tasks: BackgroundTasks, response: Response) -> dict:
    base_url = ollama_base_url()
    model = request.model or runtime_config.settings.ollama_model
    installed_models = fetch_installed_ollama_models(base_url)
    if is_model_installed(installed_models, model):
        return ollama_model_body(base_url, model, installed_models)

    start_result, _ = ollama_pulls.try_start(model)
    if start_result == "full":
        raise HTTPException(status_code=429, detail="이미 여러 모델을 내려받는 중입니다. 완료된 뒤 다시 시도하세요.")
    if start_result == "started":
        background_tasks.add_task(run_pull, base_url, model, ollama_pulls)
    response.status_code = 202
    return ollama_model_body(base_url, model, installed_models)


def print_normalized_logs() -> None:
    events = LogParser(RAW_LOG_PATH).parse_recent()
    print(json.dumps(events, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    print_normalized_logs()
