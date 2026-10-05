"""OmniSync backend API.

Run the API server (from backend/ with the venv activated):
    uvicorn main:app --reload

Run the live log generator in another terminal:
    python log_generator.py

Endpoints:
    GET  http://127.0.0.1:8000/api/logs                -> {"logs": [...], "metrics": {...}}
    POST http://127.0.0.1:8000/api/response/block-ip   -> SOAR response: mark an alert IP as resolved
    GET  http://127.0.0.1:8000/api/response/history    -> SOAR response history (newest first)
    POST http://127.0.0.1:8000/api/analyze-threat      -> Gemini AI threat briefing for one log event
    GET  http://127.0.0.1:8000/docs                    -> Swagger UI

Environment (backend/.env is loaded automatically, see .env.example):
    OMNISYNC_ALLOWED_ORIGINS   comma-separated CORS origins (default: Vite dev server on :5173)
    GEMINI_API_KEY             Google Gemini API key for /api/analyze-threat
    GEMINI_MODEL               Gemini model name (default: gemini-3.5-flash-lite)
"""

import hashlib
import ipaddress
import json
import logging
import os
import re
import threading
import uuid
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Hashable, Iterator
from datetime import datetime, timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, IPvAnyAddress, field_validator

BACKEND_DIR = Path(__file__).resolve().parent
try:
    from dotenv import load_dotenv

    load_dotenv(BACKEND_DIR / ".env")
except ImportError:
    pass

from threat_briefing import BriefingError, analyze_threat  # noqa: E402

LOG_DIR = BACKEND_DIR / "logs"
RAW_LOG_PATH = LOG_DIR / "dummy_raw.log"
RECENT_LINE_LIMIT = 1000
TAIL_READ_CHUNK_BYTES = 64 * 1024
MAX_TAIL_READ_BYTES = 8 * 1024 * 1024
MAX_LINE_BYTES = 16 * 1024
WARNED_LINE_MEMORY = 2048
APP_LOG_MAX_BYTES = 5 * 1024 * 1024
APP_LOG_BACKUP_COUNT = 3
NOT_AVAILABLE = "N/A"
DEFAULT_ALLOWED_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
FRONTEND_ORIGINS = [
    origin.strip()
    for origin in os.getenv("OMNISYNC_ALLOWED_ORIGINS", DEFAULT_ALLOWED_ORIGINS).split(",")
    if origin.strip()
]
BLOCKED_ACTIONS = frozenset({"blocked", "dropped"})
ALERT_BURST_THRESHOLD = 5
TRAFFIC_TREND_SECONDS = 60
MAX_RESOLVED_IPS = 10_000
MAX_RESPONSE_HISTORY = 500
BLOCK_PLAYBOOK = "FortiGate Block IP"
BLOCK_POLICY = "FortiGate"

logger = logging.getLogger("omnisync")

FORTIGATE_PATTERN = re.compile(
    r'date=(?P<date>\d{4}-\d{2}-\d{2})\s+time=(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'devname="(?P<devname>[^"]+)"\s+srcip=(?P<srcip>\d{1,3}(?:\.\d{1,3}){3})\s+'
    r'action=(?P<action>\w+)'
)
EXCHANGE_PATTERN = re.compile(
    r'(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+MS-Exchange:\s+'
    r'Subject="(?P<subject>[^"]*)",\s*Sender="(?P<sender>[^"]*)",\s*Status="(?P<status>[^"]*)"'
)
APACHE_PATTERN = re.compile(
    r'^(?:(?P<client_ip>\d{1,3}(?:\.\d{1,3}){3})\s+.*?)?'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+(?P<protocol>HTTP/[\d.]+)"\s+'
    r'(?P<status>\d{3})'
)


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
        return build_cef_fields(
            vendor="FortiGate",
            timestamp=timestamp,
            source_ip=match["srcip"],
            action=match["action"],
            details={"device_name": match["devname"]},
        )

    @staticmethod
    def _parse_exchange(match: re.Match) -> dict:
        timestamp = datetime.strptime(match["timestamp"], "%Y-%m-%d %H:%M:%S")
        return build_cef_fields(
            vendor="MS-Exchange",
            timestamp=timestamp,
            source_ip=None,
            action=match["status"],
            details={"subject": match["subject"], "sender": match["sender"]},
        )

    @staticmethod
    def _parse_apache(match: re.Match) -> dict:
        timestamp = datetime.strptime(match["timestamp"], "%d/%b/%Y:%H:%M:%S %z")
        status_code = int(match["status"])
        return build_cef_fields(
            vendor="Apache",
            timestamp=timestamp,
            source_ip=match["client_ip"],
            action=http_status_to_action(status_code),
            details={
                "method": match["method"],
                "uri": match["uri"],
                "protocol": match["protocol"],
                "status_code": status_code,
            },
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
                warn_once(byte_offset, line, "Offset %d: malformed field (%s) -> %r", byte_offset, error, line)
                return None
        warn_once(byte_offset, line, "Offset %d: unknown log format -> %r", byte_offset, line)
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
                    logger.exception("Offset %d: unexpected parser failure -> %r", byte_offset, line)
        return events


class ResolvedIpRegistry:
    """In-memory, size-capped store of SOAR responses (reset on server restart).

    `snapshot()` feeds alert exclusion; `history()` keeps an audit trail of each response, newest first.
    """

    def __init__(self, capacity: int = MAX_RESOLVED_IPS, history_limit: int = MAX_RESPONSE_HISTORY) -> None:
        self._ips = BoundedKeySet(capacity)
        self._history: deque[dict] = deque(maxlen=history_limit)
        self._history_lock = threading.Lock()

    def add(self, ip: str, peak_count: int | None = None, vendors: list[str] | None = None) -> dict:
        record = {
            "response_id": f"SOAR-{uuid.uuid4().hex[:10].upper()}",
            "ip": ip,
            "playbook": BLOCK_PLAYBOOK,
            "policy": BLOCK_POLICY,
            "status": "resolved",
            "resolved_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "peak_count": peak_count,
            "vendors": vendors or [],
        }
        self._ips.add(ip)
        with self._history_lock:
            self._history.appendleft(record)
        return record

    def snapshot(self) -> frozenset[str]:
        return self._ips.snapshot()

    def history(self) -> list[dict]:
        with self._history_lock:
            return list(self._history)


resolved_ips = ResolvedIpRegistry()


def compute_metrics(events: list[dict], excluded_alert_ips: frozenset[str]) -> dict:
    blocked_events = [event for event in events if event.get("Action") in BLOCKED_ACTIONS]
    blocked_count_by_ip = Counter(
        source_ip
        for event in blocked_events
        if (source_ip := event.get("Source_IP", NOT_AVAILABLE)) != NOT_AVAILABLE
    )
    active_alerts = sum(
        1
        for ip, count in blocked_count_by_ip.items()
        if count >= ALERT_BURST_THRESHOLD and ip not in excluded_alert_ips
    )
    return {
        "total_events": len(events),
        "blocked_threats": len(blocked_events),
        "active_alerts": active_alerts,
        "alert_threshold": ALERT_BURST_THRESHOLD,
        "window_line_limit": RECENT_LINE_LIMIT,
        "traffic_trend": compute_traffic_trend(events),
    }


def empty_metrics() -> dict:
    return {
        "total_events": 0,
        "blocked_threats": 0,
        "active_alerts": 0,
        "alert_threshold": ALERT_BURST_THRESHOLD,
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
        if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_link_local:
            raise ValueError("loopback, unspecified, multicast, reserved and link-local addresses cannot be blocked")
        return ip


MAX_ANALYSIS_LOG_CHARS = 8_000


class ThreatAnalysisRequest(BaseModel):
    log: dict[str, Any]
    payload: str = Field(min_length=1, max_length=4_000)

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

app = FastAPI(title="OmniSync API", version="0.2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.get("/api/logs")
def get_normalized_logs() -> dict:
    events = LogParser(RAW_LOG_PATH).parse_recent()
    try:
        metrics = compute_metrics(events, resolved_ips.snapshot())
    except Exception:
        logger.exception("Metric aggregation failed; serving logs with empty metrics")
        metrics = empty_metrics()
    logger.debug("Served %d normalized event(s) from %s", len(events), RAW_LOG_PATH.name)
    return {"logs": events, "metrics": metrics}


@app.post("/api/response/block-ip")
def block_ip(request: BlockIpRequest) -> dict:
    record = resolved_ips.add(str(request.ip), request.peak_count, request.vendors)
    logger.info("SOAR response %s: %s policy updated for %s", record["response_id"], BLOCK_POLICY, record["ip"])
    return record


@app.get("/api/response/history")
def get_response_history() -> dict:
    return {"history": resolved_ips.history()}


@app.post("/api/analyze-threat")
def analyze_threat_event(request: ThreatAnalysisRequest) -> dict:
    try:
        return analyze_threat(request.log, request.payload)
    except BriefingError as error:
        raise HTTPException(status_code=error.status_code, detail=error.message) from error
    except Exception as error:
        logger.exception("Threat briefing failed unexpectedly")
        raise HTTPException(status_code=500, detail="AI 위협 분석 중 알 수 없는 오류가 발생했습니다.") from error


def print_normalized_logs() -> None:
    events = LogParser(RAW_LOG_PATH).parse_recent()
    print(json.dumps(events, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    print_normalized_logs()
