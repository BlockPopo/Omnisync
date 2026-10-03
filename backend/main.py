"""OmniSync backend API.

Run the API server (from backend/ with the venv activated):
    uvicorn main:app --reload

Run the live log generator in another terminal:
    python log_generator.py

Endpoints:
    GET http://127.0.0.1:8000/api/logs  -> normalized CEF events (most recent lines only)
    GET http://127.0.0.1:8000/docs      -> Swagger UI
"""

import hashlib
import json
import logging
import os
import re
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

LOG_DIR = Path(__file__).resolve().parent / "logs"
RAW_LOG_PATH = LOG_DIR / "dummy_raw.log"
RECENT_LINE_LIMIT = 300
TAIL_READ_CHUNK_BYTES = 64 * 1024
NOT_AVAILABLE = "N/A"
FRONTEND_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]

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
        "Source_IP": source_ip or NOT_AVAILABLE,
        "Action": action.lower(),
        "Details": details,
    }


def http_status_to_action(status_code: int) -> str:
    if status_code in (401, 403):
        return "blocked"
    if 200 <= status_code < 400:
        return "allowed"
    return f"http_{status_code}"


def read_recent_lines(log_path: Path, max_lines: int) -> list[tuple[int, str]]:
    """Return up to `max_lines` complete lines from the end of the file as (byte_offset, text).

    A trailing line without a newline is skipped because a writer may still be appending to it.
    """
    with log_path.open("rb") as log_file:
        file_size = log_file.seek(0, os.SEEK_END)
        buffer = b""
        read_start = file_size
        while read_start > 0 and buffer.count(b"\n") <= max_lines:
            read_start = max(0, read_start - TAIL_READ_CHUNK_BYTES)
            log_file.seek(read_start)
            buffer = log_file.read(file_size - read_start)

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
    recent = list(zip(offsets, raw_lines))[start_index:][-max_lines:]
    return [(offset, raw_line.decode("utf-8", errors="replace")) for offset, raw_line in recent]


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
            except (ValueError, KeyError, TypeError) as error:
                logger.warning("Offset %d: malformed field (%s) -> %r", byte_offset, error, line)
                return None
        logger.warning("Offset %d: unknown log format -> %r", byte_offset, line)
        return None

    def _read_lines(self, max_lines: int) -> Iterator[tuple[int, str]]:
        try:
            for byte_offset, raw_line in read_recent_lines(self.log_path, max_lines):
                if stripped := raw_line.strip().lstrip("\ufeff"):
                    yield byte_offset, stripped
        except OSError as error:
            logger.error("Cannot read log file %s: %s", self.log_path, error)

    def parse_recent(self, max_lines: int = RECENT_LINE_LIMIT) -> list[dict]:
        events = []
        for byte_offset, line in self._read_lines(max_lines):
            try:
                if event := self.parse_line(line, byte_offset):
                    events.append(event)
            except Exception:
                logger.exception("Offset %d: unexpected parser failure -> %r", byte_offset, line)
        return events


def configure_logging() -> None:
    LOG_DIR.mkdir(exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(LOG_DIR / "omnisync.log", encoding="utf-8"),
        ],
    )


configure_logging()

app = FastAPI(title="OmniSync API", version="0.2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_methods=["GET"],
    allow_headers=["*"],
)


@app.get("/api/logs")
def get_normalized_logs() -> list[dict]:
    events = LogParser(RAW_LOG_PATH).parse_recent()
    logger.debug("Served %d normalized event(s) from %s", len(events), RAW_LOG_PATH.name)
    return events


def print_normalized_logs() -> None:
    events = LogParser(RAW_LOG_PATH).parse_recent()
    print(json.dumps(events, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    print_normalized_logs()
