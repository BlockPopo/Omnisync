"""OmniSync backend API.

Run the API server (from backend/ with the venv activated):
    uvicorn main:app --reload

Endpoints:
    GET http://127.0.0.1:8000/api/logs  -> normalized CEF events
    GET http://127.0.0.1:8000/docs      -> Swagger UI
"""

import json
import logging
import re
import uuid
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

LOG_DIR = Path(__file__).resolve().parent / "logs"
RAW_LOG_PATH = LOG_DIR / "dummy_raw.log"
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


def generate_event_id() -> str:
    return f"EVT-{uuid.uuid4().hex[:12].upper()}"


def build_cef_event(
    vendor: str,
    timestamp: str,
    source_ip: str | None,
    action: str,
    details: dict,
) -> dict:
    return {
        "Event_ID": generate_event_id(),
        "Timestamp": timestamp,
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
        return build_cef_event(
            vendor="FortiGate",
            timestamp=timestamp.isoformat(),
            source_ip=match["srcip"],
            action=match["action"],
            details={"device_name": match["devname"]},
        )

    @staticmethod
    def _parse_exchange(match: re.Match) -> dict:
        timestamp = datetime.strptime(match["timestamp"], "%Y-%m-%d %H:%M:%S")
        return build_cef_event(
            vendor="MS-Exchange",
            timestamp=timestamp.isoformat(),
            source_ip=None,
            action=match["status"],
            details={"subject": match["subject"], "sender": match["sender"]},
        )

    @staticmethod
    def _parse_apache(match: re.Match) -> dict:
        timestamp = datetime.strptime(match["timestamp"], "%d/%b/%Y:%H:%M:%S %z")
        status_code = int(match["status"])
        return build_cef_event(
            vendor="Apache",
            timestamp=timestamp.isoformat(),
            source_ip=match["client_ip"],
            action=http_status_to_action(status_code),
            details={
                "method": match["method"],
                "uri": match["uri"],
                "protocol": match["protocol"],
                "status_code": status_code,
            },
        )

    def parse_line(self, line: str, line_number: int) -> dict | None:
        for pattern, parse_match in self.vendor_parsers:
            match = pattern.search(line)
            if not match:
                continue
            try:
                return parse_match(match)
            except (ValueError, KeyError, TypeError) as error:
                logger.warning("Line %d: malformed field (%s) -> %r", line_number, error, line)
                return None
        logger.warning("Line %d: unknown log format -> %r", line_number, line)
        return None

    def _read_lines(self) -> Iterator[tuple[int, str]]:
        try:
            with self.log_path.open(encoding="utf-8-sig", errors="replace") as log_file:
                for line_number, raw_line in enumerate(log_file, start=1):
                    if stripped := raw_line.strip():
                        yield line_number, stripped
        except OSError as error:
            logger.error("Cannot read log file %s: %s", self.log_path, error)

    def parse_file(self) -> list[dict]:
        events = []
        for line_number, line in self._read_lines():
            try:
                if event := self.parse_line(line, line_number):
                    events.append(event)
            except Exception:
                logger.exception("Line %d: unexpected parser failure -> %r", line_number, line)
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

app = FastAPI(title="OmniSync API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_methods=["GET"],
    allow_headers=["*"],
)


@app.get("/api/logs")
def get_normalized_logs() -> list[dict]:
    events = LogParser(RAW_LOG_PATH).parse_file()
    logger.info("Served %d normalized event(s) from %s", len(events), RAW_LOG_PATH.name)
    return events


def print_normalized_logs() -> None:
    events = LogParser(RAW_LOG_PATH).parse_file()
    print(json.dumps(events, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    print_normalized_logs()
