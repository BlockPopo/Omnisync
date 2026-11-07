"""OmniSync incident log shipper (demo player).

Replays a prepared incident scenario line by line into the log file watched by the API,
with a random 0.1-1.5s delay per line so it looks like live traffic on the dashboard.

By default each line's timestamp is rewritten to the moment it is shipped, so the events land
inside the dashboard's real-time window (traffic chart, alert first/last seen). Use
--keep-timestamps to ship the original timestamps untouched.

Usage (from backend/ with the venv activated):
    python incident_shipper.py
    python incident_shipper.py --loop --min-delay 0.2 --max-delay 0.8
    python incident_shipper.py --source logs/other_scenario.log --keep-timestamps
Lines that are blank or start with '#' in the scenario file are skipped.
Stop with Ctrl+C.
"""

import argparse
import os
import random
import re
import sys
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

LOG_DIR = Path(__file__).resolve().parent / "logs"
DEFAULT_SOURCE_PATH = LOG_DIR / "real_incident_scenario.log"
DEFAULT_TARGET_PATH = LOG_DIR / "dummy_raw.log"
DEFAULT_MIN_DELAY_SECONDS = 0.1
DEFAULT_MAX_DELAY_SECONDS = 1.5
PREVIEW_LENGTH = 72
COMMENT_PREFIX = "#"

FORTIGATE_TIME_PATTERN = re.compile(r"date=\d{4}-\d{2}-\d{2}\s+time=\d{2}:\d{2}:\d{2}")
EXCHANGE_TIME_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?=\s+MS-Exchange:)")
APACHE_TIME_PATTERN = re.compile(r"\[\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\]")
THREAT_PATTERN = re.compile(
    r'\baction="?(?:blocked|dropped|deny)\b|\bStatus="(?:Dropped|Quarantined)"|HTTP/[\d.]+"\s+(?:401|403)\b', re.IGNORECASE
)
KEY_VALUE_PATTERN = re.compile(r'(\w+)=(?:"((?:[^"\\]|\\.)*)"|(\S+))')
APACHE_SUMMARY_PATTERN = re.compile(r'^(?P<ip>\S+) .*?"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3})(?: \S+ "(?:[^"\\]|\\.)*" "(?P<agent>[^"/ ]*))?')


class Style:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    ON_RED = "\033[41m"


def enable_ansi_colors() -> bool:
    if os.getenv("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        stdout_handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(stdout_handle, ctypes.byref(mode)):
            return False
        enable_virtual_terminal_processing = 0x0004
        return bool(kernel32.SetConsoleMode(stdout_handle, mode.value | enable_virtual_terminal_processing))
    except (AttributeError, OSError):
        return False


USE_COLOR = enable_ansi_colors()


def paint(text: str, *styles: str) -> str:
    return f"{''.join(styles)}{text}{Style.RESET}" if USE_COLOR else text


VENDOR_STYLES = {
    "FortiGate": (Style.CYAN,),
    "MS-Exchange": (Style.YELLOW,),
    "Apache": (Style.MAGENTA,),
    "Unknown": (Style.DIM,),
}


def detect_vendor(line: str) -> str:
    if 'devname="FortiGate"' in line or FORTIGATE_TIME_PATTERN.search(line):
        return "FortiGate"
    if "MS-Exchange:" in line:
        return "MS-Exchange"
    if APACHE_TIME_PATTERN.search(line):
        return "Apache"
    return "Unknown"


def retime_line(line: str, now: datetime) -> str:
    local_now = now.astimezone()
    line = FORTIGATE_TIME_PATTERN.sub(lambda _: f"date={now:%Y-%m-%d} time={now:%H:%M:%S}", line, count=1)
    line = EXCHANGE_TIME_PATTERN.sub(lambda _: f"{now:%Y-%m-%d %H:%M:%S}", line, count=1)
    return APACHE_TIME_PATTERN.sub(lambda _: local_now.strftime("[%d/%b/%Y:%H:%M:%S %z]"), line, count=1)


def load_scenario(source_path: Path) -> list[str]:
    raw_text = source_path.read_text(encoding="utf-8-sig", errors="replace")
    return [
        stripped
        for line in raw_text.splitlines()
        if (stripped := line.strip()) and not stripped.startswith(COMMENT_PREFIX)
    ]


def append_line(target_path: Path, line: str) -> None:
    with target_path.open("a", encoding="utf-8", newline="\n") as log_file:
        log_file.write(f"{line}\n")


def key_values(line: str) -> dict[str, str]:
    return {key: quoted or bare for key, quoted, bare in KEY_VALUE_PATTERN.findall(line)}


def summarize(line: str, vendor: str) -> str:
    """One-glance summary of the long native log line for the presenter's terminal."""
    if vendor == "FortiGate":
        fields = key_values(line)
        verdict = fields.get("attack") or fields.get("app", "")
        return f"{fields.get('srcip')} -> {fields.get('dstip')}:{fields.get('dstport')} {fields.get('action')} {verdict}"
    if vendor == "MS-Exchange":
        fields = key_values(line)
        return f"{fields.get('Status')} {fields.get('Sender')} \"{fields.get('Subject')}\" {fields.get('AttachmentName', '')}"
    if vendor == "Apache" and (match := APACHE_SUMMARY_PATTERN.search(line)):
        return f"{match['ip']} \"{match['request']}\" {match['status']} {match['agent'] or ''}"
    return line


def preview(line: str, vendor: str) -> str:
    try:
        summary = summarize(line, vendor).strip()
    except (KeyError, TypeError, ValueError):
        summary = line
    return summary if len(summary) <= PREVIEW_LENGTH else f"{summary[:PREVIEW_LENGTH - 3]}..."


def format_stream_line(position: int, total: int, line: str, delay: float) -> str:
    vendor = detect_vendor(line)
    is_threat = bool(THREAT_PATTERN.search(line))
    counter = paint(f"[{position:>{len(str(total))}}/{total}]", Style.DIM)
    clock = paint(datetime.now().strftime("%H:%M:%S"), Style.DIM)
    vendor_tag = paint(f"{vendor:<11}", Style.BOLD, *VENDOR_STYLES[vendor])
    threat_tag = paint(" THREAT ", Style.BOLD, Style.WHITE, Style.ON_RED) if is_threat else paint("  OK    ", Style.GREEN)
    body = paint(preview(line, vendor), Style.RED if is_threat else Style.WHITE)
    next_delay = paint(f"+{delay:.2f}s", Style.DIM)
    return f"{clock} {counter} {paint('Streaming:', Style.BOLD, Style.CYAN)} {vendor_tag} {threat_tag} {body} {next_delay}"


def print_banner(source_path: Path, target_path: Path, line_count: int, args: argparse.Namespace) -> None:
    rule = paint("═" * 78, Style.CYAN)
    print(rule)
    print(paint("  OmniSync Incident Shipper", Style.BOLD, Style.CYAN) + paint("  ·  live incident replay", Style.DIM))
    print(rule)
    print(f"  {paint('source', Style.DIM)}  {source_path}  ({line_count} lines)")
    print(f"  {paint('target', Style.DIM)}  {target_path}")
    print(f"  {paint('delay ', Style.DIM)}  {args.min_delay:.1f}s ~ {args.max_delay:.1f}s per line")
    timestamp_mode = "original timestamps" if args.keep_timestamps else "re-timed to now"
    print(f"  {paint('mode  ', Style.DIM)}  {timestamp_mode}{' · loop' if args.loop else ''}")
    print(rule)


def iterate_scenario(lines: list[str], loop: bool) -> Iterator[tuple[int, int, str]]:
    round_number = 1
    while True:
        for position, line in enumerate(lines, start=1):
            yield round_number, position, line
        if not loop:
            return
        round_number += 1


def stream(lines: list[str], target_path: Path, args: argparse.Namespace) -> tuple[int, int]:
    shipped = threats = 0
    current_round = 1
    try:
        for round_number, position, line in iterate_scenario(lines, args.loop):
            if round_number != current_round:
                current_round = round_number
                print(paint(f"  ↻ scenario round {round_number}", Style.BOLD, Style.MAGENTA))

            outgoing = line if args.keep_timestamps else retime_line(line, datetime.now())
            delay = random.uniform(args.min_delay, args.max_delay)
            try:
                append_line(target_path, outgoing)
            except OSError as error:
                print(paint(f"  ! write failed ({error}); skipping line {position}", Style.YELLOW))
            else:
                shipped += 1
                threats += bool(THREAT_PATTERN.search(outgoing))
                print(format_stream_line(position, len(lines), outgoing, delay), flush=True)
            time.sleep(delay)
    except KeyboardInterrupt:
        print(paint("\n  ■ interrupted by user", Style.YELLOW))
    return shipped, threats


def positive_seconds(value: str) -> float:
    seconds = float(value)
    if seconds < 0:
        raise argparse.ArgumentTypeError("delay must be >= 0")
    return seconds


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Stream an incident scenario into the OmniSync raw log.")
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE_PATH, help="scenario log to replay")
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET_PATH, help="raw log watched by the API")
    parser.add_argument("--min-delay", type=positive_seconds, default=DEFAULT_MIN_DELAY_SECONDS)
    parser.add_argument("--max-delay", type=positive_seconds, default=DEFAULT_MAX_DELAY_SECONDS)
    parser.add_argument("--loop", action="store_true", help="repeat the scenario until Ctrl+C")
    parser.add_argument("--keep-timestamps", action="store_true", help="do not rewrite timestamps to now")
    args = parser.parse_args()
    if args.min_delay > args.max_delay:
        parser.error("--min-delay must not exceed --max-delay")
    return args


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    args = parse_args()

    try:
        lines = load_scenario(args.source)
    except FileNotFoundError:
        print(paint(f"Scenario file not found: {args.source}", Style.RED))
        return 1
    except OSError as error:
        print(paint(f"Cannot read scenario file {args.source}: {error}", Style.RED))
        return 1
    if not lines:
        print(paint(f"Scenario file is empty: {args.source}", Style.YELLOW))
        return 1

    args.target.parent.mkdir(parents=True, exist_ok=True)
    print_banner(args.source, args.target, len(lines), args)
    started_at = time.monotonic()
    shipped, threats = stream(lines, args.target, args)
    elapsed = time.monotonic() - started_at
    print(paint("─" * 78, Style.CYAN))
    print(f"  {paint('done', Style.BOLD, Style.GREEN)}  shipped {shipped} lines ({threats} threats) in {elapsed:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
