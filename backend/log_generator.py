"""OmniSync live log generator.

Appends 3-7 heterogeneous raw logs (FortiGate / MS-Exchange / Apache) per second to
logs/dummy_raw.log, occasionally injecting brute-force bursts from known malicious IPs.

Usage (from backend/ with the venv activated):
    python log_generator.py
Stop with Ctrl+C.
"""

import random
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

RAW_LOG_PATH = Path(__file__).resolve().parent / "logs" / "dummy_raw.log"

TICK_SECONDS = 1.0
LOGS_PER_TICK = (3, 7)
BURST_START_PROBABILITY = 0.12
BURST_DURATION_TICKS = (3, 6)
BURST_LOGS_PER_TICK = (2, 4)

MALICIOUS_IPS = [
    "192.168.1.100",
    "185.220.101.45",
    "91.240.118.172",
    "45.155.205.233",
    "222.186.15.101",
    "61.177.172.140",
]
ATTACK_URIS = [
    "/wp-login.php",
    "/admin/config.php",
    "/.env",
    "/search.php?q=<script>document.cookie</script>",
    "/index.php?id=1'%20OR%20'1'='1",
    "/cgi-bin/../../../../etc/passwd",
]
BENIGN_URIS = ["/", "/index.html", "/products", "/api/v1/health", "/static/app.js", "/login"]
MAIL_SUBJECTS = ["Weekly Report", "Meeting Notes", "Invoice #4821", "Project Update", "Lunch?"]
PHISHING_SUBJECTS = ["Urgent", "Password Expired", "Invoice Overdue - Action Required", "Verify Your Account"]
MAIL_DOMAINS = ["partner.co.kr", "omnisync.io", "vendor.com", "gmail.com"]
PHISHING_SENDERS = ["malware@attacker.com", "it-support@micr0soft-login.com", "billing@paypa1-secure.net"]


@dataclass
class AttackBurst:
    source_ip: str
    remaining_ticks: int


def random_public_ip() -> str:
    return f"{random.randint(11, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def fortigate_log(now: datetime, source_ip: str, action: str) -> str:
    return (
        f'date={now:%Y-%m-%d} time={now:%H:%M:%S} devname="FortiGate" '
        f"srcip={source_ip} action={action}"
    )


def apache_log(now: datetime, source_ip: str, uri: str, status_code: int) -> str:
    request_time = now.astimezone().strftime("%d/%b/%Y:%H:%M:%S %z")
    return f'{source_ip} - - [{request_time}] "GET {uri} HTTP/1.1" {status_code}'


def exchange_log(now: datetime, subject: str, sender: str, status: str) -> str:
    return f'{now:%Y-%m-%d %H:%M:%S} MS-Exchange: Subject="{subject}", Sender="{sender}", Status="{status}"'


def benign_fortigate_log(now: datetime) -> str:
    action = random.choices(["allowed", "blocked"], weights=[85, 15])[0]
    return fortigate_log(now, random_public_ip(), action)


def benign_apache_log(now: datetime) -> str:
    status_code = random.choices([200, 304, 404, 403], weights=[75, 10, 12, 3])[0]
    return apache_log(now, random_public_ip(), random.choice(BENIGN_URIS), status_code)


def benign_exchange_log(now: datetime) -> str:
    if random.random() < 0.1:
        return exchange_log(now, random.choice(PHISHING_SUBJECTS), random.choice(PHISHING_SENDERS), "Dropped")
    sender = f"user{random.randint(1, 99)}@{random.choice(MAIL_DOMAINS)}"
    return exchange_log(now, random.choice(MAIL_SUBJECTS), sender, "Delivered")


BENIGN_LOG_FACTORIES = [benign_fortigate_log, benign_apache_log, benign_exchange_log]


def attack_log(now: datetime, source_ip: str) -> str:
    if random.random() < 0.5:
        return fortigate_log(now, source_ip, "blocked")
    return apache_log(now, source_ip, random.choice(ATTACK_URIS), 403)


def maybe_start_burst(active_bursts: list[AttackBurst]) -> AttackBurst | None:
    if random.random() >= BURST_START_PROBABILITY:
        return None
    busy_ips = {burst.source_ip for burst in active_bursts}
    candidates = [ip for ip in MALICIOUS_IPS if ip not in busy_ips]
    if not candidates:
        return None
    return AttackBurst(random.choice(candidates), random.randint(*BURST_DURATION_TICKS))


def generate_tick(now: datetime, active_bursts: list[AttackBurst]) -> list[str]:
    total_logs = random.randint(*LOGS_PER_TICK)
    lines = []
    for burst in active_bursts:
        burst_count = min(random.randint(*BURST_LOGS_PER_TICK), total_logs - len(lines))
        lines.extend(attack_log(now, burst.source_ip) for _ in range(burst_count))
        burst.remaining_ticks -= 1
    while len(lines) < total_logs:
        lines.append(random.choice(BENIGN_LOG_FACTORIES)(now))
    random.shuffle(lines)
    return lines


def append_lines(lines: list[str]) -> None:
    with RAW_LOG_PATH.open("a", encoding="utf-8", newline="\n") as log_file:
        log_file.write("".join(f"{line}\n" for line in lines))


def run() -> None:
    RAW_LOG_PATH.parent.mkdir(exist_ok=True)
    active_bursts: list[AttackBurst] = []
    print(f"[generator] writing to {RAW_LOG_PATH} (Ctrl+C to stop)")

    while True:
        tick_started = time.monotonic()
        now = datetime.now()

        if new_burst := maybe_start_burst(active_bursts):
            active_bursts.append(new_burst)
            print(f"[generator] {now:%H:%M:%S} attack burst started from {new_burst.source_ip}")

        try:
            lines = generate_tick(now, active_bursts)
            append_lines(lines)
            print(f"[generator] {now:%H:%M:%S} +{len(lines)} logs")
        except OSError as error:
            print(f"[generator] write failed, retrying next tick: {error}")

        active_bursts = [burst for burst in active_bursts if burst.remaining_ticks > 0]
        time.sleep(max(0.0, TICK_SECONDS - (time.monotonic() - tick_started)))


if __name__ == "__main__":
    try:
        run()
    except KeyboardInterrupt:
        print("\n[generator] stopped")
