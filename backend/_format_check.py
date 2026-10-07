import json
import logging
import random
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path

import log_generator as g
import main

warnings = []
logging.getLogger("omnisync").addHandler(type("H", (logging.Handler,), {"emit": lambda self, r: warnings.append(r.getMessage())})())

random.seed(7)
bursts = [g.AttackBurst("185.220.101.45", 50)]
lines = []
for _ in range(400):
    lines.extend(g.generate_tick(datetime.now(), bursts))
    bursts = [b for b in bursts if b.remaining_ticks > 0] or [g.AttackBurst("45.155.205.233", 50)]

scenario = [l for l in (main.LOG_DIR / "real_incident_scenario.log").read_text(encoding="utf-8").splitlines() if l and not l.startswith("#")]
legacy = [
    'date=2026-09-28 time=02:15:04 devname="FortiGate" srcip=203.0.113.66 action=blocked',
    '2026-09-28 02:13:05 MS-Exchange: Subject="Password Expired", Sender="it@x.com", Status="Dropped"',
    '198.51.100.23 - - [28/Sep/2026:02:14:11 +0900] "GET /.env HTTP/1.1" 404',
    "garbage line that matches nothing",
    'date=2026-09-28 time=02:15:04 devname="FG" srcip=1.2.3.4',
]

path = Path(tempfile.mkdtemp()) / "raw.log"
path.write_text("\n".join(lines + scenario + legacy) + "\n", encoding="utf-8")
events = main.LogParser(path).parse_recent(max_lines=10_000)

print("lines", len(lines) + len(scenario) + len(legacy), "events", len(events), "warnings", len(warnings))
for w in warnings:
    print("  warn:", w[:140])
field_counts = Counter((e["Vendor"], e["Action"], len(e["Details"])) for e in events)
for key, count in sorted(field_counts.items()):
    print(" ", key, count)
print("max details json chars:", max(len(json.dumps(e["Details"], ensure_ascii=False)) for e in events))
print("nested:", any(isinstance(v, (dict, list)) for e in events for v in e["Details"].values()))
print("vendor mix:", Counter(e["Vendor"] for e in events))
print("actions:", Counter(e["Action"] for e in events))

print("\n--- scenario events ---")
for event in events[len(lines): len(lines) + len(scenario)]:
    print(event["Vendor"], event["Source_IP"], event["Action"], json.dumps(event["Details"], ensure_ascii=False))
print("\n--- legacy ---")
for event in events[len(lines) + len(scenario):]:
    print(event["Vendor"], event["Action"], event["Details"])
print("scenario 203.0.113.66 counted:", sum(1 for e in events[len(lines):len(lines) + len(scenario)] if e["Source_IP"] == "203.0.113.66" and e["Action"] in main.BLOCKED_ACTIONS))
