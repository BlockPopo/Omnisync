import random
from datetime import datetime

import log_generator as g

random.seed(20260928)


def at(clock: str) -> datetime:
    return datetime.strptime(f"2026-09-28 {clock}", "%Y-%m-%d %H:%M:%S")


ATTACKER = "203.0.113.66"
sqli, _, _, traversal, wp_login, _, _ = g.WAF_BLOCKED_ATTACKS

lines = [
    "# OmniSync incident scenario: phishing -> recon -> web attack burst -> infected host C2 beacon",
    "# Blank lines and lines starting with '#' are skipped by incident_shipper.py",
]
lines.append(g.exchange_log(at("02:13:05"), {
    "MessageId": "<9F3A1C7E52B84D06A1E2C3F4@paypal-update-info.com>", "Direction": "Inbound", "ClientIp": "185.234.219.44",
    "Sender": "admin@paypal-update-info.com", "Recipient": "s.park@omnisync.io", "Subject": "Urgent: Password Expiry",
    "AttachmentName": "Account_Verify.html", "SpamScore": "9.4", "Verdict": "Phish", "SizeKB": 48, "Status": "Quarantined",
}))
lines.append(g.exchange_log(at("02:13:41"), {
    "MessageId": "<4D7E21B90C3A45F8B6D1E0A2@invoice-docusign.net>", "Direction": "Inbound", "ClientIp": "193.42.33.17",
    "Sender": "billing@invoice-docusign.net", "Recipient": "j.kim@omnisync.io", "Subject": "Invoice #9921",
    "AttachmentName": "report.xlsm", "SpamScore": "4.8", "Verdict": "Suspicious", "SizeKB": 212, "Status": "Delivered",
}))
lines.append(g.apache_attack_log(at("02:14:11"), "198.51.100.23", g.WebAttack("GET", "/.env", 404, "requests")))
lines.append(g.apache_attack_log(at("02:15:02"), ATTACKER, sqli))
lines.append(g.fortigate_ips_log(at("02:15:04"), ATTACKER, sqli.signature))
lines.append(g.apache_attack_log(at("02:15:07"), ATTACKER, wp_login))
lines.append(g.fortigate_ips_log(at("02:15:09"), ATTACKER, wp_login.signature))
lines.append(g.apache_attack_log(at("02:15:12"), ATTACKER, traversal))
lines.append(g.fortigate_ips_log(at("02:15:15"), ATTACKER, traversal.signature))
lines.append(g.fortigate_traffic_log(at("02:16:30"), "10.20.30.40", g.OUTBOUND_PROFILES[0]))
lines.append(g.fortigate_botnet_log(at("02:16:42"), "10.20.30.40"))

(g.RAW_LOG_PATH.parent / "real_incident_scenario.log").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
print("\n".join(lines))
