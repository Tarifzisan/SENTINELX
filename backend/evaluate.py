"""Measure parser and rules on a log file: python -m backend.evaluate FILE"""
import re, sys
from collections import Counter
from .correlate import correlate
from .engine import detect_all, load_rules
from .parser import parse_events

def evaluate(lines):
    events = [e for line in lines for e in parse_events(line)]
    alerts = detect_all(events, load_rules())
    failures = Counter(e["src_ip"] for e in events if e["outcome"] == "failure")
    alerted = {a["src_ip"] for a in alerts}
    return {
        "lines": len(lines),
        "login_events": len(events),
        "failed_logins": sum(failures.values()),
        "successful_logins": len(events) - sum(failures.values()),
        "source_ips_with_failures": len(failures),
        "source_ips_alerted": len(alerted & set(failures)),
        "failed_logins_from_alerted_ips": sum(failures[ip] for ip in alerted),
        "alerts": len(alerts),
        "incidents": len(correlate(events, alerts)),
    }

if __name__ == "__main__":
    with open(sys.argv[1], errors="replace") as f:
        for name, value in evaluate(f.read().splitlines()).items():
            print(f"{name}: {value}")
