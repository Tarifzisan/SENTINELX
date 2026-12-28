import json, sqlite3, sys
from .parser import parse_events
from .engine import detect_all, load_rules

FIELDS = ["timestamp", "source", "host", "user", "src_ip", "event_type", "outcome", "raw_log"]

def main(path):
    with open(path, errors="replace") as f:
        events = [e for line in f for e in parse_events(line)]
    db = sqlite3.connect("sentinelx.db")
    db.execute(f"CREATE TABLE IF NOT EXISTS events ({','.join(FIELDS)}, UNIQUE(raw_log, timestamp))")
    db.executemany(f"INSERT OR IGNORE INTO events VALUES ({','.join('?' * len(FIELDS))})",
                   [[e[k] for k in FIELDS] for e in events])
    db.commit()
    print(f"Parsed events: {len(events)}")
    for alert in detect_all(events, load_rules()):
        print("ALERT:", json.dumps(alert))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "sample-logs/auth.log")
