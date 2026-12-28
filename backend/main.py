import json, sqlite3, sys
from .parser import parse_line
from .engine import detect

FIELDS = ["timestamp", "source", "host", "user", "src_ip", "event_type", "outcome", "raw_log"]

def main(path):
    with open(path, errors="replace") as f:
        events = [e for e in map(parse_line, f) if e]
    db = sqlite3.connect("sentinelx.db")
    db.execute(f"CREATE TABLE IF NOT EXISTS events ({','.join(FIELDS)}, UNIQUE(raw_log, timestamp))")
    db.executemany(f"INSERT OR IGNORE INTO events VALUES ({','.join('?' * len(FIELDS))})",
                   [[e[k] for k in FIELDS] for e in events])
    db.commit()
    with open("rules/brute_force.json") as f:
        rule = json.load(f)
    print(f"Parsed events: {len(events)}")
    for alert in detect(events, rule):
        print("ALERT:", json.dumps(alert))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "sample-logs/auth.log")
