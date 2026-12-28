import json
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

RULES = Path(__file__).resolve().parent.parent / "rules"

def load_rules():
    return [json.loads(p.read_text()) for p in sorted(RULES.glob("*.json"))]

def detect_all(events, rules):
    """A "fallback" rule stays quiet when another rule already caught the same IP at the same time."""
    main = [a for r in rules if not r.get("fallback") for a in detect(events, r)]
    def covered(x):
        return any(m["outcome"] == x["outcome"] and m["src_ip"] == x["src_ip"]
                   and m["first_seen"] <= x["last_seen"] and x["first_seen"] <= m["last_seen"] for m in main)
    return main + [x for r in rules if r.get("fallback") for x in detect(events, r) if not covered(x)]

def detect(events, rule):
    """Sliding window rule. Optional: "match" filters fields, "distinct" counts unique values."""
    window = timedelta(seconds=rule["window_seconds"])
    recent, active, alerts = defaultdict(deque), {}, []
    match = {"event_type": rule["event_type"], "outcome": rule["outcome"], **rule.get("match", {})}
    for e in sorted(events, key=lambda e: e["timestamp"]):
        if any(e[field] != value for field, value in match.items()):
            continue
        key, now = e[rule["group_by"]], datetime.fromisoformat(e["timestamp"])
        q = recent[key]
        while q and now - q[0][0] > window:
            q.popleft()
        if not q:
            active.pop(key, None)
        q.append((now, e.get(rule.get("distinct", ""))))
        size = len({value for _, value in q}) if "distinct" in rule else len(q)
        if size < rule["threshold"]:
            active.pop(key, None)
        elif key in active:  # same attack: update, do not raise a new alert
            active[key]["count"] += 1
            active[key]["last_seen"] = e["timestamp"]
        else:
            active[key] = {"rule": rule["name"], "severity": rule["severity"], "mitre": rule["mitre"],
                           "outcome": rule["outcome"], rule["group_by"]: key, "count": len(q),
                           "first_seen": q[0][0].isoformat(), "triggered_at": e["timestamp"],
                           "last_seen": e["timestamp"]}
            alerts.append(active[key])
    return alerts
