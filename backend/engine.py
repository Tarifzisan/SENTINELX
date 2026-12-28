from collections import defaultdict, deque
from datetime import datetime, timedelta

def detect(events, rule):
    window = timedelta(seconds=rule["window_seconds"])
    recent, active, alerts = defaultdict(deque), {}, []
    for e in sorted(events, key=lambda e: e["timestamp"]):
        if e["event_type"] != rule["event_type"] or e["outcome"] != rule["outcome"]:
            continue
        key, now = e[rule["group_by"]], datetime.fromisoformat(e["timestamp"])
        q = recent[key]
        q.append(now)
        while now - q[0] > window:
            q.popleft()
        if len(q) < rule["threshold"]:
            active.pop(key, None)
        elif key in active:  # same attack: update, do not raise a new alert
            active[key]["count"] += 1
            active[key]["last_seen"] = e["timestamp"]
        else:
            active[key] = {"rule": rule["name"], "severity": rule["severity"], "mitre": rule["mitre"],
                           rule["group_by"]: key, "count": len(q),
                           "first_seen": q[0].isoformat(), "triggered_at": e["timestamp"], "last_seen": e["timestamp"]}
            alerts.append(active[key])
    return alerts
