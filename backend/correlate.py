from datetime import datetime, timedelta

def correlate(events, alerts, within_minutes=30):
    """Password attack followed by a successful login from the same IP = critical incident."""
    incidents = {}
    for alert in alerts:
        if alert["outcome"] != "failure":
            continue
        start = datetime.fromisoformat(alert["triggered_at"])
        end = datetime.fromisoformat(alert["last_seen"]) + timedelta(minutes=within_minutes)
        hits = sorted((e for e in events
                       if e["event_type"] == "ssh_login" and e["outcome"] == "success"
                       and e["src_ip"] == alert["src_ip"]
                       and start <= datetime.fromisoformat(e["timestamp"]) <= end),
                      key=lambda e: e["timestamp"])
        if not hits:
            continue
        # One incident per breach, even when several rules saw the same attack
        key = (alert["src_ip"], hits[0]["timestamp"])
        old = incidents.get(key)
        spraying = alert["mitre"] == "T1110.003"
        if old and not spraying:
            continue
        incidents[key] = {
            "title": f"Successful login after {'password spraying' if spraying else 'SSH brute force'}",
            "severity": "critical", "mitre": [alert["mitre"], "T1078"], "src_ip": alert["src_ip"],
            "users": sorted({e["user"] for e in hits}), "hosts": sorted({e["host"] for e in hits}),
            "failed_attempts": alert["count"], "first_seen": alert["first_seen"],
            "compromised_at": hits[0]["timestamp"]}
    return list(incidents.values())
