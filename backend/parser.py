import re
from datetime import datetime, timedelta

LINE = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d) (?P<host>\S+) sshd(?:-session)?\[\d+\]: (?P<msg>.*)$")
# Anchored at both ends so a crafted username cannot fake the source IP
AUTH = re.compile(r"^(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$")

def parse_time(text, now):
    if text[0].isdigit():
        return datetime.fromisoformat(text).replace(tzinfo=None)
    ts = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
    # syslog has no year: a "future" date belongs to last year
    return ts.replace(year=ts.year - 1) if ts > now + timedelta(days=1) else ts

def parse_line(line, now=None):
    line = line.rstrip("\n")
    m = LINE.match(line)
    a = m and AUTH.match(m["msg"])
    if not a:
        return None
    return {"timestamp": parse_time(m["ts"], now or datetime.now()).isoformat(),
            "source": "linux_auth", "host": m["host"], "user": a["user"],
            "src_ip": a["ip"], "event_type": "ssh_login",
            "outcome": "failure" if a["result"] == "Failed" else "success",
            "raw_log": line}

REPEATED = re.compile(r"^(?P<head>.*?sshd(?:-session)?\[\d+\]: )message repeated (?P<n>\d{1,3}) times: \[ (?P<msg>.*)\]$")

def parse_events(line, now=None):
    """Like parse_line, but expands syslog "message repeated N times" into N events."""
    line = line.rstrip("\r\n")
    r = REPEATED.match(line)
    if not r:
        event = parse_line(line, now)
        return [event] if event else []
    event = parse_line(r["head"] + r["msg"], now)
    n = int(r["n"])
    # The suffix keeps identical repeats from being dropped as duplicates
    return [{**event, "raw_log": f"{line} [repeat {i}/{n}]"} for i in range(1, n + 1)] if event else []
