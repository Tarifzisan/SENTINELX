"""Fake SSH attack for live demos. Uses a documentation-only IP range; nothing is sent anywhere."""
import random
from datetime import datetime, timedelta
from .parser import parse_line

USERS = ["root", "test", "oracle", "guest", "admin", "deploy"]

def attack_events(now=None, ip=None):
    now = (now or datetime.now()).replace(microsecond=0)
    ip = ip or f"203.0.113.{random.randint(100, 250)}"
    steps = [("Failed", user) for user in USERS] + [("Accepted", "deploy")]
    events = []
    for n, (result, user) in enumerate(steps):
        time = now - timedelta(seconds=(len(steps) - 1 - n) * 5)
        line = f"{time.isoformat()} demo-host sshd[900]: {result} password for {user} from {ip} port {40000 + n} ssh2"
        events.append({**parse_line(line), "source": "simulation"})
    return events
