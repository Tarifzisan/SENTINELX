import unittest
from backend.parser import parse_line
from backend.engine import detect_all, load_rules
from backend.correlate import correlate

class RulesTest(unittest.TestCase):
    def test_spraying_and_root_login(self):
        with open("sample-logs/spray.log") as f:
            events = [e for e in map(parse_line, f) if e]
        alerts = detect_all(events, load_rules())
        self.assertEqual(sorted(a["rule"] for a in alerts),
                         ["Root SSH Login", "SSH Brute Force", "SSH Password Spraying"])
        incidents = correlate(events, alerts)
        self.assertEqual([(i["users"], i["mitre"][0]) for i in incidents], [(["tania"], "T1110.003")])

    def test_separate_root_logins_alert_separately(self):
        line = "Dec 28 {} h sshd[1]: Accepted password for root from 192.0.2.1 port 1 ssh2"
        events = [parse_line(line.format(t)) for t in ("09:00:00", "11:00:00")]
        self.assertEqual(len(detect_all(events, load_rules())), 2)
