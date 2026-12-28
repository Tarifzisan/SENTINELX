import unittest
from backend.parser import parse_events
from backend.engine import detect_all, load_rules

class SlowBruteForceTest(unittest.TestCase):
    def test_one_attempt_per_hour_is_detected(self):
        line = "Dec 10 {:02d}:00:00 h sshd[1]: Failed password for root from 192.0.2.9 port 1 ssh2"
        events = [e for hour in range(10) for e in parse_events(line.format(hour))]
        self.assertEqual([a["rule"] for a in detect_all(events, load_rules())], ["SSH Slow Brute Force"])

    def test_no_second_alert_for_a_fast_attack(self):
        line = "Dec 10 10:00:{:02d} h sshd[1]: Failed password for root from 192.0.2.9 port 1 ssh2"
        events = [e for second in range(12) for e in parse_events(line.format(second))]
        self.assertEqual([a["rule"] for a in detect_all(events, load_rules())], ["SSH Brute Force"])
