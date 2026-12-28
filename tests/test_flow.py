import json, unittest
from backend.parser import parse_line
from backend.engine import detect

class FlowTest(unittest.TestCase):
    def test_brute_force(self):
        with open("sample-logs/auth.log") as f:
            events = [e for e in map(parse_line, f) if e]
        with open("rules/brute_force.json") as f:
            alerts = detect(events, json.load(f))
        self.assertEqual(len(events), 8)
        self.assertEqual([(a["src_ip"], a["count"]) for a in alerts], [("203.0.113.50", 6)])

    def test_spoofed_username(self):
        e = parse_line("Dec 28 10:00:00 h sshd[1]: Failed password for invalid user x from 1.1.1.1 port 1 ssh2 from 9.9.9.9 port 2 ssh2")
        self.assertEqual(e["src_ip"], "9.9.9.9")

if __name__ == "__main__":
    unittest.main()
