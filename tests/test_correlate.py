import json, unittest
from backend.parser import parse_line
from backend.engine import detect
from backend.correlate import correlate

def run(path):
    with open(path) as f:
        events = [e for e in map(parse_line, f) if e]
    with open("rules/brute_force.json") as f:
        return correlate(events, detect(events, json.load(f)))

class CorrelateTest(unittest.TestCase):
    def test_attack_creates_incident(self):
        incidents = run("sample-logs/attack.log")
        self.assertEqual([(i["severity"], i["users"]) for i in incidents], [("critical", ["admin"])])

    def test_no_success_no_incident(self):
        self.assertEqual(run("sample-logs/auth.log"), [])
