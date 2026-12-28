import unittest
from backend.simulate import attack_events
from backend.engine import detect_all, load_rules
from backend.correlate import correlate

class SimulateTest(unittest.TestCase):
    def test_simulation_creates_one_incident(self):
        events = attack_events()
        incidents = correlate(events, detect_all(events, load_rules()))
        self.assertEqual([i["users"] for i in incidents], [["deploy"]])
