import unittest
from backend.parser import parse_events

class RepeatTest(unittest.TestCase):
    def test_repeated_message_is_expanded(self):
        line = "Dec 10 07:13:56 h sshd[1]: message repeated 5 times: [ Failed password for root from 192.0.2.9 port 1 ssh2]\r"
        events = parse_events(line)
        self.assertEqual(len({e["raw_log"] for e in events}), 5)
        self.assertEqual({e["src_ip"] for e in events}, {"192.0.2.9"})
