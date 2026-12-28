import unittest
from backend.report import build_report

class ReportTest(unittest.TestCase):
    def test_log_values_are_escaped(self):
        incident = {"id": "abc", "title": "t", "severity": "critical", "status": "Open", "src_ip": "192.0.2.1",
                    "users": ["<script>x</script>"], "hosts": ["h"], "mitre": ["T1110"], "notes": [],
                    "first_seen": "2026-12-28T10:00:00", "compromised_at": "2026-12-28T10:01:00"}
        page = build_report(incident, [])
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
