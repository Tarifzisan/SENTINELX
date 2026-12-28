import sqlite3, unittest
from backend import cases

class CasesTest(unittest.TestCase):
    def test_status_and_notes_are_kept(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        incident = {"src_ip": "203.0.113.50", "compromised_at": "2026-12-28T10:03:00"}
        self.assertEqual(cases.attach(db, [incident])[0]["status"], "Open")
        cases.update(db, incident["id"], "Investigating", "Checking admin account")
        result = cases.attach(db, [incident])[0]
        self.assertEqual((result["status"], result["notes"][0]["text"]), ("Investigating", "Checking admin account"))

    def test_bad_status_rejected(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        with self.assertRaises(ValueError):
            cases.update(db, "x", "Deleted")
