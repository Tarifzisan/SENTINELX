"""Analyst status and notes for incidents."""
import hashlib
from datetime import datetime

STATUSES = ("Open", "Investigating", "Closed")

def incident_id(incident):
    key = f"{incident['src_ip']}|{incident['compromised_at']}"
    return hashlib.sha256(key.encode()).hexdigest()[:12]

def setup(db):
    db.execute("CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, status TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS notes (incident_id TEXT, created TEXT, text TEXT)")

def attach(db, incidents):
    setup(db)
    for i in incidents:
        i["id"] = incident_id(i)
        row = db.execute("SELECT status FROM cases WHERE id = ?", (i["id"],)).fetchone()
        i["status"] = row[0] if row else STATUSES[0]
        i["notes"] = [{"created": c, "text": t} for c, t in db.execute(
            "SELECT created, text FROM notes WHERE incident_id = ? ORDER BY rowid", (i["id"],))]
    return incidents

def update(db, case_id, status=None, note=None):
    setup(db)
    if status:
        if status not in STATUSES:
            raise ValueError(f"Unknown status: {status}")
        db.execute("INSERT OR REPLACE INTO cases VALUES (?, ?)", (case_id, status))
    if note and note.strip():
        db.execute("INSERT INTO notes VALUES (?, ?, ?)",
                   (case_id, datetime.now().isoformat(timespec="seconds"), note.strip()))
