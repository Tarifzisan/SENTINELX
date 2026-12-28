import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Literal
from fastapi import FastAPI, HTTPException, Query, UploadFile
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from . import cases
from .correlate import correlate
from .engine import detect_all, load_rules
from .main import FIELDS
from .parser import parse_line
from .report import build_report
from .simulate import attack_events

ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "sentinelx.db"
MAX_BYTES = 5 * 1024 * 1024
app = FastAPI(title="SentinelX API")

def connect():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    db.execute(f"CREATE TABLE IF NOT EXISTS events ({','.join(FIELDS)}, UNIQUE(raw_log, timestamp))")
    return db

@app.post("/logs")
def upload_log(file: UploadFile):
    data = file.file.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "File is larger than 5 MB")
    lines = data.decode(errors="replace").split("\n")
    events = [e for e in map(parse_line, (l.rstrip("\r") for l in lines)) if e]
    with closing(connect()) as db, db:
        before = db.total_changes
        db.executemany(f"INSERT OR IGNORE INTO events VALUES ({','.join('?' * len(FIELDS))})",
                       [[e[k] for k in FIELDS] for e in events])
        stored = db.total_changes - before
    return {"parsed": len(events), "stored": stored}

@app.get("/events")
def get_events(limit: int = Query(100, ge=1, le=1000)):
    with closing(connect()) as db:
        rows = db.execute("SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

@app.get("/alerts")
def get_alerts():
    with closing(connect()) as db:
        events = [dict(r) for r in db.execute("SELECT * FROM events")]
    return detect_all(events, load_rules())

@app.get("/incidents")
def get_incidents():
    with closing(connect()) as db:
        events = [dict(r) for r in db.execute("SELECT * FROM events")]
    with closing(connect()) as db:
        return cases.attach(db, correlate(events, detect_all(events, load_rules())))

class CaseUpdate(BaseModel):
    status: Literal["Open", "Investigating", "Closed"] | None = None
    note: str | None = Field(None, max_length=2000)

@app.patch("/incidents/{case_id}")
def update_incident(case_id: str, change: CaseUpdate):
    if case_id not in {i["id"] for i in get_incidents()}:
        raise HTTPException(404, "Incident not found")
    with closing(connect()) as db, db:
        cases.update(db, case_id, change.status, change.note)
    return next(i for i in get_incidents() if i["id"] == case_id)

@app.get("/coverage")
def get_coverage():
    hits = [a["rule"] for a in get_alerts()]
    return [{"id": r["mitre"], "technique": r["technique"], "tactic": r["tactic"],
             "rule": r["name"], "alerts": hits.count(r["name"])} for r in load_rules()]

@app.post("/simulate")
def simulate():
    events = attack_events()
    with closing(connect()) as db, db:
        db.executemany(f"INSERT OR IGNORE INTO events VALUES ({','.join('?' * len(FIELDS))})",
                       [[e[k] for k in FIELDS] for e in events])
    return {"src_ip": events[0]["src_ip"], "events": len(events)}

@app.delete("/simulate")
def clear_simulation():
    with closing(connect()) as db, db:
        return {"removed": db.execute("DELETE FROM events WHERE source = 'simulation'").rowcount}

@app.get("/incidents/{case_id}/report")
def incident_report(case_id: str):
    incident = next((i for i in get_incidents() if i["id"] == case_id), None)
    if not incident:
        raise HTTPException(404, "Incident not found")
    with closing(connect()) as db:
        events = [dict(r) for r in db.execute("SELECT * FROM events")]
    name = f"incident-{incident['id']}.html"
    return HTMLResponse(build_report(incident, events),
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})
