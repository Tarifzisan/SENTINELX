"""Incident report as a standalone HTML page. Log values are attacker-controlled, so all are escaped."""
from datetime import datetime
from html import escape

def build_report(incident, events):
    def row(*cells, tag="td"):
        return "<tr>" + "".join(f"<{tag}>{escape(str(c))}</{tag}>" for c in cells) + "</tr>"
    evidence = sorted((e for e in events if e["src_ip"] == incident["src_ip"]
                       and incident["first_seen"] <= e["timestamp"] <= incident["compromised_at"]),
                      key=lambda e: e["timestamp"])
    summary = [("Incident ID", incident["id"]), ("Severity", incident["severity"]),
               ("Status", incident["status"]), ("Source IP", incident["src_ip"]),
               ("Users", ", ".join(incident["users"])), ("Hosts", ", ".join(incident["hosts"])),
               ("MITRE ATT&CK", ", ".join(incident["mitre"])), ("Attack began", incident["first_seen"]),
               ("Attacker logged in", incident["compromised_at"])]
    notes = "".join(row(n["created"], n["text"]) for n in incident["notes"]) or row("-", "No notes yet")
    return f"""<!doctype html><meta charset="utf-8"><title>Incident {escape(incident['id'])}</title>
<style>body{{font:14px system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 16px}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #999;padding:6px 8px;text-align:left;overflow-wrap:anywhere}}</style>
<h1>{escape(incident['title'])}</h1>
<p>SentinelX incident report, generated {datetime.now():%Y-%m-%d %H:%M}</p>
<h2>Summary</h2><table>{"".join(row(*s) for s in summary)}</table>
<h2>Analyst notes</h2><table>{notes}</table>
<h2>Evidence ({len(evidence)} events)</h2>
<table>{row("Time", "Host", "User", "Result", "Log line", tag="th")}
{"".join(row(e["timestamp"], e["host"], e["user"], e["outcome"], e["raw_log"]) for e in evidence)}</table>
"""
