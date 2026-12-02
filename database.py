"""SQLite persistence: alerts (with status workflow) and PCAP analysis history."""
import sqlite3, threading, os
from datetime import datetime
import config

DB_PATH = os.path.join(config.BASE_DIR, "secureflow.db")
STATUSES = ("New", "Acknowledged", "Resolved")
_lock = threading.RLock()

def _exec(sql, params=()):
    with _lock:
        c = sqlite3.connect(DB_PATH, check_same_thread=False)
        c.row_factory = sqlite3.Row
        try:
            cur = c.execute(sql, params)
            rows = [dict(r) for r in cur.fetchall()] if cur.description else []
            c.commit()
            return rows, cur.lastrowid, cur.rowcount
        finally:
            c.close()

def init():
    _exec("""CREATE TABLE IF NOT EXISTS alerts(
        id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, src_ip TEXT, dst_ip TEXT, protocol TEXT,
        severity TEXT, alert_type TEXT, reason TEXT, source TEXT, status TEXT DEFAULT 'New', run_id INTEGER)""")
    _exec("""CREATE TABLE IF NOT EXISTS runs(
        id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT, started_at TEXT,
        packets INTEGER DEFAULT 0, alerts INTEGER DEFAULT 0, duration_s REAL DEFAULT 0, status TEXT)""")
    cols = {r["name"] for r in _exec("PRAGMA table_info(alerts)")[0]}   # migrate older DBs
    if "status" not in cols: _exec("ALTER TABLE alerts ADD COLUMN status TEXT DEFAULT 'New'")
    if "run_id" not in cols: _exec("ALTER TABLE alerts ADD COLUMN run_id INTEGER")
    _exec("UPDATE runs SET status='Interrupted' WHERE status='Running'")

def add_alert(a):
    return _exec("""INSERT INTO alerts(timestamp,src_ip,dst_ip,protocol,severity,alert_type,reason,source,status,run_id)
                    VALUES(?,?,?,?,?,?,?,?,'New',?)""",
                 (a["timestamp"], a["src_ip"], a["dst_ip"], a["protocol"], a["severity"], a["alert_type"],
                  a["reason"], a.get("source", ""), a.get("run_id")))[1]

def _where(severity=None, status=None, run_id=None):
    cl, pr = [], []
    for col, v in (("severity", severity), ("status", status), ("run_id", run_id)):
        if v not in (None, ""): cl.append(f"{col}=?"); pr.append(v)
    return (" WHERE " + " AND ".join(cl)) if cl else "", pr

def get_alerts(limit=None, severity=None, status=None, run_id=None):
    w, pr = _where(severity, status, run_id)
    q = "SELECT * FROM alerts" + w + " ORDER BY id DESC" + (f" LIMIT {int(limit)}" if limit else "")
    return _exec(q, pr)[0]

def update_status(alert_id, status):
    if status not in STATUSES:
        raise ValueError("invalid status")
    return _exec("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))[2] > 0

def delete_alert(alert_id):
    return _exec("DELETE FROM alerts WHERE id=?", (alert_id,))[2] > 0

def severity_counts(run_id=None):
    w, pr = _where(run_id=run_id)
    return {r["severity"]: r["n"] for r in _exec(f"SELECT severity, COUNT(*) n FROM alerts{w} GROUP BY severity", pr)[0]}

def add_run(filename):
    return _exec("INSERT INTO runs(filename,started_at,status) VALUES(?,?, 'Running')",
                 (filename, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))[1]

def finish_run(run_id, packets, alerts, duration, status):
    _exec("UPDATE runs SET packets=?, alerts=?, duration_s=?, status=? WHERE id=?",
          (packets, alerts, round(duration, 2), status, run_id))

def get_runs():
    return _exec("SELECT * FROM runs ORDER BY id DESC")[0]

def delete_run(run_id):
    _exec("DELETE FROM alerts WHERE run_id=?", (run_id,))
    return _exec("DELETE FROM runs WHERE id=?", (run_id,))[2] > 0

def clear(include_runs=False):
    _exec("DELETE FROM alerts")
    if include_runs: _exec("DELETE FROM runs")
