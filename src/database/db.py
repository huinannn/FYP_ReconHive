# ============================================================
# db.py — The ReconHive SQLite database (database/reconhive.db)
# ============================================================
# One file, created automatically on first use. Tables:
#   flows            every flow rated by the ML model (+ its 21 features)
#   alerts           MEDIUM / HIGH alerts
#   redirects        IPs sent to the Cowrie honeypot (active until released)
#   honeypot_events  Cowrie events copied from its JSON log (logins, commands)
#   ip_lists         blocklist + whitelist
#   notifications    email (and later Telegram) messages sent
#   settings         saved settings (email, auto-retrain) as JSON
#   retrain_history  every retraining run and its accuracy
#   abuseipdb_cache  AbuseIPDB results per IP (reused for 24 h to save daily checks)
# ============================================================
import os, json, sqlite3, threading
from config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            REAL    NOT NULL,          -- unix time the flow finished
    src_ip        TEXT    NOT NULL,          -- side that started the connection
    dst_port      INTEGER,
    protocol      TEXT,
    pkts          INTEGER,
    bytes         INTEGER,
    risk_level    TEXT    NOT NULL,          -- low | medium | high
    risk_score    INTEGER,                   -- 0-100
    confidence    REAL,
    prob_low      REAL, prob_medium REAL, prob_high REAL,
    explanation   TEXT,                      -- JSON list of reasons
    features      TEXT,                      -- JSON: the 21 model inputs
    redirected    INTEGER DEFAULT 0,
    attack_type   TEXT,                      -- Brute Force, PortScan, DoS, … (attack-type model)
    attack_confidence REAL
);
CREATE INDEX IF NOT EXISTS idx_flows_ts  ON flows(ts);
CREATE INDEX IF NOT EXISTS idx_flows_ip  ON flows(src_ip);

CREATE TABLE IF NOT EXISTS flow_pcaps (
    flow_id INTEGER PRIMARY KEY,
    filename TEXT NOT NULL UNIQUE,
    created REAL NOT NULL,
    first_packet REAL NOT NULL,
    last_packet REAL NOT NULL,
    packets INTEGER NOT NULL,
    flow_packets INTEGER NOT NULL,
    file_bytes INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            REAL    NOT NULL,
    src_ip        TEXT    NOT NULL,
    risk_level    TEXT    NOT NULL,
    message       TEXT,
    explanation   TEXT,                      -- JSON list
    flow_id       INTEGER                    -- exact flow that triggered this alert
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);

CREATE TABLE IF NOT EXISTS redirects (
    ip            TEXT PRIMARY KEY,
    since         REAL NOT NULL,
    released      REAL                       -- NULL = still redirected
);

CREATE TABLE IF NOT EXISTS honeypot_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    session       TEXT,
    src_ip        TEXT,
    eventid       TEXT,                      -- e.g. cowrie.login.failed
    timestamp     TEXT,                      -- as written by Cowrie
    username      TEXT,
    password      TEXT,
    input         TEXT,                      -- command typed
    duration      REAL,
    UNIQUE(session, eventid, timestamp, username, password, input)
);
CREATE INDEX IF NOT EXISTS idx_hp_session ON honeypot_events(session);
CREATE INDEX IF NOT EXISTS idx_hp_ip      ON honeypot_events(src_ip);

CREATE TABLE IF NOT EXISTS honeypot_recordings (
    session TEXT NOT NULL,
    filename TEXT NOT NULL,
    PRIMARY KEY(session, filename)
);

CREATE TABLE IF NOT EXISTS ip_lists (
    ip            TEXT NOT NULL,
    list          TEXT NOT NULL,             -- block | white | tracked (added by hand on the IP Manager)
    reason        TEXT,
    added         REAL NOT NULL,
    expires       REAL,                      -- NULL = never
    PRIMARY KEY (ip, list)
);

CREATE TABLE IF NOT EXISTS notifications (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            REAL NOT NULL,
    channel       TEXT NOT NULL,             -- email | telegram
    type          TEXT,                      -- high_risk | containment | alert (legacy) | report | test
    recipient     TEXT,
    subject       TEXT,
    status        TEXT,                      -- sent | failed | error
    code          INTEGER
);

CREATE TABLE IF NOT EXISTS settings (
    key           TEXT PRIMARY KEY,
    value         TEXT                       -- JSON
);

CREATE TABLE IF NOT EXISTS email_events (
    event_key TEXT PRIMARY KEY,
    flow_id INTEGER,
    src_ip TEXT NOT NULL,
    type TEXT NOT NULL,
    ts REAL NOT NULL,
    status TEXT NOT NULL,
    risk_score INTEGER,
    threshold INTEGER,
    reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_email_events_throttle ON email_events(src_ip, type, ts);

CREATE TABLE IF NOT EXISTS http_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_key TEXT NOT NULL UNIQUE,
    ts REAL NOT NULL,
    src_ip TEXT NOT NULL, src_port INTEGER NOT NULL,
    dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL,
    method TEXT NOT NULL, endpoint TEXT NOT NULL,
    source TEXT NOT NULL, severity TEXT NOT NULL,
    category TEXT NOT NULL, subtype TEXT NOT NULL,
    evidence TEXT NOT NULL, parser_version TEXT,
    flow_id INTEGER,
    request_evidence TEXT
);
CREATE INDEX IF NOT EXISTS idx_http_findings_ts ON http_findings(ts);
CREATE INDEX IF NOT EXISTS idx_http_findings_connection ON http_findings(src_ip,src_port,dst_ip,dst_port,ts);

CREATE TABLE IF NOT EXISTS retrain_history (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            REAL NOT NULL,
    status        TEXT,                      -- done | idle | rejected | error
    new_samples   INTEGER,
    acc_before    REAL,
    acc_after     REAL,
    f1_before     REAL,                      -- macro F1 on the test flows (%)
    f1_after      REAL,
    med_before    REAL,                      -- Medium F1 (reconnaissance) on the test flows (%)
    med_after     REAL,
    fpr_before    REAL,                      -- false alarms: real Low rated Medium/High (%)
    fpr_after     REAL,
    rec_before    REAL,                      -- High recall: real High flows caught (%)
    rec_after     REAL,
    message       TEXT
);

CREATE TABLE IF NOT EXISTS geo_cache (         -- IP locations from ip-api.com, kept across restarts
    ip            TEXT PRIMARY KEY,
    checked       REAL NOT NULL,
    data          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS abuseipdb_cache (
    ip            TEXT PRIMARY KEY,
    checked       REAL NOT NULL,             -- unix time of the check
    data          TEXT NOT NULL              -- JSON: score, reports, users, isp, usage, …
);
"""

_lock = threading.RLock()
_conn = None


def _connect():
    global _conn
    if _conn is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        _conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA journal_mode=WAL")      
        _conn.executescript(SCHEMA)
        if 'request_evidence' not in {r[1] for r in _conn.execute('PRAGMA table_info(http_findings)')}:
            _conn.execute('ALTER TABLE http_findings ADD COLUMN request_evidence TEXT')
            _conn.commit()
        if 'flow_id' not in {r[1] for r in _conn.execute('PRAGMA table_info(alerts)')}:
            _conn.execute('ALTER TABLE alerts ADD COLUMN flow_id INTEGER')
            _conn.commit()
        for col in ("attack_type TEXT", "attack_confidence REAL"):
            try: _conn.execute(f"ALTER TABLE flows ADD COLUMN {col}")
            except sqlite3.OperationalError: pass                   
        for col in ("f1_before REAL", "f1_after REAL", "fpr_before REAL", "fpr_after REAL", "rec_before REAL", "rec_after REAL",
                    "med_before REAL", "med_after REAL"):
            try: _conn.execute(f"ALTER TABLE retrain_history ADD COLUMN {col}")
            except sqlite3.OperationalError: pass
    return _conn


def execute(sql, params=()):
    """Run an INSERT/UPDATE/DELETE and commit. Returns the cursor."""
    with _lock:
        cur = _connect().execute(sql, params)
        _conn.commit()
        return cur


def executemany(sql, rows):
    with _lock:
        cur = _connect().executemany(sql, rows)
        _conn.commit()
        return cur


def claim_email_event(flow_id, src_ip, event_type, now, cooldown, score, threshold, reason):
    """Durably reserve one attempt per flow, across both automatic email types.

    BEGIN IMMEDIATE also serializes independent processes. An ambiguous provider
    failure is not retried automatically: it may already have delivered the mail.
    """
    with _lock:
        conn = _connect()
        try:
            conn.execute('BEGIN IMMEDIATE')
            key = f'flow:{flow_id}'
            if conn.execute('SELECT 1 FROM email_events WHERE event_key=?', (key,)).fetchone():
                conn.rollback()
                return 'duplicate'
            recent = conn.execute(
                "SELECT 1 FROM email_events WHERE src_ip=? AND type=? AND ts>? "
                "AND status IN ('pending','sent','failed','error') LIMIT 1",
                (src_ip, event_type, now - cooldown)).fetchone()
            status = 'throttled' if recent else 'pending'
            conn.execute('INSERT INTO email_events VALUES(?,?,?,?,?,?,?,?,?)',
                         (key, flow_id, src_ip, event_type, now, status, score, threshold, reason))
            conn.commit()
            return status
        except Exception:
            conn.rollback()
            raise


def query(sql, params=()):
    """Run a SELECT. Returns a list of dicts."""
    with _lock:
        return [dict(r) for r in _connect().execute(sql, params).fetchall()]


def query_one(sql, params=()):
    rows = query(sql, params)
    return rows[0] if rows else None


# ── settings table helpers ─────────────────────────────────────
def get_setting(key, default=None):
    row = query_one("SELECT value FROM settings WHERE key = ?", (key,))
    return json.loads(row["value"]) if row else default

def set_setting(key, value):
    execute("INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, json.dumps(value)))
