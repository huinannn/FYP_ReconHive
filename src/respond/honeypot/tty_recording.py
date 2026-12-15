"""Read Cowrie's UML-compatible TTY records. Never execute captured data.

Format reference: cowrie/core/ttylog.py, TTYSTRUCT <iLiiLL.
Only server output is replayed (input is already echoed by Cowrie).
"""
import base64
import re
import struct
from datetime import datetime
from pathlib import Path

from config import COWRIE_TTY_DIR
from database import db

HEADER = struct.Struct("<iLiiLL")
MAX_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 100000
# Cowrie can map several sessions to one de-duplicated TTY file; a recording is only shown as a
# session's evidence when its output timestamps fall inside that session's connect/closed window.
WINDOW_TOLERANCE_S = 5.0   # Cowrie writes the session events and the TTY records from one process;
                           # observed skew is sub-second, so 5 s is generous headroom while still
                           # rejecting files that belong to a session minutes or hours apart.


def parse_recording(data):
    if len(data) > MAX_BYTES:
        raise ValueError("Recording exceeds the 8 MB playback limit")
    offset, frames, first, previous, records = 0, [], None, None, 0
    while offset < len(data):
        if len(data) - offset < HEADER.size:
            raise ValueError("Incomplete recording; retry after the session closes")
        op, tty, length, direction, sec, usec = HEADER.unpack_from(data, offset)
        offset += HEADER.size
        records += 1
        if records > MAX_RECORDS or op not in (1, 2, 3, 4) or length < 0 or usec >= 1000000:
            raise ValueError("Invalid TTY recording")
        if length > len(data) - offset:
            raise ValueError("Incomplete recording; retry after the session closes")
        payload = data[offset:offset + length]
        offset += length
        stamp = sec + usec / 1000000
        if op == 3 and direction == 2:
            if first is None:
                first = stamp
            frames.append({"delay": max(0, stamp - previous) if previous is not None else 0,
                           "data": base64.b64encode(payload).decode("ascii")})
            previous = stamp
    if not frames:
        raise ValueError("No recorded terminal output available")
    # Absolute first/last server-output timestamps (Unix seconds) alongside the unchanged playback frames.
    return frames, first, previous


def _parse_iso(ts):
    """Cowrie ISO timestamp → Unix seconds (timezone-aware, Z preserved), or None if unparseable."""
    if not isinstance(ts, str) or not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _session_window(session):
    """(connect_epoch, closed_epoch | None) for a session, or None when no connect timestamp exists."""
    rows = db.query("SELECT eventid, timestamp FROM honeypot_events WHERE session=? AND eventid IN "
                    "('cowrie.session.connect', 'cowrie.session.closed')", (session,))
    connect = closed = None
    for r in rows:
        t = _parse_iso(r["timestamp"])
        if t is None:
            continue
        if r["eventid"] == "cowrie.session.connect":
            connect = t if connect is None else min(connect, t)
        else:
            closed = t if closed is None else max(closed, t)
    return (connect, closed) if connect is not None else None


def _within_window(first, last, window):
    """True when a recording's output timestamps belong to the session's connect/closed window.
    For an open session (no close event) only the lower bound is checked."""
    if first is None or last is None:
        return False
    connect, closed = window
    if first < connect - WINDOW_TOLERANCE_S:
        return False
    if closed is not None and last > closed + WINDOW_TOLERANCE_S:
        return False
    return True


def session_recording(session):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", session):
        raise ValueError("Invalid session ID")
    rows = db.query("SELECT filename FROM honeypot_recordings WHERE session=? ORDER BY filename", (session,))
    if not rows:
        # Never TTY-recorded (demo / login-only sessions): safe to reconstruct from the Cowrie events.
        return {"available": False, "reason": "No recording was captured for this session", "reconstructable": True}
    window = _session_window(session)   # the session's own connect/closed bounds
    if window is None:
        # Without a connect timestamp a recording cannot be verified — never show it unvalidated.
        return {"available": False, "reason": "Session connection timestamp is unavailable", "reconstructable": False}
    root = Path(COWRIE_TTY_DIR).resolve()
    recordings, total, reason = [], 0, None
    if len(rows) > 16:
        raise ValueError("Session exceeds the 16 terminal playback limit")
    for row in rows:
        name = row["filename"]
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", name) or name in (".", ".."):
            raise ValueError("Invalid recording filename")      # security: reject hard
        path = root / name
        if path.is_symlink() or path.resolve().parent != root:
            raise ValueError("Invalid recording path")          # security: reject hard
        try:
            with path.open("rb") as stream:
                data = stream.read(MAX_BYTES + 1)
        except FileNotFoundError:
            reason = "Recorded TTY file is missing"; continue    # skip → Event Replay fallback
        except PermissionError:
            raise ValueError("ReconHive cannot read the TTY file; check file permissions")
        total += len(data)
        if total > MAX_BYTES:
            raise ValueError("Session exceeds the 8 MB playback limit")
        try:
            frames, first, last = parse_recording(data)
        except ValueError:
            reason = "Recording is invalid or incomplete"; continue   # corrupted → skip → fallback
        # Cowrie may hand several sessions the same de-duplicated file; only serve it as THIS
        # session's evidence when its timestamps fall inside the session window. Validation runs
        # server-side for every mapped file, so no channel/filename choice can bypass it.
        if window is not None and not _within_window(first, last, window):
            reason = "Original TTY was de-duplicated by Cowrie with another session"; continue
        recordings.append({"name": name, "frames": frames})
    if not recordings:
        # The file(s) mapped here failed validation (e.g. Cowrie de-duplicated this session's TTY with
        # another session, so the file on disk carries the OTHER session's timestamps; or it is missing/
        # corrupt). We NEVER serve another session's TTY as this session's original. Instead allow a
        # clearly-labelled EVENT REPLAY reconstructed from THIS session's own Cowrie events (commands /
        # logins) — never from the rejected TTY. The reason is passed through so the UI can explain it.
        return {"available": False, "reason": reason or "No original TTY recording for this session",
                "reconstructable": True}
    # Prefer an authentic per-session original (preserved by the Cowrie hook) over a legacy shared hash file.
    preserved = [r for r in recordings if r["name"].startswith("reconhive-") and r["name"].endswith(".tty")]
    if preserved:
        recordings = preserved
    # Keep terminal channels separate rather than mixing unrelated byte streams.
    return {"available": True, "recordings": recordings}
