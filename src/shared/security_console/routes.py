"""Read-only console queries. User input is never executed as a shell command."""
import ipaddress
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request
from database import db

bp = Blueprint('security_console', __name__)


@bp.get('/api/console/events')
def events():
    source = request.args.get('source')
    if source is not None and source not in ('ml', 'alert', 'cowrie'):
        return jsonify(error='Invalid event source'), 400
    cursors, result, more = {}, [], False
    for table, key in [('flows', 'ml'), ('alerts', 'alert'), ('honeypot_events', 'cowrie')]:
        if source is not None and key != source:
            continue
        value = request.args.get(key)
        try:
            after = int(value) if value is not None else None
            if after is not None and after < 0:
                raise ValueError()
        except ValueError:
            return jsonify(error='Invalid event cursor'), 400
        if after is None:
            rows = list(reversed(db.query(f'SELECT * FROM {table} ORDER BY id DESC LIMIT 20')))
        else:
            rows = db.query(f'SELECT * FROM {table} WHERE id > ? ORDER BY id LIMIT 101', (after,))
            more = more or len(rows) > 100
            rows = rows[:100]
        cursors[key] = rows[-1]['id'] if rows else (after or 0)
        for r in rows:
            if key == 'ml':
                message = f"{r['src_ip']} · {r['risk_level'].upper()} · {r['attack_type'] or 'Network flow'} · port {r['dst_port']}"
                ts = r['ts']
            elif key == 'alert':
                # Historical alert wording is a recorded message, not verification of firewall success.
                message = f"Recorded alert · {r['message'] or r['src_ip']}"
                ts = r['ts']
            else:
                try:
                    stamp = r['timestamp'].replace('Z', '+00:00')
                    dt = datetime.fromisoformat(stamp)
                    ts = dt.replace(tzinfo=timezone.utc).timestamp() if dt.tzinfo is None else dt.timestamp()
                except (ValueError, TypeError, AttributeError):
                    ts = None
                event = r['eventid'] or 'Cowrie event'
                detail = r['input'] if event == 'cowrie.command.input' else r['username'] if 'login.' in event else ''
                message = f"{r['src_ip'] or 'Unknown IP'} · {event} · {detail or ''} · session {r['session'] or 'unknown'}"
            result.append(dict(id=f'{key}:{r["id"]}', ts=ts, source=key, message=message[:3000]))
    result.sort(key=lambda e: (e['ts'] is not None, e['ts'] or 0, e['id']))
    return jsonify(events=result, cursors=cursors, more=more)


@bp.get('/api/console/ip/<address>')
@bp.get('/api/console/investigate/<address>')
def ip_summary(address):
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return jsonify(error='Enter a valid IP address'), 400
    flow = db.query_one('''SELECT COUNT(*) AS flows, MIN(ts) AS first, MAX(ts) AS last,
        COALESCE(SUM(risk_level = 'high'), 0) AS high,
        MAX(CASE risk_level WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END) AS risk
        FROM flows WHERE src_ip = ?''', (address,))
    hp = db.query_one('''SELECT COUNT(*) AS events, COUNT(DISTINCT NULLIF(session, '')) AS sessions,
        COALESCE(SUM(eventid IN ('cowrie.login.failed', 'cowrie.login.success')), 0) AS logins,
        COALESCE(SUM(eventid = 'cowrie.command.input'), 0) AS commands
        FROM honeypot_events WHERE src_ip = ?''', (address,))
    alerts = db.query_one('SELECT COUNT(*) AS n FROM alerts WHERE src_ip = ?', (address,))
    from review.mitre_attack import mitre_map
    from review.attacker_profile import abuseipdb
    techniques = set()
    for row in db.query('SELECT DISTINCT risk_level, dst_port, attack_type FROM flows WHERE src_ip = ?', (address,)):
        hit = mitre_map.for_flow(row['risk_level'], row['dst_port'], row['attack_type'])
        if hit:
            techniques.add(hit[0])
    for row in db.query('SELECT DISTINCT eventid, input FROM honeypot_events WHERE src_ip = ?', (address,)):
        if row['eventid'] == 'cowrie.command.input':
            techniques.update(mitre_map.for_command(row['input']))
        elif row['eventid'] == 'cowrie.login.failed':
            techniques.add('T1110.001')
        elif row['eventid'] == 'cowrie.login.success':
            techniques.add('T1078')
    types = db.query('''SELECT attack_type AS name, COUNT(*) AS flows FROM flows
        WHERE src_ip = ? AND attack_type IS NOT NULL GROUP BY attack_type ORDER BY flows DESC''', (address,))
    redirect = db.query_one('SELECT since, released FROM redirects WHERE ip = ?', (address,))
    reputation = abuseipdb.cached(address)
    return jsonify(ip=address, flows=flow['flows'], first_flow=flow['first'], last_flow=flow['last'],
                   worst_risk=('Low', 'Medium', 'High')[flow['risk']] if flow['risk'] is not None else None,
                   high_flows=flow['high'], attack_types=types, redirect=redirect,
                   cowrie_events=hp['events'], sessions=hp['sessions'], login_attempts=hp['logins'],
                   commands=hp['commands'], alerts=alerts['n'], techniques=sorted(techniques),
                   reputation={k: reputation.get(k) for k in ('score', 'checked', 'days', 'trusted')} if reputation else None)


@bp.get('/api/console/diagnose/honeypot')
def diagnose_honeypot():
    from shared.security_console.diagnostics import honeypot_checks
    return jsonify(honeypot_checks())


def _cowrie_ts(text):
    try:
        dt = datetime.fromisoformat(text.replace('Z', '+00:00'))
        return dt.replace(tzinfo=timezone.utc).timestamp() if dt.tzinfo is None else dt.timestamp()
    except (ValueError, TypeError, AttributeError):
        return None


@bp.get('/api/console/trace/<address>')
def trace(address):
    """Attack timeline for one IP: first time each stage was recorded (stored records only)."""
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return jsonify(error='Enter a valid IP address'), 400
    steps = []
    f = db.query_one('''SELECT MIN(ts) AS first, COUNT(*) AS n,
        MIN(CASE WHEN risk_level = 'medium' THEN ts END) AS med, COALESCE(SUM(risk_level = 'medium'), 0) AS n_med,
        MIN(CASE WHEN risk_level = 'high' THEN ts END) AS high, COALESCE(SUM(risk_level = 'high'), 0) AS n_high
        FROM flows WHERE src_ip = ?''', (address,))
    if f['n'] and f['first'] < min(x for x in (f['med'], f['high'], float('inf')) if x is not None):   # only if it was Low first
        steps.append(dict(ts=f['first'], step='First seen', detail=f"{f['n']} flows recorded"))
    if f['n_med']:
        steps.append(dict(ts=f['med'], step='Reconnaissance detected', detail=f"{f['n_med']} Medium-risk flows"))
    if f['n_high']:
        port = db.query_one("SELECT dst_port FROM flows WHERE src_ip = ? AND risk_level = 'high' ORDER BY ts LIMIT 1", (address,))
        steps.append(dict(ts=f['high'], step='High risk detected', detail=f"{f['n_high']} High-risk flows · first on port {port['dst_port']}"))
    r = db.query_one('SELECT since, released FROM redirects WHERE ip = ?', (address,))
    if r:
        steps.append(dict(ts=r['since'], step='Sent to honeypot', detail='Redirect recorded' + (' · later released' if r['released'] else '')))
    hp = db.query('SELECT eventid, timestamp, username FROM honeypot_events WHERE src_ip = ? ORDER BY timestamp', (address,))
    stages = [('Cowrie session', lambda e: e == 'cowrie.session.connect', 'sessions'),
              ('Login attempts', lambda e: e in ('cowrie.login.failed', 'cowrie.login.success'), 'attempts'),
              ('Attacker commands', lambda e: e == 'cowrie.command.input', 'commands')]
    for name, match, unit in stages:
        rows = [h for h in hp if match(h['eventid'])]
        if rows:
            extra = ''
            if unit == 'attempts':
                ok = sum(h['eventid'] == 'cowrie.login.success' for h in rows)
                extra = f' · {ok} accepted' if ok else ' · none accepted'
            steps.append(dict(ts=_cowrie_ts(rows[0]['timestamp']), step=name, detail=f'{len(rows)} {unit}{extra}'))
    steps.sort(key=lambda x: (x['ts'] is None, x['ts'] or 0))
    return jsonify(ip=address, steps=steps)
