# email_sender.py — Send alerts and reports via the Resend API
# Settings are saved in the database (settings table, key "email");
# every email sent is recorded in the notifications table.
import time, base64, requests, smtplib, threading
from email.message import EmailMessage
from email.utils import formataddr
from contextvars import ContextVar
from config import (RESEND_API_KEY, DASHBOARD_URL, MAIL_MODE, SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD)
from database import db

DEFAULT_SETTINGS = {
    "resend_api_key": "",
    "recipient_email": "",
    "sender_email": "onboarding@resend.dev",
    "sender_name": "ReconHive",
    "enabled": False,
    "threshold": 70,
}
_preview_context = ContextVar('email_preview', default=None)
HIGH_RISK_EMAIL_COOLDOWN = 300
CONTAINMENT_EMAIL_COOLDOWN = 60

def load_settings() -> dict:
    if _preview_context.get() is not None:
        return {**DEFAULT_SETTINGS, 'resend_api_key': 'preview', 'recipient_email': 'email@example.com',
                'enabled': True, 'threshold': 70}
    return {**DEFAULT_SETTINGS, **db.get_setting("email", {}), "resend_api_key": RESEND_API_KEY}   # key: .env only

def save_settings(data: dict):
    db.set_setting("email", {k: v for k, v in data.items() if k not in ("resend_api_key", "configured")})   # never the key

def _mail_configured():
    if _preview_context.get() is not None:
        return True
    if MAIL_MODE == "smtp":
        return bool(SMTP_USER and SMTP_PASSWORD)
    if MAIL_MODE == "resend":
        return bool(RESEND_API_KEY)
    return False

# ── Email design: same colours, pills and plain wording as the dashboard ──
# Inline styles and tables only: email apps (Gmail, Outlook) ignore <style> blocks and modern CSS.
FONT  = "'Poppins','Segoe UI',Helvetica,Arial,sans-serif"
MONO  = "'JetBrains Mono',Consolas,'Courier New',monospace"
BLUE, TXT, TXT2, TXT3, LINE = "#1E88D9", "#0F172A", "#475569", "#64748B", "#E3E8EF"
HEAD  = "#E4F0FA"   # header band: the light blue of the selected page in the dashboard sidebar
PILL  = {"high": ("#DC2626", "#FDE8E8"), "medium": ("#B45309", "#FEF3C7"), "low": ("#047857", "#DCFCE7"),
         "honeypot": ("#7C3AED", "#F3E8FF"), "info": ("#1E88D9", "#E3F0FB")}
# plain feature names: the same as FEATURE_LABELS in shared/shared.js
FEATURE_LABELS = {
    "Flow Duration": ("Flow duration", "µs"), "Total Fwd Packets": ("Packets from source", "packets"),
    "Total Backward Packets": ("Reply packets", "packets"), "Total Length of Fwd Packets": ("Packet data from source", "bytes"),
    "Total Length of Bwd Packets": ("Reply packet data", "bytes"), "Fwd Packet Length Max": ("Largest source packet", "bytes"),
    "Fwd Packet Length Min": ("Smallest source packet", "bytes"), "Fwd Packet Length Mean": ("Average source packet size", "bytes"),
    "Bwd Packet Length Max": ("Largest reply packet", "bytes"), "Bwd Packet Length Min": ("Smallest reply packet", "bytes"),
    "Bwd Packet Length Mean": ("Average reply packet size", "bytes"), "Flow Bytes/s": ("Flow data rate", "bytes/s"),
    "Flow Packets/s": ("Flow packet rate", "packets/s"), "Fwd Packets/s": ("Source packet rate", "packets/s"),
    "Bwd Packets/s": ("Reply packet rate", "packets/s"), "Flow IAT Mean": ("Average gap between packets", "µs"),
    "Flow IAT Max": ("Longest gap between packets", "µs"), "Flow IAT Min": ("Shortest gap between packets", "µs"),
    "Min Packet Length": ("Smallest packet", "bytes"), "Max Packet Length": ("Largest packet", "bytes"),
    "Down/Up Ratio": ("Reply-to-source packet ratio", ""),
}

def _esc(v) -> str:
    return str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

def _feat(name, v) -> str:
    """A feature value with a readable unit (µs → ms / s), like featVal() on the dashboard."""
    label, unit = FEATURE_LABELS.get(name, (name, ""))
    if unit == "µs":
        v, unit = (v / 1e6, "s") if v >= 1e6 else (v / 1e3, "ms") if v >= 1e3 else (v, "µs")
    num = f"{v:,.0f}" if float(v).is_integer() else f"{v:,.2f}"
    return f"{_esc(label)}: {num}{' ' + unit if unit else ''}"

def _pill(text, tone) -> str:
    fg, bg = PILL[tone]
    return (f'<span style="display:inline-block;padding:3px 11px;border-radius:999px;background:{bg};color:{fg};'
            f'font-size:12px;font-weight:600;line-height:18px">{_esc(text)}</span>')

def _rows(pairs) -> str:
    """Aligned facts with predictable spacing, including in Outlook."""
    lines = "".join(
        f'<tr><td width="30%" valign="top" style="padding:12px 14px;border-bottom:1px solid {LINE};'
        f'font-size:13px;line-height:22px;color:{TXT3}">{_esc(k)}</td>'
        f'<td valign="top" style="padding:12px 14px;border-bottom:1px solid {LINE};'
        f'font-size:14px;line-height:22px;color:{TXT};overflow-wrap:anywhere">{v}</td></tr>'
        for k, v in pairs)
    return (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
            f'style="margin-top:24px;background:#F8FAFC;border:1px solid {LINE};'
            f'border-radius:10px;border-collapse:separate">{lines}</table>')

def _email(eyebrow, title_html, lead_html, body_html, button=None, note="") -> str:
    """Shared email-safe layout for alerts, reports and delivery tests."""
    btn = (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:28px">'
           f'<tr><td align="center" bgcolor="{BLUE}" style="border-radius:8px">'
           f'<a href="{_esc(button[1])}" style="display:block;padding:15px 20px;'
           f'color:#fff;text-decoration:none;font-size:15px;line-height:22px;font-weight:600">'
           f'{_esc(button[0])}</a></td></tr></table>') if button else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head><body style="margin:0;padding:0;background:#EFF5FB">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#EFF5FB;font-family:{FONT}"><tr><td align="center" style="padding:28px 12px">
 <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background:#fff;border:1px solid {LINE};border-top:4px solid {BLUE};border-radius:12px;border-collapse:separate">
  <tr><td style="padding:24px 24px 20px;border-bottom:1px solid {LINE}">
   <div style="font-size:20px;line-height:28px;font-weight:700;color:#19365B">ReconHive</div>
   <div style="margin-top:3px;font-size:12px;line-height:18px;color:{TXT3}">Network reconnaissance detection and response</div>
  </td></tr>
  <tr><td style="padding:26px 24px 28px;text-align:left">
   <div style="font-size:11px;line-height:18px;font-weight:600;letter-spacing:1.2px;text-transform:uppercase;color:{BLUE}">{_esc(eyebrow)}</div>
   <h1 style="margin:8px 0 12px;font-size:25px;font-weight:700;color:{TXT};line-height:34px">{title_html}</h1>
   <div style="font-size:14px;color:{TXT2};line-height:24px">{lead_html}</div>
   {body_html}{btn}
  </td></tr>
  <tr><td style="border-top:1px solid {LINE};padding:18px 24px;font-size:12px;color:{TXT3};line-height:20px">Automated notification from ReconHive · {time.strftime("%d %b %Y")}<br>{_esc(note) + "<br>" if note else ""}Please do not reply to this email.</td></tr>
 </table>
</td></tr></table></body></html>"""

def _reasons(features) -> str:
    """Top 4 features that pushed THIS flow toward High (tree-path contributions, as on Explainable AI)."""
    if _preview_context.get() is not None:
        # Illustrative values only: never read a model or stored flow for the preview.
        top = [{'name': name, 'value': value, 'high': effect} for name, value, effect in [
            ('Bwd Packets/s', 2.49, .127), ('Total Backward Packets', 33, .09),
            ('Total Fwd Packets', 21, .083), ('Flow IAT Max', 2570000, .082)]]
    else:
        try:
            from detect.ml_classifier.predictor import top_contributions
            top = top_contributions(features, 'high')
        except Exception:
            top = []
    if not top: return ""
    items = "".join(f'<tr><td style="padding:8px 0;font-size:13px;line-height:21px;color:{TXT2}">{_feat(f["name"], f["value"])}</td>'
                    f'<td align="right" style="padding:8px 0 8px 12px;white-space:nowrap;font-size:13px;color:{PILL["high"][0]}">+{f["high"] * 100:.1f} pts</td></tr>' for f in top)
    return (f'<h2 style="margin:26px 0 4px;font-size:15px;line-height:23px;color:{TXT}">What influenced this prediction</h2>'
            f'<div style="font-size:12px;line-height:20px;color:{TXT3}">Top contributions toward the High risk prediction.</div>'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:6px">{items}</table>')

def send_alert_email(src_ip: str, result: dict, features: dict = None, why: str = "", mitigated: bool = True,
                     *, flow_id=None, event_type=None) -> dict:
    """Standard High alerts obey the score threshold; containment bypasses it.

    Legacy callers with a reason are containment notifications. Live monitoring
    passes an explicit type and saved flow ID. Both types require enabled email.
    """
    event_type = event_type or ('containment' if why else 'high_risk')
    if event_type not in ('high_risk', 'containment'):
        raise ValueError('Unknown automatic email type')
    containment = event_type == 'containment'
    cfg = load_settings()
    if not cfg["enabled"] or not _mail_configured() or not cfg["recipient_email"]:
        return {"status": "disabled", "message": "Email alerts not configured"}
    score = result.get("risk_score", 0)
    if not containment and result.get('risk_level') != 'high':
        return {'status': 'skipped', 'message': 'Only High-risk flows qualify'}
    if not containment and score < cfg["threshold"]:
        return {"status": "skipped", "message": f"Score {score} below threshold {cfg['threshold']}"}
    if flow_id is not None and _preview_context.get() is None:
        status = db.claim_email_event(flow_id, src_ip, event_type, time.time(),
                    CONTAINMENT_EMAIL_COOLDOWN if containment else HIGH_RISK_EMAIL_COOLDOWN,
                    score, cfg['threshold'], why)
        if status != 'pending':
            return {'status': status, 'message': 'Automatic email already handled or throttled'}
    attack = result.get("attack_type") or "Suspicious activity"
    if _preview_context.get() is not None:
        where = 'Example location'
    else:
        try:
            from review.attack_map.geo_lookup import lookup
            g = lookup(src_ip); where = ", ".join(x for x in (g.get("city"), g.get("country")) if x and x != "–")
        except Exception:
            where = ""
    ip = f'<span style="font-family:{MONO};font-weight:600">{_esc(src_ip)}</span>'
    reason = _esc(why or "repeated High-risk flows")
    action = (f'{_pill("Sent to honeypot", "honeypot")} &nbsp;<span style="color:{TXT3};font-size:12px">{reason}</span>'
              if mitigated else
              f'{_pill("Redirect FAILED — not contained", "high")} &nbsp;<span style="color:{TXT3};font-size:12px">{reason}</span>')
    intro = (f"Suspicious activity from {ip}. It was redirected to the honeypot automatically."
             if mitigated else
             f"Suspicious activity from {ip}. The automatic honeypot redirect FAILED — the IP was NOT contained; manual action may be required.")
    if not containment:
        intro = f'A High-risk network flow was detected from {ip}.'
        action = 'High-risk flow notification. This email does not indicate honeypot redirection.'
    body = (_rows([("Risk", f'{_pill("High", "high")} &nbsp;<span style="color:{TXT2};font-size:12px">score {score}/100 · '
                              f'{result.get("confidence", 0) * 100:.0f}% confidence</span>'),
                     ("Location", _esc(where or "Unknown")),
                     ("Action taken", action)])
            + _reasons(features))
    if flow_id is not None:
        body += _rows([('Flow ID', _esc(flow_id))])
    policy = ('Containment notifications bypass the email score threshold; email must be enabled. '
              'Limited to one per source IP per minute.' if containment else
              f'High classification and risk score ≥ {cfg["threshold"]}. Limited to one per source IP every 5 minutes.')
    html = _email("Containment notification" if containment else "High-risk flow alert", f'{_esc(attack)} detected',
                  intro, body, ("Open in ReconHive", f"{DASHBOARD_URL}/alerts"), note=policy)
    subject = (f'[ReconHive] Containment {"successful" if mitigated else "FAILED"}: {attack} from {src_ip}'
               if containment else f'[ReconHive] High risk: {attack} from {src_ip}')
    try:
        outcome = _send(cfg, subject, html, event_type)
    except Exception:
        if flow_id is not None and _preview_context.get() is None:
            db.execute("UPDATE email_events SET status='error' WHERE event_key=?", (f'flow:{flow_id}',))
        raise
    if flow_id is not None and _preview_context.get() is None:
        db.execute('UPDATE email_events SET status=? WHERE event_key=?',
                   (outcome['status'], f'flow:{flow_id}'))
    return outcome

def send_report_email(report_html: str, s: dict, title: str, period: str, *, cadence='', attachment=None) -> dict:
    """Show the selected report file and attach its actual bytes in the chosen format."""
    cfg = load_settings()
    if not _mail_configured() or not cfg["recipient_email"]:
        return {"status": "error", "message": "Email not configured in Settings"}
    if attachment is None:
        attachment = {'filename': 'reconhive_' + title.lower().replace(' ', '_') + '_report.html',
                      'content': report_html.encode('utf-8')}
    name, content = attachment['filename'], attachment['content']
    fmt = {'pdf': 'PDF document', 'html': 'HTML report', 'xlsx': 'Excel workbook'}.get(name.rsplit('.', 1)[-1], 'Report file')
    heading = f'{cadence} report' if cadence else f'{title} report'
    body = (f'<p style="margin:18px 0 0;font-size:14px;line-height:24px;color:{TXT2}">Your {_esc(title.lower())} is attached and ready to open.</p>'
            f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:24px;border:1px solid {LINE};border-radius:10px;background:#F8FAFC">'
            f'<tr><td style="padding:18px"><div style="font-size:11px;font-weight:600;color:{BLUE};letter-spacing:1px">ATTACHED REPORT</div>'
            f'<div style="margin-top:8px;font-size:14px;line-height:22px;font-weight:600;color:{TXT};word-break:break-all">{_esc(name)}</div>'
            f'<div style="margin-top:5px;font-size:13px;line-height:21px;color:{TXT3}">{fmt} · {_esc(title)}</div></td></tr></table>')
    html = _email('Report', _esc(heading), _esc(period), body)
    return _send(cfg, f'[ReconHive] {heading} · {title} · {period}', html, 'report',
                 attachments=[{'filename': name, 'content': base64.b64encode(content).decode()}])

def send_test_email() -> dict:
    cfg = load_settings()
    if not cfg["recipient_email"]:
        return {"status": "error", "message": "No recipient saved (Settings → Notifications)"}
    if not _mail_configured():
        return {"status": "error", "message": "Email service not configured"}
    body = (_rows([("Status", _pill("Working", "low")), ("Recipient", _esc(cfg["recipient_email"])),
                     ("Alert emails", _pill("On", "info") if cfg["enabled"] else _pill("Off", "medium")),
                     ("High-risk flow emails", f"High classification and risk score ≥ {cfg['threshold']}; one per source IP every 5 minutes"),
                     ("Containment emails", "Separate notifications for redirect success/failure, regardless of score; one per source IP per minute. Email must be enabled.")]))
    html = _email("Test email", "Email alerts are working",
                  "This is a test from ReconHive.", body)
    return _send(cfg, "[ReconHive] Test Email", html, "test")

def preview_all(report_options=None) -> list:
    """The 3 emails rendered with sample data, without sending anything (used by a standalone design gallery).
    Returns [(label, subject, html), ...]."""
    out = []
    token = _preview_context.set(out)
    try:
        send_alert_email('203.0.113.10', {"risk_score": 90, "confidence": 1.0, "attack_type": "Brute Force"},
                         None, "5 HIGH flows in 60 s")
        send_test_email()
        from review.reports.routes import build_report_email
        if report_options is None:
            from datetime import datetime, timedelta
            end = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
            start = end - timedelta(days=30)
            report_options = {'type': 'summary', 'range': '30d', 'format': 'pdf',
                              'start': start.timestamp(), 'end': end.timestamp(),
                              'label': start.strftime('%d %b %Y') + ' – ' + (end - timedelta(days=1)).strftime('%d %b %Y')}
        build_report_email(report_options, preview=True)
    finally:
        _preview_context.reset(token)
    names = {"alert": "1 · Alert Email", "containment": "1 · Containment Email", "high_risk": "High-risk Flow Email", "test": "2 · Test Email", "report": "3 · Report Email"}
    return [(names[k], subj, html) for k, subj, html in out]

_web_email_lock = threading.Lock()
_web_email_last = {}                 # src_ip -> last send time
WEB_ATTACK_EMAIL_COOLDOWN = 60       # at most one web-attack email per source IP per minute


def send_web_attack_email(finding: dict) -> dict:
    """Rate-limited email for an HTTP Web Attack finding (SQL injection / XSS / path traversal /
    command injection). Application-layer only: it does NOT change the flow's ML risk and triggers no
    honeypot redirect or block. One email per source IP per minute; skipped in detection-only mode."""
    try:
        import config
        if getattr(config, "DETECTION_ONLY", False):
            return {"status": "skipped", "message": "detection-only mode"}
    except Exception:
        pass
    cfg = load_settings()
    if not cfg["enabled"] or not _mail_configured() or not cfg["recipient_email"]:
        return {"status": "disabled", "message": "Email alerts not configured"}
    ip = finding.get("src_ip", "")
    subtype = finding.get("subtype", "Web Attack")
    now = time.time()
    key = f"{ip}|{subtype}"   # per source IP AND attack type, so each type (SQLi/XSS/Path Traversal/Command Injection) emails
    with _web_email_lock:
        if now - _web_email_last.get(key, 0) < WEB_ATTACK_EMAIL_COOLDOWN:
            return {"status": "throttled", "message": "Web-attack email already sent for this IP+type recently"}
        _web_email_last[key] = now
    request_line = f'{finding.get("method", "GET")} {finding.get("endpoint", "/")}'
    detector = "libinjection" if finding.get("source") == "http_libinjection" else "pattern match"
    ip_html = f'<span style="font-family:{MONO};font-weight:600">{_esc(ip)}</span>'
    lead = f'The HTTP inspector flagged a suspected <b>{_esc(subtype)}</b> from {ip_html}.'
    row = lambda k, v: (f'<tr><td style="padding:6px 0;color:{TXT3}">{_esc(k)}</td>'
                        f'<td align="right" style="padding:6px 0;color:{TXT2};font-weight:600">{v}</td></tr>')
    body = (f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:18px;font-size:13px;line-height:21px">'
            + row("Attack type", _esc(subtype))
            + row("Source", _esc(ip))
            + row("Target", f'{_esc(finding.get("dst_ip", ""))}:{_esc(str(finding.get("dst_port", "")))}')
            + row("Request", f'<span style="font-family:{MONO}">{_esc(request_line)}</span>')
            + row("Detector", _esc(detector))
            + '</table>')
    html = _email("HTTP Web Attack · High severity", f'{_esc(subtype)} detected', lead, body,
                  note="Application-layer HTTP finding. The flow's ML risk is unchanged and no honeypot "
                       "redirect or block was triggered.")
    return _send(cfg, f'[ReconHive] Web Attack · {subtype} · {ip}', html, "web_attack")


def _send(cfg: dict, subject: str, html: str, email_type: str, attachments=None) -> dict:
    preview = _preview_context.get()
    if preview is not None:
        preview.append((email_type, subject, html))
        return {"status": "preview"}

    recipient = cfg["recipient_email"]

    try:
        if MAIL_MODE == "smtp":
            msg = EmailMessage()
            msg["From"] = formataddr((cfg["sender_name"], SMTP_USER))
            msg["To"] = recipient
            msg["Subject"] = subject
            msg.set_content("This email contains an HTML message.")
            msg.add_alternative(html, subtype="html")

            for attachment in attachments or []:
                content = base64.b64decode(attachment["content"])
                msg.add_attachment(
                    content,
                    maintype="application",
                    subtype="octet-stream",
                    filename=attachment["filename"]
                )

            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
                server.ehlo()
                server.starttls()
                server.ehlo()
                server.login(SMTP_USER, SMTP_PASSWORD)
                server.send_message(msg)

            status, code = "sent", 200
            result = {"message": "Email sent via Gmail SMTP"}

        elif MAIL_MODE == "resend":
            r = requests.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {cfg['resend_api_key']}",
                    "Content-Type": "application/json"
                },
                json={
                    "from": f"{cfg['sender_name']} <{cfg['sender_email']}>",
                    "to": [recipient],
                    "subject": subject,
                    "html": html,
                    **({"attachments": attachments} if attachments else {})
                },
                timeout=10
            )
            result = r.json()
            status = "sent" if r.status_code == 200 else "failed"
            code = r.status_code

        else:
            return {"status": "error", "message": "Unsupported email mode"}

        _log_email(email_type, recipient, subject, status, code)
        return {"status": status, "code": code, "result": result}

    except Exception as e:
        _log_email(email_type, recipient, subject, "error", 0)
        return {"status": "error", "message": str(e)}

def _log_email(email_type, recipient, subject, status, code):
    db.execute("INSERT INTO notifications(ts, channel, type, recipient, subject, status, code) "
               "VALUES(?, 'email', ?, ?, ?, ?, ?)", (time.time(), email_type, recipient, subject, status, code))

def get_email_log(limit=50) -> list:
    return [{"ts": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])), "type": r["type"],
             "recipient": r["recipient"], "subject": r["subject"], "status": r["status"], "code": r["code"]}
            for r in db.query("SELECT * FROM notifications WHERE channel = 'email' ORDER BY id DESC LIMIT ?", (limit,))]
