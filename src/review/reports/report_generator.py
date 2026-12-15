# report_generator.py — Build report files for a chosen period
#   HTML  (also used for PDF: the browser's print dialog saves it as PDF)
#   CSV   (opens in Excel)
#   XLSX  (formatted Excel workbook)
import csv, io, re, time
from datetime import datetime
from html import escape
from urllib.parse import quote
from config import LOGO_PATH

TYPES = {   # report type → title shown in files and emails
    "summary":  "Incident Summary",
    "traffic":  "Network Flows",
    "http":     "HTTP Web Attack Findings",
    "alerts":   "Alerts",
    "honeypot": "Honeypot Sessions",
}


def _logo_svg() -> str:
    """The ReconHive logo (logo/reconhive_logo.svg), embedded so the report file works on its own."""
    try:
        with open(LOGO_PATH, encoding="utf-8") as f: return f.read().strip()
    except OSError:
        return ""

def _dt(ts):          # unix time → local date + time
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))

def _cowrie_dt(iso):  # Cowrie's UTC timestamp → local date + time
    try: return datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except ValueError: return iso

def _pct(x): return f"{(x or 0) * 100:.0f}%"


def _key_values(explanation):
    """'Bwd Packets/s 2.49', 'Total Fwd Packets 21', … one per line, from the saved explanation lines.
    Drops the first line (risk + confidence already have their own columns) and the model weights:
    these are the model's overall most important features, with this flow's values."""
    out = []
    for line in explanation[1:]:
        m = re.match(r"\s*(.+?) = (.+?)\s+\(model weight", line)
        out.append(f"{m.group(1)} {m.group(2)}" if m else line)
    return "\n".join(out)   # HTML keeps one feature per line; CSV flattens the list below.


# ── Rows per report type (same columns in CSV and HTML) ─────────
def table_rows(kind, data):
    if kind == 'http':
        return (["Time","Source IP","Destination IP","Port","Severity","Finding","Endpoint","Evidence","ML risk","ML score","ML confidence","Detector"],
                [[_dt(f['ts']),f['src_ip'],f['dst_ip'],f['dst_port'],f['severity'].upper(),
                  'Web Attack / SQL Injection',f["method"]+' '+f['endpoint'],
                  '; '.join(e.get('parameter','')+': '+(e.get('fingerprint') or e.get('match') or e.get('subtype') or '') for e in f['evidence']),
                  f['ml_risk'].upper() if f.get('ml_risk') else 'Unavailable',
                  f['ml_score'] if f.get('ml_score') is not None else '–',
                  _pct(f['ml_confidence']) if f.get('ml_confidence') is not None else '–',
                  'HTTP libinjection '+(f.get('parser_version') or '')] for f in data])
    if kind == "traffic":
        return (["Time", "Source IPs", "Port", "Service", "Protocol", "Risk", "Risk Score", "Risk confidence", "Attack type", "Attack confidence", "Redirected", "Key feature values"],
                [[_dt(e["ts"]), e["src_ip"], e["dst_port"], e["port_name"], e["protocol"], e["risk_level"].upper(),
                  e.get('risk_score') if e.get('risk_score') is not None else "–",
                  _pct(e["confidence"]) if e["confidence"] is not None else "–",
                  e.get("attack_type") or "Unclassified",
                  _pct(e["attack_confidence"]) if e.get("attack_type") and e.get("attack_confidence") is not None else "–",
                  "yes" if e["redirected"] else "no",
                  _key_values(e["explanation"])] for e in data])
    if kind == "alerts":
        return (["Time", "Source IPs", "Risk", "Message", "Key feature values"],
                [[_dt(a["ts"]), a["src_ip"], a["risk_level"].upper(), a["message"], _key_values(a["explanation"])]
                 for a in data])
    if kind == "honeypot":
        return (["Started", "Session", "Attacker IPs", "Durations", "Logins tried", "Login used", "Commands"],
                [[_cowrie_dt(s["started"]), s["session_id"], s["src_ip"], s["duration"], len(s["credentials_tried"]),
                  next((f'{c["username"]} / ••••••' for c in s["credentials_tried"] if c["success"]), "–"),   # password masked, as on the Honeypot page
                  "\n".join(c["cmd"] for c in s["commands"])] for s in data])   # one command per line
    raise ValueError(kind)


def _csv_safe(v):
    """Attacker-typed text (Cowrie usernames, commands) starting with = + - @ would run as a
    formula when the CSV is opened in Excel (CSV injection); a leading ' keeps it as text."""
    return "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v

def _csv_rows(kind, data):
    """Give flow features individual columns so their values are easy to compare."""
    head, rows = table_rows(kind, data)
    if kind not in ("traffic", "alerts") or not rows:
        return head, rows
    names, values = [], []
    for record in data:
        features = {}
        for line in record["explanation"][1:]:
            match = re.match(r"\s*(.+?) = (.+?)\s+\(model weight", line)
            if not match:
                return head, rows
            name, value = match.groups()
            if name not in names:
                names.append(name)
            features[name] = value
        values.append(features)
    if not names:
        return head, rows
    return head[:-1] + names, [row[:-1] + [features.get(name, "") for name in names]
                               for row, features in zip(rows, values)]


def to_csv(kind, data, period):
    """A plain rectangular table: one header row and one physical line per record.

    CSV cannot store Excel column widths or styles. Flatten multiline values so
    opening the file does not create very tall, wrapped rows.
    """
    out = io.StringIO()
    w = csv.writer(out)
    head, rows = _csv_rows(kind, data)
    w.writerow(head)
    for row in rows:
        w.writerow([_csv_safe(" ; ".join(v.splitlines()) if isinstance(v, str) else v) for v in row])
    return ("﻿" + out.getvalue()).encode("utf-8")   # BOM so Excel reads UTF-8 correctly


# ── HTML ───────────────────────────────────────────────────────
# Excel workbook export
def to_xlsx(kind, data, period):
    """Styled Excel export using only Python's standard library."""
    from review.reports.spreadsheet_export import workbook_bytes
    head, rows = table_rows(kind, data)
    return workbook_bytes(TYPES[kind], period, _dt(time.time()), head, rows)


_CSS = """
*{box-sizing:border-box}
body{--table-font-size:10px;font-family:Inter,"Segoe UI",Arial,sans-serif;margin:0;background:#f3f6fa;color:#27364b;font-size:var(--table-font-size);line-height:1.55}
@media screen{body{--table-font-size:12px}}   /* HTML / screen preview: bigger text; PDF (print) keeps 10px */
.report{max-width:1120px;margin:32px auto;padding:36px 40px;background:#fff;border:1px solid #e2e8f0;border-radius:12px}
.report-header{display:flex;align-items:center;justify-content:space-between;gap:24px;border-bottom:1px solid #e2e8f0;padding-bottom:22px}
.brand{display:flex;align-items:center;gap:12px}.brand svg{width:38px;height:38px;flex-shrink:0}
.eyebrow{font-size:11px;font-weight:700;letter-spacing:1.4px;text-transform:uppercase;color:#60728a}
h1{color:#19365b;font-size:28px;line-height:1.25;margin:4px 0 0;letter-spacing:-.6px}
.period{text-align:right;font-size:inherit;color:#19365b}.period strong{display:block;margin-top:5px}
h2{color:#19365b;margin:28px 0 12px;font-size:19px;line-height:1.35;break-after:avoid}
h3{color:#52657e;margin:12px 0 8px;font-size:13px;break-after:avoid}
.meta{color:#66768a;font-size:inherit;margin:12px 0 24px}
.summary{background:#f0f6fd;border-left:3px solid #2879c7;border-radius:0 8px 8px 0;padding:18px 20px;font-size:1.3em}
.summary h2{margin:0 0 8px;font-size:1em;color:#36628c}.summary h3{font-size:1em}.summary p{margin:6px 0}
.finding{font-size:1em;line-height:1.5;font-weight:600;color:#19365b}.support{font-size:1em;color:#5d6f84}
.sg{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin:20px 0}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:16px 18px;text-align:left;break-inside:avoid}
.card .val{font-size:30px;line-height:1.2;font-weight:700;color:#2469ad;font-variant-numeric:tabular-nums}
.card .lbl{font-size:1em;color:#60728a;margin-top:8px}.card .lbl:before{content:"";display:inline-block;width:6px;height:6px;border-radius:50%;background:#2879c7;margin-right:7px;vertical-align:2px}
.card.red .val{color:#b93f4b}.card.red .lbl:before{background:#c65360}
table{width:100%;border-collapse:collapse;margin-top:12px;font-size:var(--table-font-size)}
th{background:#f1f5f9;color:#52657e;padding:10px 12px;text-align:left;font-size:inherit;font-weight:600;border-bottom:1px solid #dbe3ed}
td{padding:10px 12px;border-bottom:1px solid #e8edf3;vertical-align:top;overflow-wrap:normal}tbody tr:nth-child(even){background:#fafbfd}
.num{text-align:right;font-variant-numeric:tabular-nums}.badge{display:inline-block;border-radius:999px;padding:2px 10px;font-size:inherit;font-weight:500;white-space:nowrap}
.badge.r-high{background:rgba(220,38,38,.10);color:#EB4558}.badge.r-medium{background:rgba(217,119,6,.12);color:#E8920F}.badge.r-low{background:rgba(5,150,105,.10);color:#047857}   /* same pills as the dashboard */
.rows td{white-space:nowrap}.rows td:last-child{white-space:pre-line;min-width:220px;color:#4a5568}   /* record lists: one line per cell, long text wraps */
.honeypot td:last-child{font-size:inherit;line-height:1.55;color:#2d3748}
@media (max-width:1050px){.report{margin:16px;padding:28px}.rows th,.rows td{padding:5px 6px}.rows td:last-child{min-width:150px}}
@media (max-width:860px){.rows td{white-space:nowrap}.rows td:first-child{white-space:nowrap}.rows td:last-child{white-space:pre-line;min-width:0}}   /* narrow paper: wrap rather than scroll sideways */
.rows.traffic td:last-child,.rows.alerts td:last-child{white-space:pre;overflow-wrap:normal}   /* keep each feature name and value together; preserve breaks between features */
.rows{max-width:100%;overflow-x:auto}
.rows.traffic{scrollbar-width:thin;scrollbar-color:#B8DDF7 #EAF4FF}.rows.traffic::-webkit-scrollbar{height:10px}.rows.traffic::-webkit-scrollbar-track{background:#EAF4FF;border-radius:10px}.rows.traffic::-webkit-scrollbar-thumb{background:#B8DDF7;border-radius:10px}.rows.traffic::-webkit-scrollbar-thumb:hover{background:#86BFEA}
.rows.traffic th,.rows.traffic td{padding:7px 6px}
.rows.traffic td:first-child{white-space:nowrap;overflow-wrap:normal}   /* keep the complete timestamp on one line */
.rows.traffic td:last-child{min-width:220px}
.rows.honeypot td{white-space:nowrap;overflow-wrap:normal}
.rows.honeypot td:last-child{white-space:pre-wrap;overflow-wrap:anywhere;min-width:240px;max-width:420px}   /* one command per line; a very long command wraps inside the column instead of widening the table (which shrank the whole PDF page) */
.rows.alerts td{white-space:nowrap;overflow-wrap:normal}
.rows.alerts td:last-child{white-space:pre;min-width:0}
@media screen{.report-traffic{max-width:1440px;width:calc(100% - 32px);margin:24px auto;padding:24px}}
.r-high{color:#ad3442;font-weight:600}.r-medium{color:#925d0c;font-weight:600}.r-low{color:#247761}
.two{display:grid;grid-template-columns:1fr 1fr;gap:20px}
.honeypot-summary>div+div{margin-top:24px}
.honeypot-summary th:last-child,.honeypot-summary td:last-child{width:80px}
.login-chart{margin-top:12px}
.login-item{display:grid;grid-template-columns:minmax(120px,1fr) minmax(60px,2fr) 50px;align-items:center;gap:16px;padding:8px 0;break-inside:avoid}
.login-label{overflow-wrap:anywhere}.login-count{text-align:right;font-variant-numeric:tabular-nums;color:#52657e}
.login-track{height:8px;background:#edf2f7;border-radius:4px;overflow:hidden}
.login-fill{height:100%;background:#4785bf;border-radius:4px}
@media (max-width:480px){.login-item{grid-template-columns:minmax(0,1fr) minmax(40px,1fr) 40px;gap:8px}}
.risk-panel,.chart-panel{border:1px solid #e2e8f0;border-radius:8px;padding:16px 20px;break-inside:avoid}
.risk-heading{display:flex;justify-content:space-between;gap:12px;font-size:1em;color:#60728a;margin-bottom:10px}
.risk-bar{display:flex;height:10px;border-radius:5px;overflow:hidden;background:#edf2f7}
.risk-bar span{flex-shrink:0}.high{background:#c65360}.medium{background:#d5a34d}.low{background:#429782}
.legend{display:flex;flex-wrap:wrap;gap:18px;margin-top:12px;font-size:1em;color:#60728a}.legend i{display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:6px}
.chart-panel svg{display:block;width:100%;height:auto;margin-top:12px}.chart-panel text{font-family:Inter,"Segoe UI",Arial,sans-serif;fill:#66768a;font-size:11px}
.chart-note{font-size:1em;color:#66768a;margin:8px 0 0}li{margin:8px 0}
.footer{margin-top:32px;padding-top:14px;border-top:1px solid #e2e8f0;color:#66768a;font-size:11px;display:flex;justify-content:space-between;gap:16px}
@media (max-width:640px){.report{margin:0;padding:20px;border:0;border-radius:0}.report-header{align-items:flex-start;flex-direction:column;gap:16px}.period{text-align:left}h1{font-size:24px}.sg{grid-template-columns:repeat(2,minmax(0,1fr))}.two{grid-template-columns:1fr}.card{padding:14px}.risk-heading{flex-wrap:wrap}th,td{padding:8px 6px}}
@page{margin:10mm}
@page network-flows{size:A4 portrait;margin:10mm}
@page http-findings{size:A4 portrait;margin:9mm}
@media print{.report-http{page:http-findings;--table-font-size:8px}.report-http th,.report-http td{padding:5px 4px}}
@media print{.rows{overflow:visible}}
@media print{body{margin:0;background:#fff;font-size:11px;print-color-adjust:exact;-webkit-print-color-adjust:exact}.report{max-width:none;margin:0;padding:0;border:0;border-radius:0}.report-header{flex-direction:row;align-items:center}.period{text-align:right}h1{font-size:24px}h2{font-size:16px;margin-top:22px;break-after:avoid}.sg{grid-template-columns:repeat(4,minmax(0,1fr))}.card{padding:12px}.card .val{font-size:25px}.two{grid-template-columns:1fr 1fr}.summary,.card,.risk-panel,.chart-panel{break-inside:avoid}thead{display:table-header-group}tr{break-inside:avoid}th,td{padding:7px 8px}.footer{font-size:9px}}
@media print{.rows.honeypot tr{break-inside:auto}}   /* long command lists can continue onto the next page */
@media print{
  .report-section,.honeypot-summary>div{break-inside:avoid;page-break-inside:avoid}
  .report-section-daily{break-inside:auto;page-break-inside:auto}
  .report-section table{break-inside:avoid;page-break-inside:avoid}
  body{font-size:var(--table-font-size)}
  table{line-height:1.5}
  th,td,.rows th,.rows td,.rows.traffic th,.rows.traffic td{padding:6px 3px}
  .badge{font-size:inherit;padding:1px 6px}
  .report-traffic{page:network-flows}
  .rows.traffic{overflow:visible}
  .rows.traffic td:last-child{white-space:pre-line;overflow-wrap:anywhere;max-width:220px}
}
"""

def _page(title, period, body, auto_print=False, report_class=""):
    logo = _logo_svg()
    favicon = f'<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,{quote(logo)}">' if logo else ""
    printer = "<script>window.addEventListener('load',()=>setTimeout(()=>window.print(),300))</script>" if auto_print else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>ReconHive {escape(title)} — {escape(period)}</title>{favicon}<style>{_CSS}</style></head>
<body><main class="report {escape(report_class, quote=True)}">
<header class="report-header"><div class="brand">{logo}<div><div class="eyebrow">ReconHive / Security report</div><h1>{escape(title)}</h1></div></div>
<div class="period"><span class="eyebrow">Reporting period</span><strong>{escape(period)}</strong></div></header>
<div class="meta">Generated on: {_dt(time.time())} &nbsp; &middot; &nbsp; ML model: Random Forest (Risk & Attack Type)</div>
{body}
<footer class="footer"><span>Generated by ReconHive.</span></footer>
</main>
{printer}
</body></html>"""

def _table(head, rows, risk_col=None, chunk=None):
    numeric = {"Flows", "Score", "Risk Score", "Confidence", "Risk confidence", "Attack confidence", "Max confidence", "Duration (s)", "Logins tried", "Times",
               "High-risk flows", "Medium-risk flows", "Low-risk flows"}
    th = "".join(f'<th scope="col" class="{"num" if h in numeric else ""}">{escape(h)}</th>' for h in head)
    def td(i, v):
        value = escape(str(v))
        if i == risk_col and str(v).lower() in ("high", "medium", "low"):
            value = f'<span class="badge r-{str(v).lower()}">{escape(str(v).capitalize())}</span>'
        cls = ' class="num"' if head[i] in numeric else ""
        return f"<td{cls}>{value}</td>"
    trs = ["<tr>" + "".join(td(i, v) for i, v in enumerate(r)) + "</tr>" for r in rows]
    if chunk and len(trs) > chunk:
        # PDF only: Chrome paginates one table of thousands of rows extremely slowly (minutes, or never),
        # so print it as a run of small tables with the same header; it looks the same on paper
        return "".join(f'<table><thead><tr>{th}</tr></thead><tbody>{"".join(trs[i:i + chunk])}</tbody></table>'
                       for i in range(0, len(trs), chunk))
    body = "".join(trs)
    return f'<table><thead><tr>{th}</tr></thead><tbody>{body or f"<tr><td colspan={len(head)}>Nothing in this period.</td></tr>"}</tbody></table>'

def to_html_table(kind, data, period, auto_print=False, total=None, chunk=None):
    head, rows = table_rows(kind, data)
    risk_col = head.index("Risk") if "Risk" in head else head.index('Severity') if 'Severity' in head else None
    note = f"<p>{total if total is not None else len(rows)} records.</p>"
    if kind == 'http':
        note += '<p>Suspected SQL injection in HTTP queries. Severity is not the ML risk score. No exploit is confirmed.</p>'
    return _page(TYPES[kind], period, note + f'<div class="rows {kind}">{_table(head, rows, risk_col, chunk)}</div>', auto_print,
                 report_class=f"report-{kind}")

def recommendations(s, eval_data):
    recs = []
    high = [r for r in s["ips"] if r["risk_level"] == "high"]
    trapped = [r["src_ip"] for r in high if r["redirected"]]
    unconfirmed = [r["src_ip"] for r in high if not r["redirected"]]   # High flows but no redirect: possible false positive
    if trapped:
        recs.append(f"Verify the activity of {', '.join(trapped)} (redirected to the honeypot) before blocking them "
                    "at the AWS security group / perimeter firewall.")
    if unconfirmed:
        recs.append(f"Review {', '.join(unconfirmed)}: rated High but not redirected (too few High flows), "
                    + ("so it may be a false positive. Do not block it" if len(unconfirmed) == 1
                       else "so these may be false positives. Do not block them") + " without checking.")
    if s["sessions"]:
        recs.append(f"Review the {s['commands']} attacker commands captured in {s['sessions']} honeypot sessions "
                    "for suspicious behaviour (download URLs, persistence).")
    if s["top_credentials"]:
        recs.append("Review the usernames attackers tried in Login Attempts. Make sure real accounts with "
                    "these names use strong passwords or SSH keys.")
    if eval_data and eval_data.get("accuracy", 1) < 0.8:
        recs.append(f"Model accuracy is {_pct(eval_data['accuracy'])}: retrain before relying on the predictions.")
    else:
        recs.append("Periodically retrain the ML model with network flows from honeypot-confirmed attackers "
                    "that it rated Low (ML Classifier → Retrain), to keep detection current.")
    return recs

def _login_chart(credentials):
    """Every username tried, ranked by attempts (passwords are never reported)."""
    if not credentials:
        return '<p class="support">No login attempts recorded in this period.</p>'
    peak = max(1, max(c["count"] for c in credentials))
    items = []
    for credential in credentials:
        label = escape(str(credential["value"]))
        count = credential["count"]
        items.append(f'<div class="login-item" role="listitem"><span class="login-label">{label}</span>'
                     f'<div class="login-track" aria-hidden="true"><div class="login-fill" '
                     f'style="width:{count / peak * 100:.2f}%"></div></div>'
                     f'<span class="login-count">{count}</span></div>')
    return '<div class="login-chart" role="list" aria-label="Login attempts by username">' + "".join(items) + '</div>'


def _risk_distribution(counts):
    total = sum(counts.values())
    segments = "".join(f'<span class="{level}" style="width:{counts[level] / total * 100:.4f}%"></span>'
                       for level in ("high", "medium", "low")) if total else ""
    description = ", ".join(f"{counts[level]} {level} risk" for level in ("high", "medium", "low"))
    legend = "".join(f'<span><i class="{level}"></i>{level.title()} <strong>{counts[level]}</strong></span>'
                     for level in ("high", "medium", "low"))
    return (f'<div class="risk-panel"><div class="risk-heading"><strong>Source IPs risk distribution</strong>'
            f'</div><div class="risk-bar" role="img" aria-label="{description}">'
            f'{segments}</div><div class="legend">{legend}</div></div>')


def _daily_chart(daily):
    """Inline SVG keeps exported reports independent of scripts and external assets."""
    if not daily:
        return '<div class="chart-panel"><p>No recorded flows in this period.</p></div>'
    daily = sorted(daily, key=lambda d: d["day"])
    peak = max(1, max(sum(d[level] for level in ("high", "medium", "low")) for d in daily))
    scale = 10 ** max(0, len(str(peak)) - 1)
    ceiling = ((peak + scale - 1) // scale) * scale
    left, top, width, height = 48, 18, 864, 180
    shapes = []
    for tick in range(5):
        y = top + height - tick * height / 4
        value = ceiling * tick / 4
        shapes.append(f'<line x1="{left}" x2="{left + width}" y1="{y}" y2="{y}" stroke="#e8edf3"/>'
                      f'<text x="{left - 10}" y="{y + 4}" text-anchor="end">{value:g}</text>')
    step = width / len(daily)
    bar_width = min(48, step * .65)
    label_every = max(1, (len(daily) + 7) // 8)
    colors = {"low": "#429782", "medium": "#d5a34d", "high": "#c65360"}
    for i, day in enumerate(daily):
        x = left + step * (i + .5)
        y = top + height
        for level in ("low", "medium", "high"):
            size = day[level] / ceiling * height
            y -= size
            shapes.append(f'<rect x="{x - bar_width / 2:.2f}" y="{y:.2f}" width="{bar_width:.2f}" '
                          f'height="{size:.2f}" fill="{colors[level]}"><title>'
                          f'{escape(day["day"])}: {day[level]} {level}-risk flows</title></rect>')
        if i % label_every == 0 or i == len(daily) - 1:
            shapes.append(f'<text x="{x:.2f}" y="223" text-anchor="middle">{escape(day["day"][5:])}</text>')
    return ('<div class="chart-panel"><div class="risk-heading"><strong>Recorded flows by risk level</strong>'
            '<span>Daily totals</span></div><div class="legend"><span><i class="high"></i>High</span>'
            '<span><i class="medium"></i>Medium</span><span><i class="low"></i>Low</span></div>'
            '<svg viewBox="0 0 940 240" role="img" aria-label="Daily flows by risk level; each bar shows a recorded date.">'
            + "".join(shapes) + '</svg><p class="chart-note">Dates show month-day. Only dates with stored flow records are shown; '
            'omitted dates are not assumed to have zero traffic.</p></div>')


SECTIONS = ["overview", "daily", "ips", "honeypot", "ports", "alerts", "model", "recs"]

def _n_trees(e):
    return ((e or {}).get("tuning") or {}).get("best_params", {}).get("n_estimators") or "?"

def _attack_model_table(e):
    """Second model: names the attack type of Medium / High flows; its own test results, not the risk model's."""
    a = (e or {}).get("attack_types")
    if not a or "accuracy" not in a:
        return ""
    return "<h3>Attack-type classification</h3>" + _table(["Metric", "Value"], [
        ["Model", f"Random Forest ({_n_trees(e)} trees, balanced class weights)"],
        ["Test accuracy", f"{a['accuracy'] * 100:.2f}%"], ["Macro F1", f"{a['f1_macro']:.4f}"],
        ["Test flows", f"{a['test_attacks']:,} attack flows"],
        ["Attack types", " / ".join(a["types"])]])

def _key_finding(s):
    """What the summary cards below do not show: the top attacker and the most targeted port."""
    if not s["ips_by_risk"]["high"]:
        return "No source IPs were classified as high risk during this period."
    top = s["ips"][0]   # sorted by worst risk, then most flows
    text = (f"The most active high-risk source was <b>{escape(top['src_ip'])}</b> ({top['flows']:,} flows"
            + (", redirected to the honeypot" if top["redirected"] else "") + ").")
    if s["top_ports"]:
        p = s["top_ports"][0]
        svc = f"{escape(p['service'])}, " if p["service"] != "Unknown" else ""
        text += f" The most targeted port was <b>{p['port']}</b> ({svc}{p['flows']:,} flows)."
    return text

def to_html_summary(s, alerts, eval_data, period, auto_print=False, sections=None):
    """sections: the parts to include (default: all of SECTIONS)."""
    want = set(SECTIONS if sections is None else sections)
    ir = s["ips_by_risk"]
    acc = f"{eval_data['accuracy'] * 100:.2f}%" if eval_data else "N/A"
    f1 = f"{eval_data['f1_macro']:.4f}" if eval_data else "N/A"
    parts = {
        "overview": f"""
<h2>Executive Summary</h2>
<section class="summary"><h3>Key finding</h3>
<p class="finding">{_key_finding(s)}</p>
<p class="support">{f"Honeypot: Cowrie recorded {s['sessions']} sessions, {s['login_attempts']} login attempts and {s['commands']} attacker commands." if s['sessions'] else 'No honeypot sessions were recorded during this period.'}</p></section>
<div class="sg">
  <div class="card"><div class="val">{s['total_flows']:,}</div><div class="lbl">Flows analysed</div></div>
  <div class="card"><div class="val">{s['source_ips']}</div><div class="lbl">Source IPs</div></div>
  <div class="card red"><div class="val">{ir['high']}</div><div class="lbl">High-risk IPs</div></div>
  <div class="card"><div class="val">{s['redirects']}</div><div class="lbl">Redirected IPs</div></div>
</div>{_risk_distribution(ir)}""",
        "daily": f"""
<h2>Daily Activity</h2>
{_daily_chart(s['daily'])}
{_table(["Date", "High-risk flows", "Medium-risk flows", "Low-risk flows"], [[d["day"], d["high"], d["medium"], d["low"]] for d in sorted(s["daily"], key=lambda d: d["day"])])}
""",
        "ips": f"""
<h2>Source IPs by Risk</h2>
{_table(["Source IPs", "Flows", "Risk", "Max confidence", "Ports", "Honeypot"],
        [[r["src_ip"], r["flows"], r["risk_level"].upper(), _pct(r["confidence"]), ", ".join(r["ports"]),
          "Redirected" if r["redirected"] else "–"] for r in sorted(s["ips"], key=lambda r: ({"high": 0, "medium": 1, "low": 2}.get(r["risk_level"], 3), -r["flows"]))], risk_col=2)}""",
        "ports": f"""
<h2>Targeted Ports</h2>
{_table(["Port", "Service", "Flows"], [[p["port"], p["service"], p["flows"]] for p in s["top_ports"]])}""",
        "honeypot": f"""
<h2>Honeypot Logins &amp; Commands</h2>
<div class="honeypot-summary">
<div><h3>Login Attempts</h3><p class="chart-note">Username &middot; Number of attempts</p>{_login_chart(s['top_credentials'])}</div>
<div><h3>Commands</h3>{_table(["Command", "Times"], [[c["value"], c["count"]] for c in s["top_commands"]])}</div>
</div>""",
        "alerts": f"""
<h2>Alerts</h2>
<p>{s["alerts_by_risk"]["high"]} high and {s["alerts_by_risk"]["medium"]} medium alerts in this period.</p>
{_table(["Time", "Source IPs", "Risk", "Message"], [[_dt(a["ts"]), a["src_ip"], a["risk_level"].upper(), a["message"]] for a in alerts], risk_col=2)}""",
        "model": f"""
<h2>ML Model Performance</h2>
<h3>Risk classification</h3>
{_table(["Metric", "Value"], [["Model", f"Random Forest ({_n_trees(eval_data)} trees, balanced class weights)"], ["Test accuracy", acc],
                              ["Macro F1", f1], ["Dataset", (eval_data or {}).get("dataset_name", "CIC-IDS2017")],
                              ["Risk classes", "Low (normal) / Medium (reconnaissance) / High (attack)"]])}
{_attack_model_table(eval_data)}""",
        "recs": f"""
<h2>Recommendations</h2>
<ol>{"".join(f"<li>{escape(r)}</li>" for r in recommendations(s, eval_data))}</ol>""",
    }
    body = "".join(f'<section class="report-section report-section-{k}">{parts[k]}</section>' for k in SECTIONS if k in want) or "<p>No sections selected.</p>"
    return _page(TYPES["summary"], period, body, auto_print)
