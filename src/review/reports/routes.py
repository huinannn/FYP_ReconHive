# review/reports/routes.py — API for the Reports page
# Every call takes:  type  = summary | traffic | alerts | honeypot
#                    start, end = the period as unix seconds (the browser converts the chosen dates)
#                    label = the period as text, e.g. "25 Sep 2026 – 2 Oct 2026"
#                    q, risk = optional search text and risk filter (traffic / alerts / honeypot)
#                    sections = parts of the summary to include, comma separated (default: all)
import os, json, time
from flask import Blueprint, jsonify, request, Response
from config import EVAL_PATH
from database import log_handler as lh
from respond.alerts.email_sender import send_report_email
from review.reports import report_generator as rg

bp = Blueprint("reports", __name__)

@bp.errorhandler(ValueError)
def _bad_request(error):
    """A bad report type, date or format is the caller's mistake: answer 400 with the reason, not a 500 page."""
    return jsonify({"error": str(error) or "Invalid report request"}), 400
PAGE_SIZE    = 10      # rows per page on the Reports page; downloads contain every matching row
PDF_CHUNK    = 200     # PDF tables are printed in runs of this many rows (one huge table never finishes paginating)
PDF_MAIL_MAX = 2000    # ~10 MB, ~30 s on the t3.micro: stays under the 25 MB Gmail attachment limit and the render timeout

def _eval_data():
    if not os.path.exists(EVAL_PATH): return None
    with open(EVAL_PATH) as f: e = json.load(f)
    from detect.ml_classifier import predictor   # the deployed model's real size (not a fixed number)
    predictor._load(); e["n_trees"] = getattr(predictor._model, "n_estimators", None)
    return e

def _args(src):
    kind = src.get("type", "summary")
    if kind not in rg.TYPES: raise ValueError(f"Unknown report type: {kind}")
    try:
        t0 = float(src.get("start") or 0)
        t1 = float(src.get("end") or time.time() + 1)
    except (TypeError, ValueError):
        raise ValueError("Start and end must be dates in unix seconds") from None
    return kind, t0, t1, src.get("label") or f"{rg._dt(t0)} – {rg._dt(t1)}"

def _filters(src):
    return {"q": (src.get("q") or "").strip()[:100], "risk": src.get("risk") or ""}

def _rows(kind, t0, t1, f, limit=None, offset=0):
    if kind == 'http':
        from detect.http_inspection import store
        return store.between(t0,t1,limit,offset,f['q'])
    if kind == "traffic":  return lh.get_flows_between(t0, t1, limit, offset, **f)
    if kind == "alerts":   return lh.get_alerts_between(t0, t1, limit, offset, **f)
    if kind == "honeypot": return lh.get_sessions_between(t0, t1, limit, offset, f["q"])

def _count(kind, t0, t1, f):
    if kind == 'http':
        from detect.http_inspection import store
        return store.count_between(t0,t1,f['q'])
    if kind == "traffic":  return lh.count_flows_between(t0, t1, **f)
    if kind == "alerts":   return lh.count_alerts_between(t0, t1, **f)
    return len(lh.get_sessions_between(t0, t1, q=f["q"]))

def _sections(src):
    selected = src.get("sections")
    return [x for x in (",".join(rg.SECTIONS) if selected is None else selected).split(",") if x in rg.SECTIONS]

def _summary_html(t0, t1, label, sections, auto_print=False):
    return rg.to_html_summary(lh.get_summary_between(t0, t1), lh.get_alerts_between(t0, t1),
                              _eval_data(), label, auto_print, sections)

@bp.route("/api/report/preview")
def api_report_preview():
    kind, t0, t1, label = _args(request.args)
    if kind == "summary":
        s = lh.get_summary_between(t0, t1)
        e = _eval_data()
        s["recommendations"] = rg.recommendations(s, e)
        s["latest_alerts"] = [{"time": rg._dt(a["ts"]), "src_ip": a["src_ip"], "risk_level": a["risk_level"],
                               "message": a["message"]} for a in lh.get_alerts_between(t0, t1)]
        s["model"] = {"accuracy": e.get("accuracy"), "f1": e.get("f1_macro"),
                      "dataset": e.get("dataset_name", "CIC-IDS2017")} if e else None
        return jsonify({"type": kind, "summary": s})
    f = _filters(request.args)
    total = _count(kind, t0, t1, f)
    pages = max(1, -(-total // PAGE_SIZE))
    page = min(max(1, int(request.args.get("page") or 1)), pages)
    head, rows = rg.table_rows(kind, _rows(kind, t0, t1, f, PAGE_SIZE, (page - 1) * PAGE_SIZE))
    return jsonify({"type": kind, "columns": head, "rows": rows, "total": total,
                    "page": page, "pages": pages, "page_size": PAGE_SIZE})

# Reports page preview only (downloads, PDF and print stay one complete document): show the report a page at a time.
# Summary = one page per section; any table longer than PREVIEW_ROWS rows is split over several pages.
_PREVIEW_PAGER = """<style>
.pv-pager{display:flex;align-items:center;gap:6px;margin:12px 0 4px;font:12px/1.4 Poppins,system-ui,sans-serif;color:#475569}
.pv-dd{position:relative;margin-right:auto}
.pv-dd-btn{display:flex;align-items:center;gap:8px;min-width:200px;height:34px;padding:7px 10px;border:1px solid rgba(30,100,170,.22);border-radius:7px;background:#fff;font:inherit;font-size:13px;color:#0F172A;cursor:pointer;text-align:left}
.pv-dd-btn:hover,.pv-dd.open .pv-dd-btn{border-color:#1E88D9}
.pv-dd.open .pv-dd-btn{box-shadow:0 0 0 3px rgba(30,136,217,.12)}
.pv-dd-btn span{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pv-dd-btn svg{width:15px;height:15px;flex-shrink:0;stroke:#64748B;transition:transform .15s}
.pv-dd.open .pv-dd-btn svg{transform:rotate(180deg)}
.pv-dd-menu{display:none;position:absolute;z-index:30;top:calc(100% + 6px);left:0;min-width:100%;width:max-content;max-height:320px;overflow-y:auto;padding:6px;background:#fff;border:1px solid rgba(30,100,170,.22);border-radius:12px;box-shadow:0 12px 32px rgba(0,0,0,.22)}
.pv-dd.open .pv-dd-menu{display:block;animation:pvIn .12s ease}
@keyframes pvIn{from{opacity:0;transform:translateY(-4px)}}
.pv-opt{display:flex;align-items:center;gap:10px;width:100%;padding:8px 10px;border:0;border-radius:7px;background:none;font:inherit;font-size:13px;color:#0F172A;cursor:pointer;text-align:left}
.pv-opt:hover,.pv-opt:focus-visible{background:#E1EFFB;outline:none}
.pv-opt.on{color:#1E88D9;font-weight:600}
.pv-opt i{margin-left:auto;padding-left:4px;font-style:normal;visibility:hidden}.pv-opt.on i{visibility:visible}
.pv-pager .info{color:#64748B;margin-right:6px}
.pv-pager>button{min-width:34px;height:34px;padding:0 10px;border:1px solid rgba(30,100,170,.22);border-radius:7px;background:#fff;font:inherit;font-size:14px;font-weight:500;color:#0F172A;cursor:pointer}
.pv-pager>button:hover:not(:disabled){background:#E1EFFB}
.pv-pager>button:disabled{opacity:.4;cursor:default}
.pv-pager .pg{padding:0 6px;font-family:'JetBrains Mono',ui-monospace,monospace;font-variant-numeric:tabular-nums}
.report [hidden]{display:none!important}
</style>
<script>(function () {
  var PER = 100, sheet = document.querySelector('.report'); if (!sheet) return;
  var secs = [].slice.call(document.querySelectorAll('.report-section')), units = [];
  if (!secs.length) secs = [null];   // table report: one block, only its rows are paged
  secs.forEach(function (sec) {
    var root = sec || sheet, h = root.querySelector('h2'), name = h ? h.textContent : 'Records';
    var bodies = [].slice.call(root.querySelectorAll('tbody')), big = null;
    bodies.forEach(function (b) { if (b.rows.length > PER && (!big || b.rows.length > big.rows.length)) big = b; });
    var n = big ? Math.ceil(big.rows.length / PER) : 1;
    for (var k = 0; k < n; k++) units.push({sec: sec, name: name, first: !k, body: big, from: k * PER,
      rows: n > 1 ? (k * PER + 1) + '\u2013' + Math.min((k + 1) * PER, big.rows.length) + ' of ' + big.rows.length + ' rows' : ''});
  });
  if (units.length < 2) return;   // the whole report fits on one page: no pager
  // one pager above the report, same shape as the dashboard's table pager: section · rows   << < 1 / 70 > >>
  var nav = document.createElement('nav'), cur = 0, meta = document.querySelector('.meta');
  nav.className = 'pv-pager';
  nav.innerHTML = '<div class="pv-dd"><button type="button" class="pv-dd-btn" aria-haspopup="listbox" aria-expanded="false" aria-label="Go to section"><span></span>'
    + '<svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg></button>'
    + '<div class="pv-dd-menu" role="listbox"></div></div><span class="info"></span>'
    + '<button type="button" data-p="first" title="First page">\u00ab</button><button type="button" data-p="-1" title="Previous page">\u2039</button>'
    + '<span class="pg"></span><button type="button" data-p="1" title="Next page">\u203a</button><button type="button" data-p="last" title="Last page">\u00bb</button>';
  // section dropdown, same look as the dashboard's dropdowns (button + popup list, ✓ on the current one)
  var dd = nav.querySelector('.pv-dd'), ddBtn = dd.querySelector('.pv-dd-btn'), menu = dd.querySelector('.pv-dd-menu');
  units.forEach(function (u, i) { if (!u.first) return; var o = document.createElement('button'); o.type = 'button'; o.className = 'pv-opt'; o.setAttribute('role', 'option');
    o.dataset.i = i; o.innerHTML = '<span></span><i>✓</i>'; o.firstChild.textContent = u.name; menu.appendChild(o); });   // one entry per section
  function openDd(on) { dd.classList.toggle('open', on); ddBtn.setAttribute('aria-expanded', on); }
  ddBtn.onclick = function (e) { e.stopPropagation(); openDd(!dd.classList.contains('open')); };
  menu.onclick = function (e) { var o = e.target.closest('.pv-opt'); if (o) { openDd(false); show(+o.dataset.i); } };
  document.addEventListener('click', function () { openDd(false); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') openDd(false); });
  nav.querySelectorAll('[data-p]').forEach(function (b) { b.onclick = function () {
    var r = range(), p = b.dataset.p;   // pages stay inside the current section; the dropdown changes section
    show(p === 'first' ? r[0] : p === 'last' ? r[1] : Math.max(r[0], Math.min(r[1], cur + +p))); }; });
  function range() {   // first and last page index of the current section
    var a = cur, z = cur; while (a > 0 && !units[a].first) a--; while (z < units.length - 1 && !units[z + 1].first) z++; return [a, z]; }
  (meta || sheet.firstChild).after(nav);
  if (!secs[0]) {   // table report (not the Incident Summary): no section dropdown, and the pager already says "of N rows"
    dd.style.visibility = 'hidden';
    [].forEach.call(sheet.querySelectorAll('p'), function (p) { if (/^[\\d,]+ records\\.$/.test(p.textContent.trim())) p.hidden = true; });
  }
  function show(i) {
    cur = Math.max(0, Math.min(units.length - 1, i)); var u = units[cur];
    secs.forEach(function (s) { if (s) s.hidden = s !== u.sec; });
    units.forEach(function (x) { if (x.body) [].forEach.call(x.body.rows, function (r, j) { r.hidden = x.body === u.body && (j < u.from || j >= u.from + PER); }); });
    var s = cur; while (s > 0 && !units[s].first) s--;
    ddBtn.firstChild.textContent = units[s].name;
    [].forEach.call(menu.children, function (o) { var on = +o.dataset.i === s; o.classList.toggle('on', on); o.setAttribute('aria-selected', on); });
    nav.querySelector('.info').textContent = u.rows;
    var r = range();
    nav.querySelector('.pg').textContent = (cur - r[0] + 1) + ' / ' + (r[1] - r[0] + 1);   // page within this section
    nav.querySelector('[data-p="first"]').disabled = nav.querySelector('[data-p="-1"]').disabled = cur === r[0];
    nav.querySelector('[data-p="last"]').disabled = nav.querySelector('[data-p="1"]').disabled = cur === r[1];
    if (window.frameElement && window.frameElement.getBoundingClientRect().top < 0) window.frameElement.scrollIntoView({block: 'start'});   // back to the top of the sheet
  }
  show(0);
})();</script>"""

@bp.route("/api/report/download")
def api_report_download():
    kind, t0, t1, label = _args(request.args)
    fmt = request.args.get("format", "pdf")
    name = f"reconhive_{kind}_{time.strftime('%Y%m%d', time.localtime(t0)) if t0 else 'all'}" \
           f"-{time.strftime('%Y%m%d', time.localtime(t1 - 1))}"
    if fmt in ("csv", "xlsx"):
        if kind == "summary": return jsonify({"error": "The summary is available as PDF or HTML"}), 400
        export = rg.to_xlsx if fmt == "xlsx" else rg.to_csv
        mimetype = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" if fmt == "xlsx" else "text/csv"
        try:
            content = export(kind, _rows(kind, t0, t1, _filters(request.args)), label)
        except ValueError as error:
            return jsonify({"error": str(error)}), 400
        return Response(content, mimetype=mimetype,
                        headers={"Content-Disposition": f"attachment;filename={name}.{fmt}"})
    pdf = fmt == "pdf"   # PDF = the HTML page opened in a tab with the print dialog ("Save as PDF")
    inline = request.args.get("inline") == "1"   # the Reports page preview: show it, don't download or print
    html = (_summary_html(t0, t1, label, _sections(request.args), pdf and not inline) if kind == "summary" else
            rg.to_html_table(kind, _rows(kind, t0, t1, _filters(request.args)), label, pdf and not inline,
                             _count(kind, t0, t1, _filters(request.args)), PDF_CHUNK if pdf and not inline else None))
    if inline:   # in the dashboard preview the page is already framed: white sheet, no grey margin or second border
        html = html.replace("</head>", "<style>body{background:#fff}.report{margin:0 auto;border:0;border-radius:0;zoom:.82}"
                            "html,body{overflow:hidden}</style></head>", 1)
        html = html.replace("</body>", _PREVIEW_PAGER + "</body>", 1)   # preview only: split a long report into pages
    headers = {} if pdf or inline else {"Content-Disposition": f"attachment;filename={name}.html"}
    return Response(html, mimetype="text/html", headers=headers)

@bp.route("/api/report/email", methods=["POST"])
def api_report_email():
    try:
        return jsonify(build_report_email(request.json or {}))
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400


def build_report_email(src, preview=False):
    """Use the same period, filters, sections and format as the Reports form."""
    kind, t0, t1, label = _args(src)
    fmt = src.get('format') or 'html'
    if fmt not in ('pdf', 'html', 'xlsx'):
        raise ValueError('Choose PDF, HTML or Excel for the email attachment')
    if fmt == 'xlsx' and kind == 'summary':
        raise ValueError('The incident summary is available as PDF or HTML')
    cadence = {'7d': 'Weekly', '30d': 'Monthly', 'month': 'Monthly', 'today': 'Daily'}.get(src.get('range'), 'Custom')
    filename = f"reconhive_{kind}_{time.strftime('%Y%m%d', time.localtime(t0))}-{time.strftime('%Y%m%d', time.localtime(t1 - 1))}.{fmt}"
    if preview:
        content = b''  # Preview only renders the attachment label; no PDF process or email delivery.
    elif fmt == 'xlsx':
        content = rg.to_xlsx(kind, _rows(kind, t0, t1, _filters(src)), label)
    else:
        total = None if kind == 'summary' else _count(kind, t0, t1, _filters(src))
        if fmt == 'pdf' and total and total > PDF_MAIL_MAX:
            raise ValueError(f'{total:,} rows is too large for a PDF email (limit {PDF_MAIL_MAX:,}). '
                             'Choose Excel or HTML, pick a shorter period, or download the PDF instead.')
        html = (_summary_html(t0, t1, label, _sections(src)) if kind == 'summary' else
                rg.to_html_table(kind, _rows(kind, t0, t1, _filters(src)), label, total=total,
                                 chunk=PDF_CHUNK if fmt == 'pdf' else None))
        if fmt == 'pdf':
            from review.reports.pdf_export import to_pdf
            content = to_pdf(html)
        else:
            content = html.encode('utf-8')
    result = send_report_email('', None, rg.TYPES[kind], label, cadence=cadence,
                               attachment={'filename': filename, 'content': content})
    return {**result, 'format': {'xlsx': 'Excel', 'pdf': 'PDF', 'html': 'HTML'}[fmt]}
