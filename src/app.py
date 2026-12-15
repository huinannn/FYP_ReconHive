# ============================================================
# app.py — Starts ReconHive: web server + packet capture
# ============================================================
# The dashboard is built from shared/ (shared.html + shared.css + shared.js)
# plus one page.html + page.js in each feature folder (detect/live_monitor/, …).
# Each feature folder also has routes.py with that page's API; this file registers them all.
# Run:  python src/app.py   (add --reload for automatic restarts during development)
# ============================================================
import os, sys
sys.dont_write_bytecode = True   # no __pycache__ folders
SRC = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SRC)

from urllib.parse import urlparse
from flask import Flask, send_from_directory, render_template, request, jsonify
from config import FLASK_HOST, FLASK_PORT, SECRET_KEY, DB_DIR, MODEL_PATH, LOGO_PATH, FAVICON_PATH

# Feature folders, grouped like the sidebar: detect/ → respond/ → review/
FEATURES = ["detect.live_monitor", "detect.ml_classifier", "detect.explainable_ai",
            "respond.alerts", "respond.honeypot", "respond.ip_manager",
            "review.attack_map", "review.attacker_profile", "review.mitre_attack", "review.reports",
            "settings", "shared.security_console"]

app = Flask(__name__, static_folder=None, template_folder=".")   # templates are found from src/
app.config["TEMPLATES_AUTO_RELOAD"] = True   # page.html / page.js / shared.css edits show on browser refresh (no restart)
app.secret_key = SECRET_KEY


@app.before_request
def block_cross_site_requests():
    """Changes (POST) are only accepted from the dashboard itself: they must be JSON, and a
    request sent by another website (different Origin) is refused. This stops a malicious page
    open in the admin's browser from releasing redirects or changing settings (CSRF)."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    origin = request.headers.get("Origin")
    if origin and urlparse(origin).netloc != request.host:
        return jsonify({"error": "Cross-site request refused"}), 403
    if not request.is_json:
        return jsonify({"error": "Requests must be JSON"}), 415
    return None


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"        # no MIME-type guessing
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"            # other sites can't frame the dashboard (clickjacking); Reports previews its own file
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


# ── Terminal: one short line per request instead of werkzeug's long log lines ──
# Shown: page loads, every change (POST …) and every error. Hidden: the dashboard's background
# refreshes (GET /api/… that succeed) and static files, so the terminal stays readable.
import time, logging, re
_COLOR = {2: "\033[32m", 3: "\033[36m", 4: "\033[33m", 5: "\033[31m"}   # green / cyan / yellow / red
_QUIET = (".svg", ".ico", ".png", ".js", ".css", ".map")

def _line(middle, text):
    """Every terminal line has the same shape:  time  code/tag  text  (columns line up: tag padded to 7)"""
    pad = " " * max(0, 7 - len(re.sub(r"\033\[[0-9;]*m", "", middle)))   # pad by visible width, not colour codes
    return f"\033[2m{time.strftime('%H:%M:%S')}\033[0m  {middle}{pad}  {text}"

class _WerkzeugLines(logging.Handler):
    """Werkzeug's own messages: only errors are shown (reload notices and request logs are dropped)."""
    def emit(self, rec):
        msg = rec.getMessage()
        if rec.levelno >= logging.ERROR:
            print(_line("\033[1;31mERROR\033[0m", msg.strip()), flush=True)

_wz = logging.getLogger("werkzeug")
_wz.handlers, _wz.propagate = [_WerkzeugLines()], False
_wz.setLevel(logging.INFO)

class _TaggedStdout:
    """print("[MONITOR] text") from other modules → the same shape:  23:16:20  MONITOR  text"""
    _tag = re.compile(r"^\s*\[([A-Z]+)\]\s*(.*)$", re.S)
    def __init__(self, out, quiet=()): self._out, self._quiet, self._skip = out, quiet, False
    def write(self, s):
        m = self._tag.match(s)
        if m and m.group(1) in self._quiet:   # e.g. MONITOR after an auto-reload: already shown at the first start
            self._skip = True; return len(s)
        if self._skip and s == "\n":          # the newline print() sends after a skipped line
            self._skip = False; return 1
        self._skip = False
        return self._out.write(_line(f"\033[1;35m{m.group(1)}\033[0m", m.group(2)) if m else s)
    def __getattr__(self, name): return getattr(self._out, name)

@app.after_request
def log_request(resp):
    code, path = resp.status_code, request.path
    quiet = (request.method == "GET" and code < 400 and (path.startswith("/api/") or path.endswith(_QUIET))) \
            or (path == "/api/page-view" and code < 400)   # printed as a PAGE line instead
    if not quiet:
        # 23:15:10  200      GET    /live-monitor
        print(_line(f"\033[1m{_COLOR.get(code // 100, '')}{code}\033[0m",
                    f"{request.method:<6} {path}"), flush=True)
    return resp

for folder in FEATURES:
    app.register_blueprint(__import__(f"{folder}.routes", fromlist=["bp"]).bp)


PAGE_PATHS = ["live-monitor", "ml-classifier", "explainable-ai", "alerts", "honeypot",
              "ip-manager", "attack-map", "attacker-profile", "mitre-attack", "reports", "simulator", "settings"]   # same as PATHS in shared/shared.js


@app.route("/")
@app.route("/<any(" + ", ".join(f'"{p}"' for p in PAGE_PATHS) + "):page>")
def index(page=None):
    """The dashboard is one page; every sidebar page has its own address so refresh,
    bookmarks and the browser's back button work (the page's JavaScript shows the right page).
    Jinja joins shared/shared.html (+ shared.css, shared.js) with every feature folder's page.html and page.js."""
    resp = app.make_response(render_template("shared/shared.html"))
    resp.headers["Cache-Control"] = "no-cache"   # browser always checks for a newer page (no stale old version)
    return resp


@app.route("/api/page-view", methods=["POST"])
def page_view():
    """A sidebar click (the dashboard switches pages without reloading): logged like a page load,  200  GET  /alerts"""
    path = str((request.json or {}).get("path", ""))
    if path.lstrip("/") in PAGE_PATHS:
        print(_line(f"\033[1m{_COLOR[2]}200\033[0m", f"{'GET':<6} {path}"), flush=True)
    return "", 204


@app.route("/logo.svg")
def logo():
    """The logo in FYP/logo/ — used by the sidebar and the browser tab icon."""
    return send_from_directory(os.path.dirname(LOGO_PATH), os.path.basename(LOGO_PATH))


@app.route("/favicon.ico")
def favicon():
    """Fallback tab icon (made from reconhive_logo.svg) for browsers that can't use SVG icons."""
    return send_from_directory(os.path.dirname(FAVICON_PATH), os.path.basename(FAVICON_PATH))


if __name__ == "__main__":
    from werkzeug.serving import is_running_from_reloader
    reload_enabled = "--reload" in sys.argv
    if not os.path.exists(MODEL_PATH):
        sys.exit("[APP] No trained ML model found - run:  python src/detect/ml_classifier/train_model.py")
    if os.name == "nt": os.system("")   # turn on colours in the Windows console
    # after an auto-reload the capture status is the same as at the first start, so don't repeat it
    import tempfile
    if not is_running_from_reloader():
        os.environ["RECONHIVE_RUN_ID"] = str(os.getpid())   # inherited by every restarted server process
    first_mark = os.path.join(tempfile.gettempdir(), f"reconhive_started_{os.environ['RECONHIVE_RUN_ID']}")
    reloaded = is_running_from_reloader() and os.path.exists(first_mark)
    if is_running_from_reloader() and not reloaded:
        open(first_mark, "w").close()
    sys.stdout = _TaggedStdout(sys.stdout, quiet=("MONITOR",) if reloaded else ())   # [MONITOR] … → time-first lines
    import flask.cli
    flask.cli.show_server_banner = lambda *a, **k: None   # hide Flask's own "Serving Flask app" lines
    if not is_running_from_reloader():   # print the banner once (the reloader starts the app twice)
        print(f"\n\033[1;36mReconHive is running\033[0m\n"
              f"Dashboard http://localhost:{FLASK_PORT}\n"
              f"Mode      {'auto-reload on' if reload_enabled else 'normal'} | Ctrl+C to stop\n", flush=True)
    # The reloader parent only watches files; background work belongs to its server child.
    if not reload_enabled or is_running_from_reloader():
        from detect.live_monitor import monitor
        from database import log_handler
        from respond.honeypot.honeypot_redirect import restore_rules
        from respond.ip_manager.ip_lists import restore_blocks
        os.makedirs(DB_DIR, exist_ok=True)
        log_handler.start_maintenance()   # copies Cowrie events into the database, deletes old flows
        restore_rules()                   # re-apply honeypot redirects saved in the database
        restore_blocks()                  # re-apply blocklist DROP rules (iptables is empty after a reboot)
        from detect.ml_classifier import predictor
        predictor._load()                 # load both ML models now, so the first dashboard request is fast
        monitor.start()
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=False, use_reloader=reload_enabled, reloader_type="stat",
            load_dotenv=False)   # config.py already reads .env (no python-dotenv tip)
