# ============================================================
# config.py — All project settings in one place
# ============================================================
import os

ROOT = os.path.dirname(os.path.abspath(__file__))

# ── Secrets: FYP/.env (KEY=value per line, never committed: see .gitignore) ──
_ENV_FILE = os.path.join(os.path.dirname(ROOT), ".env")
if os.path.exists(_ENV_FILE):
    with open(_ENV_FILE, encoding="utf-8") as f:
        for line in f:
            key, sep, value = line.strip().partition("=")
            if sep and key and not key.startswith("#"):
                os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))

# ── AWS ──────────────────────────────────────────────────────
AWS_REGION        = os.getenv("AWS_REGION", "ap-southeast-5")   # Asia Pacific (Malaysia)

# ── Branding ─────────────────────────────────────────────────
LOGO_DIR          = os.path.join(os.path.dirname(ROOT), "logo")            # FYP/logo/
LOGO_PATH         = os.path.join(LOGO_DIR, "reconhive_logo.svg")           # sidebar, tab icon, reports
FAVICON_PATH      = os.path.join(LOGO_DIR, "favicon.ico")                  # tab icon for browsers without SVG support

# ── Network ──────────────────────────────────────────────────
MONITOR_INTERFACE = os.getenv("IFACE", "eth0")   # network card to sniff (EC2: often ens5)
HONEYPOT_PORT     = 2222                           # Cowrie listens here
REAL_SSH_PORT     = 22

# ── ML ───────────────────────────────────────────────────────
ML_DIR            = os.path.join(ROOT, "detect", "ml_classifier")
MODELS_DIR        = os.path.join(ML_DIR, "models")
DATASET_PATH      = os.path.join(ML_DIR, "data")
MODEL_PATH        = os.path.join(MODELS_DIR, "classifier.pkl")
SCALER_PATH       = os.path.join(MODELS_DIR, "scaler.pkl")
ATTACK_MODEL_PATH = os.path.join(MODELS_DIR, "attack_classifier.pkl")   # attack type → MITRE ATT&CK
EVAL_PATH         = os.path.join(MODELS_DIR, "eval_results.json")

# ── ML model selection (reversible; ORIGINAL is always the default) ──────────
# RECONHIVE_MODEL = "original" (default) | "model_a" | "lab_candidate". The original classifier.pkl / scaler.pkl are
# NEVER overwritten. Model A is a HISTORICAL/experimental model and is OPTIONAL: the main project
# does not require its files. It is loaded READ-ONLY, only if RECONHIVE_MODEL=model_a is set AND the
# artifacts are present; otherwise selecting it fails cleanly and the original stays live.
# Supply the Model A v1 archive (moved out of the project) via RECONHIVE_MODEL_A_DIR, or point at the
# two files directly with RECONHIVE_MODEL_A_PATH / RECONHIVE_MODEL_A_SCALER_PATH.
# Rollback is immediate: unset the variable (or call predictor.use_original()).
_REPO_ROOT          = os.path.dirname(ROOT)
ACTIVE_MODEL        = os.getenv("RECONHIVE_MODEL", "original").strip().lower()
# Default Model A location: the offline experiment writes/keeps it here (git-ignored). Only used if
# model_a is explicitly selected; does not need to exist. Override with RECONHIVE_MODEL_A_DIR.
MODEL_A_DIR         = os.getenv("RECONHIVE_MODEL_A_DIR", os.path.join(ML_DIR, "offline", "model_a"))
MODEL_A_PATH        = os.getenv("RECONHIVE_MODEL_A_PATH",
                                os.path.join(MODEL_A_DIR, "classifier_model_a.pkl"))
MODEL_A_SCALER_PATH = os.getenv("RECONHIVE_MODEL_A_SCALER_PATH",
                                os.path.join(MODEL_A_DIR, "scaler_model_a.pkl"))
# Matched (classifier, scaler) pairs selectable by name. Add future models here, never in-place.
LAB_CANDIDATE_DIR = os.path.join(_REPO_ROOT, "archive", "models_lab_candidate")
PCAP_CANDIDATE_DIR = os.path.join(_REPO_ROOT, "archive", "models_pcap_candidate")
# Phase-7 representative 9-class model (models/experiments/phase7_layered_20261127, frozen
# model_phase7_layered.pkl sha256 9b579dda…, split into the 3-file layout). Opt-in via RECONHIVE_MODEL=phase7_ml;
# attack_classifier.pkl is read from the same directory. The original Production model stays the default.
PHASE7_ML_DIR      = os.path.join(_REPO_ROOT, "archive", "models_phase7_ml_candidate")
MODEL_CHOICES       = {
    "original": (MODEL_PATH, SCALER_PATH),
    "model_a":  (MODEL_A_PATH, MODEL_A_SCALER_PATH),
    "lab_candidate": (os.path.join(LAB_CANDIDATE_DIR, "classifier.pkl"),
                      os.path.join(LAB_CANDIDATE_DIR, "scaler.pkl")),
    # CIC-IDS2017 PCAPs re-extracted with the live extractor + verified lab flows
    # (models/experiments/pcap_reextract_20261118, bundle pcap_lab). Opt-in via RECONHIVE_MODEL=pcap_candidate.
    "pcap_candidate": (os.path.join(PCAP_CANDIDATE_DIR, "classifier.pkl"),
                       os.path.join(PCAP_CANDIDATE_DIR, "scaler.pkl")),
    "phase7_ml": (os.path.join(PHASE7_ML_DIR, "classifier.pkl"),
                  os.path.join(PHASE7_ML_DIR, "scaler.pkl")),
}

def active_model_paths():
    """(classifier_path, scaler_path) for the selected model. An unknown name falls back to the
    original model, so a typo can never silently disable detection."""
    return MODEL_CHOICES.get(ACTIVE_MODEL, MODEL_CHOICES["original"])

# Detection-only test mode: classify and log to the DB / dashboard exactly as usual, but DISABLE the
# outward actions (honeypot redirect / iptables and alert emails) for safe initial integration.
# Default OFF = full production behaviour. Toggle with RECONHIVE_DETECTION_ONLY=1.
DETECTION_ONLY      = os.getenv("RECONHIVE_DETECTION_ONLY", "0").strip().lower() in ("1", "true", "on", "yes")

# ── Flask ─────────────────────────────────────────────────────
FLASK_HOST        = "0.0.0.0"
FLASK_PORT        = int(os.getenv("PORT", "5000"))
# TCP ports left out of ML monitoring: the dashboard's own management traffic (browser polling every 3 s would
# otherwise look like an HTTP flood). Keep these ports closed to the internet (AWS security group: My IP only).
EXCLUDED_PORTS    = frozenset(int(p) for p in os.getenv("MONITOR_EXCLUDE_PORTS", str(FLASK_PORT)).replace(",", " ").split() if p.isdigit())
# Separate plaintext HTTP query findings. No ML-score changes or response actions.
HTTP_INSPECTION_ENABLED = os.getenv('HTTP_INSPECTION_ENABLED','1').strip().lower() not in ('0','false','off')
HTTP_INSPECTION_PORTS = frozenset(int(p) for p in os.getenv('HTTP_INSPECTION_PORTS','80,8080,8000,8888').replace(',', ' ').split() if p.isdigit() and 0<int(p)<65536)
DASHBOARD_URL     = os.getenv("DASHBOARD_URL", f"http://localhost:{FLASK_PORT}")   # link in emails (EC2: http://<public-ip>:5000)
SECRET_KEY        = os.getenv("SECRET_KEY") or os.urandom(32).hex()   # random per start unless set

# ── Data storage ─────────────────────────────────────────────
DB_DIR            = os.path.join(ROOT, "database")
DB_PATH           = os.getenv("RECONHIVE_DB", os.path.join(DB_DIR, "reconhive.db"))   # SQLite database (all saved data)
KEEP_FLOWS_DAYS   = int(os.getenv("KEEP_FLOWS_DAYS", "30"))  # older flows are deleted; 0 = keep forever
HONEYPOT_LOG      = os.getenv("COWRIE_LOG", "/opt/cowrie/var/log/cowrie/cowrie.json")
COWRIE_TTY_DIR    = os.getenv("COWRIE_TTY_DIR", "/opt/cowrie/var/lib/cowrie/tty")
PCAP_DIR          = os.getenv("PCAP_DIR", os.path.join(os.path.dirname(DB_PATH), "packet_captures"))
PCAP_ENABLED      = os.getenv("PCAP_ENABLED", "1").lower() not in ("0", "false", "off")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")   # AbuseIPDB key: set on the server, never in the code
RESEND_API_KEY    = os.getenv("RESEND_API_KEY", "")      # Resend (email) key: set on the server, never in the code
# Email by SMTP (e.g. Gmail + app password): sends to ANY address saved in Settings. Used when set; else Resend.
SMTP_HOST         = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT         = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER         = os.getenv("SMTP_USER", "")
SMTP_PASSWORD     = os.getenv("SMTP_PASSWORD", "").replace(" ", "")   # Gmail shows app passwords with spaces
MAIL_MODE         = os.getenv("PORTAL_MAIL_MODE") or os.getenv("MAIL_MODE") or ("smtp" if SMTP_USER and SMTP_PASSWORD else "resend").strip().lower()
