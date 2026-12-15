#!/usr/bin/env bash
# ============================================================
# run.sh — Start ReconHive on Linux / AWS EC2 (live capture)
# ============================================================
# Usage:
#   sudo ./run.sh                     capture on eth0
#   IFACE=ens5 sudo -E ./run.sh       capture on another network card
#   sudo ./run.sh --train             retrain the ML model first, then start
#   sudo ./run.sh --demo              add demo data (replaces old demo rows), then start
#   sudo ./run.sh --clear-demo        remove the demo data, then start
# First-time setup: sudo bash src/aws_setup/setup_ec2.sh  (see README.md)
# ============================================================
set -e

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
export PYTHONDONTWRITEBYTECODE=1   # no __pycache__ folders

TRAIN=0
DEMO=""
for arg in "$@"; do
  case "$arg" in
    --train)      TRAIN=1 ;;
    --demo)       DEMO=add ;;
    --clear-demo) DEMO=clear ;;
    -h|--help) sed -n '5,11p' "$0"; exit 0 ;;
    *)         echo "[RUN] Unknown option: $arg  (try --help)"; exit 1 ;;
  esac
done

# Prefer the project virtualenv created by src/aws_setup/setup_ec2.sh
if [ -x "$ROOT/.venv/bin/python" ]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="${PYTHON:-python3}"
fi

echo "================================================"
echo "  ReconHive — ML Honeypot Security Framework"
echo "================================================"

if [ "$(id -u)" -ne 0 ]; then
  echo "[RUN] Needs root for packet capture and iptables:  sudo ./run.sh"
  exit 1
fi

# 1. Python packages
if ! "$PY" -c "import flask, sklearn, pandas, numpy, psutil, requests, rich, scapy" 2>/dev/null; then
  echo "[RUN] Missing Python packages. Install them with:"
  echo "        $PY -m pip install -r requirements.txt"
  exit 1
fi

# 2. Train the model only when asked (--train)
if [ "$TRAIN" = 1 ]; then
  echo "[RUN] Training ML model..."
  "$PY" src/detect/ml_classifier/train_model.py
elif [ ! -f "src/detect/ml_classifier/models/classifier.pkl" ]; then
  echo "[RUN] No ML model found: run \"./run.sh --train\" once to create it."
fi

# 2b. Demo data (stored in the same database as the live data)
if [ "$DEMO" = add ]; then
  echo "[RUN] Adding demo data..."
  "$PY" src/database/demo_data.py
elif [ "$DEMO" = clear ]; then
  "$PY" src/database/demo_data.py --clear
fi

# 3. Network interface
IFACE="${IFACE:-eth0}"
if ! ip link show "$IFACE" >/dev/null 2>&1; then
  echo "[RUN] Network interface '$IFACE' not found. Available:"
  ip -br link | awk '{print "        " $1}'
  echo "      Re-run with:  IFACE=<name> sudo -E ./run.sh"
  exit 1
fi
export IFACE

# 4. Cowrie honeypot (runs as its own non-root user)
# cowrie_ctl.sh: virtualenv on PATH, `cowrie` user, no duplicate start, success only when port 2222 listens
if ! bash src/aws_setup/cowrie_ctl.sh start; then
  echo "[RUN] WARNING: Cowrie is not running — redirected attackers will have nothing to connect to."
  echo "      Check:  sudo bash src/aws_setup/cowrie_ctl.sh status   (install: sudo bash src/aws_setup/install_cowrie.sh)"
fi

# 5. Start the dashboard (Flask + packet capture + ML)
echo "[RUN] Dashboard → http://localhost:${PORT:-5000}"
exec "$PY" src/app.py
