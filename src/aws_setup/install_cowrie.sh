#!/usr/bin/env bash
# ============================================================
# install_cowrie.sh — Install the Cowrie SSH honeypot on Ubuntu (EC2)
# Usage:  sudo bash src/aws_setup/install_cowrie.sh
# Installs to /opt/cowrie, runs as user "cowrie", listens on port 2222.
# Follows the official guide: https://docs.cowrie.org/en/latest/INSTALL.html
# ============================================================
set -e

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo:  sudo bash src/aws_setup/install_cowrie.sh"; exit 1
fi

COWRIE_DIR=/opt/cowrie

echo "[COWRIE] Installing system packages..."
apt-get update -y
apt-get install -y git python3-venv python3-dev libssl-dev libffi-dev build-essential

echo "[COWRIE] Creating 'cowrie' user..."
id cowrie >/dev/null 2>&1 || adduser --disabled-password --gecos "" cowrie

if [ ! -d "$COWRIE_DIR/.git" ]; then
  echo "[COWRIE] Downloading Cowrie..."
  git clone https://github.com/cowrie/cowrie "$COWRIE_DIR"
fi
chown -R cowrie:cowrie "$COWRIE_DIR"

echo "[COWRIE] Creating virtualenv and installing..."
sudo -u cowrie bash -c "
  cd $COWRIE_DIR
  python3 -m venv cowrie-env
  cowrie-env/bin/python -m pip install --upgrade pip
  cowrie-env/bin/python -m pip install -e .
"

echo "[COWRIE] Starting..."
COWRIE_DIR="$COWRIE_DIR" bash "$(dirname "$0")/cowrie_ctl.sh" start   # virtualenv PATH + checks port 2222

echo
echo "[COWRIE] Done. Listening on port 2222."
echo "         JSON log: $COWRIE_DIR/var/log/cowrie/cowrie.json"
echo "         TTY recordings: $COWRIE_DIR/var/lib/cowrie/tty"
echo "         ReconHive needs read access to both JSON and TTY files for original replay."
echo "         Test it:  ssh -p 2222 root@localhost   (any password)"
