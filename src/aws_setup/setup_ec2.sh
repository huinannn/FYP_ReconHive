#!/usr/bin/env bash
# ============================================================
# setup_ec2.sh — One-time setup of ReconHive on an Ubuntu EC2 instance
# Usage (from the project root):  sudo bash src/aws_setup/setup_ec2.sh
# Safe to run again: it never deletes or resets the database.
# ============================================================
set -e

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo:  sudo bash src/aws_setup/setup_ec2.sh"; exit 1
fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

# Data lives OUTSIDE the code folder, so replacing ~/FYP with new code never touches it
DATA_DIR=/var/lib/reconhive

echo "[SETUP] Installing system packages..."
apt-get update -y
apt-get install -y python3 python3-venv python3-pip iptables sqlite3

echo "[SETUP] Creating Python virtualenv in $ROOT/.venv ..."
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt scapy

if [ -f src/detect/ml_classifier/models/classifier.pkl ]; then
  echo "[SETUP] Trained model found (uploaded from your PC) - skipping training."
else
  echo "[SETUP] Training ML model on this machine (needs the CIC-IDS2017 CSVs in src/detect/ml_classifier/data/)..."
  .venv/bin/python src/detect/ml_classifier/train_model.py
fi

echo "[SETUP] Persistent data folder: $DATA_DIR (database + PCAP evidence)"
mkdir -p "$DATA_DIR/packet_captures" "$DATA_DIR/backups"
chown -R root:root "$DATA_DIR"          # ReconHive runs as root (packet capture + iptables)
chmod 700 "$DATA_DIR" "$DATA_DIR/packet_captures" "$DATA_DIR/backups"

# .env: secrets + paths. Created if missing; the two path lines are added only once.
touch .env
grep -q '^RECONHIVE_DB=' .env || echo "RECONHIVE_DB=$DATA_DIR/reconhive.db" >> .env
grep -q '^PCAP_DIR=' .env     || echo "PCAP_DIR=$DATA_DIR/packet_captures" >> .env
chmod 600 .env                          # SMTP password / API keys: readable by the owner only
echo "[SETUP] Database: $(grep '^RECONHIVE_DB=' .env | cut -d= -f2-)  (created automatically at first start)"

chmod +x run.sh src/aws_setup/*.sh

echo
echo "[SETUP] Done. Next steps:"
echo "  1. Install the honeypot:      sudo bash src/aws_setup/install_cowrie.sh"
echo "  2. Find your network card:    ip -br link        (often ens5 or eth0)"
echo "  3. Start:                     IFACE=ens5 sudo -E ./run.sh"
echo "  4. Back up the database:      sudo bash src/aws_setup/backup_db.sh"
echo "  5. Optional — run at boot:    see README.md (systemd service)"
