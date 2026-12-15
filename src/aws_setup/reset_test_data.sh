#!/usr/bin/env bash
# ============================================================
# reset_test_data.sh — EC2 ONLY: clear old ReconHive test data and start Live Monitor from zero
#
# Usage (from the project root, ReconHive stopped):
#   sudo bash src/aws_setup/reset_test_data.sh                 # dry run: shows what WOULD be cleared, changes nothing
#   sudo bash src/aws_setup/reset_test_data.sh --yes           # do it
#   options:  --honeypot   also clear Cowrie sessions (DB rows; Cowrie's JSON log + TTY files are ARCHIVED, not deleted)
#             --emails     also clear the email log (notifications table)
#
# Cleared:  flows (incl. attack-type results), alerts, flow_pcaps + the .pcap files, redirects (after the iptables
#           rules are removed). Attack-type / MITRE / attacker-profile statistics are computed from these, so they reset too.
# Kept:     ip_lists (whitelist + blocklist), settings, retrain_history, geo/AbuseIPDB caches, the schema,
#           ML models, Cowrie installation, .env. Row ids keep counting up (the retraining "flows used" marker stays valid).
# Safety:   refuses on a non-EC2 database path, refuses while ReconHive runs, makes a verified .backup first,
#           deletes in ONE transaction (all or nothing), stops if any redirect rule cannot be removed.
# ============================================================
set -euo pipefail

YES=0; HONEYPOT=0; EMAILS=0
for a in "$@"; do case "$a" in
  --yes) YES=1 ;; --honeypot) HONEYPOT=1 ;; --emails) EMAILS=1 ;;
  *) echo "Unknown option: $a"; exit 1 ;;
esac; done

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }
[ "$(uname -s)" = Linux ] || { echo "EC2 (Linux) only."; exit 1; }

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# Value of KEY in .env, or "" when the key (or .env) is missing. Never fails: under `set -euo pipefail`
# a grep without a match would otherwise end the script. Strips Windows CR and quotes, like config.py does.
envval() {
  local line
  line="$(grep "^$1=" "$ROOT/.env" 2>/dev/null | tail -n 1)" || line=""
  line="${line#*=}"; line="${line//$'\r'/}"; line="${line%\"}"; line="${line#\"}"; line="${line%\'}"; line="${line#\'}"
  printf '%s' "$line"
}
DB="$(envval RECONHIVE_DB)"; PCAP_DIR="$(envval PCAP_DIR)"
[ -n "$DB" ]       || { echo "RECONHIVE_DB is not set in $ROOT/.env (run setup_ec2.sh). Refusing."; exit 1; }
[ -n "$PCAP_DIR" ] || { echo "PCAP_DIR is not set in $ROOT/.env (run setup_ec2.sh). Refusing."; exit 1; }
COWRIE_LOG="$(envval COWRIE_LOG)"; COWRIE_LOG="${COWRIE_LOG:-/opt/cowrie/var/log/cowrie/cowrie.json}"
TTY_DIR="$(envval COWRIE_TTY_DIR)"; TTY_DIR="${TTY_DIR:-/opt/cowrie/var/lib/cowrie/tty}"
HP_PORT=2222; SSH_PORT=22

# 1. Only the EC2 data folder — never a project-local (Windows / copied) database
case "$DB" in /var/lib/reconhive/*) ;; *) echo "RECONHIVE_DB in .env is '$DB', not under /var/lib/reconhive/. Refusing."; exit 1 ;; esac
case "$PCAP_DIR" in /var/lib/reconhive/*) ;; *) echo "PCAP_DIR in .env is '$PCAP_DIR', not under /var/lib/reconhive/. Refusing."; exit 1 ;; esac
[ -f "$DB" ] || { echo "No database at $DB."; exit 1; }
command -v sqlite3 >/dev/null || { echo "sqlite3 missing:  sudo apt-get install -y sqlite3"; exit 1; }

# 2. ReconHive must be stopped (no writes during the reset)
if systemctl is-active --quiet reconhive 2>/dev/null || pgrep -f "src/app.py" >/dev/null; then
  echo "ReconHive is running. Stop it first:  sudo systemctl stop reconhive   (or Ctrl+C in its terminal)"; exit 1
fi

q() { sqlite3 -batch -noheader "$DB" "$1"; }
echo "Database: $DB"
echo "Current rows:"
for t in flows alerts flow_pcaps redirects honeypot_events honeypot_recordings notifications ip_lists settings retrain_history; do
  printf "  %-20s %s\n" "$t" "$(q "SELECT COUNT(*) FROM $t;")"
done
echo "  port-5000 flows      $(q "SELECT COUNT(*) FROM flows WHERE dst_port = 5000;")"
echo "  active redirects     $(q "SELECT COUNT(*) FROM redirects WHERE released IS NULL;")"
echo "  .pcap files          $(find "$PCAP_DIR" -maxdepth 1 -name '*.pcap' 2>/dev/null | wc -l)"
echo
echo "Will clear: flows, alerts, flow_pcaps + .pcap files, redirects$([ $HONEYPOT = 1 ] && echo ', honeypot_events, honeypot_recordings (+ archive Cowrie log/TTY)')$([ $EMAILS = 1 ] && echo ', notifications')"
echo "Will keep:  ip_lists (whitelist/blocklist), settings, retrain_history, caches, schema, models, Cowrie, .env"
if [ $YES -ne 1 ]; then echo; echo "Dry run only. Re-run with --yes to reset."; exit 0; fi

# 3. Verified backup with SQLite's .backup (consistent even in WAL mode)
STAMP="$(date +%Y%m%d_%H%M%S)"; BK_DIR=/var/lib/reconhive/backups; mkdir -p "$BK_DIR"; chmod 700 "$BK_DIR"
BACKUP="$BK_DIR/before_reset_$STAMP.db"
sqlite3 "$DB" ".backup '$BACKUP'"
[ "$(sqlite3 "$BACKUP" 'PRAGMA integrity_check;')" = ok ] || { echo "Backup failed its integrity check. Nothing changed."; exit 1; }
echo "[1/5] Backup OK: $BACKUP"

# 4. Remove redirect rules (from the database, plus any leftover ReconHive-style rule), verify none is left
rule() { iptables -t nat "$1" PREROUTING -s "$2" -p tcp --dport $SSH_PORT -j REDIRECT --to-port $HP_PORT 2>/dev/null; }
RULES="$(iptables -t nat -S PREROUTING)"
IPS="$(q "SELECT ip FROM redirects WHERE released IS NULL;")
$(echo "$RULES" | awk -v p="--to-ports $HP_PORT" 'index($0,p) && /REDIRECT/ {for(i=1;i<=NF;i++) if($i=="-s") print $(i+1)}' | sed 's#/32$##')"
for ip in $(echo "$IPS" | sort -u); do
  n=0; while rule -C "$ip" && [ $n -lt 10 ]; do rule -D "$ip" || true; n=$((n+1)); done
  if rule -C "$ip"; then echo "Could not remove the redirect rule for $ip. Database NOT changed (backup kept)."; exit 1; fi
  echo "      released $ip"
done
LEFT="$(iptables -t nat -S PREROUTING | grep -- "--to-ports $HP_PORT" || true)"
if [ -n "$LEFT" ]; then
  echo "A redirect to port $HP_PORT is still in iptables. Database NOT changed:"; echo "$LEFT"; exit 1
fi
echo "[2/5] No honeypot redirect rules left in iptables"

# 5. One transaction: all tables or none. Row ids are NOT reset (sqlite_sequence untouched).
SQL="BEGIN IMMEDIATE;
DELETE FROM alerts;
DELETE FROM flow_pcaps;
DELETE FROM flows;
DELETE FROM redirects;"
[ $HONEYPOT = 1 ] && SQL="$SQL
DELETE FROM honeypot_events;
DELETE FROM honeypot_recordings;"
[ $EMAILS = 1 ] && SQL="$SQL
DELETE FROM notifications;"
SQL="$SQL
COMMIT;"
sqlite3 -batch -bail "$DB" "$SQL"
sqlite3 "$DB" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null
sqlite3 "$DB" "VACUUM;"
[ "$(sqlite3 "$DB" 'PRAGMA integrity_check;')" = ok ] || { echo "Integrity check failed after reset. Restore: sudo cp '$BACKUP' '$DB'"; exit 1; }
echo "[3/5] Database cleared and checked"

# 6. PCAP evidence files (only *.pcap inside the EC2 PCAP folder)
find "$PCAP_DIR" -maxdepth 1 -type f -name '*.pcap' -delete
echo "[4/5] PCAP evidence files removed from $PCAP_DIR"

# 7. Optional: archive Cowrie's log + TTY files, otherwise ReconHive re-imports the old sessions at start
if [ $HONEYPOT = 1 ]; then
  ARCH="$BK_DIR/cowrie_$STAMP"; mkdir -p "$ARCH/log" "$ARCH/tty"
  CTL() { COWRIE_DIR=/opt/cowrie bash "$ROOT/src/aws_setup/cowrie_ctl.sh" "$1"; }   # virtualenv PATH, cowrie user
  CTL stop || true
  mv "$(dirname "$COWRIE_LOG")"/cowrie.json* "$ARCH/log/" 2>/dev/null || true
  [ -d "$TTY_DIR" ] && find "$TTY_DIR" -maxdepth 1 -type f -exec mv {} "$ARCH/tty/" \; || true
  echo "      Cowrie log + TTY archived to $ARCH"
  CTL start || echo "      WARNING: Cowrie did not restart — check:  sudo bash src/aws_setup/cowrie_ctl.sh status"
fi
echo "[5/5] Done. Start ReconHive again; Live Monitor starts from zero."
echo "      Undo:  sudo cp '$BACKUP' '$DB' && sudo rm -f '$DB-wal' '$DB-shm'   (with ReconHive stopped)"
