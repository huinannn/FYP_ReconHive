#!/usr/bin/env bash
# ============================================================
# backup_db.sh — Safe copy of the ReconHive SQLite database (EC2)
# Usage (from the project root):  sudo bash src/aws_setup/backup_db.sh
# Uses SQLite's own .backup command, so the copy is consistent even while
# ReconHive is running (WAL mode: recent writes in reconhive.db-wal are included).
# Keeps the newest 14 backups in /var/lib/reconhive/backups/.
# Download one to your PC:
#   scp -i reconhive-key.pem ubuntu@<EC2-IP>:/tmp/reconhive_latest.db .
# Daily backup at 03:00 (optional):
#   echo "0 3 * * * root bash /home/ubuntu/FYP/src/aws_setup/backup_db.sh" | sudo tee /etc/cron.d/reconhive-backup
# ============================================================
set -e

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo:  sudo bash src/aws_setup/backup_db.sh"; exit 1
fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DB="$(grep '^RECONHIVE_DB=' "$ROOT/.env" 2>/dev/null | cut -d= -f2-)"
DB="${DB:-$ROOT/src/database/reconhive.db}"
OUT_DIR=/var/lib/reconhive/backups

if [ ! -f "$DB" ]; then
  echo "[BACKUP] No database at $DB yet (it is created when ReconHive first starts)."; exit 1
fi

mkdir -p "$OUT_DIR" && chmod 700 "$OUT_DIR"
OUT="$OUT_DIR/reconhive_$(date +%Y%m%d_%H%M%S).db"
sqlite3 "$DB" ".backup '$OUT'"
sqlite3 "$OUT" "PRAGMA integrity_check;" | grep -qx ok || { echo "[BACKUP] Integrity check FAILED for $OUT"; exit 1; }

# a copy the ubuntu user can download with scp
cp "$OUT" /tmp/reconhive_latest.db && chown ubuntu:ubuntu /tmp/reconhive_latest.db 2>/dev/null || true

ls -1t "$OUT_DIR"/reconhive_*.db | tail -n +15 | xargs -r rm --   # keep the newest 14
echo "[BACKUP] OK: $OUT ($(du -h "$OUT" | cut -f1)) · download copy: /tmp/reconhive_latest.db"
