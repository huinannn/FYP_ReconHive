#!/usr/bin/env bash
# ============================================================
# enable_persession_tty.sh — authentic per-session Cowrie TTY recordings (ReconHive)
# ============================================================
# WHY: Cowrie de-duplicates TTY logs by an INPUT-only hash. On a hash collision it runs
#   os.remove(self.ttylogFile), discarding that session's own file — which still held THIS
#   session's own frame timestamps. Two sessions with identical shell output then share one
#   file carrying only the first session's timestamps, so ReconHive's timestamp validation
#   (correctly) refuses to show it as the second session's original recording.
# FIX (smallest, authenticity-preserving): on a collision, KEEP the session's own file as
#   reconhive-<file>.tty (its own content + timestamps) instead of removing it, and emit a
#   `reconhive_ttylog` field. ReconHive already PREFERS reconhive_ttylog and still runs the
#   SAME timestamp/session validation — nothing is weakened; each session just gets its own file.
# SAFE: idempotent, backs up the original, verifies the result compiles, changes NOTHING else.
#   Verified against Cowrie 3.1.6 (installed via install_cowrie.sh). Re-run after a Cowrie upgrade.
# USAGE (on EC2, AFTER testing on an isolated copy):
#   sudo bash src/aws_setup/enable_persession_tty.sh
#   sudo bash src/aws_setup/cowrie_ctl.sh restart      # new sessions only; existing recordings untouched
# REVERT:  sudo mv <insults.py>.reconhive.bak <insults.py> && restart Cowrie
# ============================================================
set -e
F="${1:-/opt/cowrie/src/cowrie/insults/insults.py}"
[ -f "$F" ] || { echo "[persession-tty] ERROR: $F not found"; exit 1; }
PY="${PYTHON:-python3}"
"$PY" - "$F" <<'PY'
import sys
f = sys.argv[1]
orig = open(f, encoding="utf-8").read()
if "reconhive_ttylog" in orig:
    print("[persession-tty] already applied — no change"); sys.exit(0)

OLD = (
"            if os.path.exists(shasumfile):\n"
"                duplicate = True\n"
"                os.remove(self.ttylogFile)\n"
"            else:\n"
"                duplicate = False\n"
"                os.rename(self.ttylogFile, shasumfile)\n"
)
NEW = (
"            if os.path.exists(shasumfile):\n"
"                duplicate = True\n"
"                # ReconHive: keep an authentic per-session copy (THIS session's own timestamps)\n"
"                # instead of discarding it, so de-duplicated sessions still have their own TTY.\n"
"                reconhive_file = os.path.join(self.ttylogPath, 'reconhive-' + os.path.basename(self.ttylogFile) + '.tty')\n"
"                os.rename(self.ttylogFile, reconhive_file)\n"
"            else:\n"
"                duplicate = False\n"
"                reconhive_file = shasumfile\n"
"                os.rename(self.ttylogFile, shasumfile)\n"
)
if OLD not in orig:
    print("[persession-tty] ERROR: expected ttylogClose block not found (Cowrie version mismatch). No change made."); sys.exit(1)
patched = orig.replace(OLD, NEW, 1)

DISP = "            ttylog=shasumfile,\n"
if DISP not in patched:
    print("[persession-tty] ERROR: cowrie.log.closed dispatch line not found. No change made."); sys.exit(1)
patched = patched.replace(DISP, DISP + "            reconhive_ttylog=reconhive_file,\n", 1)

import ast
ast.parse(patched)   # refuse to write anything that would not import
open(f + ".reconhive.bak", "w", encoding="utf-8").write(orig)
open(f, "w", encoding="utf-8").write(patched)
print("[persession-tty] patched", f, "(backup:", f + ".reconhive.bak)")
PY
echo "[persession-tty] Done. Restart Cowrie to apply to NEW sessions:"
echo "  sudo bash \"$(dirname "$0")/cowrie_ctl.sh\" restart"
