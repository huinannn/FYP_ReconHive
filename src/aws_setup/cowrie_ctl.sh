#!/usr/bin/env bash
# ============================================================
# cowrie_ctl.sh — start / stop / status of the Cowrie honeypot (used by run.sh, install_cowrie.sh,
# reset_test_data.sh; works the same after an EC2 reboot).
# Usage:  sudo bash src/aws_setup/cowrie_ctl.sh start|stop|restart|status
#
# Why: the `cowrie` launcher runs `twistd` with os.execvp(), which searches PATH. Calling
# cowrie-env/bin/cowrie directly (without activating the virtualenv) leaves cowrie-env/bin off PATH,
# so twistd is not found → "FileNotFoundError: [Errno 2]". Here Cowrie always runs as the non-root
# `cowrie` user with the virtualenv's bin first on PATH (what `source cowrie-env/bin/activate` does).
# Success is reported only when Cowrie is really listening on its port; a running Cowrie is never started twice.
# ============================================================
set -uo pipefail

COWRIE_DIR="${COWRIE_DIR:-/opt/cowrie}"
COWRIE_USER="${COWRIE_USER:-cowrie}"
COWRIE_PORT="${COWRIE_PORT:-2222}"
WAIT_S="${COWRIE_WAIT_S:-20}"
VENV="$COWRIE_DIR/cowrie-env"
PIDFILE="$COWRIE_DIR/var/run/cowrie.pid"
LOG="$COWRIE_DIR/var/log/cowrie/cowrie.log"

listening() {   # something accepts TCP connections on the Cowrie port
  ss -Hltn "sport = :$COWRIE_PORT" 2>/dev/null | grep -q .
}
pid_alive() {   # Cowrie's own pid file points at a live process
  [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null
}
as_cowrie() {   # run the cowrie launcher as the cowrie user, inside its virtualenv
  # Set UTC before Python/Twisted loads its local-timezone formatter. Setting TZ
  # later inside Cowrie can label an already cached local time with a Z suffix.
  sudo -u "$COWRIE_USER" -H env TZ=UTC PATH="$VENV/bin:/usr/local/bin:/usr/bin:/bin" VIRTUAL_ENV="$VENV" \
    bash -c 'cd "$1" && cowrie "$2"' _ "$COWRIE_DIR" "$1"
}
wait_for() {    # wait_for up|down
  for _ in $(seq 1 "$WAIT_S"); do
    if [ "$1" = up ] && listening; then return 0; fi
    if [ "$1" = down ] && ! listening && ! pid_alive; then return 0; fi
    sleep 1
  done
  return 1
}

[ -x "$VENV/bin/cowrie" ] || { echo "[COWRIE] Not installed in $COWRIE_DIR (run: sudo bash src/aws_setup/install_cowrie.sh)"; exit 2; }

case "${1:-status}" in
  start)
    if listening; then echo "[COWRIE] Already running on port $COWRIE_PORT"; exit 0; fi
    if [ -f "$PIDFILE" ] && ! pid_alive; then rm -f "$PIDFILE"; fi   # stale pid file (e.g. after a crash or reboot)
    if pid_alive; then   # starting up but not listening yet: wait instead of starting a second copy
      wait_for up && { echo "[COWRIE] Running on port $COWRIE_PORT"; exit 0; }
      echo "[COWRIE] Process $(cat "$PIDFILE") exists but port $COWRIE_PORT is not open"; exit 1
    fi
    as_cowrie start >/dev/null 2>&1 || true
    if wait_for up; then echo "[COWRIE] Started, listening on port $COWRIE_PORT"; exit 0; fi
    echo "[COWRIE] FAILED to start: nothing is listening on port $COWRIE_PORT. Last log lines:"
    tail -n 15 "$LOG" 2>/dev/null | sed 's/^/          /'
    exit 1 ;;
  stop)
    if ! listening && ! pid_alive; then rm -f "$PIDFILE"; echo "[COWRIE] Not running"; exit 0; fi
    as_cowrie stop >/dev/null 2>&1 || true
    if wait_for down; then echo "[COWRIE] Stopped"; exit 0; fi
    echo "[COWRIE] Still running after stop"; exit 1 ;;
  restart)
    bash "$0" stop && exec bash "$0" start ;;
  status)
    if listening; then echo "[COWRIE] Running on port $COWRIE_PORT"; exit 0; fi
    echo "[COWRIE] Not running"; exit 3 ;;
  *)
    echo "Usage: $0 start|stop|restart|status"; exit 64 ;;
esac
