#!/usr/bin/env bash
# Local lab runner for hosts without Docker: starts old + new DHCP servers and
# the console as three processes using high UDP ports, all over real UDP
# loopback sockets. Use tests/run_e2e.py for the automated self-test instead.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-${VIRTUAL_ENV:-$HOME/.venvs/dhcp-lab}/bin/python}"
[ -x "$PY" ] || PY="$(command -v python3)"
export PYTHONPATH="$PWD"
LAB_DIR="${LAB_DIR:-./data/lab}"
mkdir -p "$LAB_DIR"

# --- old server: UDP 1067, API 8001 ---
DHCP_ROLE=old DHCP_SERVER_ID=127.0.0.10 DHCP_SERVER_PORT=1067 \
  DHCP_UNICAST_REPLY=1 DHCP_DB_PATH="$LAB_DIR/old.db" API_PORT=8001 \
  "$PY" -m app.seed
DHCP_ROLE=old DHCP_SERVER_ID=127.0.0.10 DHCP_SERVER_PORT=1067 \
  DHCP_UNICAST_REPLY=1 DHCP_DB_PATH="$LAB_DIR/old.db" API_PORT=8001 \
  "$PY" -m app.server_app &
OLD_PID=$!

# --- new server: UDP 1068, API 8002 ---
DHCP_ROLE=new DHCP_SERVER_ID=127.0.0.11 DHCP_SERVER_PORT=1068 \
  DHCP_UNICAST_REPLY=1 DHCP_DB_PATH="$LAB_DIR/new.db" API_PORT=8002 \
  "$PY" -m app.server_app &
NEW_PID=$!

# --- console ---
OLD_API_URL=http://127.0.0.1:8001 NEW_API_URL=http://127.0.0.1:8002 \
  OLD_UDP_ADDR=127.0.0.10:1067 DHCP_CLIENT_PORT=1069 \
  DHCP_DISCOVER_TARGETS=127.0.0.10:1067,127.0.0.11:1068 \
  "$PY" -m uvicorn app.console.app:app --host 127.0.0.1 --port 8080 &
CON_PID=$!

echo "old=$OLD_PID new=$NEW_PID console=$CON_PID"
echo "open http://127.0.0.1:8080 ; Ctrl-C stops all"
trap 'kill $OLD_PID $NEW_PID $CON_PID 2>/dev/null || true' EXIT
wait
