#!/usr/bin/env bash
# Container entrypoint: seed demo data, then start the role-specific service.
set -euo pipefail

cd /srv

case "${DHCP_ROLE}" in
  old|new)
    python -m app.seed
    exec python -m app.server_app
    ;;
  console)
    exec uvicorn app.console.app:app --host 0.0.0.0 --port 8000
    ;;
  *)
    echo "unknown DHCP_ROLE=${DHCP_ROLE}" >&2
    exit 1
    ;;
esac
