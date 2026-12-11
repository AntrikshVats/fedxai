#!/usr/bin/env bash
# TrustMesh launcher for macOS / Linux: backend (8000) + frontend (5173). Ctrl+C stops both.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"

PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for c in python3.12 python3.13 python3.11 python3; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then PY="$c"; break; fi
  done
fi
[ -z "$PY" ] && { echo "Python >= 3.11 is required (numpy 2.3)."; exit 1; }

cd "$ROOT/backend"
if [ ! -x venv/bin/python ]; then
  echo "Creating backend virtualenv with $PY ..."
  "$PY" -m venv venv
fi
./venv/bin/python -m pip install -q -r requirements.txt

cd "$ROOT/frontend"
[ -d node_modules/react ] || npm install

cleanup() { kill "${BACK:-}" "${FRONT:-}" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

cd "$ROOT/backend"
./venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000 &
BACK=$!
cd "$ROOT/frontend"
npm run dev -- --host 127.0.0.1 --port 5173 &
FRONT=$!

echo ""
echo "  TrustMesh: federated, explainable cybersecurity platform"
echo "  Collaborative Intelligence. Explainable Security. Trusted Decisions."
echo "  UI:   http://127.0.0.1:5173"
echo "  API:  http://127.0.0.1:8000/docs"
echo "  Live capture (optional, separate terminal):"
echo "    cd network_agent && sudo ../backend/venv/bin/python sniffer.py"
echo ""
wait
