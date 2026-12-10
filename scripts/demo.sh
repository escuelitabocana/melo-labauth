#!/usr/bin/env bash
# Local-only demo on http://localhost:${LABAUTH_DEMO_PORT:-8765}. Verification and reset links print here.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "labauth demo: open http://localhost:${LABAUTH_DEMO_PORT:-8765}/signup (Ctrl-C to stop)"
exec uv run --frozen python -m demo.app
