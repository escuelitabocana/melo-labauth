#!/usr/bin/env bash
# The Chromium click-through of the demo; screenshots land in screenshots/. Local only, not CI.
set -euo pipefail
cd "$(dirname "$0")/.."
uv run --frozen --group e2e playwright install chromium
LABAUTH_E2E=1 uv run --frozen --group e2e pytest -q tests/test_demo_browser.py
