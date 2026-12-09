#!/usr/bin/env bash
# The gate: lint, then the tests. Must pass before a PR.
set -euo pipefail
cd "$(dirname "$0")/.."
uv run --frozen ruff check .
uv run --frozen pytest -q
