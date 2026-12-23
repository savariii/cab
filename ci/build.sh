#!/usr/bin/env bash
# CAB CI entry point. The GitHub workflow is a thin wrapper around this
# script so build logic can change without touching the workflow file.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "node: $(node --version)"

# Syntax-check every source and test file.
for f in src/*.js test/*.test.js test/helpers/*.js; do
  node --check "$f"
done

# Full test suite (mocked Telegram + Cloudflare, in-memory fake D1).
node --test test/*.test.js
