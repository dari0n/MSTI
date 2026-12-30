#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
cp -R .next/static .next/standalone/.next/
PORT=3100 HOSTNAME=127.0.0.1 node .next/standalone/server.js &
web=$!
trap 'kill "$web" 2>/dev/null || true' EXIT
export TEST_WEB_URL=http://127.0.0.1:3100
curl --retry 12 --retry-connrefused --retry-delay 1 -fsS "$TEST_WEB_URL/login" -o /dev/null
kill -0 "$web"
node --test --experimental-test-coverage tests/*.test.mjs
export PLAYWRIGHT_HTML_OPEN=never PLAYWRIGHT_HTML_OUTPUT_DIR=visual-report
node_modules/.bin/playwright test tests/dashboard.spec.mjs tests/visual.spec.mjs --reporter=line,html --workers=2 --output="${TMPDIR:-/tmp}/msti-test-results"
