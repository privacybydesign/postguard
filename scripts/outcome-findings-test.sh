#!/usr/bin/env bash
#
# Regression tests for scripts/outcome-findings.sh.
#
# Usage:
#   scripts/outcome-findings-test.sh
#
set -euo pipefail

root=$(git rev-parse --show-toplevel)
gate="$root/scripts/outcome-findings.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0

export KEY=test-wasm-browsers/safari TITLE='wasm tests fail in safari on main'
export BODY=$'The `safari` leg failed.\n\nRuns: https://example.invalid/runs'

# Runs the gate with OUTCOME=$2 and checks the exit code ($1) and the number
# of findings ($3).
expect() {
  local want=$1 outcome=$2 want_count=$3 desc=$4 got count written
  rm -f "$tmp/findings.json"
  : >"$tmp/output"
  set +e
  OUTCOME=$outcome GITHUB_OUTPUT="$tmp/output" "$gate" "$tmp/findings.json" >/dev/null 2>&1
  got=$?
  set -e
  count=$(jq length "$tmp/findings.json" 2>/dev/null || echo "<no findings file>")
  written=$(cat "$tmp/output")
  if [[ $got -eq $want && $count == "$want_count" && $written == "exit=$want" ]]; then
    echo "ok: $desc (exit $got)"
    pass=$((pass + 1))
  else
    echo "FAIL: $desc -- exit $got (wanted $want), $count finding(s) (wanted $want_count), GITHUB_OUTPUT [$written]"
    fail=$((fail + 1))
  fi
}

expect 0 success 0 "success is no finding"
expect 1 failure 1 "failure is one finding"
expect 1 cancelled 1 "cancelled, the step's own timeout, is one finding"
expect 2 skipped 0 "a skipped step says nothing"
expect 2 "" 0 "no outcome says nothing"

OUTCOME=failure "$gate" "$tmp/findings.json" >/dev/null 2>&1 || true
if jq -e --arg key "$KEY" --arg title "$TITLE" --arg body "$BODY" \
  '. == [{key: $key, title: $title, body: $body}]' "$tmp/findings.json" >/dev/null; then
  echo "ok: the finding is KEY, TITLE and BODY exactly, newlines and backticks included"
  pass=$((pass + 1))
else
  echo "FAIL: the finding is not KEY, TITLE and BODY:"
  sed 's/^/      /' "$tmp/findings.json"
  fail=$((fail + 1))
fi

for missing in KEY TITLE BODY; do
  set +e
  env -u "$missing" OUTCOME=failure "$gate" "$tmp/findings.json" >/dev/null 2>&1
  got=$?
  set -e
  [[ $got -eq 64 ]] && { echo "ok: without $missing it is a usage error"; pass=$((pass + 1)); } ||
    { echo "FAIL: without $missing it exited $got"; fail=$((fail + 1)); }
done

echo
echo "outcome-findings-test: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
