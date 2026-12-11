#!/usr/bin/env bash
#
# Runs scripts/ruleset-drift.sh and writes what it found as a finding for the
# file-issues action (#422, #463).
#
# Usage:
#   scripts/ruleset-drift-report.sh <findings.json>
#
# GH_TOKEN and GH_REPO are passed on to the checker, which reads the ruleset.
# RULESET_DRIFT_CHECKER replaces the checker; only the tests set it.
#
# The findings file is always written, `[]` when there is nothing to file.
# Drift is the one finding `ruleset-drift/main`.
#
# Exit codes, also written to $GITHUB_OUTPUT as `exit=<code>` when it is set:
#   0    no drift.
#   1    drift.
#   2    the checker could not tell (its exit 2), a tool it needs is missing
#        (its exit 127), or it exited with anything else.
#   64   called without a findings path.
#
# scripts/ruleset-drift-report-test.sh pins this.
#
set -uo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <findings.json>" >&2
  exit 64
fi
case $1 in
  /*) out=$1 ;;
  *) out=$PWD/$1 ;;
esac

findings='[]'
finish() {
  local code=$1
  if ! printf '%s\n' "$findings" >"$out"; then
    echo "::error::could not write the findings to $out"
    code=2
  fi
  if [[ -n ${GITHUB_OUTPUT:-} ]]; then
    echo "exit=$code" >>"$GITHUB_OUTPUT"
  fi
  exit "$code"
}

root=$(git rev-parse --show-toplevel) || finish 2
cd "$root" || finish 2

checker=${RULESET_DRIFT_CHECKER:-scripts/ruleset-drift.sh}
report=$("$checker")
code=$?

case $code in
  0)
    echo "ruleset-drift-report: OK -- no drift"
    finish 0
    ;;
  1)
    echo "::error::main's required rules have drifted from what pg-core/tests/ci_wiring.rs expects"
    title="ruleset: main's required rules have drifted"
    body=$(printf "main's required rules no longer match what \`pg-core/tests/ci_wiring.rs\`'s \`REQUIRED_CHECK\` expects.\n\nPaste-ready, from \`scripts/ruleset-drift.sh\`:\n\n\`\`\`\n%s\n\`\`\`" "$report")
    if ! findings=$(jq -c -n --arg title "$title" --arg body "$body" \
      '[{key: "ruleset-drift/main", title: $title, body: $body}]'); then
      echo "::error::could not record the drift as a finding"
      findings='[]'
      finish 2
    fi
    finish 1
    ;;
  127)
    echo "::error::scripts/ruleset-drift.sh is missing a tool it needs (exit 127); the ruleset was not checked"
    finish 2
    ;;
  *)
    echo "::error::scripts/ruleset-drift.sh could not tell whether main's ruleset has drifted (exit $code); this is not drift"
    finish 2
    ;;
esac
