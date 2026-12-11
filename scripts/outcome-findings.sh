#!/usr/bin/env bash
#
# Turns the outcome of a workflow step into findings for the file-issues
# action (#463).
#
# Usage:
#   scripts/outcome-findings.sh <findings.json>
#
# Environment:
#   OUTCOME            the step's `steps.<id>.outcome`
#   KEY, TITLE, BODY   the finding to file when it did not succeed
#
# Outcome, findings and exit code, also written to $GITHUB_OUTPUT as
# `exit=<code>` when it is set:
#   success              []                    0
#   failure, cancelled   [{KEY, TITLE, BODY}]  1
#   anything else        []                    2   (the step did not run)
#   bad usage                                  64
#
# `cancelled` is a failure here: a later step only runs while the job is not
# cancelled, so a step that reads `cancelled` hit its own timeout.
#
# scripts/outcome-findings-test.sh pins this.
#
set -uo pipefail

if [[ $# -ne 1 || -z ${KEY:-} || -z ${TITLE:-} || -z ${BODY:-} ]]; then
  echo "usage: OUTCOME=… KEY=… TITLE=… BODY=… $0 <findings.json>" >&2
  exit 64
fi
out=$1

finish() { # <code> <findings>
  local code=$1
  if ! printf '%s\n' "$2" >"$out"; then
    echo "::error::could not write the findings to $out"
    code=2
  fi
  if [[ -n ${GITHUB_OUTPUT:-} ]]; then
    echo "exit=$code" >>"$GITHUB_OUTPUT"
  fi
  exit "$code"
}

case ${OUTCOME:-} in
  success)
    finish 0 '[]'
    ;;
  failure | cancelled)
    if ! findings=$(jq -c -n --arg key "$KEY" --arg title "$TITLE" --arg body "$BODY" \
      '[{key: $key, title: $title, body: $body}]'); then
      echo "::error::could not record the failed step as a finding"
      finish 2 '[]'
    fi
    echo "::error::$TITLE"
    finish 1 "$findings"
    ;;
  *)
    echo "::error::the step did not run (outcome '${OUTCOME:-}'), so there is nothing to report on"
    finish 2 '[]'
    ;;
esac
