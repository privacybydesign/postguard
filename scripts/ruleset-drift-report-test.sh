#!/usr/bin/env bash
#
# Regression tests for scripts/ruleset-drift-report.sh, against a stub checker
# (RULESET_DRIFT_CHECKER) and a `gh` that records any call.
#
# Usage:
#   scripts/ruleset-drift-report-test.sh
#
set -euo pipefail

root=$(git rev-parse --show-toplevel)
gate="$root/scripts/ruleset-drift-report.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir "$tmp/bin"
printf '#!/usr/bin/env bash\necho "$*" >>"%s/gh-calls"\nexit 1\n' "$tmp" >"$tmp/bin/gh"
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH"

cat >"$tmp/checker" <<'STUB'
#!/usr/bin/env bash
printf '%s' "${CHECKER_STDOUT:-}"
printf '%s' "${CHECKER_STDERR:-}" >&2
exit "${CHECKER_EXIT:-0}"
STUB
chmod +x "$tmp/checker"
export RULESET_DRIFT_CHECKER="$tmp/checker"

pass=0
fail=0

# Runs the gate with the checker exiting $2, and checks the exit code ($1),
# the keys in the findings file ($3) and that the output mentions $4.
expect() {
  local want=$1 checker_exit=$2 want_keys=$3 needle=$4 desc=$5 got out keys written
  rm -f "$tmp/findings.json" "$tmp/output" "$tmp/gh-calls"
  : >"$tmp/output"
  set +e
  out=$(CHECKER_EXIT=$checker_exit GITHUB_OUTPUT="$tmp/output" "$gate" "$tmp/findings.json" 2>&1)
  got=$?
  set -e
  keys=$(jq -r '[.[].key] | join(" ")' "$tmp/findings.json" 2>/dev/null || echo "<no findings file>")
  written=$(cat "$tmp/output")
  if [[ $got -ne $want || $keys != "$want_keys" || $written != "exit=$want" ]]; then
    echo "FAIL: $desc -- exit $got (wanted $want), keys [$keys] (wanted [$want_keys]), GITHUB_OUTPUT [$written]"
    echo "$out" | sed 's/^/      /'
    fail=$((fail + 1))
  elif [[ $out != *"$needle"* ]]; then
    echo "FAIL: $desc -- the output never mentioned '$needle'"
    echo "$out" | sed 's/^/      /'
    fail=$((fail + 1))
  elif [[ -e $tmp/gh-calls ]]; then
    echo "FAIL: $desc -- the script called gh: $(cat "$tmp/gh-calls")"
    fail=$((fail + 1))
  else
    echo "ok: $desc (exit $got)"
    pass=$((pass + 1))
  fi
}

export CHECKER_STDOUT='Wire compat' CHECKER_STDERR='DRIFT: diagnostics'

expect 0 0 "" "no drift" "no drift"
expect 1 1 "ruleset-drift/main" "have drifted" "drift is the one finding ruleset-drift/main"
expect 2 2 "" "this is not drift" "a checker that could not tell"
expect 2 127 "" "missing a tool" "a checker missing a tool is exit 2, which the filer accepts"
expect 2 3 "" "exit 3" "any other checker exit is exit 2"

CHECKER_EXIT=1 "$gate" "$tmp/findings.json" >/dev/null 2>&1 || true
if jq -e '
    length == 1
    and .[0].title == "ruleset: main'"'"'s required rules have drifted"
    and (.[0].body | contains("```\nWire compat\n```"))
    and (.[0].body | contains("DRIFT") | not)' "$tmp/findings.json" >/dev/null; then
  echo "ok: the finding carries the checker's stdout, not its stderr"
  pass=$((pass + 1))
else
  echo "FAIL: the finding is not what the filer should get:"
  sed 's/^/      /' "$tmp/findings.json"
  fail=$((fail + 1))
fi

CHECKER_STDOUT='one line' CHECKER_EXIT=1 "$gate" "$tmp/a.json" >/dev/null 2>&1 || true
CHECKER_STDOUT='one line' CHECKER_EXIT=1 "$gate" "$tmp/b.json" >/dev/null 2>&1 || true
if cmp -s "$tmp/a.json" "$tmp/b.json"; then
  echo "ok: the same drift gives the same finding, so the filer does not comment again"
  pass=$((pass + 1))
else
  echo "FAIL: the same drift gave two different findings"
  fail=$((fail + 1))
fi

set +e
"$gate" >/dev/null 2>&1
usage=$?
set -e
[[ $usage -eq 64 ]] && { echo "ok: no findings path is a usage error"; pass=$((pass + 1)); } ||
  { echo "FAIL: no findings path exited $usage"; fail=$((fail + 1)); }

echo
echo "ruleset-drift-report-test: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
