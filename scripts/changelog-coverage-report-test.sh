#!/usr/bin/env bash
#
# Regression tests for scripts/changelog-coverage-report.sh. The checker runs
# for real over tags already in this repository, so this needs full history:
#   pg-core-v0.6.6    its entry omits #421, a gap
#   cryptify-v0.1.35  clean
#   pg-core-v99.0.0   does not exist, so it cannot be checked
#
# Usage:
#   scripts/changelog-coverage-report-test.sh
#
set -euo pipefail

root=$(git rev-parse --show-toplevel)
gate="$root/scripts/changelog-coverage-report.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir "$tmp/bin"
printf '#!/usr/bin/env bash\necho "$*" >>"%s/gh-calls"\nexit 1\n' "$tmp" >"$tmp/bin/gh"
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH"

pass=0
fail=0

releases_of() { # <package> <tag> ...
  local out='[]'
  while [[ $# -gt 0 ]]; do
    out=$(jq -c --arg p "$1" --arg t "$2" '. + [{package_name: $p, tag: $t}]' <<<"$out")
    shift 2
  done
  echo "$out"
}

# Runs the gate with RELEASES=$2 (unset when $2 is "-") and checks the exit
# code ($1), the keys in the findings file ($3, space-separated) and that the
# output mentions $4.
expect() {
  local want=$1 releases=$2 want_keys=$3 needle=${4:-} desc=$5 got out keys written
  rm -f "$tmp/findings.json" "$tmp/output" "$tmp/gh-calls"
  : >"$tmp/output"
  set +e
  if [[ $releases == - ]]; then
    out=$(cd "$root" && env -u RELEASES GITHUB_OUTPUT="$tmp/output" "$gate" "$tmp/findings.json" 2>&1)
  else
    out=$(cd "$root" && RELEASES="$releases" GITHUB_OUTPUT="$tmp/output" "$gate" "$tmp/findings.json" 2>&1)
  fi
  got=$?
  set -e
  keys=$(jq -r '[.[].key] | join(" ")' "$tmp/findings.json" 2>/dev/null || echo "<no findings file>")
  written=$(cat "$tmp/output")
  if [[ $got -ne $want || $keys != "$want_keys" || $written != "exit=$want" ]]; then
    echo "FAIL: $desc -- exit $got (wanted $want), keys [$keys] (wanted [$want_keys]), GITHUB_OUTPUT [$written]"
    echo "$out" | sed 's/^/      /'
    fail=$((fail + 1))
  elif [[ -n $needle && $out != *"$needle"* ]]; then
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

GAP=$(releases_of pg-core pg-core-v0.6.6)
CLEAN=$(releases_of cryptify cryptify-v0.1.35)
UNKNOWN=$(releases_of pg-core pg-core-v99.0.0)

expect 0 "$CLEAN" "" "OK -- cryptify-v0.1.35" "a clean tag"
expect 1 "$GAP" "changelog/pg-core-v0.6.6" "missing commit(s)" "a gap is one finding, keyed by its tag"
expect 1 "$(releases_of cryptify cryptify-v0.1.35 pg-core pg-core-v0.6.6)" "changelog/pg-core-v0.6.6" "" \
  "a clean tag beside a gap adds nothing"
expect 2 "$UNKNOWN" "" "this is not a changelog gap" "a tag that cannot be checked"
expect 2 "$(releases_of pg-core pg-core-v0.6.6 pg-core pg-core-v99.0.0)" "changelog/pg-core-v0.6.6" "" \
  "a tag that cannot be checked beside a gap: exit 2, and the gap is still a finding"
expect 0 "[]" "" "" "nothing released"
expect 2 - "" "no tag was checked" "RELEASES unset"
expect 2 "" "" "no tag was checked" "RELEASES empty"
expect 2 "not json" "" "no tag was checked" "RELEASES not JSON"
expect 2 '{"package_name":"pg-core","tag":"pg-core-v0.6.6"}' "" "no tag was checked" "RELEASES an object"

# The finding itself, as the filer will read it.
RELEASES=$GAP "$gate" "$tmp/findings.json" >/dev/null 2>&1 || true
if jq -e '
    length == 1
    and (.[0].key | test("^[A-Za-z0-9._:/-]+$"))
    and .[0].title == "changelog: pg-core-v0.6.6 omits commits it contains"
    and (.[0].body | contains("#421"))
    and (.[0].body | contains("Missing, paste-ready"))' "$tmp/findings.json" >/dev/null; then
  echo "ok: the finding names the tag and the missing commit, with a key the filer accepts"
  pass=$((pass + 1))
else
  echo "FAIL: the finding is not what the filer should get:"
  sed 's/^/      /' "$tmp/findings.json"
  fail=$((fail + 1))
fi

# A relative path is the caller's, not the repository root's.
rel=".changelog-coverage-report-test-$$.json"
(cd "$root/scripts" && RELEASES=$CLEAN "$gate" "$rel" >/dev/null 2>&1) || true
if [[ -f $root/scripts/$rel ]]; then
  echo "ok: a relative findings path is resolved against the caller's directory"
  pass=$((pass + 1))
else
  echo "FAIL: a relative findings path did not land in the caller's directory"
  fail=$((fail + 1))
fi
rm -f "$root/scripts/$rel" "$root/$rel"

# Without GITHUB_OUTPUT the exit code is the same.
set +e
(cd "$root" && env -u GITHUB_OUTPUT RELEASES="$GAP" "$gate" "$tmp/findings.json" >/dev/null 2>&1)
got=$?
"$gate" >/dev/null 2>&1
usage=$?
set -e
[[ $got -eq 1 ]] && { echo "ok: without GITHUB_OUTPUT the exit code is the same"; pass=$((pass + 1)); } ||
  { echo "FAIL: without GITHUB_OUTPUT the exit was $got"; fail=$((fail + 1)); }
[[ $usage -eq 64 ]] && { echo "ok: no findings path is a usage error"; pass=$((pass + 1)); } ||
  { echo "FAIL: no findings path exited $usage"; fail=$((fail + 1)); }

echo
echo "changelog-coverage-report-test: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
