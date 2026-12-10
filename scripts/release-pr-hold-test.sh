#!/usr/bin/env bash
#
# Regression tests for scripts/release-pr-hold.sh (#441): which pull requests
# count as a release PR, what `hold` and `settle` do to them, and what each
# failing `gh` call costs.
#
# Only `gh` is stubbed, on `PATH`. The script filters and parses with the real
# `jq`, so the stub answers with the JSON `gh` itself would print. Every
# invocation is appended to $GH_STUB_LOG, one line of argv per call, so a case
# asserts the exact sequence of `gh pr ready` calls and not only an exit code.
#
# Usage:
#   scripts/release-pr-hold-test.sh
#
set -euo pipefail

root=$(git rev-parse --show-toplevel)
gate="$root/scripts/release-pr-hold.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
stubs="$tmp/bin"
mkdir "$stubs"

# Stub gh: the three calls the script makes.
#   pr list             prints $GH_STUB_LIST_OUTPUT, exits $GH_STUB_LIST_EXIT.
#   pr ready <n> [--undo]
#                       fails when $GH_STUB_READY_FAIL lists `<n>` (for the
#                       plain call) or `<n>:undo` (for the --undo call).
#   api .../heads/main  the nth call answers with the nth word of
#                       $GH_STUB_HEADS, and the last word repeats. The word
#                       `fail` makes that call exit 1, `null` answers with a
#                       ref that has no sha.
cat >"$stubs/gh" <<'STUB'
#!/usr/bin/env bash
set -uo pipefail
printf '%s\n' "$*" >>"$GH_STUB_LOG"

case "${1:-} ${2:-}" in
  "pr list")
    if [[ ${GH_STUB_LIST_EXIT:-0} -ne 0 ]]; then
      echo "stub gh: simulated pr list failure" >&2
      exit "$GH_STUB_LIST_EXIT"
    fi
    printf '%s' "${GH_STUB_LIST_OUTPUT:-[]}"
    ;;
  "pr ready")
    key=$3
    [[ ${4:-} == --undo ]] && key="$3:undo"
    for entry in ${GH_STUB_READY_FAIL:-}; do
      if [[ $entry == "$key" ]]; then
        echo "stub gh: simulated pr ready failure for $key" >&2
        exit 1
      fi
    done
    ;;
  "api repos/{owner}/{repo}/git/ref/heads/main")
    count_file="$GH_STUB_LOG.api-count"
    n=0
    [[ -e $count_file ]] && n=$(<"$count_file")
    echo $((n + 1)) >"$count_file"
    read -r -a heads <<<"${GH_STUB_HEADS:-}"
    last=$((${#heads[@]} - 1))
    [[ $n -gt $last ]] && n=$last
    answer=${heads[$n]}
    case "$answer" in
      fail)
        echo "stub gh: simulated api failure" >&2
        exit 1
        ;;
      null) printf '{"ref":"refs/heads/main","object":{}}' ;;
      *) printf '{"ref":"refs/heads/main","object":{"sha":"%s"}}' "$answer" ;;
    esac
    ;;
  *)
    echo "stub gh: unexpected invocation: $*" >&2
    exit 1
    ;;
esac
STUB
chmod +x "$stubs/gh"

export PATH="$stubs:$PATH"
export GH_TOKEN=stub-token
export GH_REPO=privacybydesign/postguard
export GH_STUB_LOG="$tmp/gh.log"

pass=0
fail=0

# The `gh pr ready` calls recorded so far, in order, joined by `; `. No call
# at all prints nothing: sed, unlike grep, does not exit 1 on no match, which
# under `pipefail` would end this suite at its first case without a word.
ready_calls() {
  [[ -e $GH_STUB_LOG ]] || return 0
  sed -n 's/^pr ready //p' "$GH_STUB_LOG" | paste -sd ';' - | sed 's/;/; /g'
}

# Every recorded `gh` call, one per line.
all_calls() {
  [[ -e $GH_STUB_LOG ]] || return 0
  cat "$GH_STUB_LOG"
}

# Runs the script in mode $2 and asserts its exit code ($1), the exact
# sequence of `gh pr ready` calls ($4, e.g. "7 --undo; 9"), and optionally
# that its output mentions $5.
expect() {
  local want=$1 mode=$2 desc=$3 want_calls=$4 needle=${5:-}
  local got out got_calls
  rm -f "$GH_STUB_LOG" "$GH_STUB_LOG.api-count"
  set +e
  if [[ -n $mode ]]; then
    out=$("$gate" "$mode" 2>&1)
  else
    out=$("$gate" 2>&1)
  fi
  got=$?
  set -e
  got_calls=$(ready_calls)
  if [[ $got -ne $want ]]; then
    echo "FAIL: $desc -- wanted exit $want, got $got"
    echo "$out" | sed 's/^/      /'
    fail=$((fail + 1))
    return
  fi
  if [[ $got_calls != "$want_calls" ]]; then
    echo "FAIL: $desc -- wanted \`gh pr ready\` calls [$want_calls], got [$got_calls]"
    echo "$out" | sed 's/^/      /'
    fail=$((fail + 1))
    return
  fi
  if [[ -n $needle && $out != *"$needle"* ]]; then
    echo "FAIL: $desc -- exit and calls were right but the output never mentioned '$needle'"
    echo "$out" | sed 's/^/      /'
    fail=$((fail + 1))
    return
  fi
  echo "ok: $desc (exit $got)"
  pass=$((pass + 1))
}

# Asserts that the case just run made no `gh` call of any kind.
expect_no_gh_at_all() {
  local desc=$1 calls
  calls=$(all_calls)
  if [[ -n $calls ]]; then
    echo "FAIL: $desc -- wanted no gh call at all, got:"
    echo "$calls" | sed 's/^/      /'
    fail=$((fail + 1))
    return
  fi
  echo "ok: $desc"
  pass=$((pass + 1))
}

STARTED=1111111111111111111111111111111111111111
MOVED=2222222222222222222222222222222222222222

pr() { # <number> <isDraft> <headRefName> <isCrossRepository>
  printf '{"number":%s,"isDraft":%s,"headRefName":"%s","isCrossRepository":%s}' "$@"
}
RELEASE_BRANCH=release-plz-2026-12-09T12-05-09Z
READY="[$(pr 7 false "$RELEASE_BRANCH" false)]"
DRAFT="[$(pr 7 true "$RELEASE_BRANCH" false)]"
TWO_READY="[$(pr 7 false "$RELEASE_BRANCH" false),$(pr 9 false release-plz-2026-12-10T08-00-00Z false)]"
# Neither is a release PR: an ordinary branch, and a fork that borrowed the prefix.
NOT_RELEASE="[$(pr 3 false feat/something false),$(pr 4 false release-plz-from-a-fork true)]"
MIXED="[$(pr 3 false feat/something false),$(pr 7 false "$RELEASE_BRANCH" false),$(pr 4 false release-plz-from-a-fork true)]"

export GH_STUB_LIST_EXIT=0 GH_STUB_LIST_OUTPUT='[]' GH_STUB_READY_FAIL='' GH_STUB_HEADS="$STARTED"
export GITHUB_SHA=$STARTED

# --- hold ---------------------------------------------------------------------

GH_STUB_LIST_OUTPUT='[]'
expect 0 hold "hold: no open pull request at all is a clean no-op" "" "no open release PR"

GH_STUB_LIST_OUTPUT=$READY
expect 0 hold "hold: a ready release PR is converted to a draft" "7 --undo"

GH_STUB_LIST_OUTPUT=$DRAFT
expect 0 hold "hold: a release PR that is already a draft is left alone" "" "already a draft"

GH_STUB_LIST_OUTPUT=$NOT_RELEASE
expect 0 hold "hold: an ordinary branch and a fork's release-plz- branch are not release PRs" "" "no open release PR"

GH_STUB_LIST_OUTPUT=$MIXED
expect 0 hold "hold: only the release PR among other pull requests is converted" "7 --undo"

GH_STUB_LIST_OUTPUT=$TWO_READY
expect 0 hold "hold: every open release PR is converted" "7 --undo; 9 --undo"

GH_STUB_LIST_OUTPUT=$READY GH_STUB_LIST_EXIT=1
expect 2 hold "hold: a failed pr list exits 2 and touches nothing" "" "could not list the open pull requests"
GH_STUB_LIST_EXIT=0

GH_STUB_LIST_OUTPUT=$TWO_READY GH_STUB_READY_FAIL="7:undo"
expect 2 hold "hold: a failed conversion exits 2, and the next release PR is still converted" "7 --undo; 9 --undo" "could not convert release PR #7"
GH_STUB_READY_FAIL=''

# hold reads nothing about main: it converts whatever the commit is.
GH_STUB_LIST_OUTPUT=$READY
unset GITHUB_SHA
expect 0 hold "hold: works without GITHUB_SHA" "7 --undo"
export GITHUB_SHA=$STARTED

# --- settle -------------------------------------------------------------------

GH_STUB_LIST_OUTPUT='[]' GH_STUB_HEADS="$STARTED"
expect 0 settle "settle: no open release PR is a clean no-op" "" "no open release PR"

GH_STUB_LIST_OUTPUT=$DRAFT GH_STUB_HEADS="$STARTED"
expect 0 settle "settle: main stood still, so the draft release PR is marked ready" "7"

GH_STUB_LIST_OUTPUT=$READY GH_STUB_HEADS="$STARTED"
expect 0 settle "settle: main stood still and the release PR is already ready" "" "already ready"

GH_STUB_LIST_OUTPUT=$READY GH_STUB_HEADS="$MOVED"
expect 0 settle "settle: main moved, so a ready release PR is converted to a draft" "7 --undo" "main moved from $STARTED to $MOVED"

GH_STUB_LIST_OUTPUT=$DRAFT GH_STUB_HEADS="$MOVED"
expect 0 settle "settle: main moved and the release PR is a draft already, so it stays one" "" "already a draft"

GH_STUB_LIST_OUTPUT=$DRAFT GH_STUB_HEADS="$STARTED $MOVED"
expect 0 settle "settle: main moved while the release PR was being marked ready, so that is taken back" "7; 7 --undo" "It is a draft again"

GH_STUB_LIST_OUTPUT=$READY GH_STUB_HEADS="$STARTED $MOVED"
expect 0 settle "settle: main moved after the first read, so an already-ready release PR is converted too" "7 --undo"

GH_STUB_LIST_OUTPUT=$READY GH_STUB_HEADS="fail"
expect 2 settle "settle: an unreadable main converts the release PR to a draft and exits 2" "7 --undo" "could not read the head of main"

GH_STUB_LIST_OUTPUT=$READY GH_STUB_HEADS="null"
expect 2 settle "settle: a ref with no sha is an unreadable main, not a main that moved" "7 --undo" "could not read the head of main"

GH_STUB_LIST_OUTPUT=$DRAFT GH_STUB_HEADS="$STARTED fail"
expect 2 settle "settle: an unreadable main on the second read takes the ready mark back and exits 2" "7; 7 --undo" "a second time"

GH_STUB_LIST_OUTPUT=$DRAFT GH_STUB_HEADS="$STARTED" GH_STUB_READY_FAIL="7"
expect 2 settle "settle: a failed ready call exits 2" "7" "could not mark release PR #7 ready"
GH_STUB_READY_FAIL=''

GH_STUB_LIST_OUTPUT=$READY GH_STUB_HEADS="$MOVED" GH_STUB_READY_FAIL="7:undo"
expect 2 settle "settle: main moved and the conversion fails, which exits 2" "7 --undo" "could not convert release PR #7"
GH_STUB_READY_FAIL=''

GH_STUB_LIST_OUTPUT=$DRAFT GH_STUB_LIST_EXIT=1 GH_STUB_HEADS="$STARTED"
expect 2 settle "settle: a failed pr list exits 2 and marks nothing ready" ""
GH_STUB_LIST_EXIT=0

# --- usage --------------------------------------------------------------------

GH_STUB_LIST_OUTPUT=$DRAFT GH_STUB_HEADS="$STARTED"
unset GITHUB_SHA
expect 64 settle "settle: without GITHUB_SHA it refuses to run" "" "settle needs GITHUB_SHA"
expect_no_gh_at_all "settle: without GITHUB_SHA no gh call is made"
export GITHUB_SHA=$STARTED

expect 64 "" "no mode is a usage error" "" "usage:"
expect_no_gh_at_all "no mode makes no gh call"

expect 64 release "an unknown mode is a usage error" "" "usage:"
expect_no_gh_at_all "an unknown mode makes no gh call"

echo
echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
