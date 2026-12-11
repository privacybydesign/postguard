#!/usr/bin/env bash
#
# Keeps the release pull request a draft while release-plz is rewriting it
# (#441).
#
# release-plz computes the release PR from `main` as it was when the
# `release-plz-pr` job started, and that job starts only after the release job
# of the same run. A release PR merged before it has been rewritten ships the
# commits that landed since without their changelog entries (#411, #412,
# #426). The gap is well under a minute now (it was about six when #436
# measured it), which is still long enough for whoever merges a change and
# then the release PR straight after it. A draft cannot be merged by anyone,
# so the release PR is a draft from the moment `main` moves until a run that
# saw `main` stand still has rewritten it.
#
# Usage:
#   scripts/release-pr-hold.sh hold     # as soon as a run on main starts
#   scripts/release-pr-hold.sh settle   # after release-plz wrote the PR
#
#   hold    Converts every open release PR to a draft.
#   settle  If `main` is still at $GITHUB_SHA: marks every open release PR
#           ready, reads `main` once more, and takes that back if it moved in
#           between. If `main` moved: converts them to drafts instead, and the
#           run for the newer commit settles them.
#
# A release PR is born a draft (`pr_draft` in release-plz.toml), so `settle`
# is the only thing that ever makes one mergeable.
#
# A release PR is an open pull request into `main`, from a branch of this
# repository, whose branch name starts with `release-plz-`. That prefix is
# release-plz's own default. A pull request from a fork is never touched,
# whatever its branch is called.
#
# Environment:
#   GH_TOKEN, GH_REPO   for `gh`.
#   GITHUB_SHA          the commit this run started from. Read by `settle`.
#
# Exit codes:
#   0    done, or there was no open release PR.
#   2    a `gh` call failed, so the state of the release PR is not known.
#        When `settle` cannot read `main`, it converts the release PR to a
#        draft first: nothing shows that the PR is current.
#   64   called with anything but `hold` or `settle`, or `settle` without
#        GITHUB_SHA.
#
# Not `-e`: every exit status below is read on purpose, and a failed call must
# not stop the calls after it. scripts/release-pr-hold-test.sh pins all of
# this against a stub `gh`.
#
set -uo pipefail

readonly BRANCH_PREFIX=release-plz-

mode=${1:-}
case "$mode" in
  hold) ;;
  settle)
    if [[ -z ${GITHUB_SHA:-} ]]; then
      echo "::error::release-pr-hold: settle needs GITHUB_SHA, the commit this run started from" >&2
      exit 64
    fi
    ;;
  *)
    echo "usage: $0 hold|settle" >&2
    exit 64
    ;;
esac

failed=0

# Prints one "<number> <isDraft>" line per open release PR.
release_prs() {
  local json status
  json=$(gh pr list --state open --base main --limit 100 \
    --json number,isDraft,headRefName,isCrossRepository)
  status=$?
  if [[ $status -ne 0 ]]; then
    return "$status"
  fi
  jq -r --arg prefix "$BRANCH_PREFIX" '
    .[]
    | select(.isCrossRepository == false)
    | select(.headRefName | startswith($prefix))
    | "\(.number) \(.isDraft)"' <<<"$json"
}

# Prints the commit `main` points at, or fails. Anything but a full sha counts
# as a failure, so an empty or `null` answer is never compared as if it were a
# commit.
main_head() {
  local json status sha
  json=$(gh api "repos/{owner}/{repo}/git/ref/heads/main")
  status=$?
  if [[ $status -ne 0 ]]; then
    return "$status"
  fi
  sha=$(jq -r '.object.sha // empty' <<<"$json")
  if [[ ! $sha =~ ^[0-9a-f]{40}$ ]]; then
    return 1
  fi
  echo "$sha"
}

to_draft() { # <number>
  if gh pr ready "$1" --undo; then
    echo "release-pr-hold: #$1 is a draft now"
  else
    echo "::error::release-pr-hold: could not convert release PR #$1 to a draft (gh pr ready --undo failed), so it can still be merged while it is stale" >&2
    failed=1
  fi
}

to_ready() { # <number>
  if gh pr ready "$1"; then
    echo "release-pr-hold: #$1 is ready for review now"
  else
    echo "::error::release-pr-hold: could not mark release PR #$1 ready (gh pr ready failed); it stays a draft" >&2
    failed=1
  fi
}

# Converts every listed release PR that is not a draft yet.
draft_all() { # <prs>
  local number draft
  while read -r number draft; do
    if [[ $draft == true ]]; then
      echo "release-pr-hold: #$number is already a draft"
    else
      to_draft "$number"
    fi
  done <<<"$1"
}

prs=$(release_prs)
status=$?
if [[ $status -ne 0 ]]; then
  echo "::error::release-pr-hold: could not list the open pull requests (exit $status), so the release PR was left as it was" >&2
  exit 2
fi
if [[ -z $prs ]]; then
  echo "release-pr-hold: no open release PR, nothing to $mode"
  exit 0
fi

if [[ $mode == hold ]]; then
  draft_all "$prs"
  exit $((failed * 2))
fi

head=$(main_head)
status=$?
if [[ $status -ne 0 ]]; then
  echo "::error::release-pr-hold: could not read the head of main, so nothing shows the release PR is current; converting it to a draft" >&2
  draft_all "$prs"
  exit 2
fi

if [[ $head != "$GITHUB_SHA" ]]; then
  echo "::notice::main moved from $GITHUB_SHA to $head while release-plz ran. The release PR stays a draft until the run for $head has rewritten it."
  draft_all "$prs"
  exit $((failed * 2))
fi

while read -r number draft; do
  if [[ $draft == true ]]; then
    to_ready "$number"
  else
    echo "release-pr-hold: #$number is already ready for review"
  fi
done <<<"$prs"

# `main` can move between the read above and the calls just made. The run for
# that push converts the PR to a draft itself, but only once its job has
# started, so this run does not leave the gap to it.
head=$(main_head)
status=$?
if [[ $status -ne 0 || $head != "$GITHUB_SHA" ]]; then
  if [[ $status -ne 0 ]]; then
    echo "::error::release-pr-hold: could not read the head of main a second time; converting the release PR back to a draft" >&2
    failed=1
  else
    echo "::notice::main moved to $head while the release PR was being marked ready. It is a draft again until the run for $head has rewritten it."
  fi
  while read -r number _; do
    to_draft "$number"
  done <<<"$prs"
fi

exit $((failed * 2))
