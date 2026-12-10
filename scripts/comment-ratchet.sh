#!/usr/bin/env bash
#
# Counts the comment lines in this repository and refuses a change that adds
# to them. The count may go down and may never go up.
#
# Two counts are held, each on its own: the whole repository, and
# .github/workflows, so a comment removed elsewhere does not buy one in a
# workflow. The workflows held 520 when this was written; all were removed.
#
# Usage:
#   scripts/comment-ratchet.sh count [<rev>]     the two counts, working tree or <rev>
#   scripts/comment-ratchet.sh files [<rev>]     "<count> <path>" for every file with comments
#   scripts/comment-ratchet.sh list <path>       the comments of one file, as line:text
#   scripts/comment-ratchet.sh ratchet <rev>     fail when the working tree has more than <rev>
#
# CI runs `ratchet HEAD^1`: on a pull request HEAD is the merge commit and
# HEAD^1 the base branch, on a push it is the commit before.
#
# Tracked files only, by kind:
#   #        *.yml *.yaml *.toml *.sh *.nix *.py Dockerfile *.Dockerfile
#            .dockerignore .gitignore .gitattributes .env.example .githooks/*
#   // /* */ *.rs *.cs *.js *.mjs *.cjs *.ts
#   --       *.sql
#   <!-- --> *.html *.csproj *.slnx
# Markdown and everything else is not counted.
#
# A line counts when it holds only a comment, or when a comment follows code
# on it after whitespace and outside quotes. A line inside a block comment
# counts when the block opens at the start of a line. Doc comments count.
# Not counted: a `#!` first line, and a version tag behind an action pinned by
# its full sha (`uses: owner/action@<40 hex> # v1.2.3`), which Dependabot
# writes. A line that only looks like a comment, inside a multi-line string,
# counts too: the measure is the same on both sides of the comparison.
#
# Exit codes: 0 fine, 1 `ratchet` found more than <rev>, 2 <rev> is not a
# commit in this checkout (a fetch-depth 1 checkout does that), 64 usage.
#
# scripts/comment-ratchet-test.sh pins all of this.
#
set -uo pipefail

readonly WORKFLOWS=.github/workflows/

root=$(git rev-parse --show-toplevel) || exit 2
cd "$root" || exit 2

family_of() {
  case "$1" in
    *.yml | *.yaml | *.toml | *.sh | *.nix | *.py) echo hash ;;
    Dockerfile | */Dockerfile | *.Dockerfile) echo hash ;;
    .dockerignore | */.dockerignore | .gitignore | */.gitignore) echo hash ;;
    .gitattributes | */.gitattributes | .env.example | */.env.example | .githooks/*) echo hash ;;
    *.rs) echo rust ;;
    *.cs | *.js | *.mjs | *.cjs | *.ts) echo cstyle ;;
    *.sql) echo sql ;;
    *.html | *.csproj | *.slnx) echo xml ;;
    *) echo none ;;
  esac
}

# Reads one file on stdin and prints "<line number>:<line>" for every comment
# line. POSIX awk only: the runner's awk is mawk.
comments_in() { # <family>
  awk -v family="$1" '
    function is_pin(code, comment,    at, sha) {
      if (code !~ /^[ \t]*(- )?uses:[ \t]+[^ \t]+@[0-9a-f]+[ \t]+$/) return 0
      at = index(code, "@")
      sha = substr(code, at + 1)
      gsub(/[ \t]/, "", sha)
      if (length(sha) != 40) return 0
      return comment ~ /^[ \t]*v?[0-9][0-9A-Za-z.+-]*[ \t]*$/
    }
    # Where a comment starts behind code on this line, or 0.
    function trailing(line, marker, quotes,    i, n, m, c, q) {
      n = length(line); m = length(marker); q = ""
      for (i = 1; i <= n; i++) {
        c = substr(line, i, 1)
        if (q != "") {
          if (c == "\\" && q != "\047") i++
          else if (c == q) q = ""
          continue
        }
        if (index(quotes, c)) { q = c; continue }
        if (substr(line, i, m) == marker && i > 1 && substr(line, i - 1, 1) ~ /[ \t]/) return i
      }
      return 0
    }
    function hit() { print NR ":" $0 }
    BEGIN {
      if (family == "hash")   { marker = "#";  quotes = "\"\047" }
      if (family == "rust")   { marker = "//"; quotes = "\"" }
      if (family == "cstyle") { marker = "//"; quotes = "\"\047`" }
      if (family == "sql")    { marker = "--"; quotes = "\047" }
      opener = ""; closer = ""
      if (family == "rust" || family == "cstyle") { opener = "/*"; closer = "*/" }
      if (family == "xml") { opener = "<!--"; closer = "-->" }
    }
    {
      line = $0
      if (in_block) {
        hit()
        if (index(line, closer)) in_block = 0
        next
      }
      stripped = line
      sub(/^[ \t]+/, "", stripped)
      if (opener != "" && substr(stripped, 1, length(opener)) == opener) {
        hit()
        if (!index(substr(stripped, length(opener) + 1), closer)) in_block = 1
        next
      }
      if (family == "xml") next
      if (NR == 1 && family == "hash" && stripped ~ /^#!/) next
      if (substr(stripped, 1, length(marker)) == marker) { hit(); next }
      at = trailing(line, marker, quotes)
      if (!at) next
      if (family == "hash" && is_pin(substr(line, 1, at - 1), substr(line, at + 1))) next
      hit()
    }'
}

# Prints "<count> <path>" for every counted file that has comments, from the
# tree under $1 with the tracked paths on stdin.
count_files() { # <dir>
  local dir=$1 path family n
  while IFS= read -r path; do
    family=$(family_of "$path")
    [[ $family == none ]] && continue
    [[ -f $dir/$path ]] || continue
    n=$(comments_in "$family" <"$dir/$path" | wc -l | tr -d ' ')
    [[ $n -gt 0 ]] && echo "$n $path"
  done
  return 0
}

is_commit() {
  git rev-parse --verify --quiet "$1^{commit}" >/dev/null
}

# "<count> <path>" per file, for the working tree or for the commit $1.
files() {
  local rev=${1:-} tmp status
  if [[ -z $rev ]]; then
    git ls-files | count_files .
    return
  fi
  tmp=$(mktemp -d) || return 2
  git archive "$rev" | tar -x -C "$tmp"
  status=$?
  if [[ $status -eq 0 ]]; then
    git ls-tree -r --name-only "$rev" | count_files "$tmp"
  fi
  rm -rf "$tmp"
  return "$status"
}

# Reads "<count> <path>" lines and prints "<total> <workflows>".
totals() {
  awk -v workflows="$WORKFLOWS" '
    { total += $1; path = $0; sub(/^[0-9]+ /, "", path) }
    index(path, workflows) == 1 { inside += $1 }
    END { printf "%d %d\n", total, inside }'
}

usage() {
  echo "usage: $0 count [<rev>] | files [<rev>] | list <path> | ratchet <rev>" >&2
  exit 64
}

need_commit() {
  if ! is_commit "$1"; then
    echo "::error::comment-ratchet: '$1' is not a commit in this checkout, so there is nothing to compare with. A checkout with fetch-depth 1 does this." >&2
    exit 2
  fi
}

case "${1:-}" in
  count | files)
    [[ $# -le 2 ]] || usage
    [[ $# -eq 2 ]] && need_commit "$2"
    listing=$(files "${2:-}") || exit 2
    if [[ $1 == files ]]; then
      [[ -n $listing ]] && echo "$listing" | sort -k1,1nr -k2
    else
      read -r total inside <<<"$(echo "$listing" | totals)"
      echo "repository $total"
      echo "$WORKFLOWS $inside"
    fi
    ;;
  list)
    [[ $# -eq 2 ]] || usage
    family=$(family_of "$2")
    [[ $family == none || ! -f $2 ]] && exit 0
    comments_in "$family" <"$2"
    ;;
  ratchet)
    [[ $# -eq 2 ]] || usage
    base=$2
    need_commit "$base"
    before=$(files "$base") || exit 2
    now=$(files) || exit 2
    read -r total_before inside_before <<<"$(echo "$before" | totals)"
    read -r total_now inside_now <<<"$(echo "$now" | totals)"
    echo "comment-ratchet: repository $total_now (was $total_before at $base), $WORKFLOWS $inside_now (was $inside_before)"
    failed=0
    if [[ $total_now -gt $total_before ]]; then
      echo "::error::this change adds $((total_now - total_before)) comment line(s) to the repository ($total_before -> $total_now). The count may only go down: remove at least as many as you add."
      failed=1
    fi
    if [[ $inside_now -gt $inside_before ]]; then
      echo "::error::this change adds $((inside_now - inside_before)) comment line(s) to $WORKFLOWS ($inside_before -> $inside_now). That count is held on its own, and removing comments elsewhere does not make room for it."
      failed=1
    fi
    if [[ $failed -eq 1 ]]; then
      echo "Files with more comment lines than at $base:"
      {
        echo "$before" | sed 's/^/before /'
        echo "$now" | sed 's/^/now /'
      } | awk '
        NF < 3 { next }
        { side = $1; n = $2; path = $0; sub(/^[a-z]+ [0-9]+ /, "", path) }
        side == "before" { was[path] = n }
        side == "now" { is[path] = n }
        END { for (path in is) if (is[path] > was[path] + 0) printf "  %s: %d -> %d\n", path, was[path], is[path] }' | sort
      echo "See them with: scripts/comment-ratchet.sh list <path>"
      exit 1
    fi
    ;;
  *) usage ;;
esac
