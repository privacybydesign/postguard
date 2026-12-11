#!/usr/bin/env bash
#
# Runs scripts/changelog-coverage.sh for every tag release-plz just cut, and
# writes each gap as a finding for the file-issues action (#412, #429, #463).
#
# Usage:
#   scripts/changelog-coverage-report.sh <findings.json>
#
# RELEASES is release-plz's `releases` output: a JSON array of objects with
# `package_name` and `tag`.
#
# The findings file is always written, `[]` when there is nothing to file.
# A gap is keyed `changelog/<tag>`.
#
# Exit codes, also written to $GITHUB_OUTPUT as `exit=<code>` when it is set:
#   0    every tag's entry lists the commits the tag contains.
#   1    at least one gap, and every tag was checked.
#   2    a tag could not be checked, or RELEASES could not be read. Gaps
#        found in the same run are still in the findings.
#   64   called without a findings path.
#
# scripts/changelog-coverage-report-test.sh pins this.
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

if [[ -z ${RELEASES:-} ]] ||
  ! pairs=$(jq -r 'if type == "array" then .[] | [.package_name, .tag] | @tsv else error("not an array") end' <<<"$RELEASES"); then
  echo "::error::RELEASES is not a JSON array of releases, so no tag was checked"
  finish 2
fi

gap=0
undetermined=0
while IFS=$'\t' read -r package tag; do
  [[ -z $package ]] && continue

  missing=$(scripts/changelog-coverage.sh "$package" "$tag")
  code=$?

  case $code in
    0)
      echo "changelog-coverage: OK -- $tag"
      ;;
    1)
      echo "::error::$tag's changelog entry is missing commit(s) it contains"
      if findings=$(jq -c --arg tag "$tag" --arg missing "$missing" '. + [{
          key: "changelog/\($tag)",
          title: "changelog: \($tag) omits commits it contains",
          body: "The changelog entry for `\($tag)` does not list every commit the tag contains.\n\nMissing, paste-ready:\n\n```\n\($missing)\n```"
        }]' <<<"$findings"); then
        gap=1
      else
        echo "::error::could not record the gap in $tag as a finding"
        undetermined=1
      fi
      ;;
    *)
      echo "::error::changelog-coverage.sh could not check $package $tag (exit $code); this is not a changelog gap"
      undetermined=1
      ;;
  esac
done <<<"$pairs"

if [[ $undetermined -eq 1 ]]; then
  finish 2
fi
finish "$gap"
