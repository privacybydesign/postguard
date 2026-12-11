#!/usr/bin/env bash
#
# Regression tests for scripts/comment-ratchet.sh: what counts as a comment in
# each kind of file, and that both counts can fall and never rise.
#
# Everything runs in a throwaway git repository.
#
# Usage:
#   scripts/comment-ratchet-test.sh
#
set -euo pipefail

root=$(git rev-parse --show-toplevel)
gate="$root/scripts/comment-ratchet.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0

repo="$tmp/repo"
mkdir -p "$repo"
cd "$repo"
git init -q
git config user.name test
git config user.email test@example.invalid
git config commit.gpgsign false

SHA=3d3c42e5aac5ba805825da76410c181273ba90b1

ok() {
  echo "ok: $1"
  pass=$((pass + 1))
}

bad() {
  echo "FAIL: $1"
  fail=$((fail + 1))
}

# Makes $1 the only tracked file, with content $2.
only_file() {
  git rm -q -r --cached . >/dev/null 2>&1 || true
  find . -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
  mkdir -p "$(dirname "$1")"
  printf '%s\n' "$2" >"$1"
  git add -A
}

# The repository count for $2 as the only file, with content $3.
expect_count() {
  local want=$1 path=$2 desc=$4 got
  only_file "$path" "$3"
  got=$("$gate" count | sed -n 's/^repository //p')
  if [[ $got == "$want" ]]; then
    ok "$path: $desc ($got)"
  else
    bad "$path: $desc -- wanted $want, got $got"
  fi
}

# --- # ----------------------------------------------------------------------------------

expect_count 0 a.yml "name: x
on: push" "no comments"

expect_count 3 a.yml "# why
jobs:
  # the job
  a:
    steps:
      - run: |
          # the reason
          echo hi" "comment lines, also inside a run block"

expect_count 2 a.yml "permissions:
  contents: read # for the checkout
on:
  schedule:
    - cron: \"23 6 * * 1\" # Mondays" "a comment behind a value"

expect_count 0 a.yml "      - run: echo \"## heading # no\"
      - run: sed 's/ #.*//' file
      - run: echo \"a \\\" # still quoted\"
      - run: echo \$# \${#name} https://example.com/page#part" "a # in quotes, \$#, \${#x} and a URL fragment"

expect_count 0 a.yml "      - uses: actions/checkout@$SHA # v7.0.1
        uses: actions/setup-node@$SHA # 7.1.0-rc.1" "the version tag behind a sha-pinned action"

expect_count 3 a.yml "      - uses: actions/checkout@$SHA # v7.0.1, because of the cache bug
      - uses: owner/workflow@v1 # v1.4.0
      - uses: actions/checkout@${SHA:0:39} # v7.0.1" "prose, a tag pin and a short sha are not that exception"

expect_count 1 run.sh "#!/usr/bin/env bash
# what this does
set -e" "the shebang is not a comment, the line after it is"

expect_count 2 Cargo.toml "# the workspace
[workspace]
members = [\"a\"] # one member
name = \"a # b\"" "toml"

expect_count 1 sub/Dockerfile "# build stage
FROM rust AS build" "a Dockerfile in a directory"

expect_count 1 dev.Dockerfile "# dev image
FROM rust" "a named Dockerfile"

expect_count 1 .gitignore "# build output
target/" ".gitignore"

# --- // and /* */ -------------------------------------------------------------------------

expect_count 4 src/lib.rs "//! crate docs
/// item docs
fn main() {
    // why
    let x = 1; // one
}" "rust: doc comments, a comment line and a comment behind code"

expect_count 0 src/lib.rs "fn main() {
    let url = \"https://example.com/a // b\";
    let life: &'static str = \"x\";
}" "rust: // inside a string, and a lifetime that is not a quote"

expect_count 4 src/lib.rs "/*
 * a block
 */
fn main() { let x = f(/* inline */ 1); }
/* one line */" "rust: a block comment counts per line, an inline one does not"

expect_count 3 a.mjs "// one
const a = 'it // is'; // two
const b = \`x // y\`;
/** three */" "js: quotes of all three kinds"

expect_count 2 A.cs "/// <summary>docs</summary>
public class A { } // done" "c#"

# --- -- and <!-- --> ------------------------------------------------------------------------

expect_count 2 m.sql "-- the table
CREATE TABLE t (a TEXT DEFAULT 'x -- y'); -- why" "sql"

expect_count 4 a.html "<!-- one -->
<p>text <!-- inline, not counted --></p>
<!--
three lines
-->" "html: a comment that opens a line counts per line"

expect_count 1 a.csproj "<Project>
  <!-- why -->
</Project>" "csproj"

# --- what is not counted ----------------------------------------------------------------------

expect_count 0 README.md "# A heading
<!-- a note -->" "markdown is not counted"

expect_count 0 data.json '{ "a": "# b // c" }' "json is not counted"

only_file tracked.sh "# tracked"
printf '# untracked\n' >untracked.sh
got=$("$gate" count | sed -n 's/^repository //p')
[[ $got == 1 ]] && ok "only tracked files are counted (1)" || bad "wanted 1 with an untracked file present, got $got"
rm untracked.sh

# --- count, files, list -------------------------------------------------------------------------

git rm -q -r --cached . >/dev/null
find . -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
mkdir -p .github/workflows src
printf '# one\nname: a\n' >.github/workflows/a.yml
printf '// two\n// three\nfn f() {}\n' >src/lib.rs
printf 'echo hi\n' >clean.sh
git add -A
git commit -q -m base

got=$("$gate" count)
want="repository 3
.github/workflows/ 1"
[[ $got == "$want" ]] && ok "count prints both counts" || bad "count printed: $got"

got=$("$gate" files)
want="2 src/lib.rs
1 .github/workflows/a.yml"
[[ $got == "$want" ]] && ok "files lists every file with comments, most first" || bad "files printed: $got"

got=$("$gate" list src/lib.rs)
want="1:// two
2:// three"
[[ $got == "$want" ]] && ok "list prints the comments of one file" || bad "list printed: $got"

got=$("$gate" count HEAD)
[[ $got == "repository 3
.github/workflows/ 1" ]] && ok "count <rev> reads the commit, not the working tree" || bad "count HEAD printed: $got"

# --- the ratchet ----------------------------------------------------------------------------------

expect_ratchet() {
  local want=$1 desc=$2 rev=$3 needle=${4:-} got out
  set +e
  out=$("$gate" ratchet "$rev" 2>&1)
  got=$?
  set -e
  if [[ $got -ne $want ]]; then
    bad "$desc -- wanted exit $want, got $got"
    echo "$out" | sed 's/^/      /'
    return
  fi
  if [[ -n $needle && $out != *"$needle"* ]]; then
    bad "$desc -- exit $got was right but the output never mentioned '$needle'"
    echo "$out" | sed 's/^/      /'
    return
  fi
  ok "$desc (exit $got)"
}

expect_ratchet 0 "an unchanged tree passes" HEAD "repository 3 (was 3 at HEAD)"

printf '// two\nfn f() {}\n' >src/lib.rs
expect_ratchet 0 "fewer comments passes" HEAD "repository 2 (was 3 at HEAD)"

printf '// two\n// three\n// four\nfn f() {}\n' >src/lib.rs
expect_ratchet 1 "one comment more fails, and names the file" HEAD "  src/lib.rs: 2 -> 3"

printf 'fn f() {}\n' >src/lib.rs
printf '# a\n# b\necho hi\n' >clean.sh
expect_ratchet 0 "a comment moved to another file passes: the total did not rise" HEAD

printf 'fn f() {}\n' >src/lib.rs
printf 'echo hi\n' >clean.sh
printf '# one\n# more\nname: a\n' >.github/workflows/a.yml
expect_ratchet 1 "a comment added to a workflow fails even when the total fell" HEAD \
  "adds 1 comment line(s) to .github/workflows/ (1 -> 2)"

printf '# one\nname: a\n' >.github/workflows/a.yml
printf '// two\n// three\nfn f() {}\n' >src/lib.rs
printf '// new\n' >src/new.rs
git add src/new.rs
expect_ratchet 1 "a comment in a new file counts" HEAD "  src/new.rs: 0 -> 1"
git rm -q --cached src/new.rs && rm src/new.rs

git commit -q --allow-empty -m "again"
expect_ratchet 0 "HEAD^1 is the commit before" "HEAD^1"

expect_ratchet 2 "a revision this checkout does not have cannot be compared" no-such-rev "is not a commit in this checkout"

git clone -q --depth 1 "file://$repo" "$tmp/shallow"
(
  cd "$tmp/shallow"
  set +e
  out=$("$gate" ratchet "HEAD^1" 2>&1)
  got=$?
  set -e
  [[ $got -eq 2 && $out == *"fetch-depth 1"* ]]
) && ok "a shallow checkout is exit 2, not a pass" || bad "a shallow checkout was not exit 2 with the fetch-depth hint"

# --- usage ----------------------------------------------------------------------------------------

for args in "" "ratchet" "ratchet a b" "list" "list a b" "count a b" "strip"; do
  set +e
  # shellcheck disable=SC2086
  "$gate" $args >/dev/null 2>&1
  got=$?
  set -e
  [[ $got -eq 64 ]] && ok "'$args' is a usage error" || bad "'$args' -- wanted exit 64, got $got"
done

echo
echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
