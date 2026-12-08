#!/usr/bin/env bash
#
# Public-API semver gate for the two crates external consumers build against:
# pg-core (crates.io) and pg-wasm (published to npm as @e4a/pg-wasm).
#
# A breaking change to either surface fails this script unless the change is
# declared as breaking. Versions in this repo are bumped by release-plz, not by
# the PR that makes the change, so the declaration is the `!` in the
# conventional-commit PR title, and never a footer: release-plz reads commit
# messages, and this repo squash-merges with squash_merge_commit_message =
# COMMIT_MESSAGES, so a `BREAKING CHANGE:` footer written in the PR body never
# reaches the commit release-plz reads. The footer is useful prose for the
# changelog; it is not the declaration. CI translates the title marker into
# SEMVER_RELEASE_TYPE=major; see .github/workflows/build.yml.
#
# A break the base already declared counts too. pg-core is compared against the
# last published release, so once a `!` commit that touches pg-core is on the
# base, every later change shows that same break until the major ships: the
# next pull request in a stack, a dependency bump, the follow-up that adds only
# tests. Those are not undeclared breaks. release-plz reads the same commits and
# will cut the major whatever this one is titled. So with SEMVER_BASE_REV set
# and no SEMVER_RELEASE_TYPE, the commits between the last pg-core release tag
# and that revision are read, and one such subject is taken as the declaration.
# Until that release is published, a further break needs no `!` of its own to
# pass; the pending major covers it.
#
# Usage:
#   scripts/semver-checks.sh
#
# Environment:
#   SEMVER_RELEASE_TYPE   major|minor|patch. Passed to --release-type. Note what
#                         `major` does: every cargo-semver-checks lint exists to
#                         demand a bump that a declared major already grants, so
#                         all of them skip and the run checks nothing (`0 checks:
#                         0 pass, 253 skip`). It also reaches both invocations
#                         below, so a `!` declared for a pg-wasm break passes any
#                         unrelated pg-core break in the same PR as well.
#   SEMVER_BASE_REV       The revision this change lands on: the pull request's
#                         base sha in CI, unset by default. Read only when
#                         SEMVER_RELEASE_TYPE is empty. If it does not resolve,
#                         or no pg-core release tag is reachable from it, the
#                         gate says so and checks as if it were unset, which is
#                         the stricter of the two.
#   SEMVER_WASM_BASELINE  Git revision pg-wasm is compared against.
#                         Default: origin/main. pg-wasm is not on crates.io, so
#                         there is no registry baseline to fetch.
#
# Exit codes: 1 for an undeclared breaking change, 127 if the tool is missing,
# and cargo-semver-checks' own code for anything else. It has two distinct
# non-zero exits and they must not be conflated. 100 is a semver violation. 101
# is the tool or the build failing: an unresolvable baseline rev, a missing
# rustup target, a registry fetch failure, a compile error in the crate. Only
# 100 means "declare the break". Reporting a 101 that way would tell the author
# to add a `!` that makes release-plz cut a spurious major release, and it would
# not even clear the check, because --release-type major leaves a 101 non-zero.
# scripts/semver-checks-test.sh covers this mapping.
#
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"

release_type=()
if [[ -n "${SEMVER_RELEASE_TYPE:-}" ]]; then
  release_type=(--release-type "$SEMVER_RELEASE_TYPE")
fi
wasm_baseline="${SEMVER_WASM_BASELINE:-origin/main}"

# The subjects of the commits on $1 that declare a pg-core break not yet
# released: a conventional-commit `!`, on a commit that touches pg-core, since
# the last pg-core release tag reachable from $1. Returns 2 when that cannot be
# determined, which is not the same as there being none.
declared_on_base() {
  local base=$1 tag subjects
  git rev-parse --verify --quiet "${base}^{commit}" >/dev/null || return 2
  tag=$(git describe --tags --match 'pg-core-v*' --abbrev=0 "$base" 2>/dev/null) || return 2
  subjects=$(git log --format=%s "${tag}..${base}" -- pg-core) || return 2
  grep -E '^[a-zA-Z]+(\([^)]*\))?!: ' <<<"$subjects" || true
}

if [[ ${#release_type[@]} -eq 0 && -n "${SEMVER_BASE_REV:-}" ]]; then
  if on_base=$(declared_on_base "$SEMVER_BASE_REV"); then
    if [[ -n $on_base ]]; then
      echo "The base already declares a pg-core break that is not released yet:"
      printf '%s\n' "$on_base" | sed 's/^/  /'
      echo "The next release is a major either way, so a major bump is allowed."
      release_type=(--release-type major)
    fi
  else
    echo "Could not read the commits since the last pg-core release on" >&2
    echo "'${SEMVER_BASE_REV}', so a break the base already declared will be" >&2
    echo "reported as this change's own." >&2
  fi
fi

if ! command -v cargo-semver-checks >/dev/null; then
  echo "cargo-semver-checks is not installed: cargo install cargo-semver-checks --locked" >&2
  exit 127
fi

failed=()

# Report the semver violations recorded so far, if any.
report_breaks() {
  [[ ${#failed[@]} -gt 0 ]] || return 0
  echo >&2
  echo "Breaking public-API changes in: ${failed[*]}" >&2
  echo "Either keep the change additive, or declare the break: give the PR a" >&2
  echo "conventional-commit title with '!' (e.g. feat(pg-core)!: ...), which is" >&2
  echo "what release-plz reads to cut a major release." >&2
}

# Record a semver violation (exit 100) and carry on so both surfaces get
# reported; let anything else out with the tool's own exit code.
run_check() {
  local name=$1
  shift
  "$@" && return 0
  local ec=$?
  if [[ $ec -eq 100 ]]; then
    failed+=("$name")
    return 0
  fi
  # A violation already recorded for the other surface is a real break and has
  # to be reported here too, or fixing the build failure costs a round trip to
  # discover it. The tool-failure message goes last, because it is what the
  # non-zero exit is about: no `!` clears it.
  report_breaks
  echo >&2
  echo "cargo-semver-checks failed on ${name} (exit ${ec}): tool or build" >&2
  echo "failure, not a semver break. Adding '!' to the PR title will not" >&2
  echo "clear this." >&2
  exit "$ec"
}

# pg-core, native surface. The feature set is explicit for the same reason the
# test and clippy jobs spell it out: `web` is compile_error! off wasm32, so the
# feature heuristic cargo-semver-checks uses by default (everything except
# unstable-looking features) cannot build this crate. `test` is in the set
# because the `test` module it gates is public API that pg-compat and pg-wasm
# build against.
#
# pg-core's `web,stream` surface is deliberately NOT checked: on that feature
# combination `Unsealer` has two `unseal` methods on different instantiations
# (owned self in client/web/mod.rs, &mut self in client/web/stream.rs) and
# cargo-semver-checks 0.49 pairs them across versions by name alone, reporting
# method_receiver_mut_ref_became_owned against byte-identical source. pg-wasm
# below covers the surface those consumers actually call.
#
# `${release_type[@]+...}` rather than a bare `"${release_type[@]}"`: expanding
# an empty array aborts under `set -u` on bash < 4.4, which is macOS system bash.
echo "==> pg-core (native, features test,rust,stream)"
run_check pg-core \
  cargo semver-checks \
  --manifest-path pg-core/Cargo.toml \
  --only-explicit-features \
  --features test,rust,stream \
  ${release_type[@]+"${release_type[@]}"}

# pg-wasm has to be built for wasm32, and cargo-semver-checks passes
# `--cap-lints allow` in RUSTFLAGS, which silences the "dropping unsupported
# crate type" warnings cargo reads back when it probes rustc for wasm32 target
# info. Cargo then aborts with "output of --print=file-names missing when
# learning about target-specific information from rustc". Setting RUSTFLAGS
# ourselves keeps cargo-semver-checks from adding its own cap and lets the
# probe through.
echo "==> pg-wasm (wasm32-unknown-unknown, baseline ${wasm_baseline})"
run_check pg-wasm \
  env RUSTFLAGS="--cap-lints=warn" cargo semver-checks \
  --manifest-path pg-wasm/Cargo.toml \
  --target wasm32-unknown-unknown \
  --baseline-rev "$wasm_baseline" \
  ${release_type[@]+"${release_type[@]}"}

if [[ ${#failed[@]} -gt 0 ]]; then
  report_breaks
  exit 1
fi

echo
echo "No undeclared breaking public-API changes."
