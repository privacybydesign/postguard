# pg-compat

Reader half of the Rust wire-compat gate ([#260], part of [#251] / epic [#247]).

`pg-core` seals a deterministic sample set with the code in this tree; this
crate opens that set with **published** `pg-core` releases from crates.io. A
red run means a wire change is not additive: containers produced after it ships
would be unreadable by SDKs already pinned by external consumers.

The set also holds containers in format 3 ([#341]). Those are the other half
of the gate. A published reader that predates the format must refuse them with
a version error, and must not abort on them. One that opens it, which is every
release from 0.7.1 on, must open them, and must refuse the ones the manifest
says a reader of that format refuses.

This crate is deliberately outside the workspace (the root `Cargo.toml` lists it
under `exclude`) so that `pg-core` resolves from crates.io rather than from
`../pg-core`. It keeps its own `Cargo.lock`; CI runs it with `--locked`.

## Running it

```sh
# 1. seal the sample set with HEAD
cargo run -p pg-core --features stream,test --example seal-samples -- target/wire-compat/artifacts

# 2. open it with every published reader in the support window
PG_COMPAT_ARTIFACTS="$PWD/target/wire-compat/artifacts" \
  cargo test --manifest-path pg-compat/Cargo.toml --locked
```

`PG_COMPAT_ARTIFACTS` defaults to `target/wire-compat/artifacts` relative to the
repo root. A missing or empty set is a failure, not a skip.

The sealer needs pg-core's `test` feature for `Sealer::with_extension`, which
writes the format-3 extension cases. No extension identifier is allocated, so
that writer exists only for tests. The example requires the feature, so leaving
it out fails rather than sealing a set without those cases.

The test opens each case in a child process, the `pg-compat-case` binary this
crate also builds. That is not tidiness: a published reader handed a shifted
header does not always return an error, it can read a garbage length prefix and
abort on the allocation. In one process that would take every remaining case
with it, and an abort is not a panic, so `catch_unwind` cannot hold it. To open
a single case by hand:

```sh
cargo run --manifest-path pg-compat/Cargo.toml --locked --bin pg-compat-case -- \
  "$PWD/target/wire-compat/artifacts" 0.6.16 mem
```

### Opening and refusing

Each case is in one container format (`wireVersion`), and each reader opens
one or two (`wire_versions`): format 2 up to 0.6, formats 2 and 3 from 0.7.1
on. Where the case's format is one the reader opens, the reader must open the
case for every recipient and recover what the manifest promises. Where it is
not, the reader must refuse the case with `IncorrectVersion { expected, found
}`: the newest format it opens, and the case's. A case the manifest gives a
`refusal` must be refused with that error by a reader that opens its format.
0.7.1 is the first pinned reader that does, so it is held to the two
critical-extension cases, as HEAD's own read-back
(`pg-core/tests/sample_sealer.rs`) is.

"Did not open" is not the assertion for a refusal. Three outcomes look like
that from outside, and only one passes:

- a clean refusal: the child exits 0 and prints a `refused cleanly` line per
  recipient, after matching the published crate's typed error: `IncorrectVersion`
  by its fields, a `refusal` the manifest names by its variant;
- an abort: the child dies on a signal, or exits non-zero with nothing on
  stdout. That is the allocation abort a shifted header causes, reported as
  `reader died on signal 6 instead of refusing the container with a typed
  error`;
- anything else: the reader opened the case, or refused it with another error.
  The child names which.

`tests/wire_compat.rs` asks the two questions as two tests in one file, so a
failure in one cannot hide the other's verdict: `cargo test` stops at the first
failing test binary, but runs every test inside a binary.

## Adding a version to the support window

The list of published readers is the support window declared in [#252]; the
manifest here and that document are meant to be the same list. Adding one is two
lines:

1. `pg-compat/Cargo.toml`: `pg-core-0-10-0 = { package = "pg-core", version = "=0.10.0", features = ["stream"] }`
2. `pg-compat/src/lib.rs`: `reader!(v0_10_0, pg_core_0_10_0, "0.10.0", [VERSION_2, VERSION_3]);`
   plus an entry in `readers()`.

The last argument of `reader!` names the constants in that release's `consts`
for the container formats it opens, so the list is read out of the published
crate. `tests/wire_compat.rs` fails a reader that has no case to open in a
format it lists, so a release that opens a format no case is sealed in needs
the sample set to grow first.

Each version is a separate crate with separate types, which is why the check
body is a macro instantiated per version rather than a generic function.

One pin per minor line. Two `0.6.x` pins do not resolve: they are
semver-compatible, so cargo unifies them to a single version and the `=`
requirements conflict. Moving a line to a newer patch is therefore a
replacement, not an addition — the window is "the highest published patch of
each line". `tests/support_window.rs` fails, naming both versions, if two pins
ever land in one compatibility bucket — `major.minor` while the major is `0`, the
major alone from `1.0.0` on.

`tests/support_window.rs` parses the `crates.io` row(s) out of
`COMPATIBILITY.md`'s `Reader list` block and asserts they match `readers()`, so
a version added to one and not the other goes red instead of drifting silently
([#268]). Update the document's fenced block in the same change.

## Artifact layout

The sealer writes a flat directory. Nothing in it is committed and nothing is
version-controlled: it is regenerated from HEAD on every run. The Node half of
the gate ([#261]) consumes the same directory as a job artifact, so this layout
is a contract: change it together with both readers and bump `schemaVersion`.

```
manifest.json                  index of the set (see below)
vk.json                        PKG parameters holding the verifying key
usk-alice.json                 user secret key for recipient "alice"
usk-bob.json                   user secret key for recipient "bob"
mem.bin                        sealed container
mem.plain                      bytes a reader must recover from mem.bin
mem-privsig.bin/.plain
stream.bin/.plain
stream-privsig.bin/.plain
stream-multi-segment.bin/.plain
format3-mem.bin/.plain         the same five shapes in format 3
format3-mem-privsig.bin/.plain
format3-stream.bin/.plain
format3-stream-privsig.bin/.plain
format3-stream-multi-segment.bin/.plain
format3-mem-extension.bin/.plain             unknown non-critical extension
format3-stream-extension.bin/.plain
format3-mem-critical-extension.bin/.plain    unknown critical extension
format3-stream-critical-extension.bin/.plain
```

`manifest.json`:

```json
{
  "schemaVersion": 2,
  "sealedBy": { "crate": "pg-core", "version": "..." },
  "verifyingKey": "vk.json",
  "sender": {
    "public": { "ts": 1704067200, "con": [{ "t": "...", "v": "..." }] },
    "private": { "ts": 1704067200, "con": [{ "t": "...", "v": "..." }] }
  },
  "cases": [
    {
      "name": "mem",
      "mode": "memory",
      "wireVersion": 2,
      "ciphertext": "mem.bin",
      "plaintext": "mem.plain",
      "privateSigning": false,
      "extensions": [],
      "refusal": null,
      "recipients": [
        { "id": "alice", "usk": "usk-alice.json" },
        { "id": "bob", "usk": "usk-bob.json" }
      ]
    }
  ]
}
```

- `schemaVersion`: layout of the manifest. A reader that does not recognise the
  value must fail, not skip. A gate that reads nothing and passes is worse than
  no gate. `2` since [#341], which moved `wireVersion` onto each case and added
  `extensions` and `refusal`.
- `sealedBy`: which crate at which version produced the set. Informational: it
  is the *writer*, so it is never the version a reader should check itself
  against. Use a case's `wireVersion` for that. The value is HEAD's own
  `pg-core` version, not one of the pins above, so it moves with every release
  — which is why the example leaves it a placeholder rather than naming a
  version that would drift.
- `sender.public`: the policy the sender signed the *header* with, visible to
  anyone who has the bytes. Recorded in its **canonical** form, while the sealer
  is handed a deliberately non-canonical value (`sample_set.rs`'s `SENDER`): that
  disagreement is what makes the field a test rather than a copy of the input, so
  a canonicalization that stops reaching the wire goes red here. Both halves of
  the gate compare the sender policy a reader recovered against this.
- `sender.private`: the policy the sender signed the *payload* with in the
  `*-privsig` cases. Despite the name it is not a secret key; it is the claims a
  reader may only see after decrypting. Canonical for the same reason as
  `sender.public`, and non-canonical in the sealer for a different attribute
  type, because the sealer canonicalizes the two policies in two separate
  statements. It is present in the manifest for every set, but only the cases
  with `privateSigning: true` were sealed with it, so check it against
  `privateSigning` rather than against the case list.
- `wireVersion`: the container format the case's bytes claim at the version
  field: `2` (`VERSION_2`, what a sealer writes by default, so those cases are
  sealed without `with_version`) or `3`. It decides whether a reader must open
  the case or refuse it; see "Opening and refusing" above.
- `extensions`: the header extension identifiers the container carries.
  Format 3 only. `32767` (`0x7fff`) is unknown and non-critical, `65535`
  (`0xffff`) unknown and critical.
- `refusal`: `null` when a reader that speaks the case's format must open it;
  otherwise the pg-core `Error` variant it must refuse it with
  (`"UnknownCriticalExtension"`). A reader that predates the format refuses it
  with a version error whatever this says.
- `mode`: `"memory"` for `Sealer<_, SealerMemoryConfig>::seal` (what pg-wasm's
  `seal()` produces), `"stream"` for the segmented container (what cryptify
  stores). pg-js is stream mode in both directions — `toBytes()` seals with
  `sealStream` and its decrypt path only has a `StreamUnsealer` — so the
  memory-mode cases are reachable from JS through pg-wasm alone.
- `privateSigning`: the payload signature uses a separate, encrypted signing
  policy. A reader must report exactly this: the private claims present when it
  is `true`, absent when it is `false` — unless it is a reader that cannot
  surface a private policy at all, which pg-js 1.x is; see
  [`pg-compat-js/README.md`](../pg-compat-js/README.md).
- `recipients`: every recipient the container was sealed for. Each case must
  open with *each* recipient's key, which is what exercises the multi-recipient
  KEM entries in the header.
- `vk.json` and `usk-*.json` are shaped like real PKG responses
  (`{"formatVersion":0,"publicKey":"..."}` and
  `{"status":"DONE","proofStatus":"VALID","key":"..."}`), so the same files feed
  a Rust reader and a JS one without translation.
- The plaintext is a sibling file rather than base64 inside the manifest,
  because `stream-multi-segment.plain` is 260 KiB.

### Cases

| name | mode | covers |
| --- | --- | --- |
| `mem` | memory | the in-memory container, public header signature only |
| `mem-privsig` | memory | payload signed under an encrypted private policy |
| `stream` | stream | the segmented container, single segment |
| `stream-privsig` | stream | payload signed under an encrypted private policy, which in stream mode lands in the payload trailer rather than the header |
| `stream-multi-segment` | stream | two segments: STREAM counter, final-segment flag, and a populated `size_hint` in the header |
| `format3-mem`, `format3-mem-privsig`, `format3-stream`, `format3-stream-privsig`, `format3-stream-multi-segment` | both | the five shapes above in format 3. Published readers must refuse them with a version error. The multi-segment one holds every segment, not only the first, to the whole prefix as associated data |
| `format3-mem-extension`, `format3-stream-extension` | both | an unknown non-critical extension, which a format-3 reader ignores: it opens the container |
| `format3-mem-critical-extension`, `format3-stream-critical-extension` | both | an unknown critical extension, which a format-3 reader refuses with `UnknownCriticalExtension`. Without this pair every case is one a reader should open, and a reader that stopped checking criticality would still pass |

The format-3 cases are sealed after every format-2 one, so adding them left
the format-2 bytes as they were. Their copies under `pg-core/testdata/format-3/`
are committed and never resealed; `pg-core/tests/wire_format.rs` opens them.

### Consuming the set from another job

The `wire-compat-rust` job seals and uploads only when the PR touches the wire
surface; on every other PR it reports success with no artifact attached. A
`wire-compat-js` job with `needs: wire-compat-rust` that downloads
`wire-compat-artifacts-${{ github.event.pull_request.head.sha || github.sha }}`
unconditionally would therefore hard-fail on unrelated PRs rather than
skipping. The `wire-compat-js` job for `pg-compat-js` ([#261]) gates every
expensive step on
`needs.wire-compat-rust.outputs.sealed == 'success'`, the seal step's own
outcome, published by the job that owns it. Re-running the path filter in the
second job would leave two copies of it that have to agree forever, and the run
where they stop agreeing is one that downloads an artifact nobody produced. The
job still always reports, which is what a required check needs.

### Determinism

The whole set is a pure function of one seed
(`pg-core/examples/seal-samples/sample_set.rs`), so two runs of the same tree
produce byte-identical files and a diff between two runs is a wire change rather
than RNG noise. The policy timestamps in `sender` are a fixed constant, not a
clock, and the manifest deliberately carries no wall-clock timestamp or commit
hash for the same reason; CI records which commit sealed a set in the uploaded
artifact's name. `pg-core/tests/sample_sealer.rs` holds the sealer to that.

### What "additive" turns out to mean here

Read a green run carefully. The header is a length-prefixed region and `bincode`
ignores trailing bytes, so a field appended at the *end* of `Header` really does
still open with 0.6.16. A field inserted anywhere else, a changed field type, or
a reordering shifts every following byte and the set stops opening.

How it stops opening is worth knowing, because it is not a decode error. The
shifted bytes make 0.6.16 read a garbage length prefix and attempt a
multi-gigabyte allocation, which aborts the process rather than returning
`Err`. That is why each case runs in its own child: the gate reports the
aborted case by name and carries on with the rest, so the failure list still
tells you whether the break is in the header, the payload, or one mode only.
Expect lines like:

```text
pg-core 0.6.16: mem: reader died on signal 6 before it could report: memory allocation of 21474836480 bytes failed
```

A container whose version a reader does not speak is refused at the version
field, before the header is read, which is why the format-3 cases can be
handed to published readers at all: the version check is the one part of
their parser that a new format cannot shift.

[#247]: https://github.com/privacybydesign/postguard/issues/247
[#251]: https://github.com/privacybydesign/postguard/issues/251
[#252]: https://github.com/privacybydesign/postguard/issues/252
[#260]: https://github.com/privacybydesign/postguard/issues/260
[#261]: https://github.com/privacybydesign/postguard/issues/261
[#268]: https://github.com/privacybydesign/postguard/issues/268
[#341]: https://github.com/privacybydesign/postguard/issues/341
