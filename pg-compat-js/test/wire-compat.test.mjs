//! The gate: HEAD-sealed bytes must open with every published JS reader in the
//! support window, in every container format that reader opens, and the
//! containers it must refuse must be refused by it cleanly: those in a format
//! it predates, and those the manifest says a reader of their format must
//! refuse.
//!
//! ```text
//! cargo run -p pg-core --features stream,test --example seal-samples -- target/wire-compat/artifacts
//! PG_COMPAT_ARTIFACTS=$PWD/target/wire-compat/artifacts npm --prefix pg-compat-js test
//! ```
//!
//! Opening and refusing are separate tests because they answer separate
//! questions, and `node --test` runs every test whatever the others did, so a
//! red one cannot hide the other's verdict.

import assert from 'node:assert/strict';
import test from 'node:test';

import { expectation } from '../src/expectation.mjs';
import { artifactsDir, readManifest } from '../src/manifest.mjs';
import { readers } from '../src/readers.mjs';
import { runCase, runRefusalCase } from '../src/run-case.mjs';

/**
 * Which reader is pointed at which case, and what it must do there.
 *
 * Worked out once, before anything runs, so the coverage invariants below are
 * about the plan both tests execute rather than about whatever ran.
 */
async function plan() {
  const dir = artifactsDir();
  const manifest = await readManifest(dir);
  const window = readers();

  const entries = [];
  const outOfScope = [];
  for (const reader of window) {
    for (const kase of manifest.cases) {
      if (Object.hasOwn(reader.cannotOpen, kase.mode)) {
        outOfScope.push(
          `${reader.id} × ${kase.name} (${kase.mode}): ${reader.cannotOpen[kase.mode]}`,
        );
        continue;
      }
      entries.push({ reader, kase, want: expectation(reader, kase) });
    }
  }

  return { dir, manifest, window, entries, outOfScope };
}

test('the support window covers the whole sample set', async () => {
  const { manifest, window, entries } = await plan();
  assert.ok(window.length > 0, 'no published readers configured');

  // Pin WHICH cases must be present, not just that some are. The coverage
  // invariants below are computed from the manifest, so a sealer that silently
  // stopped emitting the memory-mode cases would keep them satisfied: every
  // remaining case still has a reader, and pg-wasm still has cases in scope
  // from the stream ones. Both halves would go green having lost the only
  // coverage memory mode has (pg-js is stream-only in both directions). The
  // same goes for the format-3 cases (#341): without them nothing here asserts
  // that a published reader refuses a newer format cleanly.
  assert.deepEqual(
    manifest.cases.map((kase) => kase.name).sort(),
    [
      'format3-mem',
      'format3-mem-critical-extension',
      'format3-mem-extension',
      'format3-mem-privsig',
      'format3-stream',
      'format3-stream-critical-extension',
      'format3-stream-extension',
      'format3-stream-multi-segment',
      'format3-stream-privsig',
      'mem',
      'mem-privsig',
      'stream',
      'stream-multi-segment',
      'stream-privsig',
    ],
    'the sealed case set changed; update this list deliberately and check the ' +
      'readers still cover the new shape',
  );

  const failures = [];

  // The failure mode a gate must not have is passing without reading anything,
  // and a per-reader mode exclusion is exactly how that creeps in.
  for (const kase of manifest.cases) {
    if (!entries.some((e) => e.kase === kase)) {
      failures.push(
        `${kase.name}: no reader in the support window reads this case at all, so nothing is ` +
          'holding it to the wire format',
      );
    }
  }

  for (const reader of window) {
    const mine = entries.filter((e) => e.reader === reader);
    // Per format, so that a reader of two formats cannot pass on one of them.
    for (const wireVersion of reader.wireVersions) {
      if (!mine.some((e) => e.want.kind === 'open' && e.kase.wireVersion === wireVersion)) {
        failures.push(
          `${reader.id}: no case in scope is in format ${wireVersion} for it to open, so it is ` +
            'not being tested on a format it reads; either the sample set lost the modes it ' +
            'reads or this reader should leave the support window',
        );
      }
    }
    if (!mine.some((e) => e.want.kind !== 'open')) {
      failures.push(
        `${reader.id}: no case in scope is one it must refuse, so nothing checks that it ` +
          'refuses one cleanly',
      );
    }
  }

  assert.deepEqual(failures, []);
});

test('published JS readers open the HEAD-sealed sample set', async () => {
  const { entries, outOfScope } = await plan();

  const failures = [];
  const openedBy = new Map();
  for (const { reader, kase, want } of entries) {
    if (want.kind !== 'open') continue;

    const caseFailures = runCase(artifactsDir(), reader.id, kase.name);
    failures.push(...caseFailures);
    if (caseFailures.length === 0) {
      openedBy.set(kase.name, [...(openedBy.get(kase.name) ?? []), reader.id]);
    }
  }

  assert.ok(
    failures.length === 0,
    'HEAD-sealed containers do not open with published pg-wasm/pg-js:\n  ' +
      `${failures.join('\n  ')}\n\nA wire change that old readers cannot follow is not additive: ` +
      'make it additive, or roll readers out before writers.',
  );

  for (const line of outOfScope) console.log(`not covered — ${line}`);
  for (const [name, readerIds] of openedBy) {
    console.log(`${name}: opened by ${readerIds.join(', ')}`);
  }
});

test('published JS readers refuse what they must cleanly', async () => {
  const { dir, entries } = await plan();

  // #341: a published reader meeting a format it predates must fail with a
  // version error, in its child process, and must not die on the bytes.
  // `runRefusalCase` is what keeps those apart; an assertion that the case
  // merely did not open would pass both. A reader that opens the format is held
  // to the manifest's `refusal` the same way: the container with an unknown
  // critical extension must be refused with the error that says so.
  const failures = [];
  const refusedBy = new Map();
  for (const { reader, kase, want } of entries) {
    if (want.kind === 'open') continue;

    const caseFailures = runRefusalCase(dir, reader.id, kase);
    failures.push(...caseFailures);
    if (caseFailures.length === 0) {
      refusedBy.set(kase.name, [...(refusedBy.get(kase.name) ?? []), reader.id]);
    }
  }

  assert.ok(
    failures.length === 0,
    'published pg-wasm/pg-js do not refuse a container they must refuse cleanly:\n  ' +
      `${failures.join('\n  ')}\n\nA published reader has to fail with a version error on a ` +
      'format it predates, and with the error the manifest names on a container of a format ' +
      'it opens. Dying on the bytes, or failing with another error, means the container ' +
      'reaches installed readers as something other than what it is.',
  );

  for (const [name, readerIds] of refusedBy) {
    console.log(`${name}: refused cleanly by ${readerIds.join(', ')}`);
  }
});
