#!/usr/bin/env node
//! Opens one case of the sample set with one published JS reader.
//!
//! ```text
//! node bin/pg-compat-case.mjs <artifacts-dir> <reader-id> <case-name>
//! ```
//!
//! For a case the reader must open, it prints one line per failure and exits 1,
//! or exits 0 when the case opens. For a case the reader must refuse (one in a
//! container format the reader predates), it prints one `refused cleanly` line
//! per recipient and exits 0 when every recipient was refused the way
//! `src/expectation.mjs` requires, or prints the failures and exits 1. The gate
//! (`test/wire-compat.test.mjs`) runs one of these per reader and case, for the
//! same reason the Rust half does: a reader handed a shifted header can read a
//! garbage length prefix and try to allocate gigabytes, which takes the whole
//! process down rather than returning an error. One process per case means one
//! dead reader costs its own case, the run still reports the others, and a dead
//! reader is never mistaken for one that refused.

import { expectation } from '../src/expectation.mjs';
import { findCase, readManifest } from '../src/manifest.mjs';
import { reader } from '../src/readers.mjs';
import { verifyCase, verifyRefusal } from '../src/verify.mjs';

const USAGE = 'usage: pg-compat-case <artifacts-dir> <reader-id> <case-name>';

/**
 * @returns {Promise<number>} 0 when the case opened, 1 with one reported line
 *   per failure on stdout, 2 when it never got as far as a reader (message on
 *   stderr, which is the parent's cue that this pair should not have been run)
 */
async function main() {
  const [dir, readerId, caseName, ...rest] = process.argv.slice(2);
  if (!dir || !readerId || !caseName || rest.length > 0) {
    process.stderr.write(`${USAGE}\n`);
    return 2;
  }

  let selected;
  let manifest;
  let kase;
  try {
    selected = reader(readerId);
    manifest = await readManifest(dir);
    kase = findCase(manifest, caseName);
  } catch (e) {
    process.stderr.write(`${e.message}\n`);
    return 2;
  }

  if (Object.hasOwn(selected.cannotOpen, kase.mode)) {
    process.stderr.write(
      `${selected.id} cannot open a ${kase.mode}-mode case: ${selected.cannotOpen[kase.mode]}\n`,
    );
    return 2;
  }

  // Anything raised before the first reader call — a case file the sealer did
  // not write, an unreadable `usk-*.json`, a partial artifact download — has to
  // come out on stdout like every other failure. Left to Node's default
  // handler it exits 1 with an empty stdout, and `childFailures` then keeps the
  // last stderr line that is not a stack frame: the version banner, with the
  // path and the errno gone.
  const want = expectation(selected, kase);
  let confirmed = [];
  let failures;
  try {
    if (want.kind === 'open') {
      failures = await verifyCase(selected, dir, manifest, kase);
    } else {
      ({ confirmed, failures } = await verifyRefusal(selected, dir, manifest, kase, want));
    }
  } catch (e) {
    failures = [`${selected.id}: ${kase.name}: ${e.message}`];
  }

  for (const line of confirmed) process.stdout.write(`${line}\n`);
  for (const failure of failures) process.stdout.write(`${failure}\n`);
  return failures.length === 0 ? 0 : 1;
}

// `exitCode` rather than `process.exit()`: under `spawnSync` stdout is a pipe,
// and Node's pipe writes are synchronous on Linux and Windows but asynchronous
// on macOS, where exiting outright can drop the very lines a hand-run is being
// read for.
process.exitCode = await main();
