//! Does the gate actually go red?
//!
//! `wire-compat.test.mjs` only ever asserts that a good sample set opens, which
//! is an assertion a broken harness also satisfies. These tests hand the same
//! readers a deliberately damaged copy of the set and require a failure naming
//! the case. Damaging a byte is not the same thing as a wire change, but it goes
//! through the same reporting path, so a harness that has stopped reading shows
//! up here rather than the next time someone touches `Header`.

import assert from 'node:assert/strict';
import { cp, mkdtemp, readFile, rm, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { REFUSED_CLEANLY } from '../src/expectation.mjs';
import { artifactsDir, findCase, readManifest } from '../src/manifest.mjs';
import { runCase, runRefusalCase } from '../src/run-case.mjs';

/** The newest reader that predates container format 3, for the version refusal. */
const WASM_READER = '@e4a/pg-wasm@0.6.16';

/** The newest reader that opens container format 3, for the manifest's `refusal`. */
const WASM_READER_FORMAT_3 = '@e4a/pg-wasm@0.9.0';

/** A throwaway copy of the sample set, for `damage` to break. */
async function withDamagedSet(damage, body) {
  const source = artifactsDir();
  await readManifest(source); // fail with the "seal one first" message, not ENOENT
  const dir = await mkdtemp(join(tmpdir(), 'pg-compat-js-damaged-'));
  try {
    await cp(source, dir, { recursive: true });
    await damage(dir);
    await body(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('a flipped byte in the payload is reported, not recovered', async () => {
  await withDamagedSet(
    async (dir) => {
      const path = join(dir, 'stream.bin');
      const bytes = await readFile(path);
      // The last byte is inside the final segment's authentication tag, so this
      // is the payload-level break the gate exists to notice.
      bytes[bytes.length - 1] ^= 0xff;
      await writeFile(path, bytes);
    },
    (dir) => {
      const failures = runCase(dir, WASM_READER, 'stream');
      assert.ok(failures.length > 0, 'a corrupted payload was reported as opening cleanly');
      assert.ok(
        failures.every((f) => f.includes('stream')),
        JSON.stringify(failures),
      );
    },
  );
});

test('a truncated container is reported, not read as a shorter one', async () => {
  await withDamagedSet(
    async (dir) => {
      const path = join(dir, 'mem.bin');
      const bytes = await readFile(path);
      await writeFile(path, bytes.subarray(0, bytes.length - 32));
    },
    (dir) => {
      const failures = runCase(dir, WASM_READER, 'mem');
      assert.ok(failures.length > 0, 'a truncated container was reported as opening cleanly');
    },
  );
});

test('a case file the set does not have names the file, not Node', async () => {
  await withDamagedSet(
    (dir) => unlink(join(dir, 'stream.bin')),
    (dir) => {
      const failures = runCase(dir, WASM_READER, 'stream');
      // The reachable version of this is a partial artifact download in CI, or a
      // manifest naming a file the sealer did not write. Read through the child's
      // stdout it is an ENOENT and a path; left to Node's default handler the
      // child says nothing on stdout and the last line of its stack dump, which
      // is all the parent can salvage, is `Node.js v22.x`.
      assert.equal(failures.length, 1, JSON.stringify(failures));
      assert.match(failures[0], /stream\.bin/);
      assert.doesNotMatch(failures[0], /before it could report/);
    },
  );
});

/** Set the `wireVersion` the manifest claims for one case. */
async function relabel(dir, name, wireVersion) {
  const path = join(dir, 'manifest.json');
  const manifest = JSON.parse(await readFile(path, 'utf8'));
  findCase(manifest, name).wireVersion = wireVersion;
  await writeFile(path, JSON.stringify(manifest));
}

test('a case the reader opens where it must refuse is reported', async () => {
  // A format-2 container the manifest calls format 3 is the reachable version
  // of a published reader letting a newer format through: the reader opens it,
  // which is right for the bytes and wrong for what the gate was told.
  await withDamagedSet(
    (dir) => relabel(dir, 'mem', 3),
    async (dir) => {
      const failures = runRefusalCase(dir, WASM_READER, findCase(await readManifest(dir), 'mem'));
      assert.equal(failures.length, 2, `one per recipient: ${JSON.stringify(failures)}`);
      assert.ok(
        failures.every((f) => f.includes('opened, where it must be refused')),
        JSON.stringify(failures),
      );
    },
  );
});

test('a newer format refused with another error is reported', async () => {
  // A format-3 container whose prelude is broken is refused too, with the
  // not-PostGuard error, which is a reader stopping for a reason the format did
  // not give it.
  await withDamagedSet(
    async (dir) => {
      const path = join(dir, 'format3-stream.bin');
      const bytes = await readFile(path);
      bytes[0] ^= 0xff;
      await writeFile(path, bytes);
    },
    async (dir) => {
      const kase = findCase(await readManifest(dir), 'format3-stream');
      // 1.11.0 is the pg-js reader that still refuses format 3; 2.x opens it
      // from 2.7.0 on.
      for (const reader of [WASM_READER, '@e4a/pg-js@1.11.0']) {
        const failures = runRefusalCase(dir, reader, kase);
        assert.equal(failures.length, 2, `${reader}, one per recipient: ${JSON.stringify(failures)}`);
        assert.ok(
          failures.every(
            (f) =>
              f.includes('does not start with the expected prelude') &&
              f.includes('wrong version, expected: 2, found: 3'),
          ),
          JSON.stringify(failures),
        );
        assert.ok(
          failures.every((f) => !f.includes(REFUSED_CLEANLY)),
          JSON.stringify(failures),
        );
      }
    },
  );
});

test('a version error about another version is reported', async () => {
  // The bytes say format 3; a manifest that says 4 must not be satisfied by a
  // reader that found 3.
  await withDamagedSet(
    (dir) => relabel(dir, 'format3-mem', 4),
    async (dir) => {
      const kase = findCase(await readManifest(dir), 'format3-mem');
      const failures = runRefusalCase(dir, WASM_READER, kase);
      assert.equal(failures.length, 2, `one per recipient: ${JSON.stringify(failures)}`);
      assert.ok(
        failures.every((f) => f.includes('found: 3') && f.includes('found: 4')),
        JSON.stringify(failures),
      );
    },
  );
});

/** Set the `refusal` the manifest names for one case. */
async function setRefusal(dir, name, refusal) {
  const path = join(dir, 'manifest.json');
  const manifest = JSON.parse(await readFile(path, 'utf8'));
  findCase(manifest, name).refusal = refusal;
  await writeFile(path, JSON.stringify(manifest));
}

test('a format-3 case the reader opens where the manifest says refuse is reported', async () => {
  // A reader that opens format 3 is held to the manifest's `refusal`. A
  // well-formed format-3 container the manifest marks as one to refuse is the
  // reachable version of a reader letting one through: it opens, which is
  // right for the bytes and wrong for what the gate was told.
  await withDamagedSet(
    (dir) => setRefusal(dir, 'format3-mem', 'UnknownCriticalExtension'),
    async (dir) => {
      const kase = findCase(await readManifest(dir), 'format3-mem');
      const failures = runRefusalCase(dir, WASM_READER_FORMAT_3, kase);
      assert.equal(failures.length, 2, `one per recipient: ${JSON.stringify(failures)}`);
      assert.ok(
        failures.every((f) =>
          f.includes('opened, where it must be refused (with UnknownCriticalExtension)'),
        ),
        JSON.stringify(failures),
      );
    },
  );
});

test('a format-3 case refused with another error than the manifest names is reported', async () => {
  // The error the manifest names, not any error. The critical-extension
  // container with a broken prelude is refused too, with the not-PostGuard
  // error, which is the reader stopping before it reached the extension.
  await withDamagedSet(
    async (dir) => {
      const path = join(dir, 'format3-stream-critical-extension.bin');
      const bytes = await readFile(path);
      bytes[0] ^= 0xff;
      await writeFile(path, bytes);
    },
    async (dir) => {
      const kase = findCase(await readManifest(dir), 'format3-stream-critical-extension');
      const failures = runRefusalCase(dir, WASM_READER_FORMAT_3, kase);
      assert.equal(failures.length, 2, `one per recipient: ${JSON.stringify(failures)}`);
      assert.ok(
        failures.every(
          (f) =>
            f.includes('does not start with the expected prelude') &&
            f.includes('(with UnknownCriticalExtension)'),
        ),
        JSON.stringify(failures),
      );
      assert.ok(
        failures.every((f) => !f.includes(REFUSED_CLEANLY)),
        JSON.stringify(failures),
      );
    },
  );
});

test('a format-3 case the reader cannot open is reported', async () => {
  // The opening half for format 3. The critical-extension container with its
  // `refusal` taken out of the manifest is one the reader is told to open and
  // does not.
  await withDamagedSet(
    (dir) => setRefusal(dir, 'format3-mem-critical-extension', null),
    (dir) => {
      const failures = runCase(dir, WASM_READER_FORMAT_3, 'format3-mem-critical-extension');
      assert.equal(failures.length, 2, `one per recipient: ${JSON.stringify(failures)}`);
      assert.ok(
        failures.every((f) => f.includes('unknown critical header extension')),
        JSON.stringify(failures),
      );
    },
  );
});

test('a manifest promising the raw sender value is reported, not opened cleanly', async () => {
  // `sample_set.rs` hands the sealer this value and the manifest promises
  // `canonicalize` of it, so writing it back into the manifest is what a sealer
  // that stopped canonicalizing on its way to the wire would have produced.
  const RAW_SENDER = ' Sender@Sample.TEST ';

  await withDamagedSet(
    async (dir) => {
      const path = join(dir, 'manifest.json');
      const manifest = JSON.parse(await readFile(path, 'utf8'));
      assert.equal(typeof manifest.sender.public.con[0].v, 'string');
      manifest.sender.public.con[0].v = RAW_SENDER;
      await writeFile(path, JSON.stringify(manifest));
    },
    (dir) => {
      const failures = runCase(dir, WASM_READER, 'mem');
      assert.ok(failures.length > 0, 'a mismatched sender policy was reported as opening cleanly');
      assert.ok(
        failures.every((f) => f.includes('public signing policy is')),
        JSON.stringify(failures),
      );
      // One per recipient, each naming which one it was.
      assert.ok(
        failures.some((f) => f.includes('mem/alice')),
        JSON.stringify(failures),
      );
      assert.ok(
        failures.some((f) => f.includes('mem/bob')),
        JSON.stringify(failures),
      );
    },
  );
});

test('a manifest promising the wrong private sender value is reported', async () => {
  // The sealer canonicalizes the two sender policies in separate statements
  // (`canonical_signing_key` and `with_priv_signing_key`), so a tooth on the
  // public one leaves the private one as unguarded as no tooth at all. This is
  // also the only path that reaches the `privateSignatureVisible` branch in
  // `verify.mjs`, which the wasm reader is alone in taking.
  const RAW_MOBILE = '+31 (0)6 1234 5678';
  const MOBILE_TYPE = 'pbdf.sidn-pbdf.mobilenumber.mobilenumber';

  await withDamagedSet(
    async (dir) => {
      const path = join(dir, 'manifest.json');
      const manifest = JSON.parse(await readFile(path, 'utf8'));
      const attribute = manifest.sender.private.con.find((a) => a.t === MOBILE_TYPE);
      assert.ok(attribute, 'sender.private carries no mobile number to rewrite');
      attribute.v = RAW_MOBILE;
      await writeFile(path, JSON.stringify(manifest));
    },
    (dir) => {
      const failures = runCase(dir, WASM_READER, 'mem-privsig');
      assert.ok(
        failures.length > 0,
        'a mismatched private sender policy was reported as opening cleanly',
      );
      assert.ok(
        failures.every((f) => f.includes('private signing policy is')),
        JSON.stringify(failures),
      );
      // One per recipient, each naming which one it was.
      assert.ok(
        failures.some((f) => f.includes('mem-privsig/alice')),
        JSON.stringify(failures),
      );
      assert.ok(
        failures.some((f) => f.includes('mem-privsig/bob')),
        JSON.stringify(failures),
      );
    },
  );
});
