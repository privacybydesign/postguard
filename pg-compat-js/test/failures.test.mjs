//! The reporting logic, tested without a sample set or a published SDK in
//! reach. These are the paths that only ever run when the gate is already red,
//! which is exactly why they need holding down.

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import test from 'node:test';

import { REFUSED_CLEANLY, expectation, judgeRefusal } from '../src/expectation.mjs';
import {
  childFailures,
  describePlaintextMismatch,
  describePolicyMismatch,
  refusalFailures,
  stderrTail,
} from '../src/failures.mjs';

/** Run a shell script the way `runCase` runs the case binary. */
function run(script) {
  try {
    const stdout = execFileSync('sh', ['-c', script], { encoding: 'utf8', stdio: 'pipe' });
    return { status: 0, signal: null, stdout, stderr: '' };
  } catch (e) {
    return {
      status: e.status ?? null,
      signal: e.signal ?? null,
      stdout: e.stdout ?? '',
      stderr: e.stderr ?? '',
    };
  }
}

test('an aborting case is reported rather than taking the run down', () => {
  const out = run("echo 'memory allocation of 21474836480 bytes failed' >&2; kill -ABRT $$");
  const failures = childFailures('@e4a/pg-wasm@0.6.1: mem', out);

  assert.equal(failures.length, 1, JSON.stringify(failures));
  assert.ok(
    failures[0].startsWith('@e4a/pg-wasm@0.6.1: mem: reader died on SIGABRT'),
    failures[0],
  );
  assert.ok(failures[0].endsWith('memory allocation of 21474836480 bytes failed'), failures[0]);
});

test('a case that reports failures passes them through', () => {
  const out = run("echo '@e4a/pg-js@2.3.3: stream/alice: unseal: bad'; echo; exit 1");
  assert.deepEqual(childFailures('@e4a/pg-js@2.3.3: stream', out), [
    '@e4a/pg-js@2.3.3: stream/alice: unseal: bad',
  ]);
});

test('a case that opens reports nothing', () => {
  assert.deepEqual(childFailures('@e4a/pg-wasm@0.6.1: mem', run('exit 0')), []);
});

test('a silent non-zero exit is still a failure', () => {
  assert.deepEqual(childFailures('@e4a/pg-wasm@0.6.1: mem', run('exit 2')), [
    '@e4a/pg-wasm@0.6.1: mem: reader exited with status 2 before it could report',
  ]);
});

test('the stderr tail skips stack frames and keeps the message', () => {
  const stderr = 'RangeError: Array buffer allocation failed\n    at wasm://wasm/000f1a2b\n';
  assert.equal(stderrTail(stderr), ': RangeError: Array buffer allocation failed');
});

test('a same-length mismatch names the first differing offset', () => {
  const message = describePlaintextMismatch(
    new TextEncoder().encode('abcXe'),
    new TextEncoder().encode('abcde'),
  );
  assert.match(message, /first difference at offset 3/);
  assert.match(message, /got 0x58, expected 0x64/);
});

test('a truncated plaintext says so', () => {
  const message = describePlaintextMismatch(
    new TextEncoder().encode('abc'),
    new TextEncoder().encode('abcde'),
  );
  assert.match(message, /recovered 3 bytes, expected 5/);
  assert.match(message, /prefix/);
});

test('an attribute with no value is not the same as one with an empty value', () => {
  const withValue = { ts: 1, con: [{ t: 'pbdf.sidn-pbdf.email.email', v: '' }] };
  const withoutValue = { ts: 1, con: [{ t: 'pbdf.sidn-pbdf.email.email' }] };
  assert.ok(describePolicyMismatch('public', withValue, withoutValue));
});

test('a conjunction handed back in another order is not a mismatch', () => {
  // The order a reader returns the conjunction in is not part of the wire
  // contract. `sender.private` carries two attributes, so this is reachable.
  const con = [
    { t: 'pbdf.gemeente.personalData.fullname', v: 'Sample Sender' },
    { t: 'pbdf.sidn-pbdf.mobilenumber.mobilenumber', v: '+31612345678' },
  ];
  const got = { ts: 1704067200, con: [con[1], con[0]] };
  const want = { ts: 1704067200, con };
  assert.equal(describePolicyMismatch('private', got, want), null);
});

test('a policy that matches reports nothing', () => {
  const policy = { ts: 1704067200, con: [{ t: 'pbdf.sidn-pbdf.email.email', v: 'a@b.test' }] };
  assert.equal(describePolicyMismatch('public', policy, structuredClone(policy)), null);
});

test('a missing identity is described rather than compared away', () => {
  const message = describePolicyMismatch('private', null, { ts: 1, con: [] });
  assert.ok(message?.startsWith('private signing policy is null'), message);
});

test('a leaked pkg stub does not hold the case process open', async () => {
  // bin/pg-compat-case.mjs ends with `process.exitCode = ...` rather than
  // process.exit(), so the child exits only when the event loop drains. A
  // listening server is a live handle: without unref() in startPkgStub, a stub
  // that outlived its case would hang the child until runCase's 300s
  // spawnSync timeout, turning a one-line failure into a stall.
  //
  // The invariant that prevents the leak (startPkgStub stays the last fallible
  // statement in the pg-js reader's load(), and verify.mjs always unloads) lives
  // in two other files. This asserts the blast radius stays survivable if either
  // ever changes.
  const probe = [
    "import { startPkgStub } from './src/readers/pkg-stub.mjs';",
    "await startPkgStub({ verifyingKey: '{}', usks: {} });",
  ].join('\n');

  const result = spawnSync(process.execPath, ['--input-type=module', '-e', probe], {
    cwd: new URL('..', import.meta.url).pathname,
    timeout: 20_000,
    encoding: 'utf8',
  });

  assert.equal(result.signal, null, 'the child was killed — a leaked stub is holding the loop open');
  assert.equal(result.status, 0, result.stderr);
});

const RECIPIENTS = ['alice', 'bob'];
const VERSION_ERROR = new Error('wrong version, expected: 2, found: 3');

test('a newer format is a version refusal, and the manifest refusal is for its readers', () => {
  const kase = { wireVersion: 3, refusal: 'UnknownCriticalExtension' };
  assert.deepEqual(expectation({ wireVersions: [2] }, kase), {
    kind: 'refuseVersion',
    expected: 2,
    found: 3,
  });
  assert.deepEqual(expectation({ wireVersions: [3] }, kase), {
    kind: 'refuse',
    error: 'UnknownCriticalExtension',
  });
  assert.deepEqual(expectation({ wireVersions: [3] }, { wireVersion: 3, refusal: null }), {
    kind: 'open',
  });
});

test('a reader of two formats opens both and names the newer one when it refuses', () => {
  // Every release from 0.7.1 on. It opens a case in either format, refuses by
  // name where the manifest says to, and a format newer than both gets the
  // version error with the newer of its two as `expected`, which is what such a
  // reader reports.
  const both = { wireVersions: [2, 3] };
  assert.deepEqual(expectation(both, { wireVersion: 2, refusal: null }), { kind: 'open' });
  assert.deepEqual(expectation(both, { wireVersion: 3, refusal: null }), { kind: 'open' });
  assert.deepEqual(expectation(both, { wireVersion: 3, refusal: 'UnknownCriticalExtension' }), {
    kind: 'refuse',
    error: 'UnknownCriticalExtension',
  });
  assert.deepEqual(expectation(both, { wireVersion: 4, refusal: null }), {
    kind: 'refuseVersion',
    expected: 3,
    found: 4,
  });
  // The order the formats are listed in does not decide which is newest.
  assert.deepEqual(expectation({ wireVersions: [3, 2] }, { wireVersion: 4, refusal: null }), {
    kind: 'refuseVersion',
    expected: 3,
    found: 4,
  });
});

test('a version error naming both versions is a clean refusal', () => {
  const want = { kind: 'refuseVersion', expected: 2, found: 3 };
  const verdict = judgeRefusal('@e4a/pg-wasm@0.6.1: format3-mem/alice', want, {
    error: VERSION_ERROR,
  });
  assert.ok('ok' in verdict, JSON.stringify(verdict));
  assert.ok(
    verdict.ok.startsWith(`@e4a/pg-wasm@0.6.1: format3-mem/alice: ${REFUSED_CLEANLY}`),
    verdict.ok,
  );
});

test('a refusal with any other error is a failure', () => {
  // "Did not open" is not the assertion: another error, or a version error about
  // another version, stopped the reader somewhere the format did not.
  const want = { kind: 'refuseVersion', expected: 2, found: 3 };
  for (const error of [
    new Error('the bytestream does not start with the expected prelude'),
    new Error('wrong version, expected: 2, found: 4'),
    new RangeError('Array buffer allocation failed'),
    'a thrown string',
  ]) {
    const verdict = judgeRefusal('x', want, { error });
    assert.ok('fail' in verdict, `${error}: ${JSON.stringify(verdict)}`);
  }
});

test('a container that opens is not a refusal', () => {
  const want = { kind: 'refuseVersion', expected: 2, found: 3 };
  const verdict = judgeRefusal('x', want, { opened: true });
  assert.match(verdict.fail, /opened, where it must be refused/);
});

test('a named refusal the harness cannot recognise says so', () => {
  const want = { kind: 'refuse', error: 'SomethingNew' };
  const verdict = judgeRefusal('x', want, { error: new Error('something new') });
  assert.match(verdict.fail, /cannot recognise from a JS reader yet/);

  const known = { kind: 'refuse', error: 'UnknownCriticalExtension' };
  assert.ok(
    'ok' in judgeRefusal('x', known, { error: new Error('unknown critical header extension: 0xffff') }),
  );
});

test('an aborting reader is not a clean refusal', () => {
  // The distinction #341 is about. A reader that dies on a newer format did not
  // refuse it, and the run must say so rather than count a dead child as one
  // more case that did not open.
  const out = run("echo 'memory allocation of 21474836480 bytes failed' >&2; kill -ABRT $$");
  const failures = refusalFailures('@e4a/pg-wasm@0.6.1: format3-mem', out, RECIPIENTS);

  assert.equal(failures.length, 1, JSON.stringify(failures));
  assert.ok(
    failures[0].startsWith(
      '@e4a/pg-wasm@0.6.1: format3-mem: reader died on SIGABRT instead of refusing the ' +
        'container with a typed error',
    ),
    failures[0],
  );
  assert.ok(failures[0].endsWith('memory allocation of 21474836480 bytes failed'), failures[0]);
});

test('a refusal confirmed for every recipient passes', () => {
  const out = run(
    `echo '@e4a/pg-wasm@0.6.1: format3-mem/alice: ${REFUSED_CLEANLY}: wrong version'; ` +
      `echo '@e4a/pg-wasm@0.6.1: format3-mem/bob: ${REFUSED_CLEANLY}: wrong version'`,
  );
  assert.deepEqual(refusalFailures('@e4a/pg-wasm@0.6.1: format3-mem', out, RECIPIENTS), []);
});

test('a silent success is not a refusal', () => {
  // Exit 0 is also what a child that never handed the bytes to a reader looks
  // like, so a refusal needs its confirmation, per recipient.
  const out = run(`echo '@e4a/pg-wasm@0.6.1: format3-mem/alice: ${REFUSED_CLEANLY}: wrong version'`);
  assert.deepEqual(refusalFailures('@e4a/pg-wasm@0.6.1: format3-mem', out, RECIPIENTS), [
    '@e4a/pg-wasm@0.6.1: format3-mem/bob: the reader exited 0 without reporting that it ' +
      'refused the container',
  ]);
  assert.equal(refusalFailures('x', run('exit 0'), RECIPIENTS).length, 2);
});

test('a partly refused case reports only its failures', () => {
  const out = run(
    `echo '@e4a/pg-wasm@0.6.1: format3-mem/alice: ${REFUSED_CLEANLY}: wrong version'; ` +
      "echo '@e4a/pg-wasm@0.6.1: format3-mem/bob: opened, where it must be refused'; exit 1",
  );
  assert.deepEqual(refusalFailures('@e4a/pg-wasm@0.6.1: format3-mem', out, RECIPIENTS), [
    '@e4a/pg-wasm@0.6.1: format3-mem/bob: opened, where it must be refused',
  ]);
});
