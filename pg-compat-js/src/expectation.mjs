//! What a reader must do with a case, and whether a refusal was the right one.
//!
//! The sample set holds containers in a format the published readers predate
//! (format 3, #341). Those must be refused, with a version error, and nothing
//! else counts: a reader that fails with another error stopped somewhere the
//! format did not tell it to, and one that dies on the bytes did not refuse
//! anything. The Rust half (`pg-compat/src/lib.rs`) judges the same way.

/**
 * What the child prints, once per recipient, when a reader refused a case the
 * way the expectation required. A refusal is a failure to open, so exit status
 * 0 on its own is also what a child that never tried looks like; the parent
 * requires this line for every recipient as well.
 */
export const REFUSED_CLEANLY = 'refused cleanly';

/**
 * The message pg-core's `Error::IncorrectVersion` displays as. The published
 * wasm readers throw `new Error(err.to_string())`, so the message is all the
 * JS side gets of the typed error.
 */
const VERSION_ERROR = /^wrong version, expected: (\d+), found: (\d+)$/;

/**
 * The messages of the errors a manifest's `refusal` can name, for a reader
 * that speaks the case's format. Keyed by pg-core's `Error` variant, which is
 * what `refusal` holds; the message is pg-core's `Display` for it.
 */
const REFUSAL_MESSAGES = {
  UnknownCriticalExtension: /^unknown critical header extension: 0x[0-9a-f]{4}$/,
};

/**
 * What `reader` must do with `kase`.
 *
 * A case in one of the formats the reader opens must open, or be refused with
 * the error the manifest names. A case in any other format must be refused
 * with a version error, and `expected` in it is the newest format the reader
 * opens: that is what every release so far reports, the ones that open one
 * format and the ones that open two.
 *
 * @param {{wireVersions: number[]}} reader
 * @param {{wireVersion: number, refusal?: string|null}} kase
 * @returns {{kind: 'open'} | {kind: 'refuseVersion', expected: number, found: number} |
 *   {kind: 'refuse', error: string}}
 */
export function expectation(reader, kase) {
  // A reader stops at the version field of a format it does not open, before
  // it could tell anything else the manifest says about the case.
  if (!reader.wireVersions.includes(kase.wireVersion)) {
    return {
      kind: 'refuseVersion',
      expected: Math.max(...reader.wireVersions),
      found: kase.wireVersion,
    };
  }
  if (kase.refusal) return { kind: 'refuse', error: kase.refusal };
  return { kind: 'open' };
}

/**
 * @param {ReturnType<typeof expectation>} want
 * @returns {string}
 */
export function describeExpectation(want) {
  if (want.kind === 'refuseVersion') {
    return (
      `with "wrong version, expected: ${want.expected}, found: ${want.found}": the container ` +
      `is format ${want.found} and the newest format this reader opens is ${want.expected}`
    );
  }
  if (want.kind === 'refuse') return `with ${want.error}`;
  return 'it must open';
}

/**
 * Hold one recipient's attempt at a case the reader must refuse against what
 * `expectation` required.
 *
 * @param {string} label `<reader>: <case>/<recipient>`
 * @param {ReturnType<typeof expectation>} want
 * @param {{opened: true} | {error: unknown}} attempt
 * @returns {{ok: string} | {fail: string}} the confirmation line or the failure
 */
export function judgeRefusal(label, want, attempt) {
  if (!('error' in attempt)) {
    return { fail: `${label}: opened, where it must be refused (${describeExpectation(want)})` };
  }

  const message = attempt.error instanceof Error ? attempt.error.message : String(attempt.error);

  let matches = false;
  if (want.kind === 'refuseVersion') {
    const version = VERSION_ERROR.exec(message);
    matches =
      version !== null && Number(version[1]) === want.expected && Number(version[2]) === want.found;
  } else if (want.kind === 'refuse') {
    const pattern = REFUSAL_MESSAGES[want.error];
    if (pattern === undefined) {
      return {
        fail:
          `${label}: the manifest says to refuse it with ${want.error}, which this harness ` +
          'cannot recognise from a JS reader yet; add its message to REFUSAL_MESSAGES in ' +
          'src/expectation.mjs',
      };
    }
    matches = pattern.test(message);
  }

  if (matches) return { ok: `${label}: ${REFUSED_CLEANLY}: ${message}` };
  return {
    fail: `${label}: refused with "${message}", where it must be refused (${describeExpectation(want)})`,
  };
}
