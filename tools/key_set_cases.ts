// The cases behind `vectors/key-set-reading.json`: how a provider's fetched key set is read, entry by entry
// (A.3), and which pinned lists are refused when they are configured.
//
// A duplicate member name and a number such as 1e400 cannot be written as JSON values, so every fetched case
// carries the key set as text (one case as bytes). Every text and every expected answer below is written by
// hand; the generator never asks the code what to expect.
//
// One token is used throughout: the agent token of the case `valid-ed25519` of
// `vectors/attribution-check.json`, whose `kid` is SYNTHETIC-op-key-1 and whose `alg` is Ed25519.

import { KEY_LABELS, buildCases, respell } from "./cases.ts";
import { b64u, ed25519Key, es256Key } from "./synthetic.ts";

export const KEY_SET_LABELS = {
  unselected: "SYNTHETIC key-set case: a provider key that the token does not name (Ed25519). Published. Never use.",
  twin: "SYNTHETIC key-set case: a second key under the token's kid (Ed25519). Published. Never use.",
} as const;

const ISSUER = "https://operator.example";
const base = buildCases().find((c) => c.id === "valid-ed25519")!;
const goodJwk = base.pinnedKeys[ISSUER]![0] as Record<string, string>;
const KID = goodJwk["kid"]!;

/** The key the token names, as text. */
const GOOD = JSON.stringify(goodJwk);
/** A sound key under another `kid`. */
const otherJwk = { ...ed25519Key(KEY_SET_LABELS.unselected).jwk, kid: "SYNTHETIC-unselected" };
const OTHER = JSON.stringify(otherJwk);
const es256Jwk = es256Key(KEY_LABELS.providerEc).jwk as Record<string, string>;
/** A sound key, not the provider's signing key, under the token's `kid` and `alg`. */
const twinJwk = { ...ed25519Key(KEY_SET_LABELS.twin).jwk, kid: KID };
const TWIN = JSON.stringify(twinJwk);

/** `key` with one more member, written as text so that it can hold what a JSON value cannot. */
const plus = (key: string, member: string): string => `${key.slice(0, -1)},${member}}`;
const nested = (levels: number): string => "[".repeat(levels) + "]".repeat(levels);
const set = (...entries: string[]): string => `{"keys":[${entries.join(",")}]}`;

// The four things the strict reader refuses in text that is still JSON by RFC 8259's grammar.
const OUT_OF_RANGE = '"exp":1e400';
const DUPLICATE = '"use":"sig","use":"sig"';
const SURROGATE = '"note":"\\ud800"';
const TOO_DEEP = `"x5c":${nested(33)}`;

export const KEY_SET_BASE = {
  from: "vectors/attribution-check.json, case valid-ed25519",
  issuer: ISSUER,
  token: { kid: KID, alg: "Ed25519" },
  now: base.now,
  relyingParty: base.relyingParty,
  policy: base.policy,
  ascriptionPins: base.ascriptionPins,
  bundle: base.bundle,
  keyFile: JSON.stringify({ issuer: ISSUER, jwks_uri: `${ISSUER}/.well-known/jwks.json` }),
};

type Verdict = { valid: true } | { valid: false; reason: string };
type SetAnswer = { set: "refused" } | { set: "read"; keys: number };

export interface KeySetCase {
  id: string;
  about: string;
  /** The key set document as text. Absent where the document is not UTF-8. */
  keySet?: string;
  /** The key set document as unpadded base64url, where it is not UTF-8. */
  keySetBase64url?: string;
  /** What reading the document gives: refused as a whole, or read, with the number of keys in it. */
  expect: SetAnswer;
  /** The verdict on the base bundle when the provider's keys are fetched from this document. */
  verdict: Verdict;
}

export interface PinnedListCase {
  id: string;
  about: string;
  /** The entries pinned for the issuer. */
  entries: unknown[];
  /** Whether the list is refused when it is configured. */
  configuration: "accepted" | "refused";
  /** For an accepted list: the verdict on the base bundle. */
  verdict?: Verdict;
}

const VALID: Verdict = { valid: true };
// No key with the token's `kid` and `alg`: a `kid` miss, and the one refresh cannot be made inside the minute.
const NO_KEY: Verdict = { valid: false, reason: "step2.token-invalid" };

const cases: KeySetCase[] = [];
const read = (id: string, about: string, keySet: string, keys: number, verdict: Verdict): void => {
  cases.push({ id, about, keySet, expect: { set: "read", keys }, verdict });
};
const refused = (id: string, about: string, keySet: string): void => {
  cases.push({ id, about, keySet, expect: { set: "refused" }, verdict: NO_KEY });
};

// ───────────── The selected key is present and sound; something else in the set is not ─────────────

read("set-good-key-alone", "Control: the key the token names, alone.", set(GOOD), 1, VALID);
read("set-good-key-and-another", "Control: a second sound key under another kid.", set(GOOD, OTHER), 2, VALID);
read("set-unselected-unknown-kty", "An unselected key of a key type and algorithm nobody implements (pin L:2371, second half).", set(GOOD, '{"kty":"XYZ","alg":"FUTURE-1","kid":"k9","blob":"AA"}'), 2, VALID);
read("set-entries-that-are-not-objects", "Entries that are a number, a string, null, true and an array are not keys.", set("7", '"x"', "null", "true", "[]", GOOD), 1, VALID);
read("set-unselected-number-out-of-range", "An unselected key holds a number no double can hold. It is not a key; the set stands.", set(GOOD, plus(OTHER, OUT_OF_RANGE)), 1, VALID);
read("set-unselected-duplicate-name", "An unselected key has a duplicate member name. It is not a key; the set stands.", set(GOOD, plus(OTHER, DUPLICATE)), 1, VALID);
read("set-unselected-unpaired-surrogate", "An unselected key holds an escaped unpaired surrogate. It is not a key; the set stands.", set(GOOD, plus(OTHER, SURROGATE)), 1, VALID);
read("set-unselected-nested-33-deep", "An unselected key is nested 33 levels below its own members, one more than the strict reader allows. It is not a key; the set stands.", set(GOOD, plus(OTHER, TOO_DEEP)), 1, VALID);
read("set-unselected-nested-32-deep", "The same with 32 levels, which the strict reader allows: it is a key.", set(GOOD, plus(OTHER, `"x5c":${nested(32)}`)), 2, VALID);
read("set-unreadable-entry-before-the-selected-key", "The unreadable entry comes first.", set(plus(OTHER, OUT_OF_RANGE), GOOD), 1, VALID);
read("set-unreadable-entries-around-the-selected-key", "Unreadable entries before and after the selected key.", set(plus(OTHER, DUPLICATE), GOOD, plus(OTHER, SURROGATE), plus(OTHER, TOO_DEEP)), 1, VALID);
read("set-unknown-member-out-of-range", "A top-level member nobody understands holds 1e400. RFC 7517: such a member is ignored.", `{"keys":[${GOOD}],"ttl":1e400}`, 1, VALID);
read("set-unknown-member-duplicate-inside", "A top-level member nobody understands holds an object with a duplicate name.", `{"meta":{"a":1,"a":2},"keys":[${GOOD}]}`, 1, VALID);
read("set-unknown-member-name-unpaired-surrogate", "A top-level member nobody understands has an escaped unpaired surrogate in its name.", `{"keys":[${GOOD}],"\\ud800":1}`, 1, VALID);
read("set-whitespace-everywhere", "JSON whitespace wherever the grammar allows it.", ` {\r\n\t"keys" :\t[ ${GOOD} ,\n ${OTHER}\r\n] }\n`, 2, VALID);
read(
  "set-string-holds-the-text-of-a-key",
  "An unselected key has a string value made of quotes, brackets, commas and the text of the selected key. The text inside the string is not an entry.",
  set(GOOD, plus(OTHER, `"note":${JSON.stringify(`"],{"keys":[${GOOD}]},[${GOOD},\\`)}`)),
  2,
  VALID,
);

// ───────────── Two entries carry the token's kid and alg ─────────────

read("set-twin-unreadable-good-readable", "Two entries carry the token's kid and alg; the second is unreadable (a duplicate name). It is not a key, so one key matches, and the token verifies under it.", set(GOOD, plus(TWIN, DUPLICATE)), 1, VALID);
read("set-good-unreadable-twin-readable", "Two entries carry the token's kid and alg; the one that would verify the token is unreadable. The readable one is selected and the signature fails under it: the unreadable entry is never used.", set(plus(GOOD, OUT_OF_RANGE), TWIN), 1, { valid: false, reason: "step2.token-equation-failed" });
read("set-two-readable-keys-same-kid-and-alg", "Two readable keys carry the token's kid and alg: no single key (A.3).", set(GOOD, TWIN), 2, NO_KEY);

// ───────────── The entry the token names is itself unreadable, or is not there ─────────────

read("set-selected-number-out-of-range", "The entry the token names holds 1e400 in a member nobody understands. It is not a key.", set(plus(GOOD, OUT_OF_RANGE)), 0, NO_KEY);
read("set-selected-duplicate-name", "The entry the token names has a duplicate member name. It is not a key.", set(plus(GOOD, DUPLICATE)), 0, NO_KEY);
read("set-selected-unpaired-surrogate", "The entry the token names holds an escaped unpaired surrogate. It is not a key.", set(plus(GOOD, SURROGATE)), 0, NO_KEY);
read("set-selected-nested-33-deep", "The entry the token names is nested deeper than the strict reader allows. It is not a key.", set(plus(GOOD, TOO_DEEP)), 0, NO_KEY);
// Both entries below carry the public key that verifies the token, so that reading either as the token's key
// would make the act valid.
const twoKids = (first: string, last: string): string =>
  `{"kid":${JSON.stringify(first)},"kty":"OKP","crv":"Ed25519","x":${JSON.stringify(goodJwk["x"])},"alg":"Ed25519","kid":${JSON.stringify(last)}}`;
read("set-entry-two-kids-first-is-the-tokens", "An entry has two kid members; the first is the token's. Which one counts would depend on the parser, so the entry is not a key.", set(twoKids(KID, "SYNTHETIC-unselected")), 0, NO_KEY);
read("set-entry-two-kids-last-is-the-tokens", "An entry has two kid members; the last is the token's. It is not a key either.", set(twoKids("SYNTHETIC-unselected", KID)), 0, NO_KEY);
read(
  "set-key-text-only-inside-a-string",
  "The text of the key that would verify the token appears only inside a string value of another key. It is never an entry, so no key matches.",
  set(plus(OTHER, `"note":${JSON.stringify(`"},${GOOD},{"x":"`)}`)),
  1,
  NO_KEY,
);
read("set-keys-empty", "An empty keys array.", set(), 0, NO_KEY);

// ───────────── A.3: the provider's key that the token selects has no member `d` or `priv` ─────────────

read(
  "set-selected-key-has-d",
  "The fetched key the token names carries a member d (a SYNTHETIC private part, from a published label). It is a readable key, it is selected, and the token is refused.",
  set(plus(GOOD, `"d":${JSON.stringify(b64u(ed25519Key(KEY_LABELS.providerEd).secret))}`)),
  1,
  { valid: false, reason: "step2.token-key-private" },
);
read(
  "set-unselected-key-has-d",
  "A fetched key the token does not name carries a member d. Only the selected key is looked at.",
  set(GOOD, plus(OTHER, `"d":${JSON.stringify(b64u(ed25519Key(KEY_SET_LABELS.unselected).secret))}`)),
  2,
  VALID,
);

// A.2 and A.3: a member that the key's row of Appendix B reads and that is not the one unpadded
// base64url encoding of its bytes. In a fetched set such an entry is still a key; if it is the one selected,
// the token is invalid.
read(
  "set-selected-key-x-unused-bits",
  "The fetched key the token names has its x written with an unused last bit set. It decodes to the provider's key; it is not such an encoding, so the token is invalid. It is neither a kid miss nor a failed signature, so no refresh is spent on it.",
  set(JSON.stringify({ ...goodJwk, x: respell(goodJwk["x"]!) })),
  1,
  NO_KEY,
);
read(
  "set-unselected-key-x-unused-bits",
  "A fetched key the token does not name has its x written with an unused last bit set. Only the selected key is looked at.",
  set(GOOD, JSON.stringify({ ...otherJwk, x: respell((otherJwk as Record<string, string>)["x"]!) })),
  2,
  VALID,
);
read(
  "set-two-keys-same-kid-and-alg-one-x-unused-bits",
  "Two fetched keys carry the token's kid and alg: the provider's key, and a copy of it whose x is written with an unused last bit set. An entry with a badly encoded member still counts as a key when the token's key is selected, so more than one matches and the token is invalid.",
  set(GOOD, JSON.stringify({ ...goodJwk, x: respell(goodJwk["x"]!) })),
  2,
  { valid: false, reason: "step2.token-invalid" },
);
const { x: _goodX, ...goodWithoutX } = goodJwk as Record<string, string>;
read(
  "set-selected-key-x-absent",
  "The fetched key the token names has no x. An entry is not unreadable because a member its row reads is absent: it is a key, it is selected, and the token is invalid. No refresh is spent on it.",
  set(JSON.stringify(goodWithoutX)),
  1,
  NO_KEY,
);
read(
  "set-selected-key-x-is-number",
  "The fetched key the token names has an x that is a number. It is a key, it is selected, and the token is invalid.",
  set(JSON.stringify({ ...goodJwk, x: 7 })),
  1,
  NO_KEY,
);
read(
  "set-two-keys-same-kid-and-alg-one-x-absent",
  "Two fetched keys carry the token's kid and alg: the provider's key, and a copy of it with no x. The copy still counts as a key when the token's key is selected, so more than one matches and the token is invalid.",
  set(GOOD, JSON.stringify(goodWithoutX)),
  2,
  { valid: false, reason: "step2.token-invalid" },
);

// ───────────── The set is refused as a whole ─────────────

refused("set-two-keys-members", "Two top-level members named keys. Choosing one would be a guess (RFC 7517 section 5 allows rejecting the set).", `{"keys":[],"keys":[${GOOD}]}`);
refused("set-duplicate-top-level-name-escaped", "The second keys member is written with an escape; names are compared after unescaping.", `{"keys":[${GOOD}],"\\u006beys":[]}`);
refused("set-duplicate-top-level-name-other", "A duplicate top-level name other than keys.", `{"a":1,"keys":[${GOOD}],"a":2}`);
refused("set-keys-not-an-array", "keys is an object.", `{"keys":{"0":${GOOD}}}`);
refused("set-no-keys-member", "No keys member.", `{"jwks":[${GOOD}]}`);
refused("set-not-an-object", "The document is an array.", `[${GOOD}]`);
refused("set-trailing-comma", "Not JSON: a trailing comma in keys.", `{"keys":[${GOOD},]}`);
refused("set-unterminated-string-in-unselected-entry", "Not JSON: an unselected entry has a string that never ends.", `{"keys":[${GOOD},{"kid":"k9","note":"abc}]}`);
refused("set-control-character-in-unselected-entry", "Not JSON: a raw line feed inside a string of an unselected entry.", set(GOOD, plus(OTHER, '"note":"a\nb"')));
refused("set-text-after-the-document", "Not JSON: text after the closing brace.", `${set(GOOD)} x`);
refused("set-byte-order-mark", "A byte order mark before the document. It is not JSON whitespace.", `\ufeff${set(GOOD)}`);
cases.push({
  id: "set-not-utf8-in-unselected-entry",
  about: "The bytes are not UTF-8: one 0xFF byte inside a string of an unselected entry. There is no text to read.",
  keySetBase64url: Buffer.concat([Buffer.from(`{"keys":[${GOOD},{"kid":"k9","note":"`, "utf8"), Buffer.from([0xff]), Buffer.from('"}]}', "utf8")]).toString("base64url"),
  expect: { set: "refused" },
  verdict: NO_KEY,
});

// ───────────── Pinned lists ─────────────

const pinned: PinnedListCase[] = [];
const pinAccepted = (id: string, about: string, entries: unknown[], verdict: Verdict): void => {
  pinned.push({ id, about, entries, configuration: "accepted", verdict });
};
const pinRefused = (id: string, about: string, entries: unknown[]): void => {
  pinned.push({ id, about, entries, configuration: "refused" });
};
const deep = (levels: number): unknown => JSON.parse(nested(levels));

pinAccepted("pinned-good-key-alone", "Control: the key the token names.", [goodJwk], VALID);
pinAccepted("pinned-unselected-unknown-kty", "A pinned object of an unknown key type beside the good key. It is an object of JSON data; it is never selected.", [goodJwk, { kty: "XYZ", alg: "FUTURE-1", kid: "k9" }], VALID);
pinAccepted("pinned-unselected-nested-32-deep", "A pinned key nested as deep as the strict reader allows.", [goodJwk, { ...otherJwk, x5c: deep(32) }], VALID);
pinAccepted("pinned-empty-list", "An issuer pinned with no keys: an act whose word names it is invalid before any fetch (section 4, N7).", [], { valid: false, reason: "step2.pinned-no-keys" });
pinRefused("pinned-entry-string", "A pinned entry that is a string.", [goodJwk, "not a key"]);
pinRefused("pinned-entry-number", "A pinned entry that is a number.", [7, goodJwk]);
pinRefused("pinned-entry-null", "A pinned entry that is null.", [goodJwk, null]);
pinRefused("pinned-entry-true", "A pinned entry that is true.", [goodJwk, true]);
pinRefused("pinned-entry-array", "A pinned entry that is an array holding a key.", [[goodJwk]]);
pinRefused("pinned-unselected-unpaired-surrogate", "A pinned key, not the one the token names, holds an unpaired surrogate.", [goodJwk, { ...otherJwk, note: "\ud800" }]);
pinRefused("pinned-unselected-member-name-unpaired-surrogate", "A pinned key has a member name with an unpaired surrogate.", [goodJwk, { ...otherJwk, "\ud800": "x" }]);
pinRefused("pinned-unselected-nested-33-deep", "A pinned key nested deeper than the strict reader allows.", [goodJwk, { ...otherJwk, x5c: deep(33) }]);

// A.2: "in any pinned key whose `alg` is an Appendix B row, selected or not, it is a configuration
// error (A.3). A pinned key without `alg`, or with another `alg`, is never selected and is not an error for
// that."
pinRefused("pinned-selected-key-x-unused-bits", "The pinned key the token names has its x written with an unused last bit set.", [{ ...goodJwk, x: respell(goodJwk["x"]!) }]);
pinRefused("pinned-unselected-key-x-unused-bits", "A pinned key the token does not name has its x written with an unused last bit set.", [goodJwk, { ...otherJwk, x: respell((otherJwk as Record<string, string>)["x"]!) }]);
pinAccepted("pinned-key-without-alg-x-unused-bits", "A pinned Ed25519 key with no alg has its x written with an unused last bit set. A key without alg is never selected, and this is not an error.", [goodJwk, { kty: "OKP", crv: "Ed25519", kid: "SYNTHETIC-no-alg", x: respell((otherJwk as Record<string, string>)["x"]!) }], VALID);
pinAccepted("pinned-key-unknown-alg-pub-unused-bits", "A pinned key whose alg is not a row of Appendix B has a pub that is not such an encoding. It is never selected, and this is not an error.", [goodJwk, { kty: "AKP", alg: "SYNTHETIC-UNKNOWN-ALG", kid: "SYNTHETIC-other", pub: "QR" }], VALID);
pinRefused("pinned-es256-key-y-unused-bits", "A pinned ES256 key the token does not name has its y written with an unused last bit set.", [goodJwk, { ...es256Jwk, kid: "SYNTHETIC-es256", y: respell(es256Jwk["y"]!) }]);
pinAccepted("pinned-ed25519-key-stray-y-not-base64url", "A pinned Ed25519 key carries a member y that is not base64url. The Ed25519 row reads x only.", [{ ...goodJwk, y: "not base64url!" }], VALID);
pinRefused("pinned-key-x-padded", "A pinned key whose x carries `=` padding.", [{ ...goodJwk, x: `${goodJwk["x"]}=` }]);
pinAccepted("pinned-selected-key-x-is-number", "The pinned key the token names has an x that is a number. The rule on encodings speaks of a string member, and the entry can be read, so the list is accepted; the key fails its row's checks when it is selected, and the token is invalid.", [{ ...goodJwk, x: 7 }], NO_KEY);
pinAccepted("pinned-unknown-kty-member-not-base64url", "A pinned object of an unknown key type and alg has a member x that is not base64url. Appendix B reads nothing in it; it is never selected.", [goodJwk, { kty: "XYZ", alg: "FUTURE-1", kid: "k9", x: "not base64url!" }], VALID);

export function buildKeySetCases(): { cases: KeySetCase[]; pinned: PinnedListCase[] } {
  const ids = new Set<string>();
  for (const c of [...cases, ...pinned]) {
    if (ids.has(c.id)) throw new Error(`duplicate case id ${c.id}`);
    ids.add(c.id);
  }
  return { cases, pinned };
}
