// Step 2: where the provider's keys come from.
//
// The verifier asks a key source for the key set of one issuer (the token's `iss`). Two sources exist in the
// specification: keys the relying party has pinned for that issuer, and the provider's key file (A.1, N9).
// This file holds the contract and the pinned source. The key-file source is in key_file.ts.

import { isBase64url } from "./base64url.ts";
import { isObject, parseStrictJson, type JsonObject } from "./strict_json.ts";

export type KeySet =
  | { readonly ok: true; readonly keys: readonly JsonObject[]; readonly cached: boolean }
  | { readonly ok: false; readonly why: string };

export interface ProviderKeySource {
  /** The key set for `iss`. `cached` is true when it comes from a cache that a refresh might replace. */
  get(iss: string): Promise<KeySet>;
  /**
   * N7's one retry: a single refresh of the same issuer's key set. A source that cannot refresh (pinned keys,
   * or the once-per-minute floor) answers `ok: false`.
   */
  refresh(iss: string): Promise<KeySet>;
  /** Whether the relying party pinned keys for `iss`, so that nothing is fetched for it (N9). */
  pinned?(iss: string): boolean;
}

/** A pinned entry that is not a key. Thrown when the pins are given, never from a check. */
export class PinnedKeysError extends Error {}

const MAX_PINNED_DEPTH = 32;

/** Why `v` is not JSON data that survives being written as JSON unchanged, or null if it is. */
function notJsonData(v: unknown, depth: number): string | null {
  if (depth > MAX_PINNED_DEPTH) return "nested too deep";
  if (v === null || typeof v === "boolean") return null;
  if (typeof v === "string") return v.isWellFormed() ? null : "a string with an unpaired surrogate";
  if (typeof v === "number") return Number.isFinite(v) ? null : "a number that is not finite";
  if (Array.isArray(v)) {
    for (const x of v) {
      const why = notJsonData(x, depth + 1);
      if (why !== null) return why;
    }
    return null;
  }
  if (typeof v !== "object") return `a value of type ${typeof v}`;
  const proto: unknown = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null) return "an object that is not plain data";
  if (Object.getOwnPropertySymbols(v).length > 0) return "a member named by a symbol";
  for (const [name, x] of Object.entries(v)) {
    if (!name.isWellFormed()) return "a member name with an unpaired surrogate";
    const why = notJsonData(x, depth + 1);
    if (why !== null) return why;
  }
  return null;
}

// The members that each row of Appendix B reads in a key (A.2: "Ed25519: `x`; ES256: `x` and `y`; ML-DSA:
// `pub`"). The two draft identifiers are not rows of Appendix B and are not here: a pinned key under one of
// them is "a pinned key ... with another `alg`", and is judged only if the experiment is on and a token
// selects it.
const MEMBERS_READ: Readonly<Record<string, readonly string[]>> = {
  Ed25519: ["x"],
  ES256: ["x", "y"],
  "ML-DSA-44": ["pub"],
  "ML-DSA-65": ["pub"],
  "ML-DSA-87": ["pub"],
};

/**
 * A.2: a string member that the key's row of Appendix B reads and that is not the one unpadded
 * encoding of its bytes is, "in any pinned key whose `alg` is an Appendix B row, selected or not, ... a
 * configuration error (A.3). A pinned key without `alg`, or with another `alg`, is never selected and is not
 * an error for that." So the members are chosen by the entry's `alg`, only a member that is a string is
 * judged, and every pinned entry is checked when the pins are given. This is the one place where that is
 * decided. Returns the name of the first such member, or null.
 */
function memberNotBase64url(key: JsonObject): string | null {
  const alg = key.get("alg");
  const members = typeof alg === "string" && Object.hasOwn(MEMBERS_READ, alg) ? MEMBERS_READ[alg]! : [];
  for (const name of members) {
    const value = key.get(name);
    if (typeof value === "string" && !isBase64url(value)) return name;
  }
  return null;
}

/**
 * Pinned keys. N9: a relying party that pins keys for an issuer uses only those and fetches none.
 * An issuer with no pinned keys has no keys here.
 *
 * Pins are the relying party's own configuration. An entry that is not a key is refused here, with a
 * `PinnedKeysError`, and never later from inside a check: every entry must be a plain object of JSON data
 * that the strict reader accepts. The error names the issuer and the entry's position, not its content.
 * A fetched key set is treated differently (key_set.ts): there an unreadable entry is not a key and the
 * set stands, because the set is someone else's.
 */
export function pinnedKeys(pins: Readonly<Record<string, readonly unknown[]>>): ProviderKeySource {
  const table = new Map<string, readonly JsonObject[]>();
  for (const [iss, jwks] of Object.entries(pins)) {
    if (!Array.isArray(jwks)) throw new PinnedKeysError(`pinned keys for ${iss}: not a list`);
    const keys: JsonObject[] = [];
    for (const [i, jwk] of jwks.entries()) {
      const refuse = (why: string): never => {
        throw new PinnedKeysError(`pinned keys for ${iss}: entry ${i} is not a key (${why})`);
      };
      if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) refuse("not an object");
      let why: string | null;
      let read;
      try {
        why = notJsonData(jwk, 0);
        read = why === null ? parseStrictJson(JSON.stringify(jwk)) : undefined;
      } catch {
        why = "it cannot be read as JSON data";
      }
      if (why !== null) refuse(why);
      if (!isObject(read)) refuse("not an object");
      else {
        const member = memberNotBase64url(read);
        if (member !== null) refuse(`its member ${member} is not the one unpadded base64url encoding of its bytes`);
        keys.push(read);
      }
    }
    table.set(iss, keys);
  }
  return {
    async get(iss) {
      const keys = table.get(iss);
      return keys === undefined ? { ok: false, why: "no pinned keys for this issuer" } : { ok: true, keys, cached: false };
    },
    async refresh() {
      return { ok: false, why: "pinned keys are not refreshed" };
    },
    pinned: (iss) => table.has(iss),
  };
}
