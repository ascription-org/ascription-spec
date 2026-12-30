// N19: the ascription domain's file, and the ascription pin that replaces it.

import { decodeUtf8 } from "./base64url.ts";
import type { DocumentCache } from "./documents.ts";
import { isDomainName } from "./domain.ts";
import { isObject, parseStrictJson } from "./strict_json.ts";

/** One usable entry: this domain uses that provider with this identity type. */
export interface AscriptionEntry {
  readonly type: string;
  /** The provider's domain. An entry without `provider` names the domain itself. */
  readonly provider: string;
}

export type AscriptionReading = { readonly ok: true; readonly entries: readonly AscriptionEntry[] } | { readonly ok: false; readonly why: string };

/**
 * Reads the text of `https://<domain>/.well-known/ascription.json`.
 *
 * N19: "a JSON object (A.2's rules for JSON as for a payload; a breach of them anywhere in the file makes the
 * whole file unusable, and unlike a key set, A.3, no entry is judged alone) with `domain`, a string that MUST
 * byte-equal the domain it was fetched for, and `types`, an array. ... A relying party ignores every member it
 * does not know, at the top level and in an entry, and skips an entry that is not an object, has no string
 * `type`, names a type it does not know, or has a `provider` that is not a string of that form; such a
 * `provider` is never read as absent." An entry of a type this relying party does not know is kept here and
 * never matches: the act's type is always a known one.
 */
export function readAscriptionFile(text: string, domain: string): AscriptionReading {
  let value;
  try {
    value = parseStrictJson(text);
  } catch {
    return { ok: false, why: "not JSON under A.2's rules" };
  }
  if (!isObject(value)) return { ok: false, why: "not a JSON object" };
  if (value.get("domain") !== domain) return { ok: false, why: "domain is not the domain it was fetched for" };
  const types = value.get("types");
  if (!Array.isArray(types)) return { ok: false, why: "types is not an array" };
  const entries: AscriptionEntry[] = [];
  for (const entry of types) {
    if (!isObject(entry)) continue;
    const type = entry.get("type");
    if (typeof type !== "string") continue;
    if (!entry.has("provider")) {
      entries.push({ type, provider: domain });
      continue;
    }
    const provider = entry.get("provider");
    if (typeof provider !== "string" || !isDomainName(provider)) continue; // skipped, never read as absent
    entries.push({ type, provider });
  }
  return { ok: true, entries };
}

export type AscriptionAnswer =
  | { readonly ok: true; readonly entries: readonly AscriptionEntry[]; readonly cached: boolean }
  | { readonly ok: false; readonly why: string };

export interface AscriptionSource {
  /** What `domain` says about its providers. `cached` is true when a refresh might replace the answer. */
  get(domain: string): Promise<AscriptionAnswer>;
  /** N7's refresh of this one document. A source that cannot refresh (a pin, or the floor) answers `ok: false`. */
  refresh(domain: string): Promise<AscriptionAnswer>;
  /** Whether the relying party holds an ascription pin for `domain`, so that nothing is fetched for it. */
  pinned(domain: string): boolean;
}

/** An ascription pin that is not one. Thrown when the pins are given, never from a check. */
export class AscriptionPinsError extends Error {}

/**
 * Ascription pins. N19: "A relying party that holds an ascription pin (this domain uses that provider with this
 * type) reads no file for that domain and accepts for it only the pairs of provider and type that it pinned;
 * an act that names the domain with another provider or type is invalid." A domain pinned with an empty list
 * accepts none. A domain that is not pinned has no answer here.
 */
export function pinnedAscriptions(pins: Readonly<Record<string, readonly unknown[]>>): AscriptionSource {
  const table = new Map<string, readonly AscriptionEntry[]>();
  for (const [domain, list] of Object.entries(pins)) {
    if (!isDomainName(domain)) throw new AscriptionPinsError(`ascription pin: ${JSON.stringify(domain)} has not the form of a domain`);
    if (!Array.isArray(list)) throw new AscriptionPinsError(`ascription pins for ${domain}: not a list`);
    const entries: AscriptionEntry[] = [];
    for (const [i, pin] of list.entries()) {
      const p = pin as { provider?: unknown; type?: unknown } | null;
      if (typeof p !== "object" || p === null || typeof p.provider !== "string" || !isDomainName(p.provider) || typeof p.type !== "string") {
        throw new AscriptionPinsError(`ascription pins for ${domain}: entry ${i} is not a pair of provider and type`);
      }
      entries.push({ provider: p.provider, type: p.type });
    }
    table.set(domain, entries);
  }
  return {
    async get(domain) {
      const entries = table.get(domain);
      return entries === undefined ? { ok: false, why: "no ascription pin for this domain" } : { ok: true, entries, cached: false };
    },
    async refresh() {
      return { ok: false, why: "an ascription pin is not refreshed" };
    },
    pinned: (domain) => table.has(domain),
  };
}

const read = (domain: string) => (body: Uint8Array): readonly AscriptionEntry[] | null => {
  const text = decodeUtf8(body);
  if (text === null) return null;
  const reading = readAscriptionFile(text, domain);
  return reading.ok ? reading.entries : null;
};

/** The URL is built here from the domain and the fixed path, never taken from anywhere else (N9). */
export const ascriptionFileUrl = (domain: string): string => `https://${domain}/.well-known/ascription.json`;

/** A source that reads each ascription domain's file through the document cache. */
export function ascriptionFileSource(cache: DocumentCache): AscriptionSource {
  const answer = async (domain: string, how: "get" | "refresh"): Promise<AscriptionAnswer> => {
    const result = await cache[how]("ascription-file", ascriptionFileUrl(domain), read(domain), new Map());
    return result.ok ? { ok: true, entries: result.value, cached: result.cached } : { ok: false, why: `ascription file: ${result.why}` };
  };
  return { get: (domain) => answer(domain, "get"), refresh: (domain) => answer(domain, "refresh"), pinned: () => false };
}

/** N19: a pinned domain is answered by its pin alone; every other domain goes to `other`. */
export function ascriptionPinnedOr(pinned: AscriptionSource, other: AscriptionSource): AscriptionSource {
  const pick = (domain: string): AscriptionSource => (pinned.pinned(domain) ? pinned : other);
  return {
    get: (domain) => pick(domain).get(domain),
    refresh: (domain) => pick(domain).refresh(domain),
    pinned: (domain) => pinned.pinned(domain),
  };
}

/** No file is ever fetched: only pins answer. The reference has no network adapter. */
export const NO_ASCRIPTION_FILES: AscriptionSource = {
  get: async () => ({ ok: false, why: "no source of ascription files is configured" }),
  refresh: async () => ({ ok: false, why: "no source of ascription files is configured" }),
  pinned: () => false,
};
