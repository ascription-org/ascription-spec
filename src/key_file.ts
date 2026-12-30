// The provider's key file (A.1), with the cache rules of N7 and the fetching rules of N9.
//
// N9 is PROVISIONAL in the specification. Nothing in this repository opens a socket: every fetch goes through
// a `Network` that the caller supplies, and the tests supply a simulated one. A real network adapter is not
// written (README: pending).

import { isRefusedAddress } from "./addresses.ts";
import { DocumentCache, type DocumentCacheOptions } from "./documents.ts";
import { isNeverFetchedHost, keySetUrlHost } from "./domain.ts";
import { decodeUtf8 } from "./base64url.ts";
import type { KeySet, ProviderKeySource } from "./keys.ts";
import { AGENT_TOKEN_DWK } from "./names.ts";
import { readKeySet } from "./key_set.ts";
import { isObject, parseStrictJson, type JsonObject } from "./strict_json.ts";

/** The lowest layer, supplied by the caller. It resolves names and makes one request to one address. */
export interface Network {
  /** Resolves a host name to IP addresses, in the resolver's order. */
  resolve(host: string): Promise<readonly string[]>;
  /**
   * One HTTPS GET to `address` (not to the name), with TLS for `host`. It must send only the headers given,
   * must not follow a redirect, and must stop after `maxBytes` of body or `timeoutMs`.
   */
  request(request: NetworkRequest): Promise<NetworkResponse>;
}

export interface NetworkRequest {
  readonly address: string;
  readonly port: number;
  readonly host: string;
  readonly path: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly maxBytes: number;
  readonly timeoutMs: number;
}

export interface NetworkResponse {
  readonly status: number;
  readonly body: Uint8Array;
}

export interface FetchLimits {
  /** Section 4 defaults: 262144 bytes per fetched document. */
  readonly maxBytes?: number;
  /** Default 5000 ms per document. */
  readonly timeoutMs?: number;
}

// N9: the refused addresses are in addresses.ts (the reference's own reading of N9).
export { isRefusedAddress };

export type FetchResult = { ok: true; body: Uint8Array } | { ok: false; why: string };

/**
 * One document, fetched under N9: `https` only; no credentials; no redirect followed; size and time bounded;
 * the host resolved once (per `resolved` map) and the connection made to that address; private, loopback,
 * link-local and every other address of addresses.ts refused.
 */
export async function fetchDocument(
  url: string,
  network: Network,
  resolved: Map<string, string>,
  limits: FetchLimits = {},
): Promise<FetchResult> {
  const maxBytes = limits.maxBytes ?? 262144;
  const timeoutMs = limits.timeoutMs ?? 5000;
  if (!url.startsWith("https://")) return { ok: false, why: "not https" };
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { ok: false, why: "not a URL" };
  }
  // User information in a URL is a credential; N9 sends none.
  if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "") {
    return { ok: false, why: "URL carries user information" };
  }
  const host = parsed.hostname;
  // The request goes to the host as it is written in the URL. Where the runtime's parser would make it another
  // host (a decoded escape, an address in another notation, a changed letter case), nothing is requested.
  const written = url.slice("https://".length).split(/[/?#]/, 1)[0];
  if (written !== host) return { ok: false, why: "the host as written is not the host that would be requested" };
  // N19: never from a host whose last label is `invalid`, `test` or `localhost`; for a host that a key file
  // names, this is where the test is made ("when that file is read").
  if (isNeverFetchedHost(host)) return { ok: false, why: "a host that is never fetched (N19)" };

  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<FetchResult>((resolve) => {
    timer = setTimeout(() => resolve({ ok: false, why: "timeout" }), timeoutMs);
  });
  const work = (async (): Promise<FetchResult> => {
    let address = resolved.get(host);
    if (address === undefined) {
      const addresses = await network.resolve(host);
      const first = addresses[0];
      if (first === undefined) return { ok: false, why: "host does not resolve" };
      // The first address only. Another address is never tried.
      address = first;
      resolved.set(host, address);
    }
    if (isRefusedAddress(address)) return { ok: false, why: "address refused" };
    const response = await network.request({
      address,
      port: parsed.port === "" ? 443 : Number(parsed.port),
      host,
      path: `${parsed.pathname}${parsed.search}`,
      headers: { accept: "application/json" }, // nothing else: no credentials
      maxBytes,
      timeoutMs,
    });
    // A redirect is not followed; anything but 200 is a failure.
    if (response.status !== 200) return { ok: false, why: `status ${response.status}` };
    if (response.body.length > maxBytes) return { ok: false, why: "too large" };
    return { ok: true, body: response.body };
  })().catch((): FetchResult => ({ ok: false, why: "network error" }));
  try {
    return await Promise.race([work, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

function parseJsonDocument(body: Uint8Array): JsonObject | null {
  const text = decodeUtf8(body);
  if (text === null) return null;
  try {
    const value = parseStrictJson(text);
    return isObject(value) ? value : null;
  } catch {
    return null;
  }
}

const keyFileUrl = (iss: string): string => `${iss}/.well-known/${AGENT_TOKEN_DWK}`; // built here, never taken from elsewhere

/** The key file's `jwks_uri`, or null if the document has not the required form (L:2063). */
function readKeyFile(iss: string): (body: Uint8Array) => string | null {
  return (body) => {
    const document = parseJsonDocument(body);
    if (document === null) return null;
    // L:2063: `issuer` must be present and byte-equal the URL minus the suffix.
    if (document.get("issuer") !== iss) return null;
    const jwksUri = document.get("jwks_uri");
    // N9: any other value than a URL of the stated form makes the key file unusable.
    return typeof jwksUri === "string" && keySetUrlHost(jwksUri) !== null ? jwksUri : null;
  };
}

// The key set is read entry by entry: an entry that is not an object, or that the strict reader refuses, is
// not a key. It is never selected; it does not fail the set (L:2371).
function readKeys(body: Uint8Array): readonly JsonObject[] | null {
  const text = decodeUtf8(body);
  if (text === null) return null;
  const set = readKeySet(text);
  return set.ok ? set.keys : null;
}

export type KeyFileOptions = DocumentCacheOptions;

/**
 * A key source that reads each provider's key file and key set through a document cache (N7, N9). A refresh
 * fetches "the key file and then its key set" again; each of the two is one document with its own floor, and the
 * key set is refreshed also where the key file's refresh was refused or failed.
 */
export function keyFileSource(options: KeyFileOptions | DocumentCache): ProviderKeySource {
  const cache = options instanceof DocumentCache ? options : new DocumentCache(options);
  const answer = async (iss: string, how: "get" | "refresh"): Promise<KeySet> => {
    const resolved = new Map<string, string>();
    let file = await cache[how]("key-file", keyFileUrl(iss), readKeyFile(iss), resolved);
    // N7: "Where the refresh of the key file is refused or fails, the key set is still refreshed, at the
    // `jwks_uri` of the key file in hand." The copy in hand is the cached one, within its maximum age.
    if (!file.ok && how === "refresh") file = await cache.cached("key-file", keyFileUrl(iss), readKeyFile(iss));
    if (!file.ok) return { ok: false, why: `key file: ${file.why}` };
    const keys = await cache[how]("key-set", file.value, readKeys, resolved);
    if (!keys.ok) return { ok: false, why: `key set: ${keys.why}` };
    return { ok: true, keys: keys.value, cached: file.cached || keys.cached };
  };
  return { get: (iss) => answer(iss, "get"), refresh: (iss) => answer(iss, "refresh"), pinned: () => false };
}

/** One uncached read of a provider's keys: the key file, then its key set. */
export async function fetchProviderKeys(iss: string, network: Network, limits: FetchLimits = {}): Promise<KeySet> {
  return keyFileSource({ network, now: () => 0, limits }).get(iss);
}

/**
 * N9: a relying party that pins keys for a provider uses only those and fetches none for it. Every other
 * provider goes to `other`.
 */
export function pinnedOr(pinned: ProviderKeySource, other: ProviderKeySource): ProviderKeySource {
  const pick = (iss: string): ProviderKeySource => (pinned.pinned?.(iss) === true ? pinned : other);
  return {
    get: (iss) => pick(iss).get(iss),
    refresh: (iss) => pick(iss).refresh(iss),
    pinned: (iss) => pinned.pinned?.(iss) === true,
  };
}
