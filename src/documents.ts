// Fetched documents and their cache (N7, N9).
//
// Three documents are fetched: the ascription domain's file (N19), a provider's key file and its key set
// (A.1). Each is cached by its kind and its URL: what "the required form" is depends on the kind, and a key
// file may name any URL as its key set, the URL of someone's ascription file included. With one entry per URL
// alone, a failed read of that URL as a key set would be remembered against the file itself, and a cached file
// would be handed to the key reader (the reference's own reading). N9 is PROVISIONAL in the specification, and nothing here opens a socket:
// every fetch goes through a `Network` that the caller supplies.

import { fetchDocument, type FetchLimits, type Network } from "./key_file.ts";

export interface DocumentCacheOptions {
  readonly network: Network;
  /** The relying party's clock, in seconds. */
  readonly now: () => number;
  /** N7: a cached document is never used beyond this age, counted from its last successful fetch. Default 24 h. */
  readonly maxCacheAgeSeconds?: number;
  /** N7: a document is refreshed at most once per minute, counted per document URL. Default 60 s; never less. */
  readonly minRefreshIntervalSeconds?: number;
  /** N9: a failure is remembered per document URL for at least a minute. Default 60 s; never less. */
  readonly failureCacheSeconds?: number;
  readonly limits?: FetchLimits;
}

/** The three kinds of fetched document. A cache entry belongs to one kind at one URL. */
export type DocumentKind = "ascription-file" | "key-file" | "key-set";

export type Fetched<T> = { readonly ok: true; readonly value: T; readonly cached: boolean } | { readonly ok: false; readonly why: string };

interface Entry {
  value?: unknown;
  /** Seeded bytes that no reader has read yet. */
  raw?: Uint8Array;
  /** Own clock at the last successful fetch. */
  fetchedAt?: number;
  /** Own clock at the last fetch attempt of any kind. */
  attemptedAt?: number;
  /** Own clock at the last failed fetch. */
  failedAt?: number;
  inFlight?: Promise<Fetched<unknown>>;
}

/**
 * One cache for all fetched documents. `read` turns the body into the document's required form, or null:
 * N9 calls a failure "any fetch that gave no document of the required form", so a body that cannot be read
 * is a failed fetch, is remembered as one, and never replaces a cached copy (N7).
 */
export class DocumentCache {
  readonly #options: DocumentCacheOptions;
  readonly #maxAge: number;
  readonly #minInterval: number;
  readonly #failureCache: number;
  readonly #entries = new Map<string, Entry>();

  constructor(options: DocumentCacheOptions) {
    this.#options = options;
    this.#maxAge = options.maxCacheAgeSeconds ?? 24 * 60 * 60;
    this.#minInterval = Math.max(60, options.minRefreshIntervalSeconds ?? 60);
    this.#failureCache = Math.max(60, options.failureCacheSeconds ?? 60);
  }

  #entry(kind: DocumentKind, url: string): Entry {
    const key = `${kind} ${url}`;
    let entry = this.#entries.get(key);
    if (entry === undefined) {
      entry = {};
      this.#entries.set(key, entry);
    }
    return entry;
  }

  /**
   * Puts a document's bytes into the cache as if they had been fetched `ageSeconds` ago. They are read, by the
   * reader of whoever asks first, when they are first used. For tests and vectors.
   */
  seedBody(kind: DocumentKind, url: string, body: Uint8Array, ageSeconds: number): void {
    const entry = this.#entry(kind, url);
    delete entry.value;
    entry.raw = body;
    entry.fetchedAt = this.#options.now() - ageSeconds;
    entry.attemptedAt = entry.fetchedAt;
  }

  #fetchNow<T>(url: string, entry: Entry, read: (body: Uint8Array) => T | null, resolved: Map<string, string>, isRefresh: boolean): Promise<Fetched<T>> {
    if (entry.inFlight !== undefined) return entry.inFlight as Promise<Fetched<T>>; // concurrent callers share one fetch
    const now = this.#options.now();
    if (entry.failedAt !== undefined && now - entry.failedAt < this.#failureCache) {
      return Promise.resolve({ ok: false, why: "a recent fetch of this document failed" });
    }
    // N7: "A document is refreshed at most once per minute, counted per document URL (AAuth's floor,
    // L:2373-2375); a first fetch is not a refresh." A refresh is refused when this URL was fetched, for the
    // first time or again, less than a minute ago .
    if (isRefresh && entry.attemptedAt !== undefined && now - entry.attemptedAt < this.#minInterval) {
      return Promise.resolve({ ok: false, why: "this document was fetched less than a minute ago" });
    }
    entry.attemptedAt = now;
    const work = fetchDocument(url, this.#options.network, resolved, this.#options.limits)
      .then((result): Fetched<T> => {
        if (!result.ok) return { ok: false, why: result.why };
        const value = read(result.body);
        return value === null ? { ok: false, why: "not a document of the required form" } : { ok: true, value, cached: false };
      })
      .then((result) => {
        if (result.ok) {
          entry.value = result.value;
          entry.fetchedAt = this.#options.now();
          delete entry.failedAt;
        } else {
          entry.failedAt = this.#options.now();
        }
        return result;
      })
      .finally(() => {
        delete entry.inFlight;
      });
    entry.inFlight = work;
    return work;
  }

  /** The cached copy, if it is within the maximum age; otherwise one fetch. */
  get<T>(kind: DocumentKind, url: string, read: (body: Uint8Array) => T | null, resolved: Map<string, string>): Promise<Fetched<T>> {
    const entry = this.#entry(kind, url);
    if (entry.raw !== undefined) {
      const value = read(entry.raw);
      delete entry.raw;
      if (value === null) delete entry.fetchedAt;
      else entry.value = value;
    }
    // N7: never a cached document older than the maximum age, even when a fetch fails.
    if (entry.value !== undefined && entry.fetchedAt !== undefined && this.#options.now() - entry.fetchedAt <= this.#maxAge) {
      return Promise.resolve({ ok: true, value: entry.value as T, cached: true });
    }
    return this.#fetchNow(url, entry, read, resolved, false);
  }

  /** The cached copy alone, if it is within the maximum age. Nothing is fetched. */
  cached<T>(kind: DocumentKind, url: string, read: (body: Uint8Array) => T | null): Promise<Fetched<T>> {
    const entry = this.#entry(kind, url);
    if (entry.raw !== undefined) {
      const value = read(entry.raw);
      delete entry.raw;
      if (value === null) delete entry.fetchedAt;
      else entry.value = value;
    }
    if (entry.value !== undefined && entry.fetchedAt !== undefined && this.#options.now() - entry.fetchedAt <= this.#maxAge) {
      return Promise.resolve({ ok: true, value: entry.value as T, cached: true });
    }
    return Promise.resolve({ ok: false, why: "no cached copy within the maximum age" });
  }

  /** N7's refresh of this one document. A failed refresh leaves the cached copy in place. */
  refresh<T>(kind: DocumentKind, url: string, read: (body: Uint8Array) => T | null, resolved: Map<string, string>): Promise<Fetched<T>> {
    return this.#fetchNow(url, this.#entry(kind, url), read, resolved, true);
  }
}
