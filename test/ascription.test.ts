// The ascription domain's file, the ascription pin, the document cache and host names.

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  AscriptionPinsError,
  DocumentCache,
  ascriptionFileSource,
  ascriptionFileUrl,
  ascriptionPinnedOr,
  keyFileSource,
  keySetUrlHost,
  isDomainName,
  isNeverFetchedHost,
  pinnedAscriptions,
  readAscriptionFile,
  type Network,
  type NetworkResponse,
} from "../src/index.ts";

const D = "firm.example";
const T = "aauth-1.0-draft-00";
const file = (types: unknown, domain: unknown = D): string => JSON.stringify({ domain, types });

test("N19: an entry without provider names the domain itself; a named provider is kept as written", () => {
  assert.deepEqual(readAscriptionFile(file([{ type: T }, { type: T, provider: "platform.example" }]), D), {
    ok: true,
    entries: [{ type: T, provider: D }, { type: T, provider: "platform.example" }],
  });
});

test("N19: an entry that is not an object, has no string type, or has a provider that is no domain is skipped", () => {
  const r = readAscriptionFile(file(["x", 7, null, [], {}, { type: 7 }, { type: T, provider: 7 }, { type: T, provider: null }, { type: T, provider: "" }, { type: T, provider: "https://a.example" }, { type: T, provider: "A.example" }, { type: T, provider: "a" }]), D);
  assert.deepEqual(r, { ok: true, entries: [] });
});

test("N19: a file whose domain is another, or whose types is no array, is unusable as a whole", () => {
  for (const text of [file([{ type: T }], "other.example"), file([{ type: T }], 7), JSON.stringify({ types: [] }), file({ type: T }), file("x"), "[]", "null", "7", ""]) {
    assert.equal(readAscriptionFile(text, D).ok, false, text);
  }
});

test("N19: a breach of A.2's rules anywhere makes the whole file unusable", () => {
  const good = `{"type":"${T}"}`;
  for (const text of [
    `{"domain":"${D}","types":[${good},{"a":1,"a":2}]}`, // a duplicate name in an entry nobody needs
    `{"domain":"${D}","domain":"${D}","types":[${good}]}`,
    `{"domain":"${D}","types":[${good}],"x":1e999}`,
    `{"domain":"${D}","types":[${good}],"x":"\\ud800"}`,
    `\uFEFF{"domain":"${D}","types":[${good}]}`,
    `{"domain":"${D}","types":[${good}]} x`,
  ]) {
    assert.equal(readAscriptionFile(text, D).ok, false, text);
  }
  assert.equal(readAscriptionFile(`{"domain":"${D}","types":[${good}],"later":{"any":[1,2]}}`, D).ok, true);
});

test("N19: an ascription pin answers alone for its domain; another domain goes on to the file source", async () => {
  const asked: string[] = [];
  const other = { get: async (d: string) => (asked.push(d), { ok: false as const, why: "x" }), refresh: async () => ({ ok: false as const, why: "x" }), pinned: () => false };
  const source = ascriptionPinnedOr(pinnedAscriptions({ [D]: [{ provider: "platform.example", type: T }], "empty.example": [] }), other);
  assert.deepEqual(await source.get(D), { ok: true, entries: [{ provider: "platform.example", type: T }], cached: false });
  assert.deepEqual(await source.get("empty.example"), { ok: true, entries: [], cached: false });
  assert.equal((await source.refresh(D)).ok, false);
  assert.equal(source.pinned(D), true);
  assert.equal(source.pinned("other.example"), false);
  await source.get("other.example");
  assert.deepEqual(asked, ["other.example"]);
});

test("pins: an ascription pin that is not a pair of provider and type, or names no domain, is refused when given", () => {
  for (const pins of [{ [D]: [{ provider: "P.example", type: T }] }, { [D]: [{ provider: "platform.example" }] }, { [D]: [{ type: T }] }, { [D]: [null] }, { [D]: "x" }, { "Firm.example": [] }, { "https://firm.example": [] }]) {
    assert.throws(() => pinnedAscriptions(pins as never), AscriptionPinsError, JSON.stringify(pins));
  }
});

test("A.3, N17: the form of a domain name", () => {
  for (const ok of ["a.b", "firm.example", "agents-1.2nd.operator.example", `${"a".repeat(63)}.example`]) assert.equal(isDomainName(ok), true, ok);
  for (const no of ["", "example", "Firm.example", "firm.example.", ".firm.example", "firm..example", "-a.example", "a-.example", "firm.1example", "firm.example:443", "firm.example/x", "https://firm.example", `${"a".repeat(64)}.example`, "fırm.example"]) {
    assert.equal(isDomainName(no), false, no);
  }
});

test("N19: the three last labels that are never fetched", () => {
  for (const host of ["home.invalid", "a.b.test", "x.localhost", "localhost", "HOME.TEST", "x.localhost.", "keys.invalid.."]) assert.equal(isNeverFetchedHost(host), true, host);
  for (const host of ["home.testing", "test.example", "invalid.example", "localhost.example", "home.example"]) assert.equal(isNeverFetchedHost(host), false, host);
});

// A simulated web. Nothing leaves the process.
function web(routes: Record<string, NetworkResponse | undefined>): { network: Network; requests: string[] } {
  const requests: string[] = [];
  return {
    requests,
    network: {
      resolve: async () => ["3000::10"],
      request: async (r) => {
        const url = `https://${r.host}${r.path}`;
        requests.push(url);
        return routes[url] ?? { status: 404, body: new Uint8Array() };
      },
    },
  };
}
const body = (text: string): NetworkResponse => ({ status: 200, body: new TextEncoder().encode(text) });
const text = (b: Uint8Array): string => new TextDecoder().decode(b);

test("N7, N9: the floor and the failure cache are counted per document URL, not per host", async () => {
  const a = "https://host.example/a";
  const b = "https://host.example/b";
  const w = web({ [a]: body("A") });
  let t = 1000;
  const cache = new DocumentCache({ network: w.network, now: () => t });
  assert.deepEqual(await cache.get("key-set", a, text, new Map()), { ok: true, value: "A", cached: false });
  assert.equal((await cache.get("key-set", b, text, new Map())).ok, false); // 404: remembered for this URL only
  assert.deepEqual(w.requests, [a, b]);
  t += 30;
  assert.deepEqual(await cache.get("key-set", a, text, new Map()), { ok: true, value: "A", cached: true });
  assert.equal((await cache.get("key-set", b, text, new Map())).ok, false);
  assert.equal((await cache.refresh("key-set", a, text, new Map())).ok, false); // fetched less than a minute ago
  assert.deepEqual(w.requests, [a, b], "nothing more was requested");
  t += 30;
  assert.deepEqual(await cache.refresh("key-set", a, text, new Map()), { ok: true, value: "A", cached: false });
  assert.equal((await cache.get("key-set", b, text, new Map())).ok, false);
  assert.deepEqual(w.requests, [a, b, a, b]);
});

test("N7: a document that cannot be read is a failed fetch and never replaces the cached copy", async () => {
  const url = ascriptionFileUrl(D);
  const routes: Record<string, NetworkResponse> = { [url]: body(file([{ type: T }])) };
  const w = web(routes);
  let t = 5000;
  const source = ascriptionFileSource(new DocumentCache({ network: w.network, now: () => t }));
  assert.deepEqual(await source.get(D), { ok: true, entries: [{ type: T, provider: D }], cached: false });
  routes[url] = body("not a file");
  t += 120;
  assert.equal((await source.refresh(D)).ok, false);
  assert.deepEqual(await source.get(D), { ok: true, entries: [{ type: T, provider: D }], cached: true });
  t += 24 * 60 * 60; // now older than the maximum age, and the failure is more than a minute old
  assert.equal((await source.get(D)).ok, false);
  assert.equal(w.requests.length, 3);
});

test("cache: a cache entry belongs to one kind at one URL, so a key file cannot spoil another party's ascription file", async () => {
  // A sender's key file names the victim's ascription file as its key set.
  const victim = ascriptionFileUrl(D);
  const routes: Record<string, NetworkResponse> = {
    [victim]: body(file([{ type: T }])),
    "https://sender.example/.well-known/aauth-agent.json": body(JSON.stringify({ issuer: "https://sender.example", jwks_uri: victim })),
  };
  const w = web(routes);
  let t = 9000;
  const cache = new DocumentCache({ network: w.network, now: () => t });
  const files = ascriptionFileSource(cache);
  const keys = keyFileSource(cache);
  // Cold: the victim's file, read as a key set, is no key set; that failure is not remembered against the file.
  assert.equal((await keys.get("https://sender.example")).ok, false);
  assert.deepEqual(await files.get(D), { ok: true, entries: [{ type: T, provider: D }], cached: false });
  // Warm: the cached file is never handed to the key reader, and the victim's own refresh is not refused.
  t += 120;
  assert.equal((await keys.refresh("https://sender.example")).ok, false);
  assert.deepEqual(await files.refresh(D), { ok: true, entries: [{ type: T, provider: D }], cached: false });
});

test("N9: the form of the URL a key file names, read off the string", () => {
  for (const [url, host] of [["https://keys.example/jwks.json", "keys.example"], ["https://a.b", "a.b"], ["https://a.b/", "a.b"], ["https://a.b?x=1", "a.b"], ["https://a.b/p%2Fq/r?x=/?&y=%41", "a.b"]] as const) {
    assert.equal(keySetUrlHost(url), host, url);
  }
  for (const url of ["http://a.b/k", "https://A.b/k", "https://a.b:443/k", "https://u@a.b/k", "https://a.b/k#f", "https://a.b/k k", "https://a.b/k%4", "https://a.%62/k", "https://a.b./k", "https://a/k", "https://1.2.3.4/k", "https:///k", "https://a.b\\k", "https://a.b/k\tx", " https://a.b/k"]) {
    assert.equal(keySetUrlHost(url), null, JSON.stringify(url));
  }
});
