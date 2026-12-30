import { pinnedAscriptions } from "../src/index.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  fetchProviderKeys,
  isRefusedAddress,
  keyFileSource,
  pinnedOr,
  type Network,
  type NetworkRequest,
  type NetworkResponse,
} from "../src/key_file.ts";
import { GLOBAL_UNICAST_IPV6, JUDGED_BY_IPV4, MemoryStore, REFUSED_IPV4, REFUSED_IPV6, addressRefusal, pinnedKeys, verify } from "../src/index.ts";
import { loadAddressCases, loadCases, runCase } from "../tools/check_vectors.ts";
import { ed25519Key } from "../tools/synthetic.ts";

// The ascription pin of the base case: `operator.example` vouches for its own agents (N19).
const ASCR = pinnedAscriptions({ "operator.example": [{ provider: "operator.example", type: "aauth-1.0-draft-00" }] });

// A simulated network. Nothing here opens a socket.

const ISS = "https://operator.example";
// The simulated hosts live in 3000::/5: inside 2000::/3, held by IANA and given to no registry (read
// 2026-12-20), so these addresses are nobody's, and the rules do not refuse them. The documentation ranges
// cannot be used here: they are refused.
const PUBLIC_ADDRESS = "3000::10";
const json = (v: unknown): NetworkResponse => ({ status: 200, body: new TextEncoder().encode(JSON.stringify(v)) });

type Route = NetworkResponse | (() => NetworkResponse | Promise<NetworkResponse>);

class SimNetwork implements Network {
  addresses = new Map<string, string[]>([["operator.example", [PUBLIC_ADDRESS]], ["keys.example", ["3000::20"]]]);
  routes = new Map<string, Route>();
  resolves: string[] = [];
  requests: NetworkRequest[] = [];

  async resolve(host: string): Promise<readonly string[]> {
    this.resolves.push(host);
    return this.addresses.get(host) ?? [];
  }

  async request(r: NetworkRequest): Promise<NetworkResponse> {
    this.requests.push(r);
    const route = this.routes.get(`${r.host}${r.path}`);
    if (route === undefined) return { status: 404, body: new Uint8Array() };
    return typeof route === "function" ? route() : route;
  }
}

const base = loadCases().find((c) => c.id === "valid-ed25519")!;
const providerJwks = { keys: base.pinnedKeys[ISS] };

function network(jwks: unknown = providerJwks): SimNetwork {
  const n = new SimNetwork();
  n.routes.set("operator.example/.well-known/aauth-agent.json", json({ issuer: ISS, jwks_uri: `${ISS}/.well-known/jwks.json`, name: "SYNTHETIC provider" }));
  n.routes.set("operator.example/.well-known/jwks.json", json(jwks));
  return n;
}

test("A.1: the key file, then the key set; the URL is built from the issuer", async () => {
  const n = network();
  const r = await fetchProviderKeys(ISS, n);
  assert.ok(r.ok);
  assert.equal(r.keys.length, 1);
  assert.equal(r.cached, false);
  assert.deepEqual(n.requests.map((q) => `${q.host}${q.path}`), ["operator.example/.well-known/aauth-agent.json", "operator.example/.well-known/jwks.json"]);
});

test("N9: the host is resolved once, and the connection goes to that address under the host's name", async () => {
  const n = network();
  await fetchProviderKeys(ISS, n);
  assert.deepEqual(n.resolves, ["operator.example"]);
  assert.ok(n.requests.every((q) => q.address === PUBLIC_ADDRESS && q.host === "operator.example" && q.port === 443));
});

test("N9: a key set on another host is resolved on its own, once", async () => {
  const n = network();
  n.routes.set("operator.example/.well-known/aauth-agent.json", json({ issuer: ISS, jwks_uri: "https://keys.example/jwks.json" }));
  n.routes.set("keys.example/jwks.json", json(providerJwks));
  assert.equal((await fetchProviderKeys(ISS, n)).ok, true);
  assert.deepEqual(n.resolves, ["operator.example", "keys.example"]);
  assert.equal(n.requests[1]!.address, "3000::20");
});

test("N9: no credentials are sent", async () => {
  const n = network();
  await fetchProviderKeys(ISS, n);
  for (const q of n.requests) assert.deepEqual(Object.keys(q.headers), ["accept"]);
});

test("N9: a redirect is not followed", async () => {
  const n = network();
  n.routes.set("operator.example/.well-known/aauth-agent.json", { status: 302, body: new TextEncoder().encode("https://evil.example/") });
  const r = await fetchProviderKeys(ISS, n);
  assert.deepEqual(r, { ok: false, why: "key file: status 302" });
  assert.equal(n.requests.length, 1);
});

test("N9: only https for the key set", async () => {
  const n = network();
  n.routes.set("operator.example/.well-known/aauth-agent.json", json({ issuer: ISS, jwks_uri: "http://operator.example/.well-known/jwks.json" }));
  assert.deepEqual(await fetchProviderKeys(ISS, n), { ok: false, why: "key file: not a document of the required form" });
  assert.equal(n.requests.length, 1);
});

test("N9: a URL with user information is refused", async () => {
  const n = network();
  n.routes.set("operator.example/.well-known/aauth-agent.json", json({ issuer: ISS, jwks_uri: "https://user:pw@operator.example/.well-known/jwks.json" }));
  assert.equal((await fetchProviderKeys(ISS, n)).ok, false);
  assert.equal(n.requests.length, 1);
});

test("N9: size is bounded", async () => {
  const n = network();
  n.routes.set("operator.example/.well-known/jwks.json", { status: 200, body: new Uint8Array(262145).fill(0x20) });
  assert.deepEqual(await fetchProviderKeys(ISS, n), { ok: false, why: "key set: too large" });
  assert.ok(n.requests.every((q) => q.maxBytes === 262144));
});

test("N9: time is bounded", async () => {
  const n = network();
  n.routes.set("operator.example/.well-known/aauth-agent.json", () => new Promise<NetworkResponse>(() => {}));
  const started = Date.now();
  assert.deepEqual(await fetchProviderKeys(ISS, n, { timeoutMs: 30 }), { ok: false, why: "key file: timeout" });
  assert.ok(Date.now() - started < 2000);
});

test("N9: every refused address of the vector file is refused before any request, and no other address is tried", async () => {
  const addressCases = loadAddressCases();
  assert.ok(addressCases.length >= 170);
  for (const c of addressCases) {
    assert.equal(isRefusedAddress(c.address), c.refused, `${JSON.stringify(c.address)}: ${c.about}`);
    const n = network();
    n.addresses.set("operator.example", [c.address, PUBLIC_ADDRESS]);
    const r = await fetchProviderKeys(ISS, n);
    if (c.refused) {
      assert.deepEqual(r, { ok: false, why: "key file: address refused" }, c.address);
      assert.equal(n.requests.length, 0, c.address);
    } else {
      assert.equal(r.ok, true, c.address);
      assert.ok(n.requests.every((q) => q.address === c.address), c.address);
    }
  }
});

// ---- The same list, checked by arithmetic instead of by hand-written addresses ----

const v4 = (n: bigint): string => [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 0xffn)).join(".");
const v6 = (n: bigint): string => Array.from({ length: 8 }, (_, i) => ((n >> BigInt(112 - 16 * i)) & 0xffffn).toString(16)).join(":");
const v4Number = (a: string): bigint => a.split(".").reduce((acc, part) => (acc << 8n) | BigInt(part), 0n);
/** Expands an IPv6 block's first address, written with `::` or in full, to a number. */
const v6Number = (a: string): bigint => {
  const [head, tail] = a.split("::") as [string, string | undefined];
  const h = head === "" ? [] : head.split(":");
  const t = tail === undefined || tail === "" ? [] : tail.split(":");
  const groups = tail === undefined ? h : [...h, ...new Array<string>(8 - h.length - t.length).fill("0"), ...t];
  return groups.reduce((acc, g) => (acc << 16n) | BigInt(`0x${g}`), 0n);
};
const span = (first: bigint, bits: number, width: number): { first: bigint; last: bigint } => ({
  first,
  last: first + (1n << BigInt(width - bits)) - 1n,
});
const within = (n: bigint, r: { first: bigint; last: bigint }): boolean => r.first <= n && n <= r.last;

test("N9: each refused IPv4 block is refused from its first address to its last, and not one address beyond", () => {
  const blocks = REFUSED_IPV4.map(([prefix, bits]) => span(v4Number(prefix), bits, 32));
  assert.equal(blocks.length, 18);
  for (const b of blocks) {
    for (const n of [b.first, b.last, (b.first + b.last) / 2n]) assert.equal(isRefusedAddress(v4(n)), true, v4(n));
    for (const n of [b.first - 1n, b.last + 1n]) {
      if (n < 0n || n > 0xffffffffn) continue;
      assert.equal(isRefusedAddress(v4(n)), blocks.some((x) => within(n, x)), v4(n));
    }
  }
});

test("N9: IPv6 is accepted only inside 2000::/3, and there each special-purpose block is refused from first to last", () => {
  const global = span(v6Number(GLOBAL_UNICAST_IPV6[0]), GLOBAL_UNICAST_IPV6[1], 128);
  const blocks = REFUSED_IPV6.map(([prefix, bits]) => span(v6Number(prefix), bits, 128));
  assert.equal(blocks.length, 15);
  assert.equal(blocks.filter((b) => within(b.first, global)).length, 5);
  const max = (1n << 128n) - 1n;
  // ::ffff:0:0/96 and 64:ff9b::/96 are judged by their IPv4 address: the next test.
  const byIpv4 = JUDGED_BY_IPV4.map(([prefix, bits]) => span(v6Number(prefix), bits, 128));
  assert.deepEqual(byIpv4.map((b) => v6(b.first)), ["0:0:0:0:0:ffff:0:0", "64:ff9b:0:0:0:0:0:0"]);
  for (const b of byIpv4) {
    // The address just below and just above each of the two blocks is outside 2000::/3: refused.
    for (const n of [b.first - 1n, b.last + 1n]) assert.equal(isRefusedAddress(v6(n)), true, v6(n));
  }
  for (const b of [...blocks, global]) {
    for (const n of [b.first, b.last, b.first - 1n, b.last + 1n]) {
      if (n < 0n || n > max || byIpv4.some((x) => within(n, x))) continue;
      const expected = !within(n, global) || blocks.some((x) => within(n, x));
      assert.equal(isRefusedAddress(v6(n)), expected, v6(n));
    }
  }
  // A sweep across the whole space, one address per /8: refused everywhere but in 0x20-0x3f.
  for (let top = 0n; top < 256n; top++) {
    const n = (top << 120n) | 0x1234n;
    const expected = !within(n, global) || blocks.some((x) => within(n, x));
    assert.equal(isRefusedAddress(v6(n)), expected, v6(n));
    assert.equal(expected, !(top >= 0x20n && top <= 0x3fn), v6(n));
  }
});

test("N9: an IPv4-mapped address and a NAT64 well-known-prefix address get the answer of the IPv4 address in their last 32 bits", () => {
  const samples = REFUSED_IPV4.flatMap(([prefix, bits]) => {
    const b = span(v4Number(prefix), bits, 32);
    return [b.first, b.last, b.first - 1n, b.last + 1n].filter((n) => n >= 0n && n <= 0xffffffffn);
  });
  for (const n of samples) {
    const plain = isRefusedAddress(v4(n));
    assert.equal(isRefusedAddress(`::ffff:${v4(n)}`), plain, v4(n));
    assert.equal(isRefusedAddress(`::ffff:${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`), plain, v4(n));
    assert.equal(isRefusedAddress(`0:0:0:0:0:ffff:${v4(n)}`), plain, v4(n));
    // RFC 6052 section 2.2: with the 96-bit prefix the IPv4 address is the last 32 bits.
    assert.equal(isRefusedAddress(`64:ff9b::${v4(n)}`), plain, v4(n));
    assert.equal(isRefusedAddress(`64:ff9b:0:0:0:0:${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`), plain, v4(n));
    // Not the local-use prefix, and not an address one bit outside the /96.
    assert.equal(isRefusedAddress(`64:ff9b:1::${v4(n)}`), true, v4(n));
    assert.equal(isRefusedAddress(`64:ff9b::1:${v4(n)}`), true, v4(n));
  }
});

test("N9: a refusal names its block; an accepted address has none", () => {
  assert.equal(addressRefusal("100.64.0.1"), "100.64.0.0/10 Shared Address Space");
  assert.equal(addressRefusal("198.19.0.1"), "198.18.0.0/15 Benchmarking");
  assert.equal(addressRefusal("224.0.0.1"), "224.0.0.0/4 Multicast");
  assert.equal(addressRefusal("255.255.255.255"), "240.0.0.0/4 Reserved, and Limited Broadcast");
  assert.equal(addressRefusal("64:ff9b::11.0.0.1"), null);
  assert.equal(addressRefusal("64:ff9b::169.254.169.254"), "169.254.0.0/16 Link Local");
  assert.equal(addressRefusal("64:ff9b::1:11.0.0.1"), "outside 2000::/3, the only IPv6 global unicast space");
  assert.equal(addressRefusal("64:ff9b:1::1"), "64:ff9b:1::/48 IPv4-IPv6 Translat. (NAT64, local use)");
  assert.equal(addressRefusal("ff02::1"), "ff00::/8 Multicast");
  assert.equal(addressRefusal("4000::1"), "outside 2000::/3, the only IPv6 global unicast space");
  assert.equal(addressRefusal("::ffff:10.0.0.1"), "10.0.0.0/8 Private-Use");
  assert.equal(addressRefusal("fe80::1%eth0"), "not a plain IP address");
  assert.equal(addressRefusal(PUBLIC_ADDRESS), null);
  assert.equal(addressRefusal("11.0.0.1"), null);
  assert.equal(addressRefusal(undefined as unknown as string), "not a plain IP address");
});

test("N9: a refused address on the key set's host is refused too", async () => {
  const n = network();
  n.routes.set("operator.example/.well-known/aauth-agent.json", json({ issuer: ISS, jwks_uri: "https://keys.example/jwks.json" }));
  n.addresses.set("keys.example", ["169.254.169.254"]);
  assert.deepEqual(await fetchProviderKeys(ISS, n), { ok: false, why: "key set: address refused" });
});

test("A.1, L:2063: issuer must be present and byte-equal", async () => {
  for (const [doc, why] of [
    [{ jwks_uri: `${ISS}/.well-known/jwks.json` }, "key file: not a document of the required form"],
    [{ issuer: `${ISS}/`, jwks_uri: `${ISS}/.well-known/jwks.json` }, "key file: not a document of the required form"],
    [{ issuer: "https://other.example", jwks_uri: `${ISS}/.well-known/jwks.json` }, "key file: not a document of the required form"],
    [{ issuer: "https://Operator.example", jwks_uri: `${ISS}/.well-known/jwks.json` }, "key file: not a document of the required form"],
    [{ issuer: ISS }, "key file: not a document of the required form"],
  ] as const) {
    const n = network();
    n.routes.set("operator.example/.well-known/aauth-agent.json", json(doc));
    assert.deepEqual(await fetchProviderKeys(ISS, n), { ok: false, why });
  }
});

test("malformed documents are failures", async () => {
  const text = (t: string): NetworkResponse => ({ status: 200, body: new TextEncoder().encode(t) });
  const cases: Array<[string, NetworkResponse]> = [
    ["operator.example/.well-known/aauth-agent.json", text("not json")],
    ["operator.example/.well-known/aauth-agent.json", text(`{"issuer":"https://other.example","issuer":"${ISS}","jwks_uri":"${ISS}/.well-known/jwks.json"}`)],
    ["operator.example/.well-known/aauth-agent.json", { status: 200, body: new Uint8Array([0xff, 0xfe]) }],
    ["operator.example/.well-known/aauth-agent.json", { status: 404, body: new Uint8Array() }],
    ["operator.example/.well-known/jwks.json", text('{"keys":{}}')],
    ["operator.example/.well-known/jwks.json", text("[]")],
    ["operator.example/.well-known/jwks.json", { status: 500, body: new Uint8Array() }],
  ];
  for (const [route, response] of cases) {
    const n = network();
    n.routes.set(route, response);
    assert.equal((await fetchProviderKeys(ISS, n)).ok, false, route);
  }
});

test("an unresolvable host or a network error is a failure", async () => {
  const n = network();
  n.addresses.delete("operator.example");
  assert.deepEqual(await fetchProviderKeys(ISS, n), { ok: false, why: "key file: host does not resolve" });
  const m = network();
  m.routes.set("operator.example/.well-known/aauth-agent.json", () => {
    throw new Error("connection reset");
  });
  assert.deepEqual(await fetchProviderKeys(ISS, m), { ok: false, why: "key file: network error" });
});

// ---- the cache (N7, N9) ----

function clock(start = base.now) {
  const c = { t: start, now: () => c.t };
  return c;
}

test("N7: a fetched key set is cached; the cache is used without the network", async () => {
  const n = network();
  const c = clock();
  const source = keyFileSource({ network: n, now: c.now });
  const first = await source.get(ISS);
  assert.ok(first.ok && first.cached === false);
  const second = await source.get(ISS);
  assert.ok(second.ok && second.cached === true);
  assert.equal(n.requests.length, 2);
});

test("N7: a cached key set is never used beyond the maximum age, even when the fetch fails", async () => {
  const n = network();
  const c = clock();
  const source = keyFileSource({ network: n, now: c.now });
  await source.get(ISS);
  c.t += 24 * 60 * 60; // exactly the maximum age: still used
  assert.ok((await source.get(ISS)).ok);
  assert.equal(n.requests.length, 2);
  c.t += 1; // one second older: the provider is now down
  n.routes.delete("operator.example/.well-known/aauth-agent.json");
  const stale = await source.get(ISS);
  assert.equal(stale.ok, false, "stale keys are not served while the provider is down");
  assert.equal(n.requests.length, 3);
});

test("N9: a failure is remembered per issuer for a minute", async () => {
  const n = network();
  n.routes.delete("operator.example/.well-known/aauth-agent.json");
  const c = clock();
  const source = keyFileSource({ network: n, now: c.now });
  assert.equal((await source.get(ISS)).ok, false);
  assert.equal(n.requests.length, 1);
  c.t += 59;
  assert.equal((await source.get(ISS)).ok, false);
  assert.equal((await source.refresh(ISS)).ok, false);
  assert.equal(n.requests.length, 1, "nothing is fetched while the failure is remembered");
  c.t += 1;
  n.routes.set("operator.example/.well-known/aauth-agent.json", json({ issuer: ISS, jwks_uri: `${ISS}/.well-known/jwks.json` }));
  assert.equal((await source.get(ISS)).ok, true);
});

test("N7, L:2373: an issuer's keys are not fetched more than once a minute", async () => {
  const n = network();
  const c = clock();
  const source = keyFileSource({ network: n, now: c.now, minRefreshIntervalSeconds: 1 });
  await source.get(ISS);
  c.t += 59;
  assert.deepEqual(await source.refresh(ISS), { ok: false, why: "key set: this document was fetched less than a minute ago" });
  assert.equal(n.requests.length, 2);
  c.t += 1;
  const r = await source.refresh(ISS);
  assert.ok(r.ok && r.cached === false);
  assert.equal(n.requests.length, 4);
});

test("concurrent requests for one issuer share one fetch", async () => {
  const n = network();
  const source = keyFileSource({ network: n, now: clock().now });
  const results = await Promise.all([source.get(ISS), source.get(ISS), source.get(ISS)]);
  assert.ok(results.every((r) => r.ok));
  assert.equal(n.requests.length, 2);
});

test("failures and caches are per issuer", async () => {
  const n = network();
  const source = keyFileSource({ network: n, now: clock().now });
  n.addresses.set("other.example", ["3000::30"]);
  assert.equal((await source.get("https://other.example")).ok, false);
  assert.equal((await source.get(ISS)).ok, true);
});

// ---- through the whole check ----

const deps = (source: ReturnType<typeof keyFileSource>, now: () => number) => ({ now, keys: source, ascriptions: ASCR, store: new MemoryStore() });

test("the whole check with the key file as the key source", async () => {
  const n = network();
  const source = keyFileSource({ network: n, now: () => base.now });
  const v = await verify(base.bundle, base.relyingParty, base.policy, deps(source, () => base.now));
  assert.equal(v.valid, true);
});

test("N7: a provider outside the relying party's list is never fetched", async () => {
  const n = network();
  const source = keyFileSource({ network: n, now: () => base.now });
  const v = await verify(base.bundle, base.relyingParty, { accept: [{ provider: "other.example" }] }, deps(source, () => base.now));
  assert.deepEqual(v, { valid: false, reason: "step2.policy" });
  assert.equal(n.resolves.length + n.requests.length, 0);
});

test("N7: no invalid vector that fails an offline check causes a fetch", async () => {
  // The vectors say which URLs a check requests (`expect.fetches`), and the check tool compares them. Here:
  // every case that fails before the ascription domain's file would be read requests nothing.
  const afterFetch = /^(step2\.ascription-(file|no-entry)|step2\.token-(invalid|equation-failed|kid-miss|key-private)|step4\.signature|step7\..*)$/;
  let checked = 0;
  for (const c of loadCases()) {
    if (c.expect.valid || afterFetch.test(c.expect.reason)) continue;
    assert.deepEqual(c.expect.fetches, [], c.id);
    const r = await runCase(c);
    assert.ok(r.pass, `${c.id}: ${r.why}`);
    checked++;
  }
  assert.ok(checked >= 200, String(checked));
});

test("rotation: a token under a new key fails closed inside the minute, then verifies after one refresh", async () => {
  const oldKey = ed25519Key("SYNTHETIC rotated-out provider key. Published. Never use.");
  const n = network({ keys: [{ ...oldKey.jwk, kid: "SYNTHETIC-op-key-1" }] });
  const c = clock();
  const source = keyFileSource({ network: n, now: c.now });
  await source.get(ISS); // the old key set is now cached
  n.routes.set("operator.example/.well-known/jwks.json", json(providerJwks)); // the provider rotates
  c.t += 10;
  const early = await verify(base.bundle, base.relyingParty, base.policy, deps(source, c.now));
  assert.deepEqual(early, { valid: false, reason: "step2.token-invalid" });
  assert.equal(n.requests.length, 2, "the floor held: nothing was fetched");
  c.t += 50;
  const later = await verify(base.bundle, base.relyingParty, base.policy, deps(source, c.now));
  assert.equal(later.valid, true);
  assert.equal(n.requests.length, 4, "exactly one refresh");
});

test("A.3: a provider adds a key of another alg under a kid it already uses; a token under it verifies after one refresh", async () => {
  // The cached key set has an ES256 key under the token's `kid`. The token is Ed25519. No key has that
  // `kid` and that `alg`, which is a `kid` miss, so the one refresh is spent and finds the added key.
  const es256 = loadCases().find((x) => x.id === "valid-es256")!.pinnedKeys[ISS]!;
  const n = network({ keys: es256 });
  const c = clock();
  const source = keyFileSource({ network: n, now: c.now });
  await source.get(ISS);
  n.routes.set("operator.example/.well-known/jwks.json", json({ keys: [...es256, ...base.pinnedKeys[ISS]!] }));
  c.t += 61;
  const v = await verify(base.bundle, base.relyingParty, base.policy, deps(source, c.now));
  assert.equal(v.valid, true);
  assert.equal(n.requests.length, 4, "exactly one refresh");
});

test("a kid that the cached key set lacks triggers one refresh, and a miss after it is invalid", async () => {
  const n = network({ keys: [] });
  const c = clock();
  const source = keyFileSource({ network: n, now: c.now });
  await source.get(ISS);
  c.t += 61;
  const v = await verify(base.bundle, base.relyingParty, base.policy, deps(source, c.now));
  assert.deepEqual(v, { valid: false, reason: "step2.token-kid-miss" });
  assert.equal(n.requests.length, 4);
});

test("N9: an issuer with pinned keys is never fetched, even on a kid miss", async () => {
  const n = network();
  const file = keyFileSource({ network: n, now: () => base.now });
  const wrong = ed25519Key("SYNTHETIC wrong pinned key. Published. Never use.");
  const source = pinnedOr(pinnedKeys({ [ISS]: [{ ...wrong.jwk, kid: "SYNTHETIC-other-kid" }] }), file);
  const v = await verify(base.bundle, base.relyingParty, base.policy, { now: () => base.now, keys: source, ascriptions: ASCR, store: new MemoryStore() });
  assert.equal(v.valid, false);
  assert.equal(n.resolves.length + n.requests.length, 0);
  // Another issuer still goes to its key file.
  assert.equal((await source.get("https://unpinned.example")).ok, false);
  assert.deepEqual(n.resolves, ["unpinned.example"]);
});

test("section 4, N6: a provider pinned with an empty list has no keys; the act is invalid before any fetch", async () => {
  const n = network();
  const file = keyFileSource({ network: n, now: () => base.now });
  const source = pinnedOr(pinnedKeys({ [ISS]: [] }), file);
  const v = await verify(base.bundle, base.relyingParty, base.policy, { now: () => base.now, keys: source, ascriptions: ASCR, store: new MemoryStore() });
  assert.deepEqual(v, { valid: false, reason: "step2.pinned-no-keys" });
  assert.equal(n.resolves.length + n.requests.length, 0);
});

test("a key file at one host cannot claim the issuer of another", async () => {
  // The attacker serves a key file at its own host that claims the provider's issuer.
  const attacker = ed25519Key("SYNTHETIC attacker key. Published. Never use.");
  const n = network();
  n.addresses.set("attacker.example", ["3000::66"]);
  n.routes.set("attacker.example/.well-known/aauth-agent.json", json({ issuer: ISS, jwks_uri: "https://attacker.example/jwks.json" }));
  n.routes.set("attacker.example/jwks.json", json({ keys: [{ ...attacker.jwk, kid: "SYNTHETIC-op-key-1" }] }));
  assert.deepEqual(await fetchProviderKeys("https://attacker.example", n), { ok: false, why: "key file: not a document of the required form" });
});
