import { pinnedAscriptions } from "../src/index.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  MemoryStore,
  PinnedKeysError,
  fetchProviderKeys,
  keyFileSource,
  pinnedKeys,
  readKeySet,
  verify,
  type KeySet,
  type Network,
  type NetworkRequest,
  type NetworkResponse,
  type ProviderKeySource,
} from "../src/index.ts";
import { splitItems } from "../src/key_set.ts";
import { isObject, parseStrictJson, type Json } from "../src/strict_json.ts";
import { loadKeySetVectors, runKeySetCase, runPinnedListCase } from "../tools/check_vectors.ts";

// The ascription pin of the base case: `operator.example` vouches for its own agents (N19).
const ASCR = pinnedAscriptions({ "operator.example": [{ provider: "operator.example", type: "aauth-1.0-draft-00" }] });

// Everything here is synthetic, and the network is simulated: nothing opens a socket.

const vectors = loadKeySetVectors();
const base = vectors.base;
const ISS = base.issuer;
const GOOD = vectors.cases.find((c) => c.id === "set-good-key-alone")!.keySet!.slice('{"keys":['.length, -2);
const goodJwk = JSON.parse(GOOD) as Record<string, string>;

class Sim implements Network {
  requests = 0;
  jwks: string;
  constructor(jwks: string) {
    this.jwks = jwks;
  }
  async resolve(): Promise<readonly string[]> {
    return ["3000::10"];
  }
  async request(r: NetworkRequest): Promise<NetworkResponse> {
    this.requests++;
    const text = r.path === "/.well-known/aauth-agent.json" ? base.keyFile : r.path === "/.well-known/jwks.json" ? this.jwks : null;
    return text === null ? { status: 404, body: new Uint8Array() } : { status: 200, body: new TextEncoder().encode(text) };
  }
}

const check = (keys: ProviderKeySource) => verify(base.bundle, base.relyingParty, base.policy, { now: () => base.now, keys, ascriptions: ASCR, store: new MemoryStore() });

test("key sets: every fetched case of vectors/key-set-reading.json", async () => {
  assert.ok(vectors.cases.length >= 39);
  for (const c of vectors.cases) assert.equal(await runKeySetCase(vectors, c), "", c.id);
});

test("pinned lists: every case of vectors/key-set-reading.json", async () => {
  assert.ok(vectors.pinned.length >= 12);
  for (const c of vectors.pinned) assert.equal(await runPinnedListCase(vectors, c), "", c.id);
});

test("key sets: the vector file holds what a JSON value cannot: a duplicate name and 1e400 are there as text", () => {
  const text = (id: string): string => vectors.cases.find((c) => c.id === id)!.keySet!;
  assert.match(text("set-unselected-duplicate-name"), /"use":"sig","use":"sig"/);
  assert.match(text("set-unselected-number-out-of-range"), /"exp":1e400/);
  assert.match(text("set-unselected-unpaired-surrogate"), /\\ud800/);
});

test("key sets: an unreadable entry that is not selected is not remembered as a failed fetch", async () => {
  const n = new Sim(`{"keys":[${GOOD},{"kid":"k9","exp":1e400}]}`);
  const source = keyFileSource({ network: n, now: () => base.now });
  assert.equal((await check(source)).valid, true);
  assert.equal(n.requests, 2);
  assert.equal((await check(source)).valid, true); // from the cache: the first fetch succeeded
  assert.equal(n.requests, 2);
});

test("key sets: a set refused as a whole is a failed fetch, remembered for the issuer", async () => {
  const n = new Sim(`{"keys":[${GOOD}],"keys":[]}`);
  const source = keyFileSource({ network: n, now: () => base.now });
  assert.deepEqual(await check(source), { valid: false, reason: "step2.token-invalid" });
  assert.equal(n.requests, 2);
  assert.deepEqual(await check(source), { valid: false, reason: "step2.token-invalid" });
  assert.equal(n.requests, 2);
});

test("key sets: why a set is refused", async () => {
  const why = async (jwks: string): Promise<string> => {
    const r = readKeySet(jwks);
    return r.ok ? "read" : `key set: ${r.why}`;
  };
  assert.equal(await why(`{"keys":[${GOOD},]}`), "key set: not JSON");
  assert.equal(await why(`[${GOOD}]`), "key set: not a JSON object");
  assert.equal(await why("null"), "key set: not a JSON object");
  assert.equal(await why(`{"keys":[],"keys":[${GOOD}]}`), "key set: duplicate member name");
  assert.equal(await why(`{"jwks":[${GOOD}]}`), "key set: no keys array");
  assert.equal(await why(`{"keys":"${"x".repeat(3)}"}`), "key set: no keys array");
  assert.equal(await why(`{"keys":[${GOOD}]}`), "read");
});

test("key sets: a member named __proto__ or constructor is a member like any other", () => {
  for (const name of ["__proto__", "constructor", "toString", "0", "keys\\u0020"]) {
    const r = readKeySet(`{"${name}":{"keys":[1]},"keys":[${GOOD}]}`);
    assert.ok(r.ok, name);
    assert.equal(r.keys.length, 1, name);
  }
  // `keys` only on the prototype is no keys member.
  assert.deepEqual(readKeySet(`{"__proto__":{"keys":[${GOOD}]}}`), { ok: false, why: "no keys array" });
  // An entry may have such members too; they are data.
  const r = readKeySet(`{"keys":[{"__proto__":{"kid":"x"},"kid":"k"}]}`);
  assert.ok(r.ok);
  assert.equal(r.keys[0]!.get("kid"), "k");
  assert.ok(isObject(r.keys[0]!.get("__proto__")));
});

test("key sets: extreme nesting in an unselected entry ends in an answer, never in a throw", () => {
  for (const levels of [1_000, 10_000, 30_000, 200_000]) {
    const text = `{"keys":[${GOOD},{"kid":"k9","x5c":${"[".repeat(levels)}${"]".repeat(levels)}}]}`;
    const r = readKeySet(text);
    // Either the platform reads it and the entry is not a key, or the platform cannot and the set is refused.
    if (r.ok) assert.equal(r.keys.length, 1, String(levels));
    else assert.match(r.why, /^(not JSON|could not be cut into keys)$/, String(levels));
  }
});

test("the splitter: strings may hold brackets, commas, quotes and backslashes", () => {
  assert.deepEqual(splitItems("[]", "["), []);
  assert.deepEqual(splitItems(" [ \n ] ", "["), []);
  assert.deepEqual(splitItems("{}", "{"), []);
  assert.deepEqual(splitItems("[1, 2 ,3]", "["), ["1", "2", "3"]);
  assert.deepEqual(splitItems('["a,b","]","[{","\\"",",\\\\"]', "["), ['"a,b"', '"]"', '"[{"', '"\\""', '",\\\\"']);
  assert.deepEqual(splitItems('[{"a":[1,2]},[{"b":"}"}]]', "["), ['{"a":[1,2]}', '[{"b":"}"}]']);
  assert.deepEqual(splitItems('{"a,b":1,"c":{"d":2,"e":[3,4]}}', "{"), ['"a,b":1', '"c":{"d":2,"e":[3,4]}']);
  assert.deepEqual(splitItems('["\\\\",1]', "["), ['"\\\\"', "1"]); // a backslash, then the closing quote
  for (const bad of ["", "[", "]", "{]", "[}", '["a]', "[[1]", "[1]]", "x[1]"]) {
    assert.throws(() => splitItems(bad, "["), Error, JSON.stringify(bad));
  }
  assert.throws(() => splitItems("[1]", "{"));
});

test("key sets: on generated key sets, entry by entry gives the keys the strict reader gives for the whole text", () => {
  let seed = 20261222;
  const rnd = (n: number): number => {
    seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
    return (seed >>> 8) % n;
  };
  const WS = ["", " ", "\n", "\t ", "\r\n"];
  const ws = (): string => WS[rnd(WS.length)]!;
  const LEAF = ['"a"', '"k\\u0061"', '"x\\"y"', '"\\\\"', '"é"', '"\\n"', '""', '"a,b]}"', '"[{"', '",\\\\"', "0", "-1", "1.5", "1e3", "2E-2", "true", "false", "null"];
  const gen = (depth: number): string => {
    const k = rnd(depth > 3 ? 2 : 4);
    if (k < 2) return LEAF[rnd(LEAF.length)]!;
    const n = rnd(4);
    if (k === 2) return `[${ws()}${Array.from({ length: n }, () => gen(depth + 1) + ws()).join(`,${ws()}`)}]`;
    return `{${ws()}${Array.from({ length: n }, (_x, j) => `"m${j}"${ws()}:${ws()}${gen(depth + 1)}${ws()}`).join(",")}}`;
  };
  const show = (v: Json[]): string => JSON.stringify(v, (_k, x: unknown) => (x instanceof Map ? ["map", ...x] : x));
  const whole = (text: string): Json[] | null => {
    try {
      const v = parseStrictJson(text);
      const keys = isObject(v) ? v.get("keys") : undefined;
      return Array.isArray(keys) ? keys.filter(isObject) : null;
    } catch {
      return null;
    }
  };
  let onlyEntryByEntry = 0;
  for (let n = 0; n < 4000; n++) {
    const text = `${ws()}{${ws()}"keys"${ws()}:${ws()}[${Array.from({ length: rnd(4) }, () => gen(0)).join(",")}]${ws()},"other":${gen(0)}}${ws()}`;
    const r = readKeySet(text);
    assert.ok(r.ok, text);
    assert.equal(show(r.keys), show(whole(text)!), text);
    // One character deleted, doubled or replaced.
    const at = rnd(text.length);
    const kind = rnd(3);
    const m = kind === 0 ? text.slice(0, at) + text.slice(at + 1) : kind === 1 ? text.slice(0, at) + text[at] + text.slice(at) : text.slice(0, at) + '{}[],:"\\ 1e'[rnd(11)] + text.slice(at + 1);
    const a = whole(m);
    const b = readKeySet(m);
    if (a !== null) {
      assert.ok(b.ok, m); // what the strict reader accepts whole is never refused
      assert.equal(show(b.keys), show(a), m);
    } else if (b.ok) {
      assert.doesNotThrow(() => JSON.parse(m), m); // never a text that is not JSON
      onlyEntryByEntry++;
    }
  }
  assert.ok(onlyEntryByEntry > 0, "the mutations never produced a duplicate inside one entry; the test lost its point");
});

test("pinned keys: an entry that is not JSON data is refused at configuration, by position and not by content", () => {
  const cyclic: Record<string, unknown> = { ...goodJwk, kid: "k9" };
  cyclic["self"] = cyclic;
  class Key {
    kty = "OKP";
  }
  const junk: Array<[string, unknown]> = [
    ["undefined", undefined],
    ["a function", () => goodJwk],
    ["a symbol", Symbol("k")],
    ["a bigint", 7n],
    ["Infinity in a member", { ...goodJwk, kid: "k9", exp: Infinity }],
    ["NaN in a member", { ...goodJwk, kid: "k9", exp: NaN }],
    ["-Infinity, nested", { ...goodJwk, kid: "k9", a: [{ b: -Infinity }] }],
    ["undefined in a member", { ...goodJwk, kid: undefined }],
    ["a function in a member", { ...goodJwk, kid: "k9", f: () => 1 }],
    ["a bigint in a member", { ...goodJwk, kid: "k9", n: 7n }],
    ["a Date in a member", { ...goodJwk, kid: "k9", at: new Date(0) }],
    ["a Map", new Map(Object.entries(goodJwk))],
    ["a class instance", new Key()],
    ["a member named by a symbol", { ...goodJwk, kid: "k9", [Symbol("s")]: 1 }],
    ["a cycle", cyclic],
    ["a string", JSON.stringify(goodJwk)],
  ];
  for (const [name, entry] of junk) {
    assert.throws(
      () => pinnedKeys({ [ISS]: [goodJwk, entry] }),
      (e: unknown) => e instanceof PinnedKeysError && e.message.startsWith(`pinned keys for ${ISS}: entry 1 is not a key (`) && !e.message.includes(goodJwk["x"]!),
      name,
    );
  }
  assert.throws(() => pinnedKeys({ [ISS]: goodJwk as unknown as unknown[] }), PinnedKeysError);
  assert.throws(() => pinnedKeys({ [ISS]: [goodJwk], "https://other.example": [null] }), /pinned keys for https:\/\/other\.example: entry 0/);
  // An object with no prototype is plain data.
  assert.doesNotThrow(() => pinnedKeys({ [ISS]: [Object.assign(Object.create(null), goodJwk)] }));
});

test("verify() returns a verdict for every pinned list that is accepted, and for a key source that hands over anything", async () => {
  const lists: unknown[][] = [[], [goodJwk], [{}], [{ kid: goodJwk["kid"] }], [{ ...goodJwk, alg: 7 }], [{ ...goodJwk, x: null }], [{ ...goodJwk, x: ["a"] }], [goodJwk, goodJwk]];
  for (const list of lists) {
    const v = await check(pinnedKeys({ [ISS]: list }));
    assert.equal(typeof v.valid, "boolean", JSON.stringify(list));
  }
  // A source written by someone else may answer with things that are not parsed keys.
  const anything = (keys: unknown): ProviderKeySource => ({
    get: async () => ({ ok: true, keys, cached: false }) as unknown as KeySet,
    refresh: async () => ({ ok: false, why: "no refresh" }),
  });
  for (const keys of [["a string", 7, null, undefined, goodJwk, [], {}], "not a list", null, undefined, 7, { length: 1, 0: goodJwk }]) {
    assert.deepEqual(await check(anything(keys)), { valid: false, reason: "step2.token-invalid" }, JSON.stringify(keys) ?? "undefined");
  }
});
