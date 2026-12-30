import { pinnedAscriptions } from "../src/index.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import { slh_dsa_sha2_128s, slh_dsa_shake_128s } from "@noble/post-quantum/slh-dsa.js";
import { compactVerify, importJWK } from "jose";
import { compareWithActKey } from "../src/algorithms.ts";
import {
  APPENDIX_B_ALGS,
  DRAFT_ALGS,
  MemoryStore,
  PinnedKeysError,
  isGroupIdentifierForm,
  isProviderIdentifier,
  pinnedKeys,
  tierOf,
  verify,
  type CommitRequest,
  type CommitStore,
  type KeySet,
  type ProviderKeySource,
  type ProofEvaluator,
} from "../src/index.ts";
import { parseStrictJson, type JsonObject } from "../src/strict_json.ts";
import { loadCases, runCase } from "../tools/check_vectors.ts";
import { respell } from "../tools/cases.ts";
import { ed25519Key, es256Key } from "../tools/synthetic.ts";
import { syntheticProofEvaluator, syntheticUserId } from "./support/synthetic_proof_format.ts";

// The ascription pin of the base case: `operator.example` vouches for its own agents (N19).
const ASCR = pinnedAscriptions({ "operator.example": [{ provider: "operator.example", type: "aauth-1.0-draft-00" }] });

const cases = loadCases();
const byId = (id: string) => {
  const c = cases.find((x) => x.id === id);
  assert.ok(c, id);
  return c;
};
const base = byId("valid-ed25519");
const depsFor = (c: (typeof cases)[number], store: CommitStore = new MemoryStore(), keys: ProviderKeySource = pinnedKeys(c.pinnedKeys)) => ({
  now: () => c.now,
  keys,
  ascriptions: pinnedAscriptions(c.ascriptionPins),
  store,
  proofEvaluators: [syntheticProofEvaluator(c.proofState)] as ProofEvaluator[],
});

test("every vector gives the expected verdict", async () => {
  assert.ok(cases.length >= 236);
  for (const c of cases) {
    const r = await runCase(c);
    assert.ok(r.pass, `${c.id}: ${r.why}`);
  }
});

test("the check tool notices a wrong expectation", async () => {
  const flipped = { ...base, expect: { valid: false as const, reason: "step5.aud", fetches: [] as string[] } };
  assert.equal((await runCase(flipped)).pass, false);
  const wrongRecord = structuredClone(base);
  assert.ok(wrongRecord.expect.valid);
  wrongRecord.expect.record.provider = "other.example";
  assert.equal((await runCase(wrongRecord)).pass, false);
  const wrongReason = { ...byId("aud-array"), expect: { valid: false as const, reason: "step5.aud", fetches: [] as string[] } };
  assert.equal((await runCase(wrongReason)).pass, false);
});

test("N1: an invalid verdict carries a reason code and nothing from the bundle", async () => {
  for (const c of cases.filter((x) => !x.expect.valid)) {
    const v = (await runCase(c)).got;
    assert.deepEqual(Object.keys(v).sort(), ["reason", "valid"], c.id);
    assert.ok(!v.valid && /^step[1-7]\.[a-z0-9-]+$/.test(v.reason), c.id);
  }
});

test("N2, N13: a record has exactly the members of step 8", async () => {
  for (const c of cases.filter((x) => x.expect.valid)) {
    const v = (await runCase(c)).got;
    assert.ok(v.valid);
    assert.deepEqual(
      Object.keys(v.record).filter((k) => k !== "thread" && k !== "in_reply_to").sort(),
      ["act_digest", "agent", "ascription", "delegators", "provider", "type", "verified_at"],
      c.id,
    );
    for (const d of v.record.delegators) assert.deepEqual(Object.keys(d).sort(), ["basis", "id"], c.id);
  }
});

test("section 2: the tier is read from the record", () => {
  const record = { act_digest: "x", agent: "a", provider: "o", ascription: "o", type: "t", verified_at: 1 };
  assert.equal(tierOf({ ...record, delegators: [] }), "provider alone");
  assert.equal(tierOf({ ...record, delegators: [{ id: "u", basis: ["standing"] }] }), "user and provider");
});

test("N7: nothing is written to the store by an act that fails before step 7", async () => {
  for (const c of cases.filter((x) => !x.expect.valid && x.before.length === 0)) {
    const store = new MemoryStore();
    for (const n of c.issuedNonces) store.issueNonce(n);
    const writes = store.writes;
    const v = await verify(c.bundle, c.relyingParty, c.policy, depsFor(c, store));
    assert.equal(v.valid, false, c.id);
    assert.equal(store.writes, writes, c.id);
    assert.equal(store.replayKeyCount, 0, c.id);
  }
});

test("N7: no key is asked for until every keyless check has passed", async () => {
  const afterKeys = /^(step2\.token-(invalid|equation-failed|kid-miss|key-private)|step4\.signature|step7\..*)$/;
  for (const c of cases.filter((x) => !x.expect.valid && x.before.length === 0)) {
    let asked = 0;
    const inner = pinnedKeys(c.pinnedKeys);
    const spy: ProviderKeySource = { get: (iss) => (asked++, inner.get(iss)), refresh: (iss) => (asked++, inner.refresh(iss)) };
    const v = await verify(c.bundle, c.relyingParty, c.policy, depsFor(c, new MemoryStore(), spy));
    assert.ok(!v.valid);
    if (afterKeys.test(v.reason)) assert.ok(asked >= 1, `${c.id}: ${v.reason}`);
    else assert.equal(asked, 0, `${c.id}: ${v.reason} asked for keys`);
  }
});

// ---- N7: the one refresh ----

const jwkObjects = (c: (typeof cases)[number]): JsonObject[] =>
  Object.values(c.pinnedKeys)[0]!.map((k) => parseStrictJson(JSON.stringify(k)) as JsonObject);
const wrongKeys = (): JsonObject[] => [
  parseStrictJson(JSON.stringify({ ...ed25519Key("SYNTHETIC stale provider key. Published. Never use.").jwk, kid: "SYNTHETIC-op-key-1" })) as JsonObject,
];

function source(first: KeySet, refreshed: KeySet) {
  const calls = { get: 0, refresh: 0 };
  const keys: ProviderKeySource = {
    get: async () => (calls.get++, first),
    refresh: async () => (calls.refresh++, refreshed),
  };
  return { keys, calls };
}

test("N7: a signature failure under a cached key is retried once, after one refresh", async () => {
  const s = source({ ok: true, keys: wrongKeys(), cached: true }, { ok: true, keys: jwkObjects(base), cached: false });
  const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), s.keys));
  assert.equal(v.valid, true);
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
});

test("N7: a signature failure under a freshly fetched key is not retried", async () => {
  const s = source({ ok: true, keys: wrongKeys(), cached: false }, { ok: true, keys: jwkObjects(base), cached: false });
  const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), s.keys));
  assert.deepEqual(v, { valid: false, reason: "step2.token-equation-failed" });
  assert.deepEqual(s.calls, { get: 1, refresh: 0 });
});

test("N7: a kid miss is retried once; a second miss is invalid", async () => {
  const s = source({ ok: true, keys: [], cached: true }, { ok: true, keys: jwkObjects(base), cached: false });
  assert.equal((await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), s.keys))).valid, true);
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
  const t = source({ ok: true, keys: [], cached: true }, { ok: true, keys: [], cached: false });
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), t.keys)), {
    valid: false,
    reason: "step2.token-kid-miss",
  });
  assert.deepEqual(t.calls, { get: 1, refresh: 1 });
});

test("N7: a failed refresh is invalid; it is not asked again", async () => {
  const s = source({ ok: true, keys: wrongKeys(), cached: true }, { ok: false, why: "floor" });
  assert.equal((await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), s.keys))).valid, false);
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
});

test("N7: a token signature that no key could cure never reaches the key source", async () => {
  const c = byId("token-signature-s-plus-l");
  const s = source({ ok: true, keys: jwkObjects(c), cached: true }, { ok: true, keys: jwkObjects(c), cached: false });
  assert.equal((await verify(c.bundle, c.relyingParty, c.policy, depsFor(c, new MemoryStore(), s.keys))).valid, false);
  assert.deepEqual(s.calls, { get: 0, refresh: 0 });
});

// ---- A.3: key choice, and what counts as a `kid` miss ----

const otherAlgSameKid = (): JsonObject[] => jwkObjects(byId("valid-es256")); // an ES256 key under the same `kid`

test("A.3, N7: a kid that is present only with another alg is a kid miss; the key added under that kid verifies after one refresh", async () => {
  // The provider adds an Ed25519 key under a `kid` that so far named an ES256 key. The first key set is
  // fresh, not cached: a `kid` miss spends the one refresh either way.
  for (const cached of [true, false]) {
    const s = source({ ok: true, keys: otherAlgSameKid(), cached }, { ok: true, keys: [...otherAlgSameKid(), ...jwkObjects(base)], cached: false });
    const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), s.keys));
    assert.equal(v.valid, true);
    assert.deepEqual(s.calls, { get: 1, refresh: 1 });
  }
});

test("A.3, N7: still no key with the token's kid and alg after the one refresh: invalid", async () => {
  const s = source({ ok: true, keys: otherAlgSameKid(), cached: true }, { ok: true, keys: otherAlgSameKid(), cached: false });
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), s.keys)), {
    valid: false,
    reason: "step2.token-kid-miss",
  });
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
});

test("A.3: more than one key with the token's kid and alg is invalid, with no refresh and no key tried", async () => {
  const two = jwkObjects(byId("token-two-keys-same-kid-same-alg"));
  assert.equal(two.length, 2);
  // The first of the two is the provider's real key; it is not tried.
  const s = source({ ok: true, keys: two, cached: true }, { ok: true, keys: jwkObjects(base), cached: false });
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), s.keys)), {
    valid: false,
    reason: "step2.token-invalid",
  });
  assert.deepEqual(s.calls, { get: 1, refresh: 0 });
});

test("A.3: a key without alg never matches, even when it is the key that signed the token", async () => {
  const noAlg = jwkObjects(byId("token-provider-key-no-alg"));
  assert.equal(noAlg[0]!.has("alg"), false);
  const s = source({ ok: true, keys: noAlg, cached: true }, { ok: true, keys: noAlg, cached: false });
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), s.keys)), {
    valid: false,
    reason: "step2.token-kid-miss",
  });
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
});

test("A.3: the form of a provider identifier", () => {
  for (const iss of ["https://operator.example", "https://a.b", "https://agents-1.2nd.operator.example", "https://xn--abc.example", "https://1.2.3.example"]) {
    assert.equal(isProviderIdentifier(iss), true, iss);
  }
  for (const iss of [
    "https://localhost", "https://192.0.2.1", "https://[2001:db8::1]", "https://3232235777", "https://0x7f.0x1", "https://operator.example.7",
    "https://operator.1example", "https://operator.example.", "https://.operator.example", "https://operator..example", "https://-a.example",
    "https://a-.example", "https://operator.example-", "https://oper_ator.example", "https://Operator.example", "https://operator.Example",
    "https://operator.example:443", "https://operator.example/", "https://operator.example?x", "https://operator.example#f",
    "https://u@operator.example", "http://operator.example", "HTTPS://operator.example", "https://", "https://operator.ex\u00e4mple",
    "https://operator.example\n", " https://operator.example", "",
  ]) {
    assert.equal(isProviderIdentifier(iss), false, JSON.stringify(iss));
  }
});

test("section 4 defaults: with no provider policy every provider is accepted, and its keys are asked for; an empty list accepts none", async () => {
  const asked: string[] = [];
  const inner = pinnedKeys(base.pinnedKeys);
  const spy: ProviderKeySource = { get: (iss) => (asked.push(iss), inner.get(iss)), refresh: (iss) => inner.refresh(iss) };
  assert.equal((await verify(base.bundle, base.relyingParty, {}, depsFor(base, new MemoryStore(), spy))).valid, true);
  assert.deepEqual(asked, ["https://operator.example"]);
  assert.deepEqual(await verify(base.bundle, base.relyingParty, { accept: [] }, depsFor(base, new MemoryStore(), spy)), {
    valid: false,
    reason: "step2.policy",
  });
  assert.equal(asked.length, 1, "a provider outside the policy is never asked for");
});

// ---- step 7 ----

/** A store whose calls take time, as a shared store would. The decision itself is still one atomic step. */
function slowStore(inner: MemoryStore): CommitStore {
  const pause = () => new Promise((r) => setTimeout(r, 1 + Math.floor(Math.random() * 5)));
  return {
    nonceIsLive: async (n) => (await pause(), inner.nonceIsLive(n)),
    commit: async (r: CommitRequest) => (await pause(), inner.commit(r)),
  };
}

test("step 7: of many concurrent checks of one bundle, exactly one is valid", async () => {
  const store = new MemoryStore();
  const verdicts = await Promise.all(
    Array.from({ length: 25 }, () => verify(base.bundle, base.relyingParty, base.policy, depsFor(base, slowStore(store)))),
  );
  assert.equal(verdicts.filter((v) => v.valid).length, 1);
  assert.ok(verdicts.filter((v) => !v.valid).every((v) => !v.valid && v.reason === "step7.replay-or-nonce"));
  assert.equal(store.replayKeyCount, 1);
});

test("step 7: two acts with one nonce, checked together: one is valid, and the loser's replay key is not set", async () => {
  const first = byId("valid-nonce-required");
  const second = byId("nonce-consumed");
  const store = new MemoryStore();
  store.issueNonce("SYNTHETIC-nonce-1");
  // Both checks pass the early read of step 5 (it answers before either commit); step 7 must decide.
  const slow: CommitStore = { nonceIsLive: async () => true, commit: slowStore(store).commit };
  const verdicts = await Promise.all([
    verify(first.bundle, first.relyingParty, first.policy, depsFor(first, slow)),
    verify(second.bundle, second.relyingParty, second.policy, depsFor(second, slow)),
  ]);
  assert.equal(verdicts.filter((v) => v.valid).length, 1);
  assert.deepEqual(verdicts.find((v) => !v.valid), { valid: false, reason: "step7.replay-or-nonce" });
  assert.equal(store.replayKeyCount, 1);
});

test("step 5: a required nonce that is not a string is refused before the store is asked", async () => {
  const c = byId("nonce-not-a-string");
  let asked = 0;
  const store: CommitStore = { nonceIsLive: () => (asked++, true), commit: () => true };
  assert.deepEqual(await verify(c.bundle, c.relyingParty, c.policy, depsFor(c, store)), { valid: false, reason: "step5.nonce-type" });
  assert.equal(asked, 0);
});

test("step 5: a nonce issued for another use is refused by a store that keeps the uses apart", async () => {
  const c = byId("nonce-issued-for-another-use");
  // A caller's store that issues nonces for two uses and answers the check for acts only.
  const issued = new Map<string, "acts" | "login">([["SYNTHETIC-nonce-1", "acts"], ["SYNTHETIC-login-nonce-1", "login"]]);
  const inner = new MemoryStore();
  const store: CommitStore = {
    nonceIsLive: (n) => issued.get(n) === "acts",
    commit: (r) => (r.nonce === undefined || issued.get(r.nonce) === "acts") && inner.commit({ ...r, nonce: undefined } as never),
  };
  assert.deepEqual(await verify(c.bundle, c.relyingParty, c.policy, depsFor(c, store)), { valid: false, reason: "step5.nonce" });
  assert.equal(inner.writes, 0);
  // The same act under a store that does NOT keep the uses apart is accepted: the rule is the store's to keep.
  const careless: CommitStore = { nonceIsLive: (n) => issued.has(n), commit: () => true };
  assert.equal((await verify(c.bundle, c.relyingParty, c.policy, depsFor(c, careless))).valid, true);
});

test("step 7: a replay leaves the nonce unconsumed", () => {
  const store = new MemoryStore();
  store.issueNonce("n");
  assert.equal(store.commit({ replayKey: ["r", "p", "t", "a", "j"], keepUntil: 100, now: 1 }), true);
  assert.equal(store.commit({ replayKey: ["r", "p", "t", "a", "j"], keepUntil: 100, now: 1, nonce: "n" }), false);
  assert.equal(store.nonceIsLive("n"), true);
});

test("step 7: the replay key is a structure, so its parts cannot run into each other", () => {
  const store = new MemoryStore();
  assert.equal(store.commit({ replayKey: ["r", "p", "t", "a", 'b","c'], keepUntil: 100, now: 1 }), true);
  assert.equal(store.commit({ replayKey: ["r", "p", "t", 'a","b', "c"], keepUntil: 100, now: 1 }), true);
  assert.equal(store.commit({ replayKey: ["r", "p", "t", "a", 'b","c'], keepUntil: 100, now: 1 }), false);
});

test("step 7: the replay key is kept until exp plus skew, then dropped", async () => {
  const store = new MemoryStore();
  assert.equal((await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, store))).valid, true);
  assert.equal(store.replayKeyCount, 1);
  // exp is 1797000300, skew 60: at 1797000360 the key is still there; a later commit drops it.
  assert.equal(store.commit({ replayKey: ["x", "p", "t", "y", "z"], keepUntil: 1, now: 1797000360 }), true);
  assert.equal(store.replayKeyCount, 2);
  store.commit({ replayKey: ["x", "p", "t", "y", "w"], keepUntil: 9e9, now: 1797000361 });
  assert.equal(store.replayKeyCount, 1);
});

test("step 7: a store that fails makes the act invalid, and is not asked again", async () => {
  let calls = 0;
  const failing: CommitStore = {
    nonceIsLive: () => true,
    commit: () => {
      calls++;
      throw new Error("timeout");
    },
  };
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, failing)), {
    valid: false,
    reason: "step7.store-error",
  });
  assert.equal(calls, 1);
  const odd = { nonceIsLive: () => true, commit: () => "yes" } as unknown as CommitStore;
  assert.equal((await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, odd))).valid, false);
});

// ---- proofs ----

test("section 5: an evaluator that fails counts nothing, before the commit, and is reported outside the record", async () => {
  const c = byId("proof-standing-counts");
  const store = new MemoryStore();
  let writesWhenEvaluated = -1;
  const throwing: ProofEvaluator = () => {
    writesWhenEvaluated = store.writes;
    throw new Error("boom");
  };
  const v = await verify(c.bundle, c.relyingParty, c.policy, { ...depsFor(c, store), proofEvaluators: [throwing] });
  assert.ok(v.valid);
  assert.deepEqual(v.record.delegators, []);
  assert.equal(v.diagnostics.length, 1);
  assert.equal(writesWhenEvaluated, 0, "the evaluator ran before the commit");
});

test("section 5: a proof that two evaluators both recognise is skipped", async () => {
  const c = byId("proof-standing-counts");
  const e = syntheticProofEvaluator(c.proofState);
  const v = await verify(c.bundle, c.relyingParty, c.policy, { ...depsFor(c), proofEvaluators: [e, e] });
  assert.ok(v.valid);
  assert.deepEqual(v.record.delegators, []);
});

test("section 5: a missing fact never counts in favour", async () => {
  const c = byId("proof-standing-counts");
  const real = syntheticProofEvaluator(c.proofState);
  for (const drop of ["verifiedForUser", "verifiedUnderKey", "validUntil", "coversAct", "bearer", "kind", "userId", "namedAgentId"]) {
    const partial: ProofEvaluator = async (p, ctx) => {
      const f = { ...(await real(p, ctx)) } as Record<string, unknown>;
      delete f[drop];
      return f as never;
    };
    const v = await verify(c.bundle, c.relyingParty, c.policy, { ...depsFor(c), proofEvaluators: [partial] });
    assert.ok(v.valid);
    assert.deepEqual(v.record.delegators, [], drop);
  }
});

test("step 8: an id that has no bytes (an unpaired surrogate) does not count", async () => {
  const c = byId("proof-standing-counts");
  const real = syntheticProofEvaluator(c.proofState);
  const odd: ProofEvaluator = async (p, ctx) => {
    const f = await real(p, ctx);
    return f === null ? null : { ...f, userId: "SYNTHETIC-\ud800" };
  };
  const v = await verify(c.bundle, c.relyingParty, c.policy, { ...depsFor(c), proofEvaluators: [odd] });
  assert.ok(v.valid);
  assert.deepEqual(v.record.delegators, []);
});

test("step 8: ids are compared byte for byte, as the evaluator gives them", async () => {
  // Two standing proofs for one user; the evaluator reports the second under an id that differs only in case.
  const c = byId("proof-same-user-twice-counts-once");
  const real = syntheticProofEvaluator(c.proofState);
  let n = 0;
  const twoSpellings: ProofEvaluator = async (p, ctx) => {
    const f = await real(p, ctx);
    return f === null ? null : { ...f, userId: n++ === 0 ? "SYNTHETIC-User" : "SYNTHETIC-user" };
  };
  const v = await verify(c.bundle, c.relyingParty, c.policy, { ...depsFor(c), proofEvaluators: [twoSpellings] });
  assert.ok(v.valid);
  assert.deepEqual(v.record.delegators.map((d) => d.id).sort(), ["SYNTHETIC-User", "SYNTHETIC-user"]);
});

test("step 8: the test-only format joins issuer and user so that distinct pairs never give one string", () => {
  const pairs: Array<[string, string]> = [
    ["https://users.example", "a#b"], ["https://users.example#a", "b"],
    ["a", 'b","c'], ['a","b', "c"],
    ["a", ""], ["", "a"],
    ['a"', "b"], ["a", '"b'],
    ["a\\", "b"], ["a", "\\b"],
  ];
  const ids = pairs.map(([i, u]) => syntheticUserId(i, u));
  assert.equal(new Set(ids).size, pairs.length);
  for (const [k, id] of ids.entries()) assert.deepEqual(JSON.parse(id), pairs[k]);
});

test("step 8: verified_at is the one clock reading of the check, in seconds", async () => {
  let reads = 0;
  const v = await verify(base.bundle, base.relyingParty, base.policy, { ...depsFor(base), now: () => (reads++, base.now) });
  assert.ok(v.valid);
  assert.equal(v.record.verified_at, base.now);
  assert.equal(reads, 1);
});

test("with no evaluator, no proof counts and the act is the provider's alone", async () => {
  const c = byId("proof-standing-counts");
  const v = await verify(c.bundle, c.relyingParty, c.policy, { now: () => c.now, keys: pinnedKeys(c.pinnedKeys), ascriptions: ASCR, store: new MemoryStore() });
  assert.ok(v.valid);
  assert.equal(tierOf(v.record), "provider alone");
});

/** The first 31 bytes of a base64url value, as the one encoding of those bytes: well formed, and too short for a key. */
const first31 = (s: string): string => Buffer.from(s, "base64url").subarray(0, 31).toString("base64url");

test("N11: keys are compared as decoded bytes with their parameter set, not as text", () => {
  const k = ed25519Key("SYNTHETIC compare key. Published. Never use.").jwk;
  const other = ed25519Key("SYNTHETIC other compare key.").jwk;
  // The same key, written otherwise.
  assert.equal(compareWithActKey({ ...k, alg: undefined, kid: "other" }, k), "same");
  assert.equal(compareWithActKey({ x: k["x"], crv: "Ed25519", kty: "OKP" }, k), "same");
  // Another key of the same type.
  assert.equal(compareWithActKey({ ...k, x: other["x"] }, k), "differs");
  // Another key type or parameter set differs, whether or not this code can read it.
  assert.equal(compareWithActKey({ ...k, crv: "Ed448" }, k), "differs");
  assert.equal(compareWithActKey({ kty: "RSA", n: "AQAB", e: "AQAB" }, k), "differs");
  assert.equal(compareWithActKey(es256Key("SYNTHETIC compare key 2. Published. Never use.").jwk, k), "differs");
  // A key of the act key's type that cannot be decoded is not shown to differ.
  assert.equal(compareWithActKey({ ...k, x: respell(k["x"]!) }, k), "not-shown-to-differ", "unused bits");
  assert.equal(compareWithActKey({ ...k, x: `${k["x"]}=` }, k), "not-shown-to-differ", "padding");
  assert.equal(compareWithActKey({ ...k, x: first31(other["x"]!) }, k), "not-shown-to-differ", "31 bytes of another key");
  assert.equal(compareWithActKey({ ...k, x: first31(k["x"]!) }, k), "not-shown-to-differ", "the first 31 bytes of the act key");
  assert.equal(compareWithActKey({ ...k, x: 7 }, k), "not-shown-to-differ");
  assert.equal(compareWithActKey({ kty: "OKP", crv: "Ed25519" }, k), "not-shown-to-differ", "no x");
  // A key with no readable type is not shown to be of another type.
  assert.equal(compareWithActKey({ ...k, crv: undefined }, k), "not-shown-to-differ", "no crv");
  assert.equal(compareWithActKey({ x: other["x"] }, k), "not-shown-to-differ", "no kty");
  // A key type or a parameter set that is present and not a string gives none; an unknown string names another.
  assert.equal(compareWithActKey({ ...k, kty: 7 }, k), "not-shown-to-differ", "kty is a number");
  assert.equal(compareWithActKey({ ...k, crv: 7 }, k), "not-shown-to-differ", "crv is a number");
  assert.equal(compareWithActKey({ ...k, crv: null }, k), "not-shown-to-differ", "crv is null");
  assert.equal(compareWithActKey({ ...k, kty: "SYNTHETIC-unknown-type" }, k), "differs", "an unknown key type");
  assert.equal(compareWithActKey({ ...k, crv: "SYNTHETIC-unknown-curve" }, k), "differs", "an unknown curve");
  assert.equal(compareWithActKey({}, k), "not-shown-to-differ");
  assert.equal(compareWithActKey("a key", k), "not-shown-to-differ");
  assert.equal(compareWithActKey(null, k), "not-shown-to-differ");
  assert.equal(compareWithActKey(undefined, k), "not-shown-to-differ");
  // ES256: both coordinates are compared.
  const e = es256Key("SYNTHETIC compare key 3. Published. Never use.").jwk;
  assert.equal(compareWithActKey({ y: e["y"], x: e["x"], crv: "P-256", kty: "EC" }, e), "same");
  assert.equal(compareWithActKey({ ...e, y: e["x"] }, e), "differs");
  assert.equal(compareWithActKey({ ...e, y: respell(e["y"]!) }, e), "not-shown-to-differ");
});

/** The test-only evaluator, with some of its facts replaced. */
const withFacts = (c: (typeof cases)[number], change: (f: Record<string, unknown>) => Record<string, unknown>): ProofEvaluator => {
  const real = syntheticProofEvaluator(c.proofState);
  return async (p, ctx) => {
    const f = await real(p, ctx);
    return f === null ? null : (change({ ...f }) as never);
  };
};
const delegatorsWith = async (c: (typeof cases)[number], evaluators: ProofEvaluator[], policy = c.policy) => {
  const v = await verify(c.bundle, c.relyingParty, policy, { ...depsFor(c), proofEvaluators: evaluators });
  assert.ok(v.valid);
  return v;
};

test("N11: a proof under the act key written otherwise, or under a key of its type that cannot be decoded, does not count; one under a key of another type counts", async () => {
  const c = byId("proof-standing-counts");
  const tokenText = (JSON.parse(c.bundle) as Record<string, string>)["agent_token"]!;
  const tokenPayload = JSON.parse(Buffer.from(tokenText.split(".")[1]!, "base64url").toString("utf8")) as { cnf: { jwk: Record<string, string> } };
  const jwk = tokenPayload.cnf.jwk;
  const under = (key: unknown) => delegatorsWith(c, [withFacts(c, (f) => ({ ...f, verifiedUnderKey: key }))]);
  assert.equal((await under({ x: jwk["x"], crv: jwk["crv"], kty: jwk["kty"] })).record.delegators.length, 0, "the act key, members in another order");
  assert.equal((await under({ ...jwk, x: respell(jwk["x"]!) })).record.delegators.length, 0, "the act key's type, x not an encoding");
  assert.equal((await under({ ...jwk, x: first31(ed25519Key("SYNTHETIC short key. Published. Never use.").jwk["x"]!) })).record.delegators.length, 0, "the act key's type, x of 31 bytes");
  assert.equal((await under({ kty: "OKP" })).record.delegators.length, 0, "no readable parameter set");
  assert.equal((await under("a key")).record.delegators.length, 0, "not an object");
  assert.equal((await under({ kty: "RSA", n: "AQAB", e: "AQAB" })).record.delegators.length, 1, "a key of another type counts");
  assert.equal((await under(es256Key("SYNTHETIC other-type key. Published. Never use.").jwk)).record.delegators.length, 1, "an ES256 key counts under an Ed25519 act key");
});

test("N10, N11: a proof names the act key only by the same decoded bytes", async () => {
  const c = byId("proof-names-act-key");
  assert.equal((await delegatorsWith(c, [syntheticProofEvaluator(c.proofState)])).record.delegators.length, 1);
  const naming = (change: (k: Record<string, string>) => unknown) => delegatorsWith(c, [withFacts(c, (f) => ({ ...f, namedKey: change({ ...(f["namedKey"] as Record<string, string>) }) }))]);
  assert.equal((await naming((k) => ({ x: k["x"], kty: k["kty"], crv: k["crv"] }))).record.delegators.length, 1, "other member order");
  assert.equal((await naming((k) => ({ ...k, x: respell(k["x"]!) }))).record.delegators.length, 0, "x not an encoding");
  assert.equal((await naming((k) => ({ ...k, x: first31(k["x"]!) }))).record.delegators.length, 0, "x of 31 bytes");
  // A named key that cannot be decoded names no key; the proof can still count by naming the agent identifier.
  const both = byId("proof-standing-counts");
  const beside = await delegatorsWith(both, [withFacts(both, (f) => ({ ...f, namedKey: { kty: "OKP", crv: "Ed25519", x: "QR" } }))]);
  assert.equal(beside.record.delegators.length, 1, "an unreadable named key beside the right agent identifier");
});

test("step 8: an empty id does not count", async () => {
  const c = byId("proof-standing-counts");
  assert.deepEqual((await delegatorsWith(c, [withFacts(c, (f) => ({ ...f, userId: "" }))])).record.delegators, []);
});

test("step 8: users are counted by id alone, so keeping two formats' ids apart is the relying party's duty", async () => {
  const c = byId("proof-two-users");
  // Two formats, each recognising one of the two proofs, that give their two different users the same id.
  const format = (index: number, label: string): ProofEvaluator => {
    const real = syntheticProofEvaluator(c.proofState);
    return async (p, ctx) => {
      const f = await real(p, ctx);
      if (f === null || !f.userId.includes(`SYNTHETIC-user-${index}`)) return null;
      return { ...f, userId: `${label}alice` };
    };
  };
  const merged = await delegatorsWith(c, [format(1, ""), format(2, "")]);
  assert.deepEqual(merged.record.delegators.map((d) => d.id), ["alice"], "the same id from two formats is one delegator");
  const apart = await delegatorsWith(c, [format(1, "format-a:"), format(2, "format-b:")]);
  assert.deepEqual(apart.record.delegators.map((d) => d.id), ["format-a:alice", "format-b:alice"], "a label per format keeps them apart");
});

test("N10: a proof's start may be ahead by the policy's skew; its end may not be past", async () => {
  const ahead60 = byId("proof-start-at-now-plus-skew-counts");
  const ahead61 = byId("proof-not-yet-valid-is-skipped");
  const e = (c: (typeof cases)[number]) => [syntheticProofEvaluator(c.proofState)];
  assert.equal((await delegatorsWith(ahead60, e(ahead60))).record.delegators.length, 1);
  assert.equal((await delegatorsWith(ahead60, e(ahead60), { skewSeconds: 59 })).record.delegators.length, 0, "the skew is the policy's");
  assert.equal((await delegatorsWith(ahead61, e(ahead61))).record.delegators.length, 0);
  assert.equal((await delegatorsWith(ahead61, e(ahead61), { skewSeconds: 61 })).record.delegators.length, 1);
  const ended = byId("proof-ended-within-the-skew-is-skipped");
  assert.equal((await delegatorsWith(ended, e(ended), { skewSeconds: 3600 })).record.delegators.length, 0, "no skew on the end");
});

test("N10: a proof with no end is not in date; an end or a start that is not a finite number does not count", async () => {
  const c = byId("proof-standing-counts");
  for (const change of [{ validUntil: Number.POSITIVE_INFINITY }, { validUntil: Number.NaN }, { validUntil: "1798000000" }, { validFrom: Number.NEGATIVE_INFINITY }, { validFrom: Number.NaN }]) {
    assert.deepEqual((await delegatorsWith(c, [withFacts(c, (f) => ({ ...f, ...change }))])).record.delegators, [], JSON.stringify(Object.keys(change)));
  }
});

test("section 5 : when one evaluator fails on a proof and another answers, the proof does not count", async () => {
  const c = byId("proof-standing-counts");
  const throwing: ProofEvaluator = () => {
    throw new Error("boom");
  };
  for (const evaluators of [[throwing, syntheticProofEvaluator(c.proofState)], [syntheticProofEvaluator(c.proofState), throwing]]) {
    const v = await delegatorsWith(c, evaluators);
    assert.deepEqual(v.record.delegators, []);
    assert.deepEqual(v.diagnostics, ["proof 0: an evaluator failed; the proof does not count"]);
  }
});

test("a key source that throws makes the act invalid; verify does not throw", async () => {
  const boom = async (): Promise<KeySet> => {
    throw new Error("boom");
  };
  const store = new MemoryStore();
  const onGet: ProviderKeySource = { get: boom, refresh: boom };
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, store, onGet)), { valid: false, reason: "step2.key-source-error" });
  const inner = pinnedKeys(base.pinnedKeys);
  const onRefresh: ProviderKeySource = { get: async () => ({ ok: true, keys: [], cached: true }), refresh: boom };
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, store, onRefresh)), { valid: false, reason: "step2.key-source-error" });
  const syncThrow = { get: () => { throw new Error("boom"); }, refresh: inner.refresh } as unknown as ProviderKeySource;
  assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, store, syncThrow)), { valid: false, reason: "step2.key-source-error" });
  assert.equal(store.writes, 0);
});

test("a clock that throws, or answers no finite number, makes the act invalid before anything is asked", async () => {
  const clocks: Array<() => number> = [() => { throw new Error("boom"); }, () => Number.NaN, () => Number.POSITIVE_INFINITY, () => "1797000100" as unknown as number, () => undefined as unknown as number];
  for (const now of clocks) {
    let asked = 0;
    const inner = pinnedKeys(base.pinnedKeys);
    const spy: ProviderKeySource = { get: (iss) => (asked++, inner.get(iss)), refresh: (iss) => (asked++, inner.refresh(iss)) };
    const store = new MemoryStore();
    assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, { ...depsFor(base, store, spy), now }), { valid: false, reason: "clock.error" });
    assert.equal(asked, 0);
    assert.equal(store.writes, 0);
  }
});

test("A.2, A.3: a fetched key the token selects whose member is not an encoding, absent or not a string is refused without spending the refresh; an unselected one is left alone", async () => {
  const good = base.pinnedKeys["https://operator.example"]![0] as Record<string, string>;
  const asJson = (k: unknown) => parseStrictJson(JSON.stringify(k)) as JsonObject;
  const source = (keys: unknown[]): { source: ProviderKeySource; refreshes: () => number } => {
    let refreshes = 0;
    return {
      source: { get: async () => ({ ok: true, keys: keys.map(asJson), cached: true }), refresh: async () => (refreshes++, { ok: false, why: "not refreshed" }) },
      refreshes: () => refreshes,
    };
  };
  const { x: _x, ...withoutX } = good;
  // Not an encoding, absent, or not a string: the entry is still a key, the token selects it, and it is invalid.
  for (const key of [{ ...good, x: respell(good["x"]!) }, withoutX, { ...good, x: 7 }]) {
    const selected = source([key]);
    assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), selected.source)), { valid: false, reason: "step2.token-invalid" });
    assert.equal(selected.refreshes(), 0);
    // Beside the provider's own key under the same kid and alg: more than one matches.
    const twin = source([good, key]);
    assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), twin.source)), { valid: false, reason: "step2.token-invalid" });
    assert.equal(twin.refreshes(), 0);
  }
  const other = ed25519Key("SYNTHETIC unselected fetched key. Published. Never use.").jwk;
  const unselected = source([good, { ...other, kid: "SYNTHETIC-other", x: respell(other["x"]!) }]);
  assert.equal((await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), unselected.source))).valid, true);
});

test("A.2, A.3: a pinned key with a row's alg whose member is absent, not a string or of the wrong length is accepted when pinned and fails when a token selects it; only a value that is not an encoding is a configuration error", async () => {
  const good = base.pinnedKeys["https://operator.example"]![0] as Record<string, unknown>;
  const { x: _x, ...withoutX } = good;
  const short = Buffer.from(good["x"] as string, "base64url").subarray(0, 31).toString("base64url");
  for (const key of [withoutX, { ...good, x: 7 }, { ...good, x: null }, { ...good, x: short }]) {
    const source = pinnedKeys({ "https://operator.example": [key] });
    assert.deepEqual(await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), source)), { valid: false, reason: "step2.token-invalid" });
    // Not selected, beside the right key: left alone.
    const beside = pinnedKeys({ "https://operator.example": [good, { ...key, kid: "SYNTHETIC-other" }] });
    assert.equal((await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), beside))).valid, true);
  }
  assert.throws(() => pinnedKeys({ "https://operator.example": [{ ...good, x: respell(good["x"] as string) }] }), PinnedKeysError);
});

test("A.2: the two draft identifiers are no rows of Appendix B, so a pinned key under one of them is not judged when it is pinned", async () => {
  const good = base.pinnedKeys["https://operator.example"]![0] as Record<string, unknown>;
  for (const alg of DRAFT_ALGS) {
    const source = pinnedKeys({ "https://operator.example": [good, { kty: "AKP", alg, kid: "SYNTHETIC-draft", pub: "QR" }] });
    assert.equal((await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), source))).valid, true);
  }
});

// ---- input ----

test("the bundle may be given as bytes; ill-formed UTF-8 is invalid", async () => {
  const bytes = new TextEncoder().encode(base.bundle);
  assert.equal((await verify(bytes, base.relyingParty, base.policy, depsFor(base))).valid, true);
  const broken = new Uint8Array([...bytes.subarray(0, 5), 0xff, ...bytes.subarray(5)]);
  assert.deepEqual(await verify(broken, base.relyingParty, base.policy, depsFor(base)), { valid: false, reason: "step1.bundle-utf8" });
});

test("a string with an unpaired surrogate is invalid", async () => {
  const withSurrogate = `${base.bundle.slice(0, -1)},"x":"\\ud800"}`;
  assert.deepEqual(await verify(withSurrogate, base.relyingParty, base.policy, depsFor(base)), { valid: false, reason: "step1.bundle-json" });
});

test("A.2: a relying party may bound the size of a bundle and the number of proofs; beyond its bound is invalid", async () => {
  assert.deepEqual(await verify(base.bundle, base.relyingParty, { maxBundleBytes: 100 }, depsFor(base)), { valid: false, reason: "step1.bundle-too-large" });
  const c = byId("proof-two-users");
  assert.deepEqual(await verify(c.bundle, c.relyingParty, { maxProofs: 1 }, depsFor(c)), { valid: false, reason: "step1.too-many-proofs" });
});

test("a relying party with neither an agent identifier nor an origin is a configuration error", async () => {
  await assert.rejects(() => verify(base.bundle, { groupIds: ["https://chat.example/g/1"] }, {}, depsFor(base)), TypeError);
});

test("N16: the form of a group identifier", () => {
  for (const g of ["https://chat.example/groups/SYNTHETIC-g42", "https://chat.example/g", "https://chat.example/Az09-._~/g", "https://a-1.2nd.chat.example/g", "https://chat.example/g/", "https://chat.example//", "https://chat.example/.../a..b"]) {
    assert.equal(isGroupIdentifierForm(g), true, g);
  }
  const refused = [
    "https://chat.example", "https://chat.example/", "http://chat.example/g", "https://chat.example/g?x=1", "https://chat.example/g#f",
    "https://chat.example/g?", "https://chat.example/g#", "https://u@chat.example/g", "aauth:x@chat.example", "HTTPS://chat.example/g",
    "https:///g", "", "https://chat.example:8443/g", "https://chat.example:443/g", "https://CHAT.example/g", "https://localhost/g",
    "https://192.0.2.1/g", "https://[2001:db8::1]/g", "https://chat.example\\g", "https://chat.example/a b", "https://chat.example/%2e%2e",
    "https://chat.example/\u00e9", "https://chat.example/a;b", "https://chat.example/..", "https://chat.example/a/../", "https://chat.example/./g",
    "https://chat.example/g/.", "https://chat.example/g\n", " https://chat.example/g", "https://chat.example./g", `https://${"a".repeat(64)}.example/g`,
  ];
  for (const g of refused) assert.equal(isGroupIdentifierForm(g), false, JSON.stringify(g));
});

// ---- an independent JOSE library agrees on every accepted signature ----

test("cross-check: the act and token of every valid vector also verify under a second implementation", async () => {
  let checked = 0;
  let slh = 0;
  for (const c of cases.filter((x) => x.expect.valid)) {
    const bundle = JSON.parse(c.bundle) as Record<string, string>;
    const act = bundle["signed_act"]!;
    const token = bundle["agent_token"]!;
    const tokenParts = token.split(".");
    const tokenHeader = JSON.parse(Buffer.from(tokenParts[0]!, "base64url").toString()) as { alg: string; kid: string };
    const tokenPayload = JSON.parse(Buffer.from(tokenParts[1]!, "base64url").toString()) as { iss: string; cnf: { jwk: Record<string, string> } };
    // The provider's keys of the case: pinned, or in a key set of the simulated web or of the cache.
    const keySets = [...Object.values(c.documents), ...Object.values(c.cachedDocuments)].flatMap((d) => {
      try {
        const keys = (JSON.parse(d.body) as { keys?: unknown }).keys;
        return Array.isArray(keys) ? (keys as Array<Record<string, string>>) : [];
      } catch {
        return [];
      }
    });
    const opJwk = [...((c.pinnedKeys[tokenPayload.iss] as Array<Record<string, string>> | undefined) ?? []), ...keySets].find((k) => k["kid"] === tokenHeader.kid && k["alg"] === tokenHeader.alg)!;
    for (const [jws, jwk] of [[token, opJwk], [act, tokenPayload.cnf.jwk]] as const) {
      const alg = jwk["alg"]!;
      if (alg === "SLH-DSA-SHA2-128s" || alg === "SLH-DSA-SHAKE-128s") {
        // The jose library has no SLH-DSA. The second implementation is the one that did not verify it in
        // the check: the check uses the runtime's, so this uses @noble/post-quantum.
        const [h, p, s] = jws.split(".") as [string, string, string];
        const impl = alg === "SLH-DSA-SHA2-128s" ? slh_dsa_sha2_128s : slh_dsa_shake_128s;
        assert.equal(impl.verify(new Uint8Array(Buffer.from(s, "base64url")), new TextEncoder().encode(`${h}.${p}`), new Uint8Array(Buffer.from(jwk["pub"]!, "base64url"))), true, c.id);
        slh++;
      } else {
        // A.3: "a verifier builds each key from the members its Appendix B row names and from no
        // other". So the second implementation is given those members only: handed the whole key, it refuses
        // one that carries `key_ops` without `verify` (MEASURED).
        const named = Object.fromEntries(Object.entries(jwk).filter(([name]) => ["kty", "crv", "x", "y", "pub", "alg"].includes(name)));
        await compactVerify(jws, await importJWK(named, alg));
      }
    }
    checked++;
  }
  assert.ok(checked >= 58);
  assert.ok(slh >= 4);
});

test("the draft SLH-DSA identifiers are off by default and on only when the policy names them", async () => {
  const c = byId("valid-slh-dsa-sha2-128s-act-opt-in");
  assert.equal((await verify(c.bundle, c.relyingParty, c.policy, depsFor(c))).valid, true);
  assert.deepEqual(await verify(c.bundle, c.relyingParty, {}, depsFor(c)), { valid: false, reason: "step1.act-header" });
  // Naming every Appendix B row does not turn them on either.
  assert.deepEqual(await verify(c.bundle, c.relyingParty, { actAlgs: [...APPENDIX_B_ALGS] }, depsFor(c)), { valid: false, reason: "step1.act-header" });
  assert.deepEqual([...DRAFT_ALGS], ["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"]);
  assert.ok(DRAFT_ALGS.every((a) => !(APPENDIX_B_ALGS as readonly string[]).includes(a)));
});

test("ML-DSA stays accepted with no policy, as the specification's table says", async () => {
  const c = byId("valid-ml-dsa-44-act-and-token");
  assert.deepEqual(c.policy, {});
  assert.equal((await verify(c.bundle, c.relyingParty, {}, depsFor(c))).valid, true);
});

// ---- Private key members, lengths, times, numbers ----

test("A.3: each label of the provider's host has 1 to 63 characters, and the host at most 253", () => {
  const label = (n: number, c = "a"): string => c.repeat(n);
  assert.equal(isProviderIdentifier(`https://${label(63)}.example`), true);
  assert.equal(isProviderIdentifier(`https://${label(64)}.example`), false);
  assert.equal(isProviderIdentifier(`https://provider.${label(63, "e")}`), true);
  assert.equal(isProviderIdentifier(`https://provider.${label(64, "e")}`), false);
  const host253 = [label(63), label(63, "b"), label(63, "c"), label(61, "d")].join(".");
  assert.equal(host253.length, 253);
  assert.equal(isProviderIdentifier(`https://${host253}`), true);
  assert.equal(isProviderIdentifier(`https://${host253}d`), false); // 254 characters, no label over 63
  // Many short labels: the host limit alone decides.
  const short = (n: number): string => Array.from({ length: n }, () => "a").join(".");
  assert.equal(short(127).length, 253);
  assert.equal(isProviderIdentifier(`https://${short(127)}`), true);
  assert.equal(isProviderIdentifier(`https://${short(128)}`), false); // 255 characters
});

test("A.3, N7: a provider key with a private member is refused when the token selects it, and the refresh is not spent", async () => {
  for (const name of ["d", "priv"]) {
    const withPrivate = jwkObjects(base);
    withPrivate[0]!.set(name, "SYNTHETIC-not-a-real-private-part");
    // Cached, so that a refresh would be allowed if this were treated as a failed signature.
    const s = source({ ok: true, keys: withPrivate, cached: true }, { ok: true, keys: jwkObjects(base), cached: false });
    const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), s.keys));
    assert.deepEqual(v, { valid: false, reason: "step2.token-key-private" }, name);
    assert.deepEqual(s.calls, { get: 1, refresh: 0 }, name);
  }
});

test("A.3, N7: after a kid miss and the one refresh, a selected key with a private member is still refused", async () => {
  // First answer: no key under the token's kid. The refresh then brings the right key, with a private member.
  const withPrivate = jwkObjects(base);
  withPrivate[0]!.set("d", "SYNTHETIC-not-a-real-private-part");
  const s = source({ ok: true, keys: wrongKeys().map((k) => (k.set("kid", "SYNTHETIC-another-kid"), k)), cached: true }, { ok: true, keys: withPrivate, cached: false });
  const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), s.keys));
  assert.deepEqual(v, { valid: false, reason: "step2.token-key-private" });
  assert.deepEqual(s.calls, { get: 1, refresh: 1 });
});

test("A.3: a private member on a key the token does not select changes nothing", async () => {
  const other = parseStrictJson(JSON.stringify({ ...ed25519Key("SYNTHETIC other provider key for this test. Published. Never use.").jwk, kid: "SYNTHETIC-other", d: "x" })) as JsonObject;
  const s = source({ ok: true, keys: [other, ...jwkObjects(base)], cached: false }, { ok: false, why: "no refresh" });
  const v = await verify(base.bundle, base.relyingParty, base.policy, depsFor(base, new MemoryStore(), s.keys));
  assert.equal(v.valid, true);
});

test("step 5, A.3: no vector that is valid has an exp that is not after its iat", () => {
  const payloadOf = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split(".")[1]!, "base64url").toString("utf8")) as Record<string, unknown>;
  let seen = 0;
  for (const c of cases) {
    if (!c.expect.valid) continue;
    const bundle = JSON.parse(c.bundle) as Record<string, string>;
    for (const member of ["signed_act", "agent_token"]) {
      const p = payloadOf(bundle[member]!);
      assert.ok((p["iat"] as number) < (p["exp"] as number), `${c.id} ${member}`);
      seen++;
    }
  }
  assert.ok(seen >= 2 * 68, String(seen));
});

test("A.2: a number that converts to an infinity is refused at any depth; one that rounds to a finite double is not", () => {
  for (const text of ["1e400", "-1e400", "[1e400]", '{"a":{"b":[0,{"c":1e999}]}}', "1.7976931348623159e308", "17976931348623159e292"]) {
    assert.throws(() => parseStrictJson(text), /number out of range/, text);
  }
  for (const [text, value] of [["1.7976931348623158e308", Number.MAX_VALUE], ["1e-400", 0], ["-1e-400", -0], ["9007199254740993", 9007199254740992], ["1e308", 1e308], ["123456789e300", 1.23456789e308]] as const) {
    assert.equal(parseStrictJson(text), value, text);
  }
});
