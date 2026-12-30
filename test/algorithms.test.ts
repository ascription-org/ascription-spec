import assert from "node:assert/strict";
import { createPublicKey, verify as nodeVerify } from "node:crypto";
import { test } from "node:test";
import { ED25519_TORSION_SUBGROUP, ed25519 } from "@noble/curves/ed25519.js";
import { checkPublicJwk, compareWithActKey, isImplementedAlg, verifyJwsSignature, type Alg, type CheckedKey } from "../src/algorithms.ts";
import { checkActHeader, checkTokenHeader } from "../src/header.ts";
import { parseCompactJws, type CompactJws } from "../src/jws.ts";
import { WIRE_NAMES } from "../src/names.ts";
import { parseStrictJson, type JsonObject } from "../src/strict_json.ts";
import {
  ED_IDENTITY,
  ED_IDENTITY_NONCANONICAL,
  ED_IDENTITY_SIGN_BIT,
  b64u,
  b64uJson,
  ed25519AddLToS,
  ed25519ForgeUnderSmallOrderKey,
  ed25519Key,
  ed25519NoncanonicalLargeOrderPoint,
  ed25519SignWithIdentityR,
  es256Key,
  mlDsaKey,
  mlDsaSignPrehashed,
  mlDsaSignWithContext,
  signCompact,
  slhDsaKey,
  slhDsaSignPrehashed,
  slhDsaSignWithContext,
} from "../tools/synthetic.ts";

const obj = (v: unknown): JsonObject => parseStrictJson(JSON.stringify(v)) as JsonObject;
const parse = (text: string): CompactJws => {
  const r = parseCompactJws(text);
  assert.ok(r.ok);
  return r.jws;
};
const checked = (jwk: unknown, alg: Alg): CheckedKey => {
  const r = checkPublicJwk(obj(jwk), alg);
  assert.ok(r.ok, r.ok ? "" : r.why);
  return r.key;
};
const withSignature = (jwsText: string, sig: Uint8Array): string =>
  `${jwsText.split(".").slice(0, 2).join(".")}.${b64u(sig)}`;

const ED = ed25519Key("SYNTHETIC test key ed-1. Published. Never use.");
const EC = es256Key("SYNTHETIC test key ec-1. Published. Never use.");
const ED_HEADER = { alg: "Ed25519", typ: "ascription-act+jwt" };
const EC_HEADER = { alg: "ES256", typ: "ascription-act+jwt" };
const PAYLOAD = { iss: "aauth:SYNTHETIC@operator.example", jti: "SYNTHETIC-1" };

test("Appendix B: only the implemented rows are algorithms", () => {
  for (const a of ["Ed25519", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]) assert.ok(isImplementedAlg(a));
  // Draft identifiers, pending registration: implemented, but never accepted unless a policy names them.
  for (const a of ["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"]) assert.ok(isImplementedAlg(a));
  for (const a of ["none", "EdDSA", "HS256", "RS256", "ES384", "Ed448", "ML-DSA-45", "HashML-DSA-44", "ML-DSA", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHAKE-256s", "SLH-DSA", "LMS", "HSS-LMS", "XMSS", "XMSSMT", "ed25519", "", null, 1]) {
    assert.equal(isImplementedAlg(a), false, String(a));
  }
});

test("Ed25519: a correct signature verifies", async () => {
  const r = await verifyJwsSignature(parse(signCompact(ED, ED_HEADER, PAYLOAD)), checked(ED.jwk, "Ed25519"));
  assert.deepEqual(r, { ok: true });
});

test("Ed25519: a changed payload does not verify", async () => {
  const good = signCompact(ED, ED_HEADER, PAYLOAD);
  const [h, , s] = good.split(".");
  const bad = `${h}.${b64uJson({ ...PAYLOAD, jti: "SYNTHETIC-2" })}.${s}`;
  assert.equal((await verifyJwsSignature(parse(bad), checked(ED.jwk, "Ed25519"))).ok, false);
});

test("Ed25519: S + L is refused, though a verifier without the range check would accept it", async () => {
  const good = parse(signCompact(ED, ED_HEADER, PAYLOAD));
  const r = await verifyJwsSignature(parse(withSignature(good.text, ed25519AddLToS(good.signature))), checked(ED.jwk, "Ed25519"));
  assert.deepEqual(r, { ok: false, why: "S is not below L" });
});

// Appendix B refuses small order only for the key A, so the reference accepts this
// signature. It is deliberately NOT a pass/fail vector: verifiers that follow the same text disagree on it.
// The second assertion records how the OpenSSL of the Node that runs this test treats it, without requiring
// either answer.
test("Ed25519: R = identity, canonically encoded: accepted by the reference; other verifiers differ (O1)", async (t) => {
  const good = parse(signCompact(ED, ED_HEADER, PAYLOAD));
  const sig = ed25519SignWithIdentityR(ED, good.signingInput, ED_IDENTITY);
  assert.deepEqual(await verifyJwsSignature(parse(withSignature(good.text, sig)), checked(ED.jwk, "Ed25519")), { ok: true });
  const openssl = nodeVerify(null, good.signingInput, createPublicKey({ key: ED.jwk, format: "jwk" }), sig);
  t.diagnostic(`OpenSSL ${process.versions.openssl} ${openssl ? "accepts" : "refuses"} the same signature`);
});

test("Ed25519: a non-canonical R is refused, though a permissive verifier accepts the signature", async () => {
  const good = parse(signCompact(ED, ED_HEADER, PAYLOAD));
  const sig = ed25519SignWithIdentityR(ED, good.signingInput, ED_IDENTITY_NONCANONICAL);
  const pub = ed25519.getPublicKey(ED.secret);
  assert.equal(ed25519.verify(sig, good.signingInput, pub, { zip215: true }), true, "permissive verifier accepts");
  const r = await verifyJwsSignature(parse(withSignature(good.text, sig)), checked(ED.jwk, "Ed25519"));
  assert.deepEqual(r, { ok: false, why: "R does not decode canonically" });
});

test("Ed25519: R with x = 0 and the sign bit set is refused", async () => {
  const good = parse(signCompact(ED, ED_HEADER, PAYLOAD));
  const sig = ed25519SignWithIdentityR(ED, good.signingInput, ED_IDENTITY_SIGN_BIT);
  const r = await verifyJwsSignature(parse(withSignature(good.text, sig)), checked(ED.jwk, "Ed25519"));
  assert.deepEqual(r, { ok: false, why: "R does not decode canonically" });
});

test("Ed25519: every small-order key is refused, though a forged signature passes a permissive verifier", () => {
  const forged = ed25519ForgeUnderSmallOrderKey();
  const message = new TextEncoder().encode("any message");
  let canonical = 0;
  for (const hex of ED25519_TORSION_SUBGROUP) {
    const a = new Uint8Array(Buffer.from(hex, "hex"));
    assert.equal(ed25519.verify(forged, message, a, { zip215: true }), true, `permissive verifier accepts under ${hex}`);
    const r = checkPublicJwk(obj({ kty: "OKP", crv: "Ed25519", x: b64u(a), alg: "Ed25519" }), "Ed25519");
    assert.equal(r.ok, false, hex);
    if (!r.ok && r.why === "A is of small order") canonical++;
  }
  assert.equal(ED25519_TORSION_SUBGROUP.length, 8);
  assert.ok(canonical >= 1);
});

test("Ed25519: a key written with y >= p is refused at decoding", () => {
  for (const a of [ED_IDENTITY_NONCANONICAL, ED_IDENTITY_SIGN_BIT, ed25519NoncanonicalLargeOrderPoint()]) {
    const r = checkPublicJwk(obj({ kty: "OKP", crv: "Ed25519", x: b64u(a), alg: "Ed25519" }), "Ed25519");
    assert.deepEqual(r, { ok: false, why: "A does not decode canonically" });
  }
});

test("Ed25519: a key that is not on the curve is refused", () => {
  // y = 2 has no square root for x on edwards25519 if decoding fails; search a small y that is off the curve.
  let off: Uint8Array | null = null;
  for (let y = 2; y < 40 && off === null; y++) {
    const b = new Uint8Array(32);
    b[0] = y;
    try {
      ed25519.Point.fromBytes(b, false);
    } catch {
      off = b;
    }
  }
  assert.ok(off);
  const r = checkPublicJwk(obj({ kty: "OKP", crv: "Ed25519", x: b64u(off), alg: "Ed25519" }), "Ed25519");
  assert.deepEqual(r, { ok: false, why: "A does not decode canonically" });
});

test("keys: alg must be present and equal; kty and crv must match", () => {
  const { alg: _a, ...noAlg } = ED.jwk;
  assert.deepEqual(checkPublicJwk(obj(noAlg), "Ed25519"), { ok: false, why: "key has no alg" });
  assert.deepEqual(checkPublicJwk(obj({ ...ED.jwk, alg: "EdDSA" }), "Ed25519"), { ok: false, why: "key alg differs" });
  assert.deepEqual(checkPublicJwk(obj(ED.jwk), "ES256"), { ok: false, why: "key alg differs" });
  assert.equal(checkPublicJwk(obj({ ...ED.jwk, crv: "Ed448" }), "Ed25519").ok, false);
  assert.equal(checkPublicJwk(obj({ ...ED.jwk, kty: "EC" }), "Ed25519").ok, false);
  assert.equal(checkPublicJwk(obj({ ...EC.jwk, crv: "P-384" }), "ES256").ok, false);
  assert.equal(checkPublicJwk(obj({ ...EC.jwk, kty: "OKP" }), "ES256").ok, false);
  assert.equal(checkPublicJwk(obj({ ...ED.jwk, x: ED.jwk["x"] + "A" }), "Ed25519").ok, false);
  assert.equal(checkPublicJwk(obj({ ...EC.jwk, y: "AQ" }), "ES256").ok, false);
});

test("ES256: a correct signature verifies; a changed one does not", async () => {
  const good = parse(signCompact(EC, EC_HEADER, PAYLOAD));
  assert.deepEqual(await verifyJwsSignature(good, checked(EC.jwk, "ES256")), { ok: true });
  const sig = new Uint8Array(good.signature);
  sig[40] = sig[40]! ^ 1;
  assert.equal((await verifyJwsSignature(parse(withSignature(good.text, sig)), checked(EC.jwk, "ES256"))).ok, false);
  assert.equal((await verifyJwsSignature(parse(withSignature(good.text, sig.subarray(0, 63))), checked(EC.jwk, "ES256"))).ok, false);
});

test("ES256: a point that is not on the curve does not verify", async () => {
  const good = parse(signCompact(EC, EC_HEADER, PAYLOAD));
  const key = checked({ ...EC.jwk, y: EC.jwk["x"] }, "ES256");
  assert.equal((await verifyJwsSignature(good, key)).ok, false);
});

test("a signature never verifies under a key of the other algorithm", async () => {
  const act = parse(signCompact(ED, ED_HEADER, PAYLOAD));
  assert.deepEqual(await verifyJwsSignature(act, checked(EC.jwk, "ES256")), { ok: false, why: "header alg differs" });
});

const BOTH = new Set(["Ed25519", "ES256"]);

test("act header: typ, N6 members, alg rows, policy, crit", () => {
  assert.deepEqual(checkActHeader(obj(ED_HEADER), WIRE_NAMES, BOTH), { ok: true, alg: "Ed25519" });
  assert.equal(checkActHeader(obj({ alg: "Ed25519" }), WIRE_NAMES, BOTH).ok, false);
  assert.equal(checkActHeader(obj({ alg: "Ed25519", typ: "aa-agent+jwt" }), WIRE_NAMES, BOTH).ok, false);
  assert.equal(checkActHeader(obj({ alg: "Ed25519", typ: "Ascription-Act+JWT" }), WIRE_NAMES, BOTH).ok, false);
  for (const name of ["jwk", "jku", "kid", "x5u", "x5c"]) {
    assert.deepEqual(checkActHeader(obj({ ...ED_HEADER, [name]: "x" }), WIRE_NAMES, BOTH), {
      ok: false,
      why: `header contains ${name}`,
    });
  }
  for (const alg of ["none", "EdDSA", "HS256", "RS256", "ML-DSA-44"]) {
    assert.equal(checkActHeader(obj({ ...ED_HEADER, alg }), WIRE_NAMES, BOTH).ok, false, alg);
  }
  assert.deepEqual(checkActHeader(obj(EC_HEADER), WIRE_NAMES, new Set(["Ed25519"])), {
    ok: false,
    why: "alg is refused by policy",
  });
  assert.equal(checkActHeader(obj({ ...ED_HEADER, crit: ["b64"], b64: false }), WIRE_NAMES, BOTH).ok, false);
});

test("token header: typ, kid, alg", () => {
  const h = { alg: "Ed25519", typ: "aa-agent+jwt", kid: "SYNTHETIC-op-key-1" };
  assert.deepEqual(checkTokenHeader(obj(h), BOTH), { ok: true, alg: "Ed25519", kid: "SYNTHETIC-op-key-1" });
  assert.equal(checkTokenHeader(obj({ ...h, typ: "ascription-act+jwt" }), BOTH).ok, false);
  assert.equal(checkTokenHeader(obj({ alg: "Ed25519", typ: "aa-agent+jwt" }), BOTH).ok, false);
  assert.equal(checkTokenHeader(obj({ ...h, alg: "EdDSA" }), BOTH).ok, false);
  assert.equal(checkTokenHeader(obj({ ...h, crit: ["x"] }), BOTH).ok, false);
});

// ---- ML-DSA (experimental). Signed by one implementation (@noble/post-quantum), verified by another
// (the runtime's WebCrypto). ----

for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
  const key = mlDsaKey(`SYNTHETIC test key ${alg}. Published. Never use.`, alg);
  const header = { alg, typ: "ascription-act+jwt" };
  const sizes = { "ML-DSA-44": [1312, 2420], "ML-DSA-65": [1952, 3309], "ML-DSA-87": [2592, 4627] }[alg];

  test(`${alg}: a correct signature verifies; sizes are those of RFC 9964`, async () => {
    const act = parse(signCompact(key, header, PAYLOAD));
    assert.equal(Buffer.from(key.jwk["pub"]!, "base64url").length, sizes[0]);
    assert.equal(act.signature.length, sizes[1]);
    assert.deepEqual(await verifyJwsSignature(act, checked(key.jwk, alg)), { ok: true });
  });

  test(`${alg}: a changed signature, a truncated one and a changed payload do not verify`, async () => {
    const act = parse(signCompact(key, header, PAYLOAD));
    const flipped = new Uint8Array(act.signature);
    flipped[100] = flipped[100]! ^ 1;
    assert.deepEqual(await verifyJwsSignature(parse(withSignature(act.text, flipped)), checked(key.jwk, alg)), { ok: false, why: "signature does not verify" });
    assert.deepEqual(await verifyJwsSignature(parse(withSignature(act.text, act.signature.subarray(1))), checked(key.jwk, alg)), { ok: false, why: "signature has the wrong size" });
    const [h, , sig] = act.text.split(".");
    assert.equal((await verifyJwsSignature(parse(`${h}.${b64uJson({ ...PAYLOAD, jti: "SYNTHETIC-2" })}.${sig}`), checked(key.jwk, alg))).ok, false);
  });

  test(`${alg}: a signature made with a non-empty context is refused`, async () => {
    const act = parse(signCompact(key, header, PAYLOAD));
    const sig = mlDsaSignWithContext(key, act.signingInput, new TextEncoder().encode("SYNTHETIC context"));
    assert.equal(sig.length, sizes[1]);
    assert.deepEqual(await verifyJwsSignature(parse(withSignature(act.text, sig)), checked(key.jwk, alg)), { ok: false, why: "signature does not verify" });
  });

  test(`${alg}: a pre-hash (HashML-DSA) signature is refused`, async () => {
    const act = parse(signCompact(key, header, PAYLOAD));
    const sig = mlDsaSignPrehashed(key, act.signingInput);
    assert.deepEqual(await verifyJwsSignature(parse(withSignature(act.text, sig)), checked(key.jwk, alg)), { ok: false, why: "signature does not verify" });
  });

  test(`${alg}: key checks`, () => {
    assert.deepEqual(checkPublicJwk(obj({ ...key.jwk, kty: "OKP" }), alg), { ok: false, why: "kty does not match alg" });
    assert.deepEqual(checkPublicJwk(obj({ ...key.jwk, pub: key.jwk["pub"]!.slice(0, -4) }), alg), { ok: false, why: "pub has the wrong size" });
    assert.deepEqual(checkPublicJwk(obj({ kty: "AKP", alg }), alg), { ok: false, why: "pub has the wrong size" });
    const other = alg === "ML-DSA-44" ? "ML-DSA-65" : "ML-DSA-44";
    assert.deepEqual(checkPublicJwk(obj({ ...key.jwk, alg: other }), other), { ok: false, why: "pub has the wrong size" });
    assert.deepEqual(checkPublicJwk(obj(key.jwk), other), { ok: false, why: "key alg differs" });
    assert.equal(compareWithActKey({ ...key.jwk, kid: "x" }, key.jwk), "same");
    assert.equal(compareWithActKey({ ...key.jwk, alg: other }, key.jwk), "differs");
  });
}

// ---- SLH-DSA: identifiers of draft-ietf-cose-sphincs-plus-12, DRAFT, PENDING REGISTRATION. Experimental.
// Signed by one implementation (@noble/post-quantum), verified by another (the runtime's OpenSSL). ----

for (const alg of ["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"] as const) {
  const other = alg === "SLH-DSA-SHA2-128s" ? "SLH-DSA-SHAKE-128s" : "SLH-DSA-SHA2-128s";
  const key = slhDsaKey(`SYNTHETIC test key ${alg}. Published. Never use.`, alg);
  const header = { alg, typ: "ascription-act+jwt" };
  const act = parse(signCompact(key, header, PAYLOAD));

  test(`${alg}: a correct signature verifies; sizes are those of the draft (32 and 7856 bytes)`, async () => {
    assert.equal(Buffer.from(key.jwk["pub"]!, "base64url").length, 32);
    assert.equal(act.signature.length, 7856);
    assert.deepEqual(await verifyJwsSignature(act, checked(key.jwk, alg)), { ok: true });
  });

  test(`${alg}: a changed signature, a truncated one and a changed payload do not verify`, async () => {
    const flipped = new Uint8Array(act.signature);
    flipped[100] = flipped[100]! ^ 1;
    assert.deepEqual(await verifyJwsSignature(parse(withSignature(act.text, flipped)), checked(key.jwk, alg)), { ok: false, why: "signature does not verify" });
    assert.deepEqual(await verifyJwsSignature(parse(withSignature(act.text, act.signature.subarray(1))), checked(key.jwk, alg)), { ok: false, why: "signature has the wrong size" });
    const [h, , sig] = act.text.split(".");
    assert.equal((await verifyJwsSignature(parse(`${h}.${b64uJson({ ...PAYLOAD, jti: "SYNTHETIC-2" })}.${sig}`), checked(key.jwk, alg))).ok, false);
  });

  test(`${alg}: a signature made with a non-empty context, and a pre-hash (HashSLH-DSA) signature, are refused`, async () => {
    const withContext = slhDsaSignWithContext(key, act.signingInput, new TextEncoder().encode("SYNTHETIC context"));
    assert.equal(withContext.length, 7856);
    assert.deepEqual(await verifyJwsSignature(parse(withSignature(act.text, withContext)), checked(key.jwk, alg)), { ok: false, why: "signature does not verify" });
    const prehashed = slhDsaSignPrehashed(key, act.signingInput);
    assert.deepEqual(await verifyJwsSignature(parse(withSignature(act.text, prehashed)), checked(key.jwk, alg)), { ok: false, why: "signature does not verify" });
  });

  test(`${alg}: the same key bytes under the other parameter set do not verify`, async () => {
    // Both sets have 32-byte keys and 7856-byte signatures, so only the signature can tell them apart.
    const otherAct = parse(`${b64uJson({ alg: other, typ: "ascription-act+jwt" })}.${act.text.split(".")[1]}.${act.text.split(".")[2]}`);
    assert.deepEqual(await verifyJwsSignature(otherAct, checked({ ...key.jwk, alg: other }, other)), { ok: false, why: "signature does not verify" });
  });

  test(`${alg}: key checks`, () => {
    assert.deepEqual(checkPublicJwk(obj({ ...key.jwk, kty: "OKP" }), alg), { ok: false, why: "kty does not match alg" });
    assert.deepEqual(checkPublicJwk(obj({ ...key.jwk, pub: Buffer.from(key.jwk["pub"]!, "base64url").subarray(0, 31).toString("base64url") }), alg), { ok: false, why: "pub has the wrong size" });
    assert.deepEqual(checkPublicJwk(obj({ ...key.jwk, pub: `${key.jwk["pub"]}AAAA` }), alg), { ok: false, why: "pub has the wrong size" });
    assert.deepEqual(checkPublicJwk(obj({ kty: "AKP", alg }), alg), { ok: false, why: "pub has the wrong size" });
    assert.deepEqual(checkPublicJwk(obj(key.jwk), other), { ok: false, why: "key alg differs" });
    assert.deepEqual(checkPublicJwk(obj(key.jwk), "ML-DSA-44"), { ok: false, why: "key alg differs" });
    assert.equal(compareWithActKey({ ...key.jwk, kid: "x" }, key.jwk), "same");
    assert.equal(compareWithActKey({ ...key.jwk, alg: other }, key.jwk), "differs");
  });
}
