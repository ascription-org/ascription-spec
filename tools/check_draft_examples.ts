// Verifies the worked examples of draft-ietf-cose-sphincs-plus-12 with the two SLH-DSA implementations used
// here. The examples were made by the draft's authors with other software, so this is a known-answer check
// of the SLH-DSA primitive from an independent source. It checks COSE examples: the draft has no JWS example.
//
// The draft's text is not copied into this repository. Give the path of a copy; the tool refuses any file
// whose SHA-256 is not the pinned one.
//
//   node tools/check_draft_examples.ts <path to draft-ietf-cose-sphincs-plus-12.txt>

import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { slh_dsa_sha2_128s, slh_dsa_shake_128s } from "@noble/post-quantum/slh-dsa.js";

const PINNED_SHA256 = "f7ee280f56745dc4123d432bd243784217461e6993514c64ab3a07c7ea34371b";

const path = process.argv[2];
if (path === undefined) {
  console.log("usage: node tools/check_draft_examples.ts <path to draft-ietf-cose-sphincs-plus-12.txt>");
  process.exit(2);
}
const bytes = readFileSync(path);
const digest = createHash("sha256").update(bytes).digest("hex");
if (digest !== PINNED_SHA256) {
  console.log(`FAIL: the file's SHA-256 is ${digest}, not the pinned ${PINNED_SHA256}`);
  process.exit(1);
}
// Drop page breaks (footer, form feed, header) so that hex strings broken across pages join up.
const text = bytes
  .toString("utf8")
  .split("\n")
  .filter((line) => !/^Prorock, et al\./.test(line) && !/^Internet-Draft /.test(line) && !line.includes("\f"))
  .join("\n");

const hexAfter = (from: number, marker: string): { hex: Uint8Array; end: number } => {
  const at = text.indexOf(marker, from);
  if (at < 0) throw new Error(`marker not found: ${marker}`);
  const open = text.indexOf("h'", at);
  const close = text.indexOf("'", open + 2);
  return { hex: new Uint8Array(Buffer.from(text.slice(open + 2, close).replace(/[\s\\]/g, ""), "hex")), end: close };
};

/** COSE Sig_structure for COSE_Sign1 (RFC 9052 section 4.4): ["Signature1", protected, external_aad, payload]. */
function sigStructure(protectedHeader: Uint8Array, payload: Uint8Array): Uint8Array {
  const bstr = (b: Uint8Array): number[] => {
    if (b.length > 23) throw new Error("only short byte strings are needed here");
    return [0x40 + b.length, ...b];
  };
  const context = new TextEncoder().encode("Signature1");
  return new Uint8Array([0x84, 0x60 + context.length, ...context, ...bstr(protectedHeader), ...bstr(new Uint8Array()), ...bstr(payload)]);
}

const examples = [
  { alg: "SLH-DSA-SHA2-128s", section: "\nB.2.1.  SLH-DSA-SHA2-128s", coseAlg: [0x38, 0x3c], impl: slh_dsa_sha2_128s },
  { alg: "SLH-DSA-SHAKE-128s", section: "\nB.2.2.  SLH-DSA-SHAKE-128s", coseAlg: [0x38, 0x3d], impl: slh_dsa_shake_128s },
] as const;

let failed = false;
for (const e of examples) {
  const start = text.indexOf(e.section);
  const pub = hexAfter(start, "/ public key");
  const priv = hexAfter(pub.end, "/ private key");
  const payload = hexAfter(priv.end, "/ payload /");
  const signature = hexAfter(payload.end, "/ signature /");
  const message = sigStructure(new Uint8Array([0xa1, 0x01, ...e.coseAlg]), payload.hex);
  const key = createPublicKey({ key: { kty: "AKP", alg: e.alg, pub: Buffer.from(pub.hex).toString("base64url") }, format: "jwk" } as never);
  const results = {
    sizes: pub.hex.length === 32 && priv.hex.length === 64 && signature.hex.length === 7856,
    // The private key is SK.seed || SK.prf || PK.seed || PK.root: deriving the key pair from its first three
    // parts must give the same public key.
    publicKeyFromPrivate: Buffer.from(e.impl.keygen(priv.hex.subarray(0, 48)).publicKey).equals(Buffer.from(pub.hex)),
    runtimeVerifies: verify(null, message, key, signature.hex),
    secondImplementationVerifies: e.impl.verify(signature.hex, message, pub.hex),
    changedMessageRefused: !verify(null, new Uint8Array([...message, 0]), key, signature.hex),
  };
  const ok = Object.values(results).every(Boolean);
  failed ||= !ok;
  console.log(`${ok ? "PASS" : "FAIL"} ${e.alg}: ${JSON.stringify(results)}`);
}
if (failed) process.exit(1);
console.log("PASS: both COSE_Sign1 examples of draft-ietf-cose-sphincs-plus-12 verify under both implementations");
