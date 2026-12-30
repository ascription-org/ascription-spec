// Compact JWS (RFC 7515 section 7.1), read strictly per Appendix A.2:
// three segments; each is unpadded base64url with no character outside that alphabet; header and payload
// are JSON objects without duplicate member names.

import { decodeBase64url, decodeUtf8 } from "./base64url.ts";
import { isObject, parseStrictJson, type JsonObject } from "./strict_json.ts";

export interface CompactJws {
  /** The compact serialization exactly as received. */
  readonly text: string;
  readonly header: JsonObject;
  readonly payload: JsonObject;
  /** ASCII bytes of `header.payload` exactly as received: what was signed. */
  readonly signingInput: Uint8Array;
  readonly signature: Uint8Array;
}

export type JwsParseResult = { ok: true; jws: CompactJws } | { ok: false; why: string };

export function parseCompactJws(text: string): JwsParseResult {
  const parts = text.split(".");
  if (parts.length !== 3) return { ok: false, why: "not three segments" };
  const [h, p, s] = parts as [string, string, string];
  const hb = decodeBase64url(h);
  const pb = decodeBase64url(p);
  const sb = decodeBase64url(s);
  if (hb === null || pb === null || sb === null) return { ok: false, why: "segment is not unpadded base64url" };
  const ht = decodeUtf8(hb);
  const pt = decodeUtf8(pb);
  if (ht === null || pt === null) return { ok: false, why: "segment is not UTF-8" };
  let header;
  let payload;
  try {
    header = parseStrictJson(ht);
    payload = parseStrictJson(pt);
  } catch (e) {
    return { ok: false, why: `JSON: ${(e as Error).message}` };
  }
  if (!isObject(header) || !isObject(payload)) return { ok: false, why: "header or payload is not an object" };
  return {
    ok: true,
    jws: { text, header, payload, signingInput: new TextEncoder().encode(`${h}.${p}`), signature: sb },
  };
}
