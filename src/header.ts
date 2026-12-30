// Header checks for the act (A.2, N5, N6) and for the agent token (A.3).

import { isImplementedAlg, type Alg } from "./algorithms.ts";
import { AGENT_TOKEN_TYP, type WireNames } from "./names.ts";
import type { JsonObject } from "./strict_json.ts";

// N6: the only act key is the token's `cnf.jwk`.
const FORBIDDEN_IN_ACT_HEADER = ["jwk", "jku", "kid", "x5u", "x5c"] as const;

export type HeaderCheck<T> = ({ ok: true } & T) | { ok: false; why: string };

function algOf(header: JsonObject, accepted: ReadonlySet<string>): HeaderCheck<{ alg: Alg }> {
  const alg = header.get("alg");
  // N5: an Appendix B row, narrowed by policy. `none`, `EdDSA`, symmetric and every unlisted value end here.
  if (!isImplementedAlg(alg)) return { ok: false, why: "alg is not an accepted row" };
  if (!accepted.has(alg)) return { ok: false, why: "alg is refused by policy" };
  // A.2: a header containing `crit` is invalid; the specification defines no extension header.
  if (header.has("crit")) return { ok: false, why: "crit is present" };
  // A.2: "An act or agent-token header containing `b64` is invalid." Every other
  // header member is ignored, and none is ever used to find a key (N8).
  if (header.has("b64")) return { ok: false, why: "b64 is present" };
  return { ok: true, alg };
}

export function checkActHeader(
  header: JsonObject,
  names: WireNames,
  accepted: ReadonlySet<string>,
): HeaderCheck<{ alg: Alg }> {
  // A.2: compared byte for byte; no `application/` prefix is added or removed, and case is not folded.
  if (header.get("typ") !== names.actTyp) return { ok: false, why: "typ is not the act type" };
  for (const name of FORBIDDEN_IN_ACT_HEADER) {
    if (header.has(name)) return { ok: false, why: `header contains ${name}` };
  }
  return algOf(header, accepted);
}

export function checkTokenHeader(
  header: JsonObject,
  accepted: ReadonlySet<string>,
): HeaderCheck<{ alg: Alg; kid: string }> {
  // A.3: compared byte for byte, so the long form `application/aa-agent+jwt` is refused.
  if (header.get("typ") !== AGENT_TOKEN_TYP) return { ok: false, why: "typ is not aa-agent+jwt" };
  const kid = header.get("kid");
  if (typeof kid !== "string") return { ok: false, why: "kid is missing" };
  const a = algOf(header, accepted);
  if (!a.ok) return a;
  return { ok: true, alg: a.alg, kid };
}
