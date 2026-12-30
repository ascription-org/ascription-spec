// A SYNTHETIC, TEST-ONLY proof format.
//
// The specification defines no proof format. This one exists only so that the counting rules of section 5
// (N10-N12) can be exercised. It is not part of the specification, it has had no review, and it must never
// be used. It lives under `test/` for that reason.
//
// Shape: a compact JWS with `typ` "synthetic-test-proof+jws", signed by a synthetic user key, with payload
//   { issuer, user, kind: "standing" | "approval", agent?, agent_key?, bearer?, access?, nbf?, exp, actions: [...], act_digest? }

import { checkPublicJwk, isImplementedAlg, verifyJwsSignature } from "../../src/algorithms.ts";
import { parseCompactJws } from "../../src/jws.ts";
import type { ProofEvaluator, ProofFacts } from "../../src/proofs.ts";
import { parseStrictJson, toPlain, type JsonObject } from "../../src/strict_json.ts";

export const SYNTHETIC_PROOF_TYP = "synthetic-test-proof+jws";

export interface SyntheticProofState {
  /** Keys the relying party has bound to users "by its own means": user identifier -> public JWK. */
  readonly users: Readonly<Record<string, Record<string, string>>>;
  /** Users whom the relying party's own state ties to the act being checked (for approvals). */
  readonly tied: readonly string[];
}

/**
 * Step 8: this format scopes a user by an issuer, so the two are joined so that no two distinct pairs give
 * the same string. The join is the JSON text of the pair; it belongs to this test-only format, not to the
 * specification, which names the property and no encoding.
 */
export const syntheticUserId = (issuer: string, user: string): string => JSON.stringify([issuer, user]);

export function syntheticProofEvaluator(state: SyntheticProofState): ProofEvaluator {
  return async (proof, context): Promise<ProofFacts | null> => {
    const parsed = parseCompactJws(proof);
    if (!parsed.ok || parsed.jws.header.get("typ") !== SYNTHETIC_PROOF_TYP) return null;
    const p = toPlain(parsed.jws.payload) as Record<string, unknown>;
    if (typeof p["issuer"] !== "string" || typeof p["user"] !== "string") return null;
    const userId = syntheticUserId(p["issuer"], p["user"]);
    const bound = Object.hasOwn(state.users, userId) ? state.users[userId]! : undefined;
    let verifiedForUser = false;
    if (bound !== undefined) {
      const alg = parsed.jws.header.get("alg");
      const jwk = parseStrictJson(JSON.stringify(bound)) as JsonObject;
      if (isImplementedAlg(alg)) {
        const key = checkPublicJwk(jwk, alg);
        verifiedForUser = key.ok && (await verifyJwsSignature(parsed.jws, key.key)).ok;
      }
    }
    const request = (context.actPayload as Record<string, unknown>)["request"] as Record<string, unknown> | undefined;
    const actions = Array.isArray(p["actions"]) ? (p["actions"] as unknown[]) : [];
    const kind = p["kind"] === "approval" ? "approval" : "standing";
    return {
      verifiedForUser,
      userId,
      verifiedUnderKey: bound,
      ...(typeof p["agent"] === "string" ? { namedAgentId: p["agent"] } : {}),
      ...(typeof p["agent_key"] === "object" && p["agent_key"] !== null ? { namedKey: p["agent_key"] } : {}),
      ...(typeof p["nbf"] === "number" ? { validFrom: p["nbf"] } : {}),
      validUntil: typeof p["exp"] === "number" ? p["exp"] : Number.NEGATIVE_INFINITY,
      coversAct: request !== undefined && actions.includes(request["action"]),
      kind,
      ...(kind === "approval" && typeof p["act_digest"] === "string" ? { approvedActDigest: p["act_digest"] } : {}),
      ...(kind === "approval" ? { userTiedToActByLocalState: state.tied.includes(userId) } : {}),
      bearer: p["bearer"] === true,
      ...(p["access"] === true ? { issuedForAccess: true } : {}),
    };
  };
}
