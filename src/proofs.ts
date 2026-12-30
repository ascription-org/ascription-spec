// Section 5: delegation proofs.
//
// The specification defines no proof format: `proofs` holds strings in formats the relying party
// already verifies. So the relying party supplies an evaluator per format, which reports FACTS about one
// proof. Wherever this code already holds the true value (the agent identifier, the act key, the clock, the
// act digest, the listed digests), the evaluator reports a VALUE and the comparison is made here, so that a
// mistake in an evaluator cannot say "yes" on its own. A fact that is missing never counts in favour.

import { createHash } from "node:crypto";
import { compareWithActKey } from "./algorithms.ts";
import { parseCompactJws } from "./jws.ts";
import { AGENT_TOKEN_TYP, type WireNames } from "./names.ts";

export type Basis = "standing" | "approval";

/** What the relying party's evaluator found in one proof, under that proof format's own rules. */
export interface ProofFacts {
  /** N10: it verifies under its format's rules with a key the relying party binds to this user by its own means. */
  readonly verifiedForUser: boolean;
  /**
   * Step 8: the identifier the format gives the user, as one opaque string. Where the format scopes the
   * identifier by an issuer, the evaluator joins the two so that no two distinct pairs give the same string.
   * Two ids are the same user only if byte-equal: nothing here normalises or folds them.
   */
  readonly userId: string;
  /** The public key the proof verified under, as a JWK-like object. Compared here with the act key (N11). */
  readonly verifiedUnderKey: unknown;
  /** N10: the agent identifier the proof names, if it names one. Compared here with the act's `iss`. */
  readonly namedAgentId?: string;
  /** N10: the public key the proof names, if it names one. Compared here with the act key. */
  readonly namedKey?: unknown;
  /** The proof is in date from this time (seconds), if its format has a start. */
  readonly validFrom?: number;
  /** The proof is in date until this time (seconds), exclusive. A proof with no end is not in date (N10). */
  readonly validUntil: number;
  /** N10: it covers this act, as the relying party reads its scope. */
  readonly coversAct: boolean;
  /** A standing proof grants authority in advance; an approval is the user's yes to one act. */
  readonly kind: Basis;
  /** Approval only (N12): the `act_digest` the approval names. Compared here. */
  readonly approvedActDigest?: string;
  /** Approval only (N10): the relying party's own state ties this user to this act. */
  readonly userTiedToActByLocalState?: boolean;
  /** N11: any holder could present it. Such a proof never counts. */
  readonly bearer: boolean;
  /**
   * N11: "A credential issued for access to a resource (an access token, AAuth's auth token included)
   * never counts by naming the act key: it is the user's yes to requests, not to acts. It counts only if it
   * also names the agent identifier (N10) and the relying party reads its scope as covering acts." Absent
   * means it is no such credential.
   */
  readonly issuedForAccess?: boolean;
}

export interface ProofContext {
  readonly agent: string;
  /** The provider's bare domain. */
  readonly provider: string;
  /** The ascription domain. A proof never counts toward it, and it never counts as a user (section 1). */
  readonly ascription: string;
  /** The act's identity type. */
  readonly type: string;
  /** The act key (`cnf.jwk`) as plain data. */
  readonly actKey: unknown;
  readonly actDigest: string;
  /** The act's payload as plain data. */
  readonly actPayload: unknown;
  /** The one clock reading of this check, in seconds. */
  readonly now: number;
  /** The skew of step 5, in seconds: the relying party's policy value, or its default. */
  readonly skew: number;
}

/** Returns the facts, or null if the proof is not in this evaluator's format. */
export type ProofEvaluator = (proof: string, context: ProofContext) => ProofFacts | null | Promise<ProofFacts | null>;

export interface Delegator {
  readonly id: string;
  readonly basis: readonly Basis[];
}

export interface ProofCount {
  readonly delegators: Delegator[];
  /** Evaluator failures, reported outside the record. */
  readonly diagnostics: string[];
}

/** Section 5: a proof's digest is the base64url SHA-256 of its UTF-8 bytes. */
export function proofDigest(proof: string): string {
  return createHash("sha256").update(proof, "utf8").digest("base64url");
}

/** N11: a signed act or an agent token is never a proof. It does not count; it does not fail the act. */
function isActOrAgentToken(proof: string, names: WireNames): boolean {
  const parsed = parseCompactJws(proof);
  if (!parsed.ok) return false;
  const typ = parsed.jws.header.get("typ");
  return typ === names.actTyp || typ === AGENT_TOKEN_TYP;
}

function counts(facts: ProofFacts, proof: string, listedDigests: ReadonlySet<string>, context: ProofContext): boolean {
  // Step 8: "`id` is a non-empty string, and a proof whose format gives an empty one does not count".
  if (facts.verifiedForUser !== true || typeof facts.userId !== "string" || facts.userId.length === 0) return false;
  // An id with an unpaired surrogate has no bytes, so it cannot be compared byte for byte: nothing established.
  if (!facts.userId.isWellFormed()) return false;
  // N11: a proof signed by the act key never counts. No key reported: nothing established. A key of the act
  // key's type and parameter set that cannot be decoded is not shown to differ, and the proof does not count.
  if (facts.verifiedUnderKey === undefined || compareWithActKey(facts.verifiedUnderKey, context.actKey) !== "differs") return false;
  if (facts.bearer !== false) return false;
  // N10: names this agent's act key or identifier. N11: "A named key that cannot be decoded names no
  // key; the proof can then count only by naming the agent identifier."
  const namesId = typeof facts.namedAgentId === "string" && facts.namedAgentId === context.agent;
  const namesKey = facts.namedKey !== undefined && compareWithActKey(facts.namedKey, context.actKey) === "same";
  if (!namesId && !namesKey) return false;
  // N11: a credential issued for access never counts by naming the act key.
  if (facts.issuedForAccess !== undefined && facts.issuedForAccess !== false && !namesId) return false;
  // N10: "is in date (its start, if it has one, <= now + skew, and now < its end, with the clock
  // reading and skew of step 5; a proof with no end is not in date)". An end that is not a finite number is
  // no end, and a start that is not a finite number is not a start that has come.
  if (!Number.isFinite(facts.validUntil) || !(context.now < facts.validUntil)) return false;
  if (facts.validFrom !== undefined && !(Number.isFinite(facts.validFrom) && facts.validFrom <= context.now + context.skew)) return false;
  if (facts.coversAct !== true) return false;
  if (facts.kind === "standing") {
    // N10: tied to the act by its digest in the signed `proof_digests`, so that no relay can swap it.
    return listedDigests.has(proofDigest(proof));
  }
  if (facts.kind === "approval") {
    // N10, N12: names this act's act_digest, and the relying party's own state ties the user to the act.
    return facts.approvedActDigest === context.actDigest && facts.userTiedToActByLocalState === true;
  }
  return false;
}

export async function countProofs(
  proofs: readonly string[],
  listedDigests: ReadonlySet<string>,
  evaluators: readonly ProofEvaluator[],
  context: ProofContext,
  names: WireNames,
  bundleAct: string,
  bundleToken: string,
): Promise<ProofCount> {
  const counted = new Map<string, Set<Basis>>();
  const diagnostics: string[] = [];
  for (const [index, proof] of proofs.entries()) {
    if (proof === bundleAct || proof === bundleToken || isActOrAgentToken(proof, names)) continue;
    const recognised: ProofFacts[] = [];
    let failed = false;
    for (const evaluate of evaluators) {
      try {
        const facts = await evaluate(proof, context);
        if (facts !== null) recognised.push(facts);
      } catch {
        failed = true;
        diagnostics.push(`proof ${index}: an evaluator failed; the proof does not count`);
      }
    }
    // An evaluator that failed might have claimed the proof, so the proof has no single reading and does not
    // count, whatever another evaluator says. The specification does not speak of a failing evaluator: this
    // is the reference's reading , decided here and nowhere else.
    if (failed) continue;
    // One proof, at most one reading: a string that two formats claim is skipped.
    if (recognised.length !== 1) continue;
    const facts = recognised[0]!;
    if (!counts(facts, proof, listedDigests, context)) continue;
    const basis = counted.get(facts.userId) ?? new Set<Basis>();
    basis.add(facts.kind);
    counted.set(facts.userId, basis);
  }
  // Each user counts once. The specification fixes no order; this one is stable.
  const delegators = [...counted].map(([id, basis]) => ({
    id,
    basis: (["standing", "approval"] as const).filter((b) => basis.has(b)),
  }));
  return { delegators, diagnostics };
}
