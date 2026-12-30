// Wire names.
//
// The wire names of specification v3.7.0, a draft. The verifier still takes another set, for tests.
// The two labels of Appendix E (`ascription-trust`, `ascription-agent-token`) are for catalogs; the check of
// section 4 does not read them, so they are not here.

export interface WireNames {
  /** Value of the act's `typ` header. */
  readonly actTyp: string;
  /** Bundle member that holds the act (a compact JWS). */
  readonly actMember: string;
  /** Bundle member that holds the agent token (a compact JWS). */
  readonly tokenMember: string;
  /** Bundle member that holds the proofs (an array of strings). */
  readonly proofsMember: string;
  /** Payload claim that lists the digests of the standing proofs. */
  readonly proofsClaim: string;
  /** Payload claim that carries a nonce issued by the relying party. */
  readonly nonceClaim: string;
  /** Claim of the provider's word that holds the mark, the ascription domain (N18). */
  readonly markClaim: string;
  /** Payload claim: the `act_digest` of the act that started the conversation (N20). */
  readonly threadClaim: string;
  /** Payload claim: the `act_digest` of the one act this act answers (N20). */
  readonly replyClaim: string;
  /** The type name of the one identity type of A.5, AAuth at its pin. */
  readonly typeAauth: string;
}

export const WIRE_NAMES: WireNames = Object.freeze({
  actTyp: "ascription-act+jwt",
  actMember: "signed_act",
  tokenMember: "agent_token",
  proofsMember: "proofs",
  proofsClaim: "proof_digests",
  nonceClaim: "nonce",
  markClaim: "ascription_domain",
  threadClaim: "thread",
  replyClaim: "in_reply_to",
  typeAauth: "aauth-1.0-draft-00",
});

// Fixed by the pinned AAuth draft.
export const AGENT_TOKEN_TYP = "aa-agent+jwt"; // L:551
export const AGENT_TOKEN_DWK = "aauth-agent.json"; // L:554
export const AGENT_ID_SCHEME = "aauth:";
