// Step 7: the replay-and-nonce store.
//
// The specification asks for ONE store shared by every instance that accepts for the same recipient, and for
// the check-and-set of the replay key and the consumption of the nonce to be one atomic step. `CommitStore` is
// that contract. `MemoryStore` below satisfies it for a single process only; it is a reference, not a
// deployment (README: unsupported).

export interface CommitRequest {
  /** (recipient identifier, act `iss`, act `jti`). The recipient identifier is never a group identifier. */
  readonly replayKey: readonly [recipient: string, providerDomain: string, type: string, iss: string, jti: string];
  /** Seconds since the epoch: the act's `exp` plus the skew. The key is kept until then. */
  readonly keepUntil: number;
  /** The required nonce to consume, if the relying party requires one. */
  readonly nonce?: string;
  /** The relying party's clock, in seconds. */
  readonly now: number;
}

export interface CommitStore {
  /**
   * Step 5, read only: true if this relying party issued the nonce FOR ACTS and has not consumed it.
   * The interface carries only the nonce's value, so it cannot tell what a nonce was issued for: an
   * implementation that also issues nonces for other uses (a login, a form) MUST keep those apart and answer
   * false for them here and in `commit` (v3.7.0, step 5).
   */
  nonceIsLive(nonce: string): boolean | Promise<boolean>;
  /**
   * Step 7, atomic: if the replay key is absent and the nonce (when given) is live, record the key, consume
   * the nonce and return true. Otherwise change nothing and return false.
   */
  commit(request: CommitRequest): boolean | Promise<boolean>;
}

export class MemoryStore implements CommitStore {
  readonly #replay = new Map<string, number>();
  readonly #liveNonces = new Set<string>();
  /** Counts every state change, so that tests can show that nothing is written before step 7. */
  writes = 0;

  /** The relying party issues a nonce through its own channel and remembers it here. */
  issueNonce(nonce: string): void {
    this.#liveNonces.add(nonce);
    this.writes++;
  }

  nonceIsLive(nonce: string): boolean {
    return this.#liveNonces.has(nonce);
  }

  commit(request: CommitRequest): boolean {
    for (const [key, until] of this.#replay) {
      if (until < request.now) this.#replay.delete(key);
    }
    const key = JSON.stringify(request.replayKey);
    if (this.#replay.has(key)) return false;
    if (request.nonce !== undefined && !this.#liveNonces.has(request.nonce)) return false;
    this.#replay.set(key, request.keepUntil);
    if (request.nonce !== undefined) this.#liveNonces.delete(request.nonce);
    this.writes++;
    return true;
  }

  get replayKeyCount(): number {
    return this.#replay.size;
  }
}
