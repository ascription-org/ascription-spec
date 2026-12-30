// Runs the reference verifier over vectors/attribution-check.json and compares each verdict, then runs the
// refused-address check over vectors/refused-addresses.json and the key-set cases of
// vectors/key-set-reading.json.
//
// A case passes when the verdict (valid or invalid) is the expected one and, for a valid act, the record and
// tier are the expected ones (`delegators` and `basis` compared as sets). In this repository the reason code
// of an invalid verdict is compared too, so that a case cannot pass for the wrong reason; another
// implementation should compare verdicts only.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  DocumentCache,
  MemoryStore,
  PinnedKeysError,
  ascriptionFileSource,
  ascriptionPinnedOr,
  pinnedAscriptions,
  pinnedOr,
  fetchProviderKeys,
  isRefusedAddress,
  keyFileSource,
  pinnedKeys,
  tierOf,
  verify,
  type DocumentKind,
  type Network,
  type NetworkRequest,
  type NetworkResponse,
  type ProviderKeySource,
  type Policy,
  type RelyingParty,
  type Verdict,
} from "../src/index.ts";
import { syntheticProofEvaluator, type SyntheticProofState } from "../test/support/synthetic_proof_format.ts";

// The ascription pin of the base case: `operator.example` vouches for its own agents (N19).
const ASCR = pinnedAscriptions({ "operator.example": [{ provider: "operator.example", type: "aauth-1.0-draft-00" }] });

interface Case {
  id: string;
  now: number;
  relyingParty: RelyingParty;
  policy: Policy;
  pinnedKeys: Record<string, unknown[]>;
  ascriptionPins: Record<string, unknown[]>;
  documents: Record<string, { status?: number; body: string }>;
  cachedDocuments: Record<string, { body: string; ageSeconds: number }>;
  proofState: SyntheticProofState;
  issuedNonces: string[];
  /** Issued for another use than acts: deliberately never put into the act store. */
  noncesIssuedForOtherUses?: string[];
  before: string[];
  earlier?: string[];
  bundle: string;
  expect: (
    | { valid: false; reason: string }
    | { valid: true; tier: string; record: { act_digest: string; agent: string; provider: string; ascription: string; type: string; thread?: string; in_reply_to?: string; delegators: Array<{ id: string; basis: string[] }>; verified_at: number } }
  ) & { fetches: string[] };
}

const canonicalDelegators = (d: ReadonlyArray<{ id: string; basis: readonly string[] }>): string =>
  JSON.stringify(d.map((x) => [x.id, [...x.basis].sort()]).sort((a, b) => (String(a[0]) < String(b[0]) ? -1 : 1)));

export async function runCase(c: Case): Promise<{ pass: boolean; got: Verdict; why: string }> {
  const store = new MemoryStore();
  for (const n of c.issuedNonces) store.issueNonce(n);
  // The simulated web: every host resolves to one public address that the rules do not refuse; a URL that the
  // case does not list answers 404. Nothing leaves the process.
  const requested: string[] = [];
  const network: Network = {
    resolve: async () => ["3000::10"],
    request: async (r) => {
      requested.push(`https://${r.host}${r.path}`);
      const d = c.documents[`https://${r.host}${r.path}`];
      return d === undefined ? { status: 404, body: new Uint8Array() } : { status: d.status ?? 200, body: new TextEncoder().encode(d.body) };
    },
  };
  const cache = new DocumentCache({ network, now: () => c.now });
  // The kind of a cached document is read off its URL as the cases write them: the file of N19, a key file, or
  // else a key set.
  const kindOf = (url: string): DocumentKind =>
    url.endsWith("/.well-known/ascription.json") ? "ascription-file" : url.endsWith("/.well-known/aauth-agent.json") ? "key-file" : "key-set";
  for (const [url, d] of Object.entries(c.cachedDocuments)) cache.seedBody(kindOf(url), url, new TextEncoder().encode(d.body), d.ageSeconds);
  const deps = {
    now: () => c.now,
    keys: pinnedOr(pinnedKeys(c.pinnedKeys), keyFileSource(cache)),
    ascriptions: ascriptionPinnedOr(pinnedAscriptions(c.ascriptionPins), ascriptionFileSource(cache)),
    store,
    proofEvaluators: [syntheticProofEvaluator(c.proofState)],
  };
  for (const [i, earlier] of c.before.entries()) {
    const v = await verify(earlier, c.relyingParty, c.policy, deps);
    if (!v.valid) return { pass: false, got: v, why: `the earlier bundle ${i} was not accepted (${v.reason})` };
  }
  for (const e of c.earlier ?? []) await verify(e, c.relyingParty, c.policy, deps);
  const fetchedBefore = requested.length;
  const got = await verify(c.bundle, c.relyingParty, c.policy, deps);
  if (got.valid !== c.expect.valid) return { pass: false, got, why: "verdict differs" };
  const fetches = requested.slice(fetchedBefore);
  if (JSON.stringify(fetches) !== JSON.stringify(c.expect.fetches)) return { pass: false, got, why: `fetched ${JSON.stringify(fetches)}, expected ${JSON.stringify(c.expect.fetches)}` };
  if (!got.valid) {
    const want = (c.expect as { reason: string }).reason;
    return { pass: got.reason === want, got, why: `reason ${got.reason}, expected ${want}` };
  }
  const want = c.expect as Extract<Case["expect"], { valid: true }>;
  const r = got.record;
  const same =
    r.act_digest === want.record.act_digest &&
    r.agent === want.record.agent &&
    r.provider === want.record.provider &&
    r.ascription === want.record.ascription &&
    r.type === want.record.type &&
    r.thread === want.record.thread &&
    r.in_reply_to === want.record.in_reply_to &&
    r.verified_at === want.record.verified_at &&
    Object.keys(r).sort().join() === Object.keys(want.record).sort().join() &&
    canonicalDelegators(r.delegators) === canonicalDelegators(want.record.delegators) &&
    tierOf(r) === want.tier;
  return { pass: same, got, why: same ? "" : "record or tier differs" };
}

export function loadCases(): Case[] {
  const path = fileURLToPath(new URL("../vectors/attribution-check.json", import.meta.url));
  return (JSON.parse(readFileSync(path, "utf8")) as { cases: Case[] }).cases;
}

export interface AddressCase {
  address: string;
  refused: boolean;
  about: string;
}

export function loadAddressCases(): AddressCase[] {
  const path = fileURLToPath(new URL("../vectors/refused-addresses.json", import.meta.url));
  return (JSON.parse(readFileSync(path, "utf8")) as { cases: AddressCase[] }).cases;
}

type ExpectedVerdict = { valid: true } | { valid: false; reason: string };

export interface KeySetCase {
  id: string;
  about: string;
  keySet?: string;
  keySetBase64url?: string;
  expect: { set: "refused" } | { set: "read"; keys: number };
  verdict: ExpectedVerdict;
}

export interface PinnedListCase {
  id: string;
  about: string;
  entries: unknown[];
  configuration: "accepted" | "refused";
  verdict?: ExpectedVerdict;
}

export interface KeySetVectors {
  base: { issuer: string; now: number; relyingParty: RelyingParty; policy: Policy; bundle: string; keyFile: string };
  cases: KeySetCase[];
  pinned: PinnedListCase[];
}

export function loadKeySetVectors(): KeySetVectors {
  const path = fileURLToPath(new URL("../vectors/key-set-reading.json", import.meta.url));
  return JSON.parse(readFileSync(path, "utf8")) as KeySetVectors;
}

// A simulated network for the key-set cases: one host, two documents. Nothing here opens a socket. The
// address is in 3000::/5, space that IANA holds and has given to no registry, so it is nobody's.
class TwoDocuments implements Network {
  readonly routes: Map<string, Uint8Array>;
  constructor(routes: Map<string, Uint8Array>) {
    this.routes = routes;
  }
  async resolve(): Promise<readonly string[]> {
    return ["3000::10"];
  }
  async request(r: NetworkRequest): Promise<NetworkResponse> {
    const body = this.routes.get(`${r.host}${r.path}`);
    return body === undefined ? { status: 404, body: new Uint8Array() } : { status: 200, body };
  }
}

const sameVerdict = (got: Verdict, want: ExpectedVerdict): boolean =>
  got.valid === want.valid && (got.valid || (want as { reason: string }).reason === got.reason);

const checkBase = (v: KeySetVectors, keys: ProviderKeySource): Promise<Verdict> =>
  verify(v.base.bundle, v.base.relyingParty, v.base.policy, { now: () => v.base.now, keys, ascriptions: ASCR, store: new MemoryStore() });

/** One fetched case: what reading the key set gives, and the verdict on the base bundle. Empty string: pass. */
export async function runKeySetCase(v: KeySetVectors, c: KeySetCase): Promise<string> {
  const host = new URL(v.base.issuer).host;
  const body = c.keySet !== undefined ? new TextEncoder().encode(c.keySet) : new Uint8Array(Buffer.from(c.keySetBase64url ?? "", "base64url"));
  const network = (): Network =>
    new TwoDocuments(
      new Map([
        [`${host}/.well-known/aauth-agent.json`, new TextEncoder().encode(v.base.keyFile)],
        [`${host}/.well-known/jwks.json`, body],
      ]),
    );
  const set = await fetchProviderKeys(v.base.issuer, network());
  const got = set.ok ? `read, ${set.keys.length} key(s)` : `refused (${set.why})`;
  const want = c.expect.set === "read" ? `read, ${c.expect.keys} key(s)` : "refused";
  if (set.ok !== (c.expect.set === "read") || (set.ok && c.expect.set === "read" && set.keys.length !== c.expect.keys)) {
    return `the set is ${got}, expected ${want}`;
  }
  const verdict = await checkBase(v, keyFileSource({ network: network(), now: () => v.base.now }));
  return sameVerdict(verdict, c.verdict) ? "" : `verdict ${JSON.stringify(verdict.valid ? { valid: true } : verdict)}, expected ${JSON.stringify(c.verdict)}`;
}

/** One pinned case: whether the list is refused at configuration and, if not, the verdict. Empty string: pass. */
export async function runPinnedListCase(v: KeySetVectors, c: PinnedListCase): Promise<string> {
  let source: ProviderKeySource;
  try {
    source = pinnedKeys({ [v.base.issuer]: c.entries });
  } catch (e) {
    if (!(e instanceof PinnedKeysError)) return `configuration threw ${(e as Error).constructor.name}, not PinnedKeysError`;
    return c.configuration === "refused" ? "" : `refused at configuration (${e.message}), expected accepted`;
  }
  if (c.configuration === "refused") return "accepted at configuration, expected refused";
  if (c.verdict === undefined) return "an accepted list needs an expected verdict";
  const verdict = await checkBase(v, source);
  return sameVerdict(verdict, c.verdict) ? "" : `verdict ${JSON.stringify(verdict.valid ? { valid: true } : verdict)}, expected ${JSON.stringify(c.verdict)}`;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const cases = loadCases();
  let failed = 0;
  let valid = 0;
  for (const c of cases) {
    const r = await runCase(c);
    if (c.expect.valid) valid++;
    if (!r.pass) {
      failed++;
      console.log(`FAIL ${c.id}: ${r.why}; got ${JSON.stringify(r.got)}`);
    }
  }
  if (failed > 0) {
    console.log(`FAIL: ${failed} of ${cases.length} cases`);
    process.exit(1);
  }
  console.log(`PASS: ${cases.length} cases (${valid} valid, ${cases.length - valid} invalid) give the expected verdict`);

  const addressCases = loadAddressCases();
  let wrong = 0;
  for (const c of addressCases) {
    const got = isRefusedAddress(c.address);
    if (got !== c.refused) {
      wrong++;
      console.log(`FAIL address ${JSON.stringify(c.address)}: ${got ? "refused" : "accepted"}, expected ${c.refused ? "refused" : "accepted"} (${c.about})`);
    }
  }
  if (wrong > 0) {
    console.log(`FAIL: ${wrong} of ${addressCases.length} addresses`);
    process.exit(1);
  }
  const refusedCount = addressCases.filter((c) => c.refused).length;
  console.log(`PASS: ${addressCases.length} addresses (${refusedCount} refused, ${addressCases.length - refusedCount} accepted) give the expected answer`);

  const keySets = loadKeySetVectors();
  let bad = 0;
  for (const c of keySets.cases) {
    const why = await runKeySetCase(keySets, c);
    if (why !== "") {
      bad++;
      console.log(`FAIL key set ${c.id}: ${why}`);
    }
  }
  for (const c of keySets.pinned) {
    const why = await runPinnedListCase(keySets, c);
    if (why !== "") {
      bad++;
      console.log(`FAIL pinned list ${c.id}: ${why}`);
    }
  }
  if (bad > 0) {
    console.log(`FAIL: ${bad} of ${keySets.cases.length + keySets.pinned.length} key-set cases`);
    process.exit(1);
  }
  const whole = keySets.cases.filter((c) => c.expect.set === "refused").length;
  const pinRefused = keySets.pinned.filter((c) => c.configuration === "refused").length;
  console.log(
    `PASS: ${keySets.cases.length} key sets (${keySets.cases.length - whole} read, ${whole} refused as a whole) and ${keySets.pinned.length} pinned lists (${pinRefused} refused at configuration) give the expected answer`,
  );
}
