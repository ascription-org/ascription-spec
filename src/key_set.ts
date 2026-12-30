// Reading a fetched key set (A.3).
//
// The rule. A key set is refused as a whole only if it is not JSON, is not an object, has a duplicate
// top-level member name, or has no `keys` array. Each entry of `keys` is then read on its own by the strict
// reader. An entry that is not an object, or that the strict reader refuses, is not a key: it is never
// selected, and it does not fail the set. The pinned AAuth draft: a verifier "MUST select the key matching
// `kid` without requiring any other member of the JWKS to be usable" (L:2371).
//
// How it is done, so that a mistake here can refuse a set but cannot make a key:
//
//   1. `JSON.parse` judges the grammar of the whole text. It can only refuse. Nothing it returns is used as
//      a key.
//   2. A small splitter proposes where each top-level member and each entry of `keys` starts and ends. It
//      relies on step 1 for the grammar and tracks only strings and bracket depth.
//   3. Cross-checks. The member names the splitter found are the names `JSON.parse` found; the number of
//      entries is the length of the parsed `keys` array; and each entry's text, parsed, equals the parsed
//      entry at that index. Any disagreement refuses the set.
//   4. `parseStrictJson`, unchanged, reads the text of each entry. It alone decides what a key says.
//
// So a key that is used was read whole by the strict reader from a piece of text whose value is the value
// of an entry of `keys`, as a parser this repository did not write sees it. The comparison is the one
// `JSON.stringify` gives: exact for strings, names and structure; it does not tell a number too large for a
// double from `null`, nor `-0` from `0`. Every member that selects a key or that a signature is checked
// against is a string .

import { isObject, parseStrictJson, type JsonObject } from "./strict_json.ts";

export type KeySetReading = { readonly ok: true; readonly keys: JsonObject[] } | { readonly ok: false; readonly why: string };

class CutError extends Error {}

const isWhitespace = (c: string | undefined): boolean => c === " " || c === "\t" || c === "\n" || c === "\r";

/** Removes JSON whitespace, and nothing else, from both ends. */
function trim(text: string): string {
  let a = 0;
  let b = text.length;
  while (a < b && isWhitespace(text[a])) a++;
  while (b > a && isWhitespace(text[b - 1])) b--;
  return text.slice(a, b);
}

/** The index after the string whose opening quote is at `i`. */
function endOfString(text: string, i: number): number {
  for (let j = i + 1; j < text.length; j++) {
    const c = text[j];
    if (c === "\\") j++;
    else if (c === '"') return j + 1;
  }
  throw new CutError("unterminated string");
}

/**
 * The source text of each top-level item of one array or one object: the elements of an array, or the
 * `name: value` members of an object. The text is assumed to be JSON already (step 1); this tracks only
 * strings and bracket depth, and its answer is a proposal that the caller cross-checks.
 */
export function splitItems(source: string, open: "[" | "{"): string[] {
  const text = trim(source);
  const end = text.length - 1;
  if (end < 1 || text[0] !== open || text[end] !== (open === "[" ? "]" : "}")) throw new CutError("not the expected container");
  const out: string[] = [];
  let depth = 0;
  let start = 1;
  for (let i = 1; i < end; i++) {
    const c = text[i];
    if (c === '"') {
      i = endOfString(text, i) - 1;
      if (i >= end) throw new CutError("a string runs past the container");
    } else if (c === "{" || c === "[") depth++;
    else if (c === "}" || c === "]") {
      depth--;
      if (depth < 0) throw new CutError("unbalanced brackets");
    } else if (c === "," && depth === 0) {
      out.push(trim(text.slice(start, i)));
      start = i + 1;
    }
  }
  if (depth !== 0) throw new CutError("unbalanced brackets");
  const last = trim(text.slice(start, end));
  if (last !== "" || out.length > 0) out.push(last);
  return out;
}

/** One `name: value` member: the name as written (a JSON string) and the source text of the value. */
function splitMember(item: string): [nameToken: string, valueText: string] {
  if (item[0] !== '"') throw new CutError("member name expected");
  const nameEnd = endOfString(item, 0);
  const rest = trim(item.slice(nameEnd));
  if (rest[0] !== ":") throw new CutError("':' expected");
  return [item.slice(0, nameEnd), trim(rest.slice(1))];
}

const DISAGREE = "the cut and the parser disagree";

export function readKeySet(text: string): KeySetReading {
  const no = (why: string): KeySetReading => ({ ok: false, why });

  // 1. Grammar, by the platform's parser.
  let whole: unknown;
  try {
    whole = JSON.parse(text);
  } catch {
    return no("not JSON");
  }
  if (typeof whole !== "object" || whole === null || Array.isArray(whole)) return no("not a JSON object");

  try {
    // 2. The top-level members, as text.
    const members = new Map<string, string>();
    for (const item of splitItems(text, "{")) {
      const [nameToken, valueText] = splitMember(item);
      const name: unknown = JSON.parse(nameToken);
      if (typeof name !== "string") return no(DISAGREE);
      // RFC 7517 section 5 lets a parser reject a set with duplicate member names; with two `keys` members
      // any choice of one would be a guess.
      if (members.has(name)) return no("duplicate member name");
      members.set(name, valueText);
    }
    // 3a. The same member names as the parser found.
    const names = Object.keys(whole);
    if (names.length !== members.size || !names.every((n) => members.has(n))) return no(DISAGREE);

    const keysText = members.get("keys");
    const parsedKeys: unknown = Object.hasOwn(whole, "keys") ? (whole as Record<string, unknown>)["keys"] : undefined;
    if (keysText === undefined || !Array.isArray(parsedKeys)) return no("no keys array");

    // 2. The entries of `keys`, as text. 3b: as many as the parser found. 3c: each one is that entry.
    const pieces = splitItems(keysText, "[");
    if (pieces.length !== parsedKeys.length) return no(DISAGREE);
    for (let i = 0; i < pieces.length; i++) {
      if (JSON.stringify(JSON.parse(pieces[i]!)) !== JSON.stringify(parsedKeys[i])) return no(DISAGREE);
    }

    // 4. Each entry on its own, by the strict reader. What it refuses is not a key.
    const keys: JsonObject[] = [];
    for (const piece of pieces) {
      let value;
      try {
        value = parseStrictJson(piece);
      } catch {
        continue;
      }
      if (isObject(value)) keys.push(value);
    }
    return { ok: true, keys };
  } catch {
    // The splitter could not cut the text, or the platform could not compare a piece (extreme nesting).
    return no("could not be cut into keys");
  }
}
