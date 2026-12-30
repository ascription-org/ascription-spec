// A strict JSON reader (RFC 8259) that refuses duplicate member names.
//
// Why it exists: Appendix A.2 of the specification forbids duplicate member names in the bundle and in
// every header and payload. `JSON.parse` keeps the last duplicate silently. Names are compared after
// unescaping, so `"a"` and `"\u0061"` are the same name.
//
// Objects are returned as `Map`s, so that no member name can touch a prototype.

export type Json = null | boolean | number | string | Json[] | JsonObject;
export type JsonObject = Map<string, Json>;

export class JsonError extends Error {}

const MAX_DEPTH = 32;
const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

export function parseStrictJson(text: string): Json {
  let i = 0;

  const fail = (what: string): never => {
    throw new JsonError(`${what} at offset ${i}`);
  };

  const skipWhitespace = (): void => {
    while (i < text.length) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  };

  const readString = (): string => {
    // text[i] is the opening quote
    i++;
    let out = "";
    for (;;) {
      if (i >= text.length) fail("unterminated string");
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        i++;
        // A string with an unpaired surrogate has no UTF-8 bytes, so nothing can be hashed or measured.
        if (!out.isWellFormed()) fail("string with an unpaired surrogate");
        return out;
      }
      if (c < 0x20) fail("control character in string");
      if (c !== 0x5c) {
        out += text[i];
        i++;
        continue;
      }
      i++;
      const e = text[i];
      i++;
      switch (e) {
        case '"': out += '"'; break;
        case "\\": out += "\\"; break;
        case "/": out += "/"; break;
        case "b": out += "\b"; break;
        case "f": out += "\f"; break;
        case "n": out += "\n"; break;
        case "r": out += "\r"; break;
        case "t": out += "\t"; break;
        case "u": {
          const hex = text.slice(i, i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("bad \\u escape");
          out += String.fromCharCode(parseInt(hex, 16));
          i += 4;
          break;
        }
        default:
          fail("bad escape");
      }
    }
  };

  const readValue = (depth: number): Json => {
    if (depth > MAX_DEPTH) fail("nesting too deep");
    skipWhitespace();
    if (i >= text.length) fail("unexpected end");
    const c = text[i];
    if (c === "{") {
      i++;
      const obj: JsonObject = new Map();
      skipWhitespace();
      if (text[i] === "}") {
        i++;
        return obj;
      }
      for (;;) {
        skipWhitespace();
        if (text[i] !== '"') fail("member name expected");
        const name = readString();
        if (obj.has(name)) fail(`duplicate member name ${JSON.stringify(name)}`);
        skipWhitespace();
        if (text[i] !== ":") fail("':' expected");
        i++;
        obj.set(name, readValue(depth + 1));
        skipWhitespace();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "}") {
          i++;
          return obj;
        }
        fail("',' or '}' expected");
      }
    }
    if (c === "[") {
      i++;
      const arr: Json[] = [];
      skipWhitespace();
      if (text[i] === "]") {
        i++;
        return arr;
      }
      for (;;) {
        arr.push(readValue(depth + 1));
        skipWhitespace();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "]") {
          i++;
          return arr;
        }
        fail("',' or ']' expected");
      }
    }
    if (c === '"') return readString();
    if (text.startsWith("true", i)) {
      i += 4;
      return true;
    }
    if (text.startsWith("false", i)) {
      i += 5;
      return false;
    }
    if (text.startsWith("null", i)) {
      i += 4;
      return null;
    }
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(text);
    if (m === null) return fail("value expected");
    i += m[0].length;
    const n = Number(m[0]);
    if (!Number.isFinite(n)) fail("number out of range");
    return n;
  };

  const value = readValue(0);
  skipWhitespace();
  if (i !== text.length) fail("trailing characters");
  return value;
}

export function isObject(v: Json | undefined): v is JsonObject {
  return v instanceof Map;
}

/** Converts a parsed value to plain data (objects without a prototype). For output only. */
export function toPlain(v: Json): unknown {
  if (v instanceof Map) {
    const o: Record<string, unknown> = Object.create(null);
    for (const [k, x] of v) o[k] = toPlain(x);
    return o;
  }
  if (Array.isArray(v)) return v.map(toPlain);
  return v;
}
