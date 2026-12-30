import assert from "node:assert/strict";
import { test } from "node:test";
import { JsonError, parseStrictJson, toPlain } from "../src/strict_json.ts";

test("reads ordinary JSON like JSON.parse", () => {
  const text = '{"a":1,"b":[true,false,null,"x\\n\\u00e9",-1.5e2],"c":{"d":{}}, "e" : "" }';
  assert.deepEqual(toPlain(parseStrictJson(text)), { __proto__: null, ...JSON.parse(text), c: { __proto__: null, d: { __proto__: null } } });
});

test("refuses a duplicate member name", () => {
  assert.throws(() => parseStrictJson('{"a":1,"a":2}'), JsonError);
});

test("refuses a duplicate written with an escape", () => {
  assert.throws(() => parseStrictJson('{"a":1,"\\u0061":2}'), JsonError);
});

test("refuses a duplicate in a nested object", () => {
  assert.throws(() => parseStrictJson('{"x":{"a":1,"a":1}}'), JsonError);
});

test("the same name in two different objects is not a duplicate", () => {
  parseStrictJson('{"x":{"a":1},"y":{"a":1}}');
});

test("__proto__ is an ordinary name", () => {
  const v = parseStrictJson('{"__proto__":{"polluted":true}}');
  assert.ok(v instanceof Map && v.has("__proto__"));
  assert.equal(({} as Record<string, unknown>)["polluted"], undefined);
});

for (const bad of ["", "{", '{"a":1,}', "[1,]", "01", "1.", "+1", "'a'", '{"a":1} x', '"\u0001"', '"\\x"', "\uFEFF{}", "NaN", "1e999", '{a:1}', "tru"]) {
  test(`refuses ${JSON.stringify(bad)}`, () => {
    assert.throws(() => parseStrictJson(bad), JsonError);
  });
}

test("refuses nesting beyond the limit", () => {
  assert.throws(() => parseStrictJson("[".repeat(100) + "]".repeat(100)), JsonError);
});
