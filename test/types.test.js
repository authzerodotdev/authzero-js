import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import * as sdk from "../src/index.js";

test("the types name what is there", async () => {
  const types = await readFile(new URL("../src/index.d.ts", import.meta.url), "utf8");
  const classes = [...types.matchAll(/^export class (\w+)[^{]*\{([\s\S]*?)^\}/gm)];
  assert.deepEqual(classes.map(([, name]) => name).sort(), Object.keys(sdk).sort());
  for (const [, name, body] of classes) {
    const methods = [...body.matchAll(/^ {2}(\w+)(?:<[^(]*>)?\(/gm)].map((m) => m[1]).filter((m) => m !== "constructor");
    const real = Object.getOwnPropertyNames(sdk[name].prototype).filter((m) => m !== "constructor");
    assert.deepEqual(methods.sort(), real.sort(), name);
  }
});
