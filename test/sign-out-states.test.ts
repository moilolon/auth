// A sign-out from every state a browser can be in with two sessions, in every kind of route.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { everyPair, routes, signOut } from "./sign-out-harness.ts";

describe("a sign-out from every state of two sessions", async () => {
  // In one cookie, in chunks, and in chunks that cut the access token.
  const cases = await everyPair({ whole: {}, chunks: { size: 3000 }, "long token": { size: 3000, pad: 2400 } });
  for (const route of routes) {
    it(route.name, async (t) => {
      const wrong: string[] = [];
      for (const { what, sessions, lines } of cases) {
        const result = await signOut(sessions, lines, route);
        if (result.wrong) wrong.push(`${what}: ${result.wrong}`);
      }
      t.diagnostic(`${cases.length} states, ${wrong.length} wrong`);
      assert.deepEqual(wrong, []);
    });
  }
});
