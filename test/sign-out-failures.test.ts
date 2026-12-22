// A sign-out in which Supabase fails one call, whichever it is: there is an error only if the
// session of that call may still be valid.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { everyPair, routes, signOut } from "./sign-out-harness.ts";

describe("a sign-out when a call fails, from every state of two sessions", async () => {
  // One place for each session is enough, and one route with `proxy.ts`: they change no call.
  const cases = (await everyPair({ whole: {}, chunks: { size: 3000 } })).filter((_, i) => i % 2 === 0);
  for (const route of routes.filter(({ proxy, first, last }) => !proxy || (!first && last === "route"))) {
    it(route.name, async (t) => {
      const wrong: string[] = [];
      let count = 0;
      for (const [i, { what, sessions, lines }] of cases.entries()) {
        // Every call the route makes, one at a time, until there is none left to fail.
        for (let failing = 0, failed = true; failed; failing++) {
          const status = (i + failing) % 2 ? 500 : 429;
          const result = await signOut(sessions, lines, route, failing, status);
          failed = result.failed;
          if (failed) count++;
          if (result.wrong) wrong.push(`${what}, call ${failing} answered ${status}: ${result.wrong}`);
        }
      }
      t.diagnostic(`${count} calls failed, ${wrong.length} wrong`);
      assert.deepEqual(wrong, []);
    });
  }
});
