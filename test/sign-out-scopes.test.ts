// A sign-out of everywhere (`global`, the default), from two sessions of two people: ending those
// of one says nothing of the other's. Here a refresh token is good again after its first use, and a
// session changes its cookies when it is renewed: from one to chunks, or back.
import { describe, it } from "node:test";
import { check, everyPair, routes, signOut } from "./sign-out-harness.ts";

describe("a sign-out of everywhere from two sessions of two people", async () => {
  const shapes = { whole: { after: { size: 3000 } }, chunks: { size: 3000, after: {} } };
  const every = await everyPair(["live", "expired", "dead", "closed"], shapes, true);
  const cases = every.filter((_, i) => i % 2 === 0); // The place of each one is of `states`.
  for (const route of routes) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const { what, sessions, lines } of cases) {
        add(what, await signOut(sessions, lines, route, { scope: "global", again: true }));
      }
    }));
  }
});
