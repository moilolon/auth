// A sign-out of this browser alone (`local`) from every state it can be in with two sessions of one
// person, in every kind of route. Each session has to be ended by a call of its own.
import { describe, it } from "node:test";
import { check, everyPair, routes, signOut } from "./sign-out-harness.ts";

describe("a sign-out from every state of two sessions", async () => {
  // In one cookie, in chunks, and in chunks that cut the access token.
  const shapes = { whole: {}, chunks: { size: 3000 }, "long token": { size: 3000, pad: 2000 } };
  const cases = await everyPair(["live", "expired", "dead"], shapes);
  for (const route of routes) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const { what, sessions, lines } of cases) add(what, await signOut(sessions, lines, route));
    }));
  }
});
