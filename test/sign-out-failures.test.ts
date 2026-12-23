// A sign-out in which Supabase fails one call, or refuses it for no reason of the session, whichever
// it is: there is an error only if the session of that call may still be valid.
import { describe, it } from "node:test";
import { check, everyPair, routes, signOut } from "./sign-out-harness.ts";

describe("a sign-out when a call fails, from every state of two sessions", async () => {
  // One place for each session is enough, and one route with `proxy.ts`: they change no call.
  const every = await everyPair(["live", "expired", "dead"], { whole: {}, chunks: { size: 3000 } });
  const cases = every.filter((_, i) => i % 2 === 0);
  for (const route of routes.filter(({ proxy, first, last }) => !proxy || (!first && last === "route"))) {
    for (const scope of ["local", "global"] as const) {
      it(`${route.name}, ${scope}`, (t) => check(t, "calls failed", async (add) => {
        for (const [i, { what, sessions, lines }] of cases.entries()) {
          // Every call the route makes, one at a time, until there is none left to fail.
          for (let failing = 0; ; failing++) {
            const status = [429, 401, 500, 403, 0, 404][(i + failing) % 6];
            const result = await signOut(sessions, lines, route, { scope, failing, status, again: scope === "global" });
            if (!result.failed) break;
            add(`${what}, call ${failing} answered ${status}`, result);
          }
        }
      }));
    }
  }
});
