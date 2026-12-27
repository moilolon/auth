// A sign-out from two sessions in chunks: the header does not say which chunks go together.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { check, DOMAIN, linesOf, orders, routes, signOut, supabase, visits } from "./sign-out-harness.ts";

describe("a sign-out from two chunked sessions, in every order of their chunks", () => {
  // Where the first chunk ends decides what a mix of the two holds: all that is before the cut is
  // of one, and the rest of the other. One is some characters longer, so that the cut is not in the
  // same place of both and an `expires_at` may come out with more digits or without its name.
  const cuts = [
    ["in the refresh token", 1355, 0],
    ["in expires_at, which gains or loses a digit", 1374, 1],
    ["in expires_at", 1384, 0],
    ["in the name of expires_at", 1381, 1],
    ["in the signature", 1434, 1],
    ["in the claims, before session_id", 1485, 1],
    ["in the claims, and what they make is no token", 1482, 1],
    ["in the claims, in session_id or before", 1540, 3],
    ["twice, both in the access token", 3300, 0],
  ] as const;
  for (const [where, pad, more] of cuts) {
    it(`cut ${where}`, (t) => check(t, "sign-outs", async (add) => {
      for (const [kind, life, hook] of [
        ["live", 1800, false], ["live", 7200, true], ["expired", 1800, true], ["expired", 7200, false],
      ] as const) {
        const a = await supabase.issue("a", kind, { size: 400, pad, hook });
        const b = await supabase.issue("b", kind, { size: 400, pad: pad + more, life, hook });
        assert.equal(a.cookies.length, pad > 2700 ? 3 : 2);
        for (const [i, lines] of orders(linesOf(a.cookies, ""), linesOf(b.cookies, DOMAIN)).entries()) {
          for (const route of routes.filter(({ first, last }) => !first && last === "route")) {
            add(`${kind}, life ${life}, order ${i}, ${route.name}`, await signOut([a, b], lines, route));
          }
        }
      }
    }));
  }

  // A mix may have the access token of one and the refresh token of the other. Renewed, it is a
  // session of the second: if it is then not signed out, the error is of that one.
  it("cut between the two tokens, when a call fails", (t) => check(t, "calls failed", async (add) => {
    const [a, b] = [
      await supabase.issue("a", "expired", { size: 400, pad: 1384, after: {} }),
      await supabase.issue("b", "expired", { size: 400, pad: 1384, after: {} }),
    ];
    for (const [i, lines] of orders(linesOf(a.cookies, ""), linesOf(b.cookies, DOMAIN)).entries()) {
      for (const route of routes.filter(({ first }) => !first)) {
        for (const again of [false, true]) {
          for (let failing = 0; ; failing++) {
            const result = await signOut([a, b], lines, route, { failing, again });
            if (!result.failed) break;
            add(`order ${i}, ${route.name}, call ${failing}, again ${again}`, result);
          }
        }
      }
    }
  }));

  // As the renewal of a cookie of this host alone leaves it: its chunks beside those for the domain. The
  // mix of both is no session of its own, whatever refresh token it has: another call ended it.
  it("of one session, the older copy beside the newest, when a call fails", (t) => check(t, "calls failed", async (add) => {
    for (const pad of [1384, 1540, 3300, 4400, 5200]) {
      const a = await supabase.issue("a", "expired", { size: 400, pad });
      for (const [how, visit] of Object.entries(visits)) {
        for (const route of routes.filter(({ first, last }) => !first && last === "route")) {
          for (let failing = 0; ; failing++) {
            const result = await signOut([a], linesOf(a.cookies, ""), route, { failing, again: "families", before: async (jar) => void (await visit(jar)) });
            if (!result.failed) break;
            add(`${pad} characters, ${how}, ${route.name}, call ${failing}`, result);
          }
        }
      }
    }
  }));
});
