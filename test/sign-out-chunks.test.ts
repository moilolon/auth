// A sign-out from two sessions in chunks: the header does not say which chunks go together.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { DOMAIN, linesOf, routes, signOut, supabase } from "./sign-out-harness.ts";

// Every order that keeps the chunks of each one in theirs.
function orders<T>(a: T[], b: T[]): T[][] {
  const [first, ...restA] = a;
  const [other, ...restB] = b;
  if (first === undefined || other === undefined) return [[...a, ...b]];
  return [...orders(restA, b).map((rest) => [first, ...rest]), ...orders(a, restB).map((rest) => [other, ...rest])];
}

describe("a sign-out from two chunked sessions, in every order of their chunks", () => {
  // Where the first chunk ends decides what a mix of the two holds: all that is before the cut is
  // of one, and the rest of the other. One is some characters longer, so that the cut is not in the
  // same place of both and an `expires_at` may come out with more digits or without its name.
  const cuts = [
    ["in the value of `expires_at`", 1390, 1],
    ["in the name of `expires_at`", 1398, 2],
    ["in the refresh token", 1440, 1],
    ["in the access token", 1700, 0],
    ["in the access token of both, unlike", 1701, 2],
    ["in the access token, twice", 3300, 0],
  ] as const;
  for (const [where, pad, more] of cuts) {
    it(`cut ${where}`, async (t) => {
      const wrong: string[] = [];
      let count = 0;
      for (const kind of ["live", "expired"] as const) {
        for (const life of [1800, 7200]) {
          const a = await supabase.issue("a", kind, { size: 400, pad });
          const b = await supabase.issue("b", kind, { size: 400, pad: pad + more, life });
          assert.equal(a.cookies.length, pad > 3000 ? 3 : 2);
          for (const [i, lines] of orders(linesOf(a, ""), linesOf(b, DOMAIN)).entries()) {
            for (const route of routes.filter(({ first, last }) => !first && last === "route")) {
              count++;
              const result = await signOut([a, b], lines, route);
              if (result.wrong) wrong.push(`${kind}, life ${life}, order ${i}, ${route.name}: ${result.wrong}`);
            }
          }
        }
      }
      t.diagnostic(`${count} sign-outs, ${wrong.length} wrong`);
      assert.deepEqual(wrong, []);
    });
  }
});
