// A sign-out when the browser also holds sessions nobody issued: any host under the domain can set
// a cookie. Each one says it is the real session, and most that it expires later, as if the real
// one were what it was before a renewal. The real one has to be revoked all the same.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { check, DOMAIN, linesOf, routes, signOut, supabase } from "./sign-out-harness.ts";
import { forge } from "./helpers.ts"; // After the harness, which loads what Next.js needs first.

const LONG = 3500; // More than one cookie holds.
const shapes = [["whole", 0], ["chunks", LONG]] as const;
const reals = await Promise.all(
  (["live", "expired"] as const).flatMap((kind) =>
    shapes.map(async ([shape, size]) => ({ what: `${kind} ${shape}`, session: await supabase.issue("real", kind, { size }) })),
  ),
);

describe("a sign-out from a session and a forged one with its session_id", () => {
  for (const route of routes) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const { what, session } of reals) {
        for (const [shape, size] of shapes) {
          for (const life of [7200, -30]) {
            const forged = forge(session, life, { size });
            for (const [place, other] of [["", DOMAIN], [DOMAIN, ""]] as const) {
              const both = [linesOf(session.cookies, place), linesOf(forged, other)];
              for (const [order, lines] of [["before", both], ["after", both.toReversed()]] as const) {
                add(`${what} of the ${place ? "domain" : "host"} ${order} a forged ${shape}, life ${life}`, await signOut([session], lines.flat(), route));
              }
            }
          }
        }
      }
    }));
  }
});

describe("a sign-out from a session among many forged ones", () => {
  const header = (cookies: { name: string; value: string }[][]) =>
    cookies.flat().map(({ name, value }) => `${name}=${value}`).join("; ");
  for (const route of routes.filter(({ first }) => !first)) {
    it(route.name, async (t) => {
      let beyond = 0;
      await check(t, "states", async (add) => {
        for (const { what, session } of reals) {
          for (const [shape, size] of shapes) {
            const planted = Array.from({ length: 12 }, (_, n) => forge(session, 7200, { size, n }));
            for (const n of [2, 5, 8, 9, 12]) {
              for (const at of new Set([0, n >> 1, n - 1, n])) {
                const cookies = [...planted.slice(0, at), session.cookies, ...planted.slice(at, n)];
                const result = await signOut([session], [], route, { header: header(cookies) });
                // Eight are revoked besides the one supabase-js reads, the first ones: of the rest,
                // it says that there were more.
                if (n > 8 && at >= 8 && result.wrong.startsWith("still valid: real; error The browser holds more")) beyond++;
                else add(`${what} after ${at} of ${n} forged ${shape}`, result);
              }
            }
          }
        }
      });
      t.diagnostic(`${beyond} more with the session after the first eight of nine or more, and an error that says so`);
      assert.ok(beyond > 0);
    });
  }
});
