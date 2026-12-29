// A sign-out when the browser also holds sessions nobody issued: any host under the domain can set
// a cookie. Each one says it is the real session, and most that it expires later, as if the real
// one were what it was before a renewal. The real one has to be revoked all the same.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { check, DOMAIN, linesOf, routes, signOut, supabase } from "./sign-out-harness.ts";
import { keptCookiesOf, storedSessions, type Cookie } from "../src/stored-session.ts"; // After the harness, which loads what Next.js needs first.
import { forge, forgetKeys, SUPABASE_URL, timed, waiting, type HeldSession } from "./helpers.ts";
import { clientWith } from "./visit-harness.ts";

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
      await check(t, "states", async (add) => {
        for (const { what, session } of reals) {
          for (const [shape, size] of shapes) {
            const planted = Array.from({ length: 12 }, (_, n) => forge(session, 7200, { size, n }));
            for (const n of [2, 5, 8, 9, 12]) {
              for (const at of new Set([0, n >> 1, n - 1, n])) {
                const cookies = [...planted.slice(0, at), session.cookies, ...planted.slice(at, n)];
                const { wrong, valid } = await signOut([session], [], route, { header: header(cookies) });
                // Of more than eight nobody signed it asks for eight, and says that there were more.
                const isTold = n > 8 && wrong === "error The browser holds more sessions than one sign-out revokes: some may still be valid";
                add(`${what} after ${at} of ${n} forged ${shape}`, { wrong: isTold && valid.length === 0 ? "" : wrong });
              }
            }
          }
        }
      });
    });
  }
});

describe("a sign-out from more than eight sessions, two of them with a forged copy", () => {
  it("asks for the ones Supabase signed first, so each has all the time however slow it is", async () => {
    const held = await Promise.all([..."abcdefgh"].map((id) => supabase.issue(id, "live")));
    const [read, ...others] = held as [HeldSession, ...HeldSession[]];
    // They say to be issued after the real ones, and to run out after them.
    const iat = Math.floor(Date.now() / 1000) + 60;
    const forged = others.slice(0, 2).map((one, n) => forge(one, 7200, { n, iat }));
    const keep = (cookies: Cookie[]) => keptCookiesOf(storedSessions([cookies], SUPABASE_URL)[0]!, SUPABASE_URL);
    const kept = (await Promise.all([...others.map(({ cookies }) => cookies), ...forged].map(keep))).flat();
    supabase.start(held, "families");
    const answer = async (path: string) => void (path.includes("jwks") || (await waiting(3000)));
    const { client } = clientWith([...kept, ...read.cookies], { answer, fetch: supabase.fetch });
    const { value: { error } } = await timed(async () => {
      await forgetKeys();
      return client.auth.signOut({ scope: "local" });
    });
    assert.deepEqual([[...supabase.valid.keys()], error], [[], null]);
  });
});
