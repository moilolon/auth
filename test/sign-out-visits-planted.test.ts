// A sign-out after ordinary visits, when another host of the domain has planted a cookie beside the
// real session, or when the tokens are so long that the chunks of two sessions cut them. A visit
// that writes over the real one, or removes it with what it read, must leave it to the sign-out.
import { describe, it } from "node:test";
import { check, DOMAIN, everyPair, linesOf, planted, signOuts, supabase, visitAndSignOut, visits } from "./sign-out-harness.ts";
import { COOKIE_NAME, forge } from "./helpers.ts";

const both = <T>(a: T[], b: T[]): T[][] => [[...a, ...b], [...b, ...a]];
const places = [["", DOMAIN], [DOMAIN, ""]] as const;
const reals = await Promise.all((["live", "expired"] as const).flatMap((kind) =>
  [0, 3000].map((size) => supabase.issue("real", kind, { size }))));

for (const how of Object.keys(visits)) {
  describe(`a sign-out after ${how}`, () => {
    it("beside a cookie that is no session", (t) => check(t, "states", async (add) => {
      for (const real of reals) {
        for (const [what, value] of Object.entries(planted)) {
          for (const [place, other] of [["", DOMAIN], [DOMAIN, ""]] as const) {
            const all = both(linesOf(real.cookies, place), linesOf([{ name: COOKIE_NAME, value }], other));
            for (const [i, lines] of all.entries()) {
              const result = await visitAndSignOut({ sessions: [real], lines }, how, 1);
              add(`${real.kind}, ${real.cookies.length} cookies, ${what}, ${i}`, result);
            }
          }
        }
      }
    }));

    // The forged one says it is the real session. When it is read, its renewal is refused, and all
    // the cookies of the name are removed.
    it("beside a forged session with its session_id", (t) => check(t, "states", async (add) => {
      for (const real of reals) {
        for (const size of [0, 3500]) {
          for (const life of [7200, 30, -30]) {
            const forged = forge(real, life, { size });
            for (const [place, other] of places) {
              for (const [i, lines] of both(linesOf(real.cookies, place), linesOf(forged, other)).entries()) {
                for (const times of [1, 2]) {
                  const what = `${real.kind}, ${real.cookies.length} cookies, ${place || "host"}, forged ${size}, life ${life}, ${i}`;
                  add(`${what}, ${times} times`, await visitAndSignOut({ sessions: [real], lines }, how, times, signOuts[times - 1]));
                }
              }
            }
          }
        }
      }
    }));

    // Two sessions so long that a mix of their chunks is one more to keep. A visit keeps no more
    // than what the browser can send: if a mix is left out, the sign-out says so.
    it("from two sessions with a long access token", async (t) => {
      let told = 0;
      const cases = await everyPair(["live", "expired", "dead"], { whole: {}, "long token": { size: 400, pad: 1500 }, longer: { size: 3000, pad: 2000 } });
      await check(t, "states", async (add) => {
        for (const [i, one] of cases.entries()) {
          const { wrong } = await visitAndSignOut(one, how, 1, signOuts[(i >> 1) % 2]);
          const isTold = wrong.startsWith("error The browser holds more sessions");
          if (isTold) told++;
          add(one.what, { wrong: isTold ? "" : wrong });
        }
      });
      t.diagnostic(`${told} in which every session was revoked and the sign-out said that a mix was left out`);
    });
  });
}
