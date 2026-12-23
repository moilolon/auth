// A sign-out after ordinary visits, when another host of the domain has planted a cookie beside the
// real session, or when the tokens are so long that the chunks of two sessions cut them. A visit
// that writes over the real one, or removes it with what it read, must leave it to the sign-out.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { check, DOMAIN, everyPair, linesOf, planted, signOuts, supabase, visitAndSignOut, visits } from "./sign-out-harness.ts";
import { COOKIE_NAME, forge, SUPABASE_URL } from "./helpers.ts";
import { readStoredSession } from "../src/stored-session.ts";

const both = <T>(a: T[], b: T[]): T[][] => [[...a, ...b], [...b, ...a]];
const places = [["", DOMAIN], [DOMAIN, ""]] as const;
const reals = await Promise.all((["live", "expired"] as const).flatMap((kind) =>
  [0, 3000].map((size) => supabase.issue("real", kind, { size }))));

// Sessions whose access token fills the first chunk, each with an older version of it, and the chunk.
const long = await Promise.all((["live", "expired"] as const).map(async (kind) => {
  const size = { pad: 400 };
  const [older, one] = [await supabase.issue("real", "expired", { ago: 4000, ...size }), await supabase.issue("real", kind, size)];
  const chunks = [one, older].map(({ token, cookies }) => {
    const { sub, exp } = JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString());
    const claims = Buffer.from(JSON.stringify({ sub, exp, session_id: "planted" })).toString("base64url");
    const start = `{"access_token":"x.${claims}.x","refresh_token":"x","expires_at":${exp},"x":"`;
    const chunk = { name: `${COOKIE_NAME}.0`, value: `base64-${Buffer.from(start.padEnd(3180, "x")).toString("base64url")}`.slice(0, 3180) };
    const together = readStoredSession([chunk, cookies[1]!], SUPABASE_URL);
    assert.deepEqual([together?.id, together?.exp, together?.refreshToken.startsWith("refresh")], ["planted", together?.expiresAt, true]);
    return chunk;
  });
  return { one, older, chunks };
}));

// An older one written after the planted chunk, in its place, leaves nothing planted.
const isWrittenOver = (order: number[], samePlace: boolean) => samePlace && order.indexOf(2) > order.indexOf(1);

for (const how of Object.keys(visits)) {
  describe(`a sign-out after ${how}`, () => {
    it("beside a cookie that is no session", (t) => check(t, "states", async (add) => {
      for (const real of reals) {
        for (const [what, value] of Object.entries(planted)) {
          for (const [place, other] of [["", DOMAIN], [DOMAIN, ""]] as const) {
            const all = both(linesOf(real.cookies, place), linesOf([{ name: COOKIE_NAME, value }], other));
            for (const [i, lines] of all.entries()) {
              const result = await visitAndSignOut({ sessions: [real], lines }, how, 1, signOuts[0], true);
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
                  add(`${what}, ${times} times`, await visitAndSignOut({ sessions: [real], lines }, how, times, signOuts[times - 1], true));
                }
              }
            }
          }
        }
      }
    }));

    // A first chunk made to go before the second one of the real session, where its refresh token is: it
    // says another session of the same person, that has expired. Asking about it would renew the
    // visitor's own session, or bring back an old token of it, for which Supabase ends it.
    it("beside a first chunk planted before the real refresh token", (t) => check(t, "states", async (add) => {
      for (const [n, { one, older, chunk }] of long.flatMap(({ chunks, ...all }) => chunks.map((chunk) => ({ ...all, chunk }))).entries()) {
        for (const [place, other] of places) {
          for (const olderPlace of [undefined, place, other]) {
            const parts = [linesOf(one.cookies, place), linesOf([chunk], other), ...(olderPlace === undefined ? [] : [linesOf(older.cookies, olderPlace)])];
            for (const [i, lines] of [[0, 1], [1, 0], [0, 1, 2], [1, 0, 2], [2, 0, 1], [2, 1, 0]]
              .filter((order) => order.length === parts.length && !isWrittenOver(order, olderPlace === other)).map((order) => order.map((n) => parts[n]!)).entries()) {
              for (const times of [1, 2]) {
                const what = `chunk ${n}, ${one.kind} of the ${place ? "domain" : "host"}, an older one ${olderPlace ?? "nowhere"}, ${i}, ${times} times`;
                add(what, await visitAndSignOut({ sessions: [one], lines: lines.flat() }, how, times, signOuts[times - 1], true, "families"));
              }
            }
          }
        }
      }
    }));

    // Two sessions so long that a mix of their chunks reads as one more, which is no session: a visit
    // keeps none. It asks nothing about them, so it may keep one that is over.
    it("from two sessions with a long access token", async (t) => {
      const cases = await everyPair(["live", "expired", "dead"], { whole: {}, "long token": { size: 400, pad: 1500 }, longer: { size: 3000, pad: 2000 } });
      await check(t, "states", async (add) => {
        for (const [i, one] of cases.entries()) {
          add(one.what, await visitAndSignOut(one, how, 1, signOuts[(i >> 1) % 2], true));
        }
      });
    });
  });
}
