// One visit an hour, twenty hours: the session is renewed on each, as Supabase does it (`families`),
// and somebody signs out at the end. What a visit adds to the `Cookie` header stays after it, so here
// it is measured: Node.js refuses a request with more than 16 KB of headers.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MAX_KEPT_LENGTH } from "../src/keep.ts";
import { keptCookiesOf, storedSessions } from "../src/stored-session.ts";
import { check, DOMAIN, everyPair, linesOf, RENEWALS, renewals, supabase, visits } from "./sign-out-harness.ts";
import { SUPABASE_URL } from "./helpers.ts";

const shapes = { whole: {}, "two chunks": { size: 1800 }, "three chunks": { size: 4000 }, "long token": { size: 400, pad: 1500 } };

// What `"of_domain":true,` takes in a session cookie, in base64.
// And `follows`, the mark of the refresh token a renewal was asked with.
const OF_DOMAIN = 24 + 28;
const pairs = await everyPair(["live", "expired"], shapes);
for (const [w, how] of Object.keys(visits).entries()) {
  describe(`${RENEWALS} renewals, one an hour: ${how}`, () => {
    it("from the states of two sessions", async (t) => {
      let most = 0;
      await check(t, "states", async (add) => {
        // A fourth of them for each kind of visit.
        for (const [i, one] of pairs.entries()) {
          if ((i + (i >> 2)) % 4 !== w) continue;
          const result = await renewals(one, how, i);
          most = Math.max(most, ...result.sizes.map((size) => size - result.sizes[0]!));
          add(one.what, result);
        }
      });
      t.diagnostic(`the header grows ${most} characters at most`);
    });

    it("of one session, in one place or, in two versions, in both: nothing is kept but a copy, from the first renewal to the third", (t) =>
      check(t, "states", async (add) => {
        for (const [shape, size] of Object.entries(shapes)) {
          const [older, one] = [await supabase.issue("a", "expired", { ago: 4000, ...size }), await supabase.issue("a", "expired", size)];
          for (const lines of [linesOf(one.cookies, ""), linesOf(one.cookies, DOMAIN), [...linesOf(older.cookies, ""), ...linesOf(one.cookies, DOMAIN)]]) {
            // One of the host alone is written again in the domain, until the next renewal removes it.
            const again = lines.length === one.cookies.length && !lines[0]!.includes("Domain") ? lines.join().length : 0;
            const copy = await keptCookiesOf(storedSessions([one.cookies], SUPABASE_URL)[0]!, SUPABASE_URL);
            const result = await renewals({ sessions: [one], lines }, how, 0, again + OF_DOMAIN + linesOf(copy, "").join("; ").length);
            const [sent, most] = [linesOf(one.cookies, "").join("; ").length, Math.max(...result.sizes.slice(3))];
            const isOne = most <= sent + OF_DOMAIN;
            add(`${shape}, ${lines.length} cookies`, isOne ? result : { wrong: `left with ${most} characters: ${result.sizes}` });
          }
        }
      }));
  });
}

it("the names and the values of what a visit keeps fit in the limit it states", () => assert.equal(MAX_KEPT_LENGTH, 4_000));
