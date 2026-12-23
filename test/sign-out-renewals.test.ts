// One visit an hour, twenty hours: the session is renewed on each, as Supabase does it (`families`),
// and somebody signs out at the end. What a visit adds to the `Cookie` header stays after it, so here
// it is measured: Node.js refuses a request with more than 16 KB of headers.
import assert from "node:assert/strict";
import { after, before, describe, it, mock } from "node:test";
import { MAX_KEPT_LENGTH } from "../src/client.ts";
import { check, DOMAIN, everyPair, linesOf, RENEWALS, renewals, supabase, visits } from "./sign-out-harness.ts";

before(() => mock.timers.enable({ apis: ["Date"], now: Date.now() }));
after(() => mock.timers.reset());

const shapes = { whole: {}, "two chunks": { size: 1800 }, "three chunks": { size: 4000 }, "long token": { size: 400, pad: 1500 } };

const pairs = await everyPair(["live", "expired"], shapes);
for (const [w, how] of Object.keys(visits).entries()) {
  describe(`${RENEWALS} renewals, one an hour: ${how}`, () => {
    it("from the states of two sessions", async (t) => {
      let [most, signedOut] = [0, 0];
      await check(t, "states", async (add) => {
        // A fourth of them for each kind of visit.
        for (const [i, one] of pairs.entries()) {
          if ((i + (i >> 2)) % 4 !== w) continue;
          const result = await renewals(one, how, i, one.what.includes("long"));
          most = Math.max(most, ...result.sizes.map((size) => size - result.sizes[0]!));
          signedOut = Math.max(signedOut, result.signedOut);
          add(one.what, result);
        }
      });
      t.diagnostic(`the header grows ${most} characters at most, and the visits sign out ${signedOut} times at most`);
    });

    it("of one session, in one place or, in two versions, in both: nothing is kept, ended nor asked", (t) =>
      check(t, "states", async (add) => {
        for (const [shape, size] of Object.entries(shapes)) {
          const [older, one] = [await supabase.issue("a", "expired", { ago: 4000, ...size }), await supabase.issue("a", "expired", size)];
          for (const lines of [linesOf(one.cookies, ""), linesOf(one.cookies, DOMAIN), [...linesOf(older.cookies, ""), ...linesOf(one.cookies, DOMAIN)]]) {
            // One of the host alone is written again in the domain, once, as with a single session always.
            const again = lines.length === one.cookies.length && !lines[0]!.includes("Domain") ? lines.join().length : 0;
            const { wrong, signedOut, asked } = await renewals({ sessions: [one], lines }, how, 0, true, undefined, again);
            add(`${shape}, ${lines.length} cookies`, { wrong: [wrong, signedOut + asked > 0 ? "asked" : ""].filter(Boolean).join("; ") });
          }
        }
      }));
  });
}

it("the names and the values of what a visit keeps fit in the limit it states", () => assert.equal(MAX_KEPT_LENGTH, 4_000));
