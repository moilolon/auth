// As `sign-out-renewals`, when the visits have to keep the other session: Supabase fails what they ask
// about it, or they may not ask. The header then has one more cookie, and never more than its limit.
import { after, before, describe, it, mock } from "node:test";
import { check, everyPair, RENEWALS, renewals, visits } from "./sign-out-harness.ts";
import { json } from "./helpers.ts";

before(() => mock.timers.enable({ apis: ["Date"], now: Date.now() }));
after(() => mock.timers.reset());

const failures = [
  () => json(429, { code: "over_request_rate_limit" }),
  () => json(500, {}),
  () => json(403, { code: "unknown", message: "A hook says no" }),
  (): Response => { throw new TypeError("fetch failed"); },
];
const shapes = { whole: {}, "two chunks": { size: 1800 }, "long token": { size: 400, pad: 1500 } };
const [same, apart] = [await everyPair(["live", "expired", "dead"], shapes), await everyPair(["live", "expired", "dead"], shapes, true)];

for (const [w, how] of Object.keys(visits).entries()) {
  describe(`${RENEWALS} renewals, one an hour, when the other session is kept: ${how}`, () => {
    for (const [people, pairs] of [["one person", same], ["two people", apart]] as const) {
      it(`from the states of two sessions of ${people}`, async (t) => {
        let most = 0;
        await check(t, "states", async (add) => {
          for (const [i, one] of pairs.entries()) {
            if ((i + (i >> 3)) % 8 !== w) continue;
            // Those of two people are kept with nothing failing.
            const result = await renewals(one, how, i, true, people === "one person" ? failures[(i >> 3) % 4] : undefined);
            most = Math.max(most, ...result.sizes.map((size) => size - result.sizes[0]!));
            add(one.what, result);
          }
        });
        t.diagnostic(`the header grows ${most} characters at most`);
      });
    }
  });
}
