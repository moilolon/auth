// As `sign-out-renewals`, with sessions that are over among them and of two people: what the visitor
// goes on with is then the other one, if it is of the same person.
import { after, before, describe, it, mock } from "node:test";
import { check, everyPair, RENEWALS, renewals, visits } from "./sign-out-harness.ts";

before(() => mock.timers.enable({ apis: ["Date"], now: Date.now() }));
after(() => mock.timers.reset());

const shapes = { whole: {}, "two chunks": { size: 1800 }, "long token": { size: 400, pad: 1500 } };
const [same, apart] = [await everyPair(["live", "expired", "dead"], shapes), await everyPair(["live", "expired", "dead"], shapes, true)];

for (const [w, how] of Object.keys(visits).entries()) {
  describe(`${RENEWALS} renewals, one an hour, of sessions that may be over: ${how}`, () => {
    for (const [people, pairs] of [["one person", same], ["two people", apart]] as const) {
      it(`from the states of two sessions of ${people}`, async (t) => {
        let most = 0;
        await check(t, "states", async (add) => {
          for (const [i, one] of pairs.entries()) {
            if ((i + (i >> 3)) % 8 !== w) continue;
            const result = await renewals(one, how, i);
            most = Math.max(most, ...result.sizes.map((size) => size - result.sizes[0]!));
            add(one.what, result);
          }
        });
        t.diagnostic(`the header grows ${most} characters at most`);
      });
    }
  });
}
