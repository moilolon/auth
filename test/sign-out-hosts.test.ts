// Two hosts of the domain visited in turns, an hour between. Neither sees the cookie the other one has
// for itself alone, so whatever a visit did to a session it takes for left over could sign the visitor
// out of the other host. From no state may that happen, nor may a sign-out miss a session.
import { after, before, describe, it, mock } from "node:test";
import { check } from "./sign-out-harness.ts";
import { browserWith, DASHBOARD, HOME, people, placements, signOutOfBoth, versions, visit } from "./sign-out-hosts-harness.ts";

// The time limit too: what a busy machine takes would sign somebody out.
before(() => mock.timers.enable({ apis: ["Date", "setTimeout"], now: Date.now() }));
after(() => mock.timers.reset());

for (const [whose, user] of Object.entries(people)) {
  describe(`two sessions of ${whose}, and two hosts in turns`, async () => {
    const [whole, chunks] = [await versions(0, user), await versions(3000, user)];
    for (const hosts of [[HOME, DASHBOARD, HOME], [DASHBOARD, HOME, DASHBOARD]]) {
      it(`${hosts[0]} first: nobody has to sign in again, and a sign-out leaves no session valid without an error`, async (t) => {
        await check(t, "states", async (add) => {
          for (const placed of placements) {
            const start = Date.now();
            const jar = browserWith(placed, placed.chunks ? chunks : whole);
            const who: (string | undefined)[] = [];
            for (const host of hosts) {
              const answer = await visit(jar, host)();
              answer.receive();
              who.push(answer.who);
              mock.timers.tick(3700_000);
            }
            const wrong = [who.includes(undefined) ? `nobody: ${who}` : "", await signOutOfBoth(jar)];
            mock.timers.setTime(start);
            add(placed.what, { wrong: wrong.filter(Boolean).join("; ") });
          }
        });
      });
    }
  });
}
