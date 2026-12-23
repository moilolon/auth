// Two hosts of the domain asked for at the same time, as when a browser opens again with a tab of each:
// each one answers with what it saw, and both write the cookie of the domain. The session of the host
// alone that one of them renews is then in no session cookie, and only the copy the visit keeps has it.
import { after, before, describe, it, mock } from "node:test";
import { check } from "./sign-out-harness.ts";
import { browserWith, DASHBOARD, HOME, isBlind, people, placements, signOutOfBoth, versions, visit } from "./sign-out-hosts-harness.ts";

// A visit has no time limit here: what a busy machine takes would sign somebody out.
before(() => mock.timers.enable({ apis: ["setTimeout"] }));
after(() => mock.timers.reset());

for (const [whose, user] of Object.entries(people)) {
  describe(`two sessions of ${whose}, and two hosts asked for at the same time`, async () => {
    const [whole, chunks] = [await versions(0, user), await versions(3000, user)];
    for (const order of ["home answers first", "dashboard answers first", "both together"]) {
      it(`${order}: ${user ? "only where a host is blind has anybody" : "nobody has"} to sign in again, and a sign-out leaves no session valid without an error`, (t) =>
        check(t, "states", async (add) => {
          for (const placed of placements) {
            const jar = browserWith(placed, placed.chunks ? chunks : whole);
            // Both are sent before any answer.
            const [home, dashboard] = [visit(jar, HOME), visit(jar, DASHBOARD)];
            const [first, second] = order.startsWith("dashboard") ? [dashboard, home] : [home, dashboard];
            const answers = order === "both together" ? await Promise.all([home(), dashboard()]) : [await first(), await second()];
            answers.forEach(({ receive }) => receive());
            // Each host still has the visitor, then and when it is asked again.
            const who = answers.map(({ who }) => who);
            for (const host of [HOME, DASHBOARD]) {
              const answer = await visit(jar, host)();
              answer.receive();
              who.push(answer.who);
            }
            // The other session is of somebody else: there is none to go on with.
            const mayBeNobody = user !== undefined && isBlind(placed);
            const wrong = [who.includes(undefined) && !mayBeNobody ? `nobody: ${who}` : "", await signOutOfBoth(jar)];
            add(placed.what, { wrong: wrong.filter(Boolean).join("; ") });
          }
        }));
    }
  });
}
