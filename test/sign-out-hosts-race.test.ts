// Two hosts of the domain asked for at the same time, as when a browser opens again with a tab of each:
// each one answers with what it saw, and both write the cookie of the domain. The session of the host
// alone that one of them renews is then in no session cookie, and only the copy the visit keeps has it.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { check } from "./sign-out-harness.ts";
import { browserWith, DASHBOARD, HOME, maySendAnOldCopy, ownerOf, people, placements, signOutOfBoth, versions, visit, type Placed } from "./sign-out-hosts-harness.ts";

for (const [whose, user] of Object.entries(people)) {
  describe(`two sessions of ${whose}, and two hosts asked for at the same time`, async () => {
    const [whole, chunks] = [await versions(0, user), await versions(3000, user)];
    for (const order of ["home answers first", "dashboard answers first", "both together"]) {
      it(`${order}: only where a host may send an old copy has anybody to sign in again, and a sign-out leaves no session valid without an error`, (t) =>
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
            const asked = [...(first === home ? [HOME, DASHBOARD] : [DASHBOARD, HOME]), HOME, DASHBOARD];
            const isAnother = asked.some((host, i) => who[i] && who[i] !== (ownerOf(placed, host, placed.chunks ? chunks : whole) ?? who[i]));
            const wrong = [isAnother && !maySendAnOldCopy(placed) ? `another person: ${who}` : "", who.includes(undefined) && !maySendAnOldCopy(placed) ? `nobody: ${who}` : "", await signOutOfBoth(jar)];
            add(placed.what, { wrong: wrong.filter(Boolean).join("; ") });
          }
        }));
    }
  });
}

// The other host has only the copy before the last one, of the domain. Supabase takes it once more, but
// not when the last one has been used by then: so the host that has both sends the one before too.
describe("one session, whose newest copy only one of two hosts has", async () => {
  const all = [await versions(0), await versions(3000)];
  for (const [other, places] of Object.entries({
    dashboard: [[HOME, "a"], ["", "A"]],
    home: [[DASHBOARD, "a"], ["", "A"]],
  } satisfies Record<string, Placed["places"]>)) {
    for (const order of [[HOME, DASHBOARD], [DASHBOARD, HOME]]) {
      it(`${other} has the one before, and ${order[0]} answers first: both have the visitor`, async () => {
        for (const sessions of all) {
          const { A, a } = sessions;
          const jar = browserWith({ what: "", places, chunks: false }, { A: A!, a: a! });
          const who: (string | undefined)[] = [];
          for (const go of order.map((host) => visit(jar, host))) {
            const answer = await go();
            answer.receive();
            who.push(answer.who);
          }
          for (const host of order) {
            const answer = await visit(jar, host)();
            answer.receive();
            who.push(answer.who);
          }
          assert.ok(!who.includes(undefined), String(who));
          assert.equal(await signOutOfBoth(jar), "");
        }
      });
    }
  }
});
