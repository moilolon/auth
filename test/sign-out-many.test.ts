// A sign-out from many sessions: every one whose token Supabase signed is revoked, up to the 32 that no
// header can hold, and after them the ones it cannot tell, in what is left of those 32. If others stay, it has to say so.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { check, routes, signOut, supabase } from "./sign-out-harness.ts";
import type { HeldSession } from "./helpers.ts";

const header = (sessions: HeldSession[]) =>
  sessions.flatMap(({ cookies }) => cookies).map(({ name, value }) => `${name}=${value}`).join("; ");

describe("a sign-out from many sessions", async () => {
  const all = await Promise.all(Array.from({ length: 12 }, (_, i) => supabase.issue(`${i}`, i % 2 ? "expired" : "live")));
  for (const route of routes) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const n of [2, 8, 9, 10, 12]) {
        // The last is the one that is read: a live one, or one to be renewed.
        for (const sessions of [all.slice(0, n), all.slice(0, n).toReversed()]) {
          add(`${n}, ${sessions.at(-1)?.kind} read`, await signOut(sessions, [], route, { header: header(sessions) }));
        }
      }
    }));
  }

  it("of one person everywhere, or of many people, leaves none", async () => {
    const people = await Promise.all(Array.from({ length: 12 }, (_, i) => supabase.issue(`${i}`, "live", { user: `person ${i}` })));
    for (const sessions of [all, people]) {
      const { wrong, valid } = await signOut([...sessions], [], routes[0]!, { header: header([...sessions]), scope: "global" });
      assert.deepEqual([valid, wrong], [[], ""]);
    }
  });
});
