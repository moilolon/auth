// A sign-out from more sessions than one revokes: the one the client reads and eight more. The rest
// stay valid, and it has to say so.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { check, routes, signOut, supabase } from "./sign-out-harness.ts";
import type { HeldSession } from "./helpers.ts";

const TOLD = "error The browser holds more sessions than one sign-out revokes: some may still be valid";
const header = (sessions: HeldSession[]) =>
  sessions.flatMap(({ cookies }) => cookies).map(({ name, value }) => `${name}=${value}`).join("; ");

describe("a sign-out from many sessions", async () => {
  const all = await Promise.all(Array.from({ length: 12 }, (_, i) => supabase.issue(`${i}`, i % 2 ? "expired" : "live")));
  for (const route of routes) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const n of [2, 8, 9, 10, 12]) {
        // The last is the one that is read: a live one, or one to be renewed.
        for (const sessions of [all.slice(0, n), all.slice(0, n).toReversed()]) {
          const { wrong, valid } = await signOut(sessions, [], route, { header: header(sessions) });
          const left = valid.length > 0 ? `still valid: ${valid}; ${TOLD}` : "";
          // Behind `proxy.ts`, or after another client, one more is what the renewed one was.
          const most = n <= 9 ? 0 : n - 8;
          add(`${n}, ${sessions.at(-1)?.kind} read`, { wrong: wrong === left && valid.length <= most ? "" : `${valid.length} valid, ${wrong}` });
        }
      }
    }));
  }

  it("of one person everywhere says nothing, as one call ends them all; of many people, says so", async () => {
    const people = await Promise.all(Array.from({ length: 12 }, (_, i) => supabase.issue(`${i}`, "live", { user: `person ${i}` })));
    for (const [sessions, left] of [[all, []], [people, ["8", "9", "10"]]] as const) {
      const { wrong, valid } = await signOut([...sessions], [], routes[0]!, { header: header([...sessions]), scope: "global" });
      assert.deepEqual([valid, wrong], [left, left.length > 0 ? `still valid: ${left}; ${TOLD}` : ""]);
    }
  });
});
