// A sign-out after ordinary visits: what a page or a route does with the cookies when it only reads
// who is visiting. A visit may write only what the answer to a renewal makes it write; of anything
// else the browser holds, however broken, it must leave every cookie, or no sign-out could revoke
// what they have.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  check,
  DOMAIN,
  everyPair,
  linesOf,
  planted,
  routes,
  signOut,
  supabase,
  visits,
  type Case,
  type Jar,
} from "./sign-out-harness.ts";
import { COOKIE_NAME, SUPABASE_URL } from "./helpers.ts";
import { storedSessions } from "../src/stored-session.ts";

const both = <T>(a: T[], b: T[]): T[][] => [[...a, ...b], [...b, ...a]];
// The sign-out itself is of the other files: here, the two places its request may come from.
const signOuts = routes.filter(({ name }) => name.startsWith("createRouteClient, "));

/** Visits, signs out, and says what was wrong of either. */
async function visitAndSignOut(
  { sessions, lines }: Pick<Case, "sessions" | "lines">,
  how: string,
  times: number,
  route = signOuts[0]!,
) {
  const visit = visits[how]!;
  const wrong: string[] = [];
  let lost = 0;
  const before = async (jar: Jar) => {
    for (let i = 0; i < times; i++) {
      const [had, calls] = [jar.entries(), supabase.calls.length];
      await visit(jar);
      const now = new Map(jar.entries());
      const changed = had.filter(([key, value]) => now.get(key) !== value).map(([key]) => key);
      const renewed = supabase.calls.slice(calls).some(({ url }) => url.includes("/auth/v1/token"));
      if (!renewed && (changed.length > 0 || now.size !== had.length)) wrong.push(`changed with no renewal: ${changed}`);
      // Through `cookies()` nothing says that the one of the host alone is of the session read.
      const ofHost = changed.filter((key) => !key.includes(" ."));
      if (how === "getSession in a route" && ofHost.length > 0) wrong.push(`changed of the host: ${ofHost}`);
    }
    const cookies = jar.entries().map(([key, value]) => ({ name: key.split(" ")[0] ?? "", value }));
    // Held is what one of its tokens can still end: not an expired one whose renewal was spent.
    const spent = supabase.calls.map(({ body }) => (body as { refresh_token?: string } | undefined)?.refresh_token);
    const ids = storedSessions([cookies], SUPABASE_URL)
      .filter(({ exp = 0, refreshToken }) => exp * 1000 > Date.now() || !spent.includes(refreshToken))
      .map(({ id }) => id);
    const held = sessions.filter(({ id }) => ids.includes(id));
    lost += sessions.filter((session) => supabase.valid.has(session.id) && !held.includes(session)).length;
    return held;
  };
  const result = await signOut(sessions, lines, route, { before });
  return { wrong: [...wrong, result.wrong].filter(Boolean).join("; "), lost };
}

it("getSession in a route removes the cookie of the domain of a session that is over, and no other", async () => {
  const over = await supabase.issue("a", "dead");
  let left: string[] = [];
  const before = async (jar: Jar) => {
    await visits["getSession in a route"]!(jar);
    left = jar.names();
    return [];
  };
  const lines = [...linesOf(over.cookies, ""), ...linesOf(over.cookies, DOMAIN)];
  await signOut([over], lines, signOuts[0]!, { before });
  assert.deepEqual(left, [`${COOKIE_NAME} moilolon.com`]);
});

for (const how of Object.keys(visits)) {
  describe(`a sign-out after ${how}`, async () => {
    const shapes = { whole: {}, chunks: { size: 3000 }, "three chunks": { size: 5000 } };
    const cases = await everyPair(["live", "expired", "dead"], shapes);
    const reals = await Promise.all((["live", "expired"] as const).flatMap((kind) =>
      [0, 3000].map((size) => supabase.issue("real", kind, { size }))));

    for (const times of [1, 3]) {
      it(`from every state of two sessions, visited ${times} times`, async (t) => {
        let lost = 0;
        await check(t, "states", async (add) => {
          for (const one of cases) {
            for (const route of signOuts) {
              const result = await visitAndSignOut(one, how, times, route);
              lost += result.lost;
              add(`${one.what}, ${route.name}`, result);
            }
          }
        });
        // The limit of the README: the visit that renews one session, or finds it over, writes over
        // the cookies of the other or removes them.
        t.diagnostic(`${lost} sessions whose cookies a visit removed or wrote over`);
      });
    }

    it("beside a cookie that is no session", (t) => check(t, "states", async (add) => {
      for (const real of reals) {
        for (const [what, value] of Object.entries(planted)) {
          for (const [place, other] of [["", DOMAIN], [DOMAIN, ""]] as const) {
            const all = both(linesOf(real.cookies, place), linesOf([{ name: COOKIE_NAME, value }], other));
            for (const [i, lines] of all.entries()) {
              const result = await visitAndSignOut({ sessions: [real], lines }, how, 1);
              add(`${real.kind}, ${real.cookies.length} cookies, ${what}, ${i}`, result);
            }
          }
        }
      }
    }));
  });

  // The last of each name are the third chunk of one and the first two of the other: together they
  // are no JSON.
  it(`revokes two chunked sessions after ${how}, when what it reads is a mix that is no JSON`, async () => {
    const [a, b] = [await supabase.issue("a", "live", { size: 5000 }), await supabase.issue("b", "live", { size: 3000 })];
    assert.deepEqual([a.cookies.length, b.cookies.length], [3, 2]);
    const lines = [...linesOf(a.cookies, ""), ...linesOf(b.cookies, DOMAIN)];
    assert.deepEqual(await visitAndSignOut({ sessions: [a, b], lines }, how, 1), { wrong: "", lost: 0 });
    assert.deepEqual(supabase.revoked.toSorted(), ["a", "b"]);
  });
}
