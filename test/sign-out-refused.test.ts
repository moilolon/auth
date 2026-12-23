// A renewal Supabase refuses for a reason other than the session, in a visit or in the `proxy.ts` of
// the request that signs out: a hook, a ban, a gateway. The visit writes nothing, as with a 429, and
// the sign-out finds every session and revokes it.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { check, DOMAIN, everyPair, linesOf, routes, signOut, signOuts, supabase, visits, whileRefusing, type Jar } from "./sign-out-harness.ts";
import { COOKIE_NAME, json } from "./helpers.ts";

const refusals: Record<string, () => Response> = {
  "400 with no code": () => json(400, { message: "Bad Request" }),
  "400 invalid_grant": () => json(400, { error: "invalid_grant", error_description: "Invalid Refresh Token" }),
  "400 user_banned": () => json(400, { code: "user_banned", message: "Invalid Refresh Token: User Banned" }),
  "401 of a gateway": () => json(401, { message: "Invalid API key" }),
  "403 of a hook": () => json(403, { code: "unknown", message: "This account may not sign in" }),
  "403 that is no JSON": () => new Response("<h1>Forbidden</h1>", { status: 403 }),
  "404": () => json(404, { message: "no Route matched with those values" }),
  "408": () => json(408, { code: "request_timeout", message: "Timed out" }),
  "422 hook_timeout": () => json(422, { code: "hook_timeout", message: "Failed to reach hook" }),
  "422 hook_timeout, an earlier version": () => Response.json({ code: 422, error_code: "hook_timeout", msg: "No" }, { status: 422 }),
  "a 200 with no session": () => json(200, {}),
  "a 200 that is no JSON": () => new Response("<h1>Hello</h1>"),
};
const kinds = ["live", "expired", "dead"] as const;
const shapes = { whole: {}, chunks: { size: 3000 } };
const all = Object.entries(refusals);
// Each answer comes with a third of the states: they are two things that do not touch each other.
const refusalsOf = (i: number) => all.filter((_, j) => (i + j) % 3 === 0);
const cases = (await everyPair([...kinds], shapes)).filter((_, i) => i % 2 === 0);
// And one session alone, which comes with every answer: nothing but its cookie says that it is there.
const alone = (await Promise.all(Object.entries(shapes).map(async ([shape, size]) => {
  const session = await supabase.issue("alone", "expired", size);
  return ["", DOMAIN].map((place) => ({
    what: `expired ${shape} of the ${place ? "domain" : "host"}, alone`,
    sessions: [session],
    lines: linesOf(session.cookies, place),
  }));
}))).flat();
const states = [
  ...cases.flatMap((one, i) => refusalsOf(i).map(([answer, refusal]) => ({ ...one, i, answer, refusal }))),
  ...alone.flatMap((one, i) => all.map(([answer, refusal]) => ({ ...one, i, answer, refusal }))),
];

describe("a visit whose renewal is refused", { timeout: 300_000 }, () => {
  for (const [how, visit] of Object.entries(visits)) {
    it(`changes no cookie, and a later sign-out revokes every session: ${how}`, (t) => check(t, "states", async (add) => {
      for (const { what, sessions, lines, i, answer, refusal } of states) {
        let wrong = "";
        const before = async (jar: Jar) => {
          const had = jar.entries();
          await whileRefusing(refusal, () => visit(jar));
          try {
            assert.deepEqual(jar.entries(), had);
          } catch {
            wrong = `changed ${jar.names()}`;
          }
        };
        const result = await signOut(sessions, lines, signOuts[i % 2]!, { before });
        add(`${what}, ${answer}`, { wrong: [wrong, result.wrong].filter(Boolean).join("; ") });
      }
    }));
  }
});

describe("a sign-out behind a proxy.ts whose renewal is refused", () => {
  for (const route of routes.filter(({ proxy }) => proxy)) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const { what, sessions, lines, answer, refusal } of states) {
        add(`${what}, ${answer}`, await signOut(sessions, lines, route, { refusal }));
      }
    }));
  }
});

it("a visit whose renewal says that the session is over removes it, and keeps it for a sign-out if its token may be good", async () => {
  const session = await supabase.issue("a", "expired");
  const lines = session.cookies.map(({ name, value }) => `${name}=${value}; Path=/; Domain=.moilolon.com`);
  const codes = ["refresh_token_not_found", "refresh_token_already_used", "session_expired", "session_not_found", "user_not_found"];
  for (const code of codes) {
    // The code as each version of the API gives it.
    for (const refusal of [() => json(400, { code, message: "No" }), () => Response.json({ code: 400, error_code: code }, { status: 400 })]) {
      for (const [how, visit] of Object.entries(visits)) {
        let left = [COOKIE_NAME];
        const before = async (jar: Jar) => {
          await whileRefusing(refusal, () => visit(jar));
          left = jar.names();
        };
        await signOut([session], lines, signOuts[0]!, { before });
        // Of a refresh token that was used Supabase does not say that the session is over.
        const kept = left.filter((name) => name.startsWith(`${COOKIE_NAME}-kept-`));
        assert.deepEqual([left.length, kept.length], code === "refresh_token_already_used" ? [1, 1] : [0, 0], `${code}, ${how}: ${left}`);
      }
    }
  }
});
