// A sign-out when the browser also holds a cookie that is no session, planted by another host of
// the domain: one supabase-js throws on, or many that would use up what is tried of the header. The
// real session has to be revoked before the sign-out returns, and nothing may throw: not the
// sign-out, nor (it would fail the test file) what each client does by itself when it is made.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { check, DOMAIN, linesOf, NOTHING, planted, routes, signOut, supabase } from "./sign-out-harness.ts";
import { COOKIE_NAME, SUPABASE_URL } from "./helpers.ts";
import { readableCookies } from "../src/stored-session.ts";

type Cookies = { name: string; value: string }[];
const whole = (value: string): Cookies => [{ name: COOKIE_NAME, value }];
const header = (cookies: Cookies) => cookies.map(({ name, value }) => `${name}=${value}`).join("; ");

const reals = await Promise.all((["live", "expired"] as const).flatMap((kind) =>
  [0, 3000].map((size) => supabase.issue("real", kind, { size }))));

describe("a sign-out beside a cookie supabase-js cannot read", () => {
  for (const route of routes) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const real of reals) {
        for (const [what, value] of Object.entries(planted)) {
          const both = [linesOf(real.cookies, ""), linesOf(whole(value), DOMAIN)];
          const held = `${real.kind}, ${real.cookies.length} cookies`;
          add(`${held}, then ${what}`, await signOut([real], both.flat(), route));
          add(`${what}, then ${held}`, await signOut([real], both.toReversed().flat(), route));
        }
      }
    }));
  }
});

describe("a sign-out when a planted chunk ends the real session in another way", async () => {
  // The first chunk has the two tokens and ends inside the user. JSON keeps the last of a repeated
  // key, so what comes in the second one replaces what the first one says.
  const real = await supabase.issue("real", "live", { size: 3000 });
  const [start, end] = real.cookies;
  const missing = (4 - ((3180 - "base64-".length) % 4)) % 4;
  const ending = (json: string) => (end?.value.slice(0, missing) ?? "") + Buffer.from(json).toString("base64url");
  for (const route of routes) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const extra of ['"user":true', '"user":"x"', `"expires_at":${NOTHING}`, `"expires_at":${Math.floor(Date.now() / 1000) + 9999}`, '"refresh_token":""']) {
        const value = ending(`"}},${extra}}`);
        assert.doesNotThrow(() => JSON.parse(Buffer.from(`${start?.value}${value}`.slice(7), "base64url").toString()));
        for (const cookies of [[...real.cookies, { name: `${COOKIE_NAME}.1`, value }], [start!, { name: `${COOKIE_NAME}.1`, value }, end!]]) {
          add(`${extra}, ${cookies.indexOf(end!) === 1 ? "last" : "before the real one"}`, await signOut([real], [], route, { header: header(cookies) }));
        }
      }
    }));
  }
});

describe("a sign-out from a session among chunks of nothing", () => {
  const chain = (n: number): Cookies => Array.from({ length: n }, (_, i) => ({ name: `${COOKIE_NAME}.${i}`, value: "a" }));
  for (const route of routes) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const real of reals) {
        for (const n of [65, 130]) {
          add(`${real.kind}, ${real.cookies.length} cookies, ${n}`, await signOut([real], [], route, { header: header([...real.cookies, ...whole("x"), ...chain(n)]) }));
        }
      }
    }));
  }

});

describe("a sign-out from a session whose chunks have planted ones of the same names around", async () => {
  // [values planted before and after each chunk of the real one, the size of its user, its chunks]
  const sizes = await Promise.all(([[60, 3000, 2], [16, 8000, 4]] as const).map(async ([values, size, chunks]) => {
    const real = await supabase.issue("real", "live", { size });
    assert.equal(real.cookies.length, chunks);
    const junk = (letter: string) =>
      real.cookies.flatMap(({ name }) => Array.from({ length: values }, (_, i) => ({ name, value: `${letter}${i}` })));
    const cookie = header([...junk("a"), ...real.cookies, ...junk("b")]);
    assert.ok(cookie.length < 16_384); // What Node.js takes.
    return { real, cookie };
  }));
  for (const route of routes) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const { real, cookie } of sizes) add(`${real.cookies.length} chunks`, await signOut([real], [], route, { header: cookie }));
    }));
  }
});

describe("the cookies a client reads", () => {
  it("are the ones of the store when they hold a session supabase-js wrote", async () => {
    const chunked = await supabase.issue("real", "live", { size: 3000 });
    for (const cookies of [reals[0]?.cookies ?? [], chunked.cookies, [], [{ name: "theme", value: "dark" }]]) {
      assert.equal(readableCookies(cookies, SUPABASE_URL), cookies);
    }
  });

  it("have a text that is no JSON for a session it could not use, beside the other cookies", () => {
    for (const value of Object.values(planted)) {
      const [theme, session, ...rest] = readableCookies([{ name: "theme", value: "dark" }, ...whole(value)], SUPABASE_URL);
      assert.deepEqual([theme, session?.name, rest], [{ name: "theme", value: "dark" }, COOKIE_NAME, []]);
      assert.throws(() => JSON.parse(session?.value ?? "{}"));
    }
  });
});
