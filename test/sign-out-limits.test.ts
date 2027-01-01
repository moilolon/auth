// What a sign-out does where it once could not end a session: with no signing keys, just after the project changes
// them, with more sessions or people than it asked for before, and after a call that failed.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { routes, signOut, supabase } from "./sign-out-harness.ts"; // First: it sets Next.js up.
import { keptCookiesOf, storedSessions, type Cookie } from "../src/stored-session.ts";
import { bodyOf, forge, forgetKeys, giveKeys, json, SUPABASE_URL, timed, waiting, type HeldSession, type TestKey } from "./helpers.ts";
import { clientWith, ofDomain } from "./visit-harness.ts";

const keep = (cookies: Cookie[], short = false) => keptCookiesOf(storedSessions([cookies], SUPABASE_URL)[0]!, SUPABASE_URL, short);
const keysOf = async () => ((await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json()).keys as TestKey["jwk"][]).map((jwk) => ({ jwk }) as TestKey);
const refused = () => json(500, { code: "unexpected_failure", message: "x" });
const refreshIn = (input: unknown, init?: RequestInit) => (String(input).includes("/token") ? JSON.parse(String(init?.body)).refresh_token as string : undefined);

interface Options {
  scope?: "local" | "global";
  /** The keys the process has: none, all of the project's or only the first, which signs most tokens. */
  keys?: "none" | "all" | "the key before";
  /** How long the call for the keys takes, and each other call. */
  keysIn?: number;
  ms?: number;
  /** An answer that is not Supabase's own. */
  answer?: (input: string, init?: RequestInit) => Response | undefined;
}
/** Signs out with a client that sees `sent`, and says what is left at Supabase. */
async function signOutFrom(known: HeldSession[], sent: Cookie[], { scope = "local", keys = "all", keysIn = 0, ms = 0, answer }: Options = {}) {
  const all = await keysOf();
  supabase.start(known, "families");
  let asked = 0;
  const client = () => clientWith(sent, { fetch: async (input, init) => {
    const url = String(input);
    const isKeys = url.endsWith("jwks.json");
    if (isKeys) asked++;
    await waiting(isKeys ? keysIn : ms);
    return answer?.(url, init) ?? supabase.fetch(input, init);
  } }).client;
  const { value: { error }, took } = await timed(async () => {
    await (keys === "none" ? forgetKeys() : giveKeys(...(keys === "all" ? all : all.slice(0, 1))));
    return client().auth.signOut({ scope });
  });
  return { error: error?.message ?? null, valid: [...supabase.valid.keys()].toSorted(), keysAsked: asked, took };
}

describe("a sign-out from a session with a forged copy, in a process with no signing keys", () => {
  it("asks for the keys beside it, so the real copy does not wait for the forged one", async () => {
    const [read, real] = [await supabase.issue("a", "live"), await supabase.issue("b", "live")];
    const forged = forge(real, 7200, { iat: Math.floor(Date.now() / 1000) + 60 });
    const sent = [...(await keep(forged)), ...(await keep(real.cookies)), ...read.cookies];
    const { error, valid } = await signOutFrom([read, real], sent, { keys: "none", keysIn: 100, ms: 3000 });
    assert.deepEqual([error, valid], [null, []]);
  });

  it("does so when the forged one is the one read", async () => {
    const real = await supabase.issue("a", "live");
    const forged = forge(real, 7200, { iat: Math.floor(Date.now() / 1000) + 60 });
    const { error, valid } = await signOutFrom([real], [...(await keep(real.cookies)), ...forged], { keys: "none", keysIn: 100, ms: 3000 });
    assert.deepEqual([error, valid], [null, []]);
  });

  // Once the newest has renewed, the copy before it is two behind, and at its time it would end the session before that one signs out.
  it("sends nothing early that has to be renewed first", async () => {
    const [before, now] = [await supabase.issue("a", "expired", { ago: 700 }), await supabase.issue("a", "expired", { ago: 60 })];
    const device = await supabase.issue("device", "live");
    const forged = forge(now, 7200, { iat: Math.floor(Date.now() / 1000) + 60 });
    const sent = [...(await keep(now.cookies)), ...before.cookies, ...forged];
    const { error, valid } = await signOutFrom([before, now, device], sent, { scope: "global", keys: "none", keysIn: 500, ms: 2200 });
    assert.deepEqual([error, valid], [null, []]);
  });

  // Nothing says then that the copy the real one waits for is not of Supabase, and it may be the newest.
  it("sends nothing early when the other copy names a key nobody publishes", async () => {
    const [read, real] = [await supabase.issue("a", "live"), await supabase.issue("b", "live")];
    const unknown = forge(real, 7200, { iat: Math.floor(Date.now() / 1000) + 60, header: { alg: "ES256", typ: "JWT", kid: "nobody" } });
    const { valid } = await signOutFrom([read, real], [...(await keep(unknown)), ...(await keep(real.cookies)), ...read.cookies], { keys: "none", keysIn: 100, ms: 3000 });
    assert.deepEqual(valid, ["b"]);
  });

  it("asks for no keys about one session with its short copy, which is what a renewal leaves", async () => {
    const [before, now] = [await supabase.issue("a", "expired", { ago: 4000 }), await supabase.issue("a", "live")];
    const { keysAsked, valid } = await signOutFrom([before, now], [...(await keep(before.cookies, true)), ...now.cookies], { keys: "none" });
    assert.deepEqual([keysAsked, valid], [0, []]);
  });
});

describe("a sign-out from more than eight sessions nobody can tell", () => {
  it("asks for all of them, up to 32, and ends every one", async () => {
    const held = await Promise.all([..."abcdefghijklm"].map((id) => supabase.issue(id, "expired")));
    const [read, ...others] = held as [HeldSession, ...HeldSession[]];
    const kept = (await Promise.all(others.map(({ cookies }) => keep(cookies, true)))).flat();
    const { error, valid } = await signOutFrom(held, [...kept, ...read.cookies]);
    assert.deepEqual([error, valid], [null, []]);
  });
});

describe("a sign-out from more than eight people beyond the sessions it ends one by one", () => {
  it("signs every one of them out of everywhere", async () => {
    const many = await Promise.all(Array.from({ length: 45 }, (_, i) => supabase.issue(`person ${i}`, "live", { user: `person ${i}` })));
    const header = many.flatMap(({ cookies }) => cookies).map(({ name, value }) => `${name}=${value}`).join("; ");
    const { wrong, valid, everywhere } = await signOut(many, [], routes[0]!, { header });
    assert.deepEqual([wrong, valid, everywhere.length], ["", [], 12]);
  });
});

describe("a sign-out with a newer copy of the session read whose key the process does not have", () => {
  it("asks for the keys about a newer copy of the session read before it tries the one read again", async () => {
    const copies = [await supabase.issue("a", "expired", { ago: 3700 }), await supabase.issue("a", "expired", { ago: 3690 }), await supabase.issue("a", "expired", { gitHub: true })];
    const device = await supabase.issue("device", "live");
    const seen = new Set<string>();
    // Supabase refuses the first renewal of each refresh token, for no reason of the session.
    const answer = (url: string, init?: RequestInit) => {
      const refresh = refreshIn(url, init);
      if (refresh === undefined || seen.has(refresh)) return undefined;
      seen.add(refresh);
      return refused();
    };
    const sent = [...copies[2]!.cookies, ofDomain(copies[0]!)];
    const { error, valid } = await signOutFrom([...copies, device], sent, { scope: "global", keys: "the key before", answer });
    assert.deepEqual([error, valid], [null, []]);
  });
});

describe("a sign-out with a call that fails once after its renewal", () => {
  it("asks once more with the tokens that renewal gave", async () => {
    const [session, theirs] = [await supabase.issue("a", "live"), await supabase.issue("b", "expired", { user: "someone-else" })];
    let failed = 0;
    const answer = (url: string, init?: RequestInit) => (url.includes("/logout") && supabase.sessionOf(init) === "b" && failed++ === 0 ? refused() : undefined);
    const { error, valid } = await signOutFrom([session, theirs], [...(await keep(theirs.cookies)), ...session.cookies], { answer });
    assert.deepEqual([error, valid, failed], [null, [], 2]);
  });

  it("does the same for the people it signs out of everywhere", async () => {
    const many = await Promise.all(Array.from({ length: 40 }, (_, i) => supabase.issue(`own ${i}`, i % 2 ? "expired" : "live", { life: 3600 - i })));
    const header = many.flatMap(({ cookies }) => cookies).map(({ name, value }) => `${name}=${value}`).join("; ");
    const { fetch } = supabase;
    let failed = 0;
    supabase.fetch = async (input, init) => (String(input).endsWith("logout?scope=global") && failed++ === 0 ? refused() : fetch(input, init));
    try {
      const { wrong, valid } = await signOut(many, [], routes[0]!, { header });
      assert.deepEqual([wrong, valid, failed], ["", [], 2]);
    } finally {
      supabase.fetch = fetch;
    }
  });

  // The tokens the first try had are used by then: the second one has nothing to renew.
  it("asks for a person out of everywhere with the tokens its renewal gave", async () => {
    const many = await Promise.all(Array.from({ length: 40 }, (_, i) => supabase.issue(`own ${i}`, "expired", { ago: 60 + i })));
    const header = many.flatMap(({ cookies }) => cookies).map(({ name, value }) => `${name}=${value}`).join("; ");
    const { fetch } = supabase;
    const renewals: string[] = [];
    let failed = 0;
    supabase.fetch = async (input, init) => {
      const refresh = refreshIn(input, init);
      if (refresh !== undefined) renewals.push(refresh);
      return String(input).endsWith("logout?scope=global") && failed++ === 0 ? refused() : fetch(input, init);
    };
    try {
      const { wrong, valid } = await signOut(many, [], routes[0]!, { header });
      assert.deepEqual([wrong, valid, failed, renewals.length - new Set(renewals).size], ["", [], 2, 0]);
    } finally {
      supabase.fetch = fetch;
    }
  });

  // The sign-out waits five seconds for the sign-in and goes on, and that one is answered when the session read has been
  // signed out and the others have not: so it is a second pass of the sign-out that asks for the new session.
  for (const [what, kind] of [
    ["does the same for the session of a sign-in that came when its own sign-out was over", "live"],
    ["asks for that session with the tokens its renewal gave", "expired"],
  ] as const) it(what, async () => {
    const [read, others] = [await supabase.issue("a", "live"), await Promise.all([..."defghijkl"].map((id) => supabase.issue(id, "expired", { user: `user-of-${id}` })))];
    const session = await supabase.issue("c", kind, { user: "user-of-c" });
    const renewals: string[] = [];
    const kept = (await Promise.all(others.map(({ cookies }) => keep(cookies)))).flat();
    supabase.start([read, ...others], "families");
    let failed = 0;
    const { client } = clientWith([...kept, ...read.cookies], { fetch: async (input, init) => {
      const [url, id, refresh] = [String(input), supabase.sessionOf(init), refreshIn(input, init)];
      if (refresh !== undefined) renewals.push(refresh);
      if (url.includes("grant_type=password")) {
        await waiting(6000);
        supabase.add(session);
        return json(200, bodyOf(session));
      }
      await waiting(url.includes("jwks") ? 0 : id === "a" || id === "c" ? 10 : 2000);
      return id === "c" && url.includes("/logout") && failed++ === 0 ? refused() : supabase.fetch(input, init);
    } });
    const { value: { error } } = await timed(async () => {
      await giveKeys(...(await keysOf()));
      const signed = client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });
      const out = await client.auth.signOut({ scope: "local" });
      await signed;
      return out;
    });
    assert.deepEqual([error?.message ?? null, [...supabase.valid.keys()], failed, renewals.length - new Set(renewals).size], [null, [], 2, 0]);
  });
});

describe("a sign-out from more sessions than get a second try", () => {
  it("asks again for no more than eight of them when every renewal is refused once", async () => {
    const held = await Promise.all(Array.from({ length: 32 }, (_, i) => supabase.issue(`made up ${i}`, "expired")));
    const sent = held.flatMap((session, n) => forge(session, -30, { n }));
    const seen = new Set<string>();
    let calls = 0;
    const all = await keysOf();
    supabase.start([], "families");
    const client = () => clientWith(sent, { fetch: async (input, init) => {
      calls++;
      const refresh = refreshIn(input, init);
      if (refresh === undefined || seen.has(refresh)) return supabase.fetch(input, init);
      seen.add(refresh);
      return refused();
    } }).client;
    await timed(async () => {
      await giveKeys(...all);
      return client().auth.signOut({ scope: "local" });
    });
    // The 31 others, a second try for eight of them, and three calls for the one read.
    assert.equal(calls, 42);
  });

  // The bound is for the ones nobody can tell: each of these has its second try, however many they are.
  it("asks again for every one Supabase signed", async () => {
    const held = await Promise.all([..."abcdefghijklm"].map((id) => supabase.issue(id, "expired")));
    const [read, ...others] = held as [HeldSession, ...HeldSession[]];
    const kept = (await Promise.all(others.map(({ cookies }) => keep(cookies)))).flat();
    const seen = new Set<string>();
    const answer = (url: string, init?: RequestInit) => {
      const refresh = refreshIn(url, init);
      if (refresh === undefined || seen.has(refresh)) return undefined;
      seen.add(refresh);
      return refused();
    };
    const { error, valid } = await signOutFrom(held, [...kept, ...read.cookies], { answer });
    assert.deepEqual([error, valid], [null, []]);
  });
});
