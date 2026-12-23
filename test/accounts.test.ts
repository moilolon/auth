// Who the visitor is when a browser holds sessions of two people, or some that are over: a visit never
// goes on with somebody else, nor with a session Supabase has ended. Each host may have a session cookie
// of its own, from before the domain was set, which the others do not see.
import assert from "node:assert/strict";
import { describe, it, mock } from "node:test";
import { check, DOMAIN, linesOf, supabase } from "./sign-out-harness.ts"; // First: it sets Next.js up.
import { browserWith, DASHBOARD, HOME, signOutOfBoth, versions, visit as visitHost } from "./sign-out-hosts-harness.ts";
import { browserJar, COOKIE_NAME, forge, json, SOMEONE, type HeldSession, type SessionOptions } from "./helpers.ts";

const Q = "user-of-b";
const HOUR = 3700_000;

/** Visits the hosts in turns, an hour between, and returns who each one shows. */
async function visits(jar: ReturnType<typeof browserJar>, hosts: string[], times: number, before?: (visit: number) => void) {
  const start = Date.now();
  const who: Record<string, (string | undefined)[]> = Object.fromEntries(hosts.map((host) => [host, []]));
  for (let i = 0; i < times; i++) {
    const host = hosts[i % hosts.length]!;
    before?.(i);
    const answer = await visitHost(jar, host)();
    answer.receive();
    who[host]!.push(answer.who);
    mock.timers.tick(HOUR);
  }
  mock.timers.setTime(start);
  return who;
}

describe("two people, each in the cookie of its own host", () => {
  const five = (user: string) => Array.from({ length: 5 }, () => user);
  for (const [what, size] of [["whole", 0], ["in chunks", 3000]] as const) {
    it(`${what}: over ten visits neither host changes person, and a sign-out ends both`, async (t) => check(t, "states", async (add) => {
      const [ofP, ofQ] = [await versions(size, SOMEONE), await versions(size, Q)];
      const sessions = { a: ofP.a!, b: ofQ.b! };
      for (const ofDomain of ["a", "b"]) {
        for (const hosts of [[DASHBOARD, HOME], [HOME, DASHBOARD]]) {
          const name = `${ofDomain} of the domain, ${hosts[0]} first`;
          const jar = browserWith({ what: name, places: [["", ofDomain], [HOME, "a"], [DASHBOARD, "b"]], chunks: false }, sessions);
          const who = await visits(jar, hosts, 10);
          const isSame = JSON.stringify([who[HOME], who[DASHBOARD]]) === JSON.stringify([five(SOMEONE), five(Q)]);
          add(name, { wrong: isSame ? await signOutOfBoth(jar) : `home ${who[HOME]}, dashboard ${who[DASHBOARD]}` });
        }
      }
    }));
  }

  // The chunks of the shorter one are put together with the last ones of the longer one, and the cookie of
  // the host alone reads as nothing.
  it("in chunks that mix: the host goes on with its own and leaves the other one to the domain", async () => {
    const [ofP, ofQ] = [await versions(3000, SOMEONE), await versions(6000, Q)];
    const sessions = { a: ofP.a!, b: ofQ.b! };
    const jar = browserWith({ what: "", places: [["", "a"], [HOME, "a"], [DASHBOARD, "b"]], chunks: true }, sessions);
    const who = await visits(jar, [DASHBOARD, HOME], 10);
    assert.deepEqual([who[HOME], who[DASHBOARD]], [five(SOMEONE), five(Q)]);
    assert.equal(await signOutOfBoth(jar), "");
  });

  it("the id left on the host is of no use once that person has no session there", async () => {
    const [ofP, ofQ] = [await versions(0, SOMEONE), await versions(0, Q)];
    const jar = browserWith({ what: "", places: [["", "b"], [HOME, "a"], [DASHBOARD, "b"]], chunks: false }, { a: ofP.a!, b: ofQ.b! });
    const who = await visits(jar, [HOME, DASHBOARD], 8, (i) => {
      if (i !== 4) return;
      assert.ok(jar.names().includes(`${COOKIE_NAME}-person ${HOME}`), String(jar.names()));
      supabase.valid.delete("a"); // P signs out from another device.
    });
    // The visit that finds it over is of nobody, and then the host has only the one of the domain.
    assert.deepEqual([who[HOME], who[DASHBOARD]], [[SOMEONE, SOMEONE, undefined, Q], [Q, Q, Q, Q]]);
    assert.ok(!jar.names().includes(`${COOKIE_NAME}-person ${HOME}`), String(jar.names()));
    assert.equal(await signOutOfBoth(jar), "");
  });

  it("a forged cookie of the domain, read before the others, does not make the host change person", async () => {
    // Whole, so it is read before the chunks of the two real ones.
    const [a, b] = [await supabase.issue("a", "live", { size: 3000 }), await supabase.issue("b", "live", { size: 3000, user: Q, life: 3500 })];
    for (const [first, last, who] of [[a, b, Q], [b, a, SOMEONE]] as const) {
      supabase.start([a, b], "families");
      globalThis.fetch = supabase.fetch;
      const jar = browserJar(HOME);
      jar.receive([...linesOf(first.cookies, DOMAIN), ...linesOf(last.cookies, ""), ...linesOf(forge(a, -60), DOMAIN)]);
      assert.deepEqual((await visits(jar, [HOME], 4))[HOME], [who, who, who, who]);
    }
  });

  // Whoever can write it can write a session, which does more.
  it("an id planted on the host chooses only among the sessions the browser has", async () => {
    const live = await supabase.issue("a", "live");
    for (const planted of ["nobody", Q, "%", "x".repeat(3000)]) {
      supabase.start([live], "families");
      globalThis.fetch = supabase.fetch;
      const jar = browserJar(HOME);
      jar.receive([...linesOf(live.cookies, DOMAIN), `${COOKIE_NAME}-person=${planted}; Path=/`]);
      const answer = await visitHost(jar, HOME)();
      assert.equal(answer.who, SOMEONE, planted.slice(0, 9));
    }
  });
});

describe("a session that is over and another one with a token that is still good", () => {
  const places = { "in the cookie of the host": "host", kept: "kept" };
  // `a` is read, expired. `b` has a token that would be good for almost an hour.
  const browser = async (where: string, others: HeldSession[], over: string[], read: SessionOptions = {}) => {
    const a = await supabase.issue("a", "expired", read);
    supabase.start([...others, a], "families");
    for (const id of over) supabase.valid.delete(id);
    globalThis.fetch = supabase.fetch;
    const jar = browserJar(HOME);
    for (const [i, one] of others.entries()) {
      const { refresh_token } = JSON.parse(Buffer.from(one.cookies[0]!.value.slice(7), "base64url").toString());
      if (where === "host" && i === 0) jar.receive(linesOf(one.cookies, ""));
      else jar.receive([`${COOKIE_NAME}-kept-${`${i}`.repeat(16)}=${one.token}.${refresh_token}; Path=/${DOMAIN}`]);
    }
    jar.receive(linesOf(a.cookies, DOMAIN));
    return jar;
  };
  for (const [what, where] of Object.entries(places)) {
    it(`${what}: is nobody at once when the person signed out everywhere from another device`, async () => {
      const jar = await browser(where, [await supabase.issue("b", "live")], ["a", "b"]);
      const { [HOME]: who } = await visits(jar, [HOME], 2);
      assert.deepEqual(who, [undefined, undefined]);
    });
    it(`${what}: is the next one of that person when only the newest is over too`, async () => {
      const [b, c] = [await supabase.issue("b", "live"), await supabase.issue("c", "live", { life: 3000 })];
      const jar = await browser(where, [b, c], ["a", "b"]);
      const answer = await visitHost(jar, HOME)();
      answer.receive();
      assert.equal(answer.who, SOMEONE);
      assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname.split("/").at(-1)).filter((path) => path !== "jwks.json"), ["token", "user", "user"]);
      assert.ok(supabase.valid.has("c"));
    });
  }
  it("is unknown, and the cookies stay, when Supabase does not say of the other one", async () => {
    const jar = await browser("host", [await supabase.issue("b", "live")], ["a"]);
    const had = jar.header();
    globalThis.fetch = async (input, init) => (String(input).endsWith("/user") ? json(500, {}) : supabase.fetch(input, init));
    const answer = await visitHost(jar, HOME)();
    answer.receive();
    assert.deepEqual([answer.who, jar.header()], [undefined, had]);
  });

  it("read with the id a sign-out left, never gives way to somebody else", async () => {
    for (const [user, who] of [[Q, undefined], [SOMEONE, SOMEONE]] as const) {
      const [a, b] = [await supabase.issue("a", "live"), await supabase.issue("b", "live", { user })];
      supabase.start([a, b], "families");
      supabase.valid.delete("a");
      globalThis.fetch = supabase.fetch;
      const jar = browserJar(HOME);
      jar.receive([...linesOf(b.cookies, ""), ...linesOf(a.cookies, DOMAIN), `${COOKIE_NAME}-signed-out=a; Path=/${DOMAIN}`]);
      assert.equal((await visitHost(jar, HOME)()).who, who);
    }
  });
});

// A project may take a key away while the sessions it signed are still good: a renewal gives a token of
// the new one.
it("a session whose signing key is no longer published is renewed, and does not give way to somebody else", async () => {
  const { sessionsAtSupabase } = await import("./helpers.ts");
  const before = await sessionsAtSupabase(); // Another key.
  const a = await before.issue("a", "expired");
  const b = await supabase.issue("b", "expired", { user: Q });
  supabase.start([await supabase.issue("a", "expired"), b], "families");
  const renewed = await supabase.issue("a", "live");
  const session = JSON.parse(Buffer.from(renewed.cookies[0]!.value.slice(7), "base64url").toString());
  const { refresh_token } = JSON.parse(Buffer.from(a.cookies[0]!.value.slice(7), "base64url").toString());
  const sent: string[] = [];
  globalThis.fetch = async (input, init) => {
    if (!String(input).includes("/token")) return supabase.fetch(input, init);
    sent.push(JSON.parse(String(init?.body)).refresh_token);
    return sent.at(-1) === refresh_token ? json(200, session) : supabase.fetch(input, init);
  };
  const jar = browserJar(HOME);
  jar.receive([...linesOf(b.cookies, ""), ...linesOf(a.cookies, DOMAIN)]);
  const answer = await visitHost(jar, HOME)();
  assert.deepEqual([answer.who, sent[0]], [SOMEONE, refresh_token]);
});
