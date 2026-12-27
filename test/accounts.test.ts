// Who the visitor is when a browser holds sessions of two people, or some that are over: a visit never
// goes on with somebody else, nor with a session Supabase has ended. Each host may have a session cookie
// of its own, from before the domain was set, which the others do not see.
import assert from "node:assert/strict";
import { describe, it, mock, type TestContext } from "node:test";
import { check, DOMAIN, inRoute, linesOf, supabase } from "./sign-out-harness.ts"; // First: it sets Next.js up.
import { browserWith, DASHBOARD, HOME, signIn, signOutOf, signOutOfBoth, versions, visit as visitHost, withPassword } from "./sign-out-hosts-harness.ts";
import { NextRequest } from "next/server.js";
import { createRouteClient } from "../src/next.ts";
import { readStoredSession } from "../src/stored-session.ts";
import { bodyOf, browserJar, COOKIE_NAME, forge, json, SOMEONE, SUPABASE_URL, timed, withClock, withNoKeys, type HeldSession, type SessionOptions } from "./helpers.ts";

const Q = "user-of-b";
const HOUR = 3700_000;

/** The session in the session cookies of a browser with one of each name. */
const sessionIn = (jar: ReturnType<typeof browserJar>) =>
  readStoredSession(jar.entries().map(([key, value]) => ({ name: key.split(" ")[0]!, value })), SUPABASE_URL);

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

  // The kept one of the same person is newer, and would be written over the one of the host, which nobody keeps.
  it("in chunks that mix: the host goes on with its own, and not with a kept one of the same person", async (t) => check(t, "states", async (add) => {
    for (const hosts of [[DASHBOARD, HOME], [HOME, DASHBOARD]]) for (const size of [3000, 3800]) for (const kind of ["expired", "live"] as const) {
      const [own, kept] = [await supabase.issue("a", kind, { size: 6000, life: 3500, ago: 75 }), await supabase.issue("c", kind, { size })];
      const theirs = await supabase.issue("b", kind, { size, user: Q });
      supabase.start([own, theirs, kept], "families");
      globalThis.fetch = supabase.fetch;
      const jar = browserJar(HOME);
      jar.receive(linesOf(own.cookies, ""), HOME);
      jar.receive(linesOf(kept.cookies, ""), DASHBOARD);
      jar.receive(linesOf(theirs.cookies, DOMAIN));
      const read: (string | undefined)[] = [];
      await visits(jar, hosts, 6, () => void read.push(readStoredSession(jar.entries().filter(([key]) => key.endsWith(` ${HOME}`)).map(([key, value]) => ({ name: key.split(" ")[0]!, value })), SUPABASE_URL)?.id));
      const wrong = read.some((id) => id && id !== "a") ? `the cookie of the host has ${read}` : "";
      add(`${hosts[0]} first, ${size}, ${kind}`, { wrong: wrong || (await signOutOfBoth(jar)) });
    }
  }));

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
    const start = Date.now();
    // The first visit of a process asks for the signing keys, or nothing says that it is forged.
    for (const hasTheKeys of [false, true]) for (const isOfP of [false, true]) {
      if (!hasTheKeys) mock.timers.setTime(start + withNoKeys());
      const [a, b] = [await supabase.issue("a", "live", { size: 3000 }), await supabase.issue("b", "live", { size: 3000, user: Q, life: 3500 })];
      const [first, last, who] = isOfP ? [b, a, SOMEONE] : [a, b, Q];
      supabase.start([a, b], "families");
      globalThis.fetch = supabase.fetch;
      const jar = browserJar(HOME);
      // Whole, so it is read before the chunks of the two real ones.
      jar.receive([...linesOf(first.cookies, DOMAIN), ...linesOf(last.cookies, ""), ...linesOf(forge(a, -60), DOMAIN)]);
      assert.deepEqual((await visits(jar, [HOME], 4))[HOME], [who, who, who, who], hasTheKeys ? "with the keys" : "without them");
      mock.timers.setTime(start);
    }
  });

  // Whoever can write it can write a session, which does more.
  it("an id planted on the host chooses only among the sessions the browser has", async () => {
    const live = await supabase.issue("a", "live");
    for (const planted of ["nobody", "b.99999999999", Q, "%", "x".repeat(3000)]) {
      supabase.start([live], "families");
      globalThis.fetch = supabase.fetch;
      const jar = browserJar(HOME);
      jar.receive([...linesOf(live.cookies, DOMAIN), `${COOKIE_NAME}-person=${planted}; Path=/`]);
      const answer = await visitHost(jar, HOME)();
      assert.equal(answer.who, SOMEONE, planted.slice(0, 9));
    }
  });
});

// A host that goes on with its own session leaves the id of it, which the other hosts cannot remove.
type Jar = ReturnType<typeof browserJar>;
type Browser = Pick<Jar, "header" | "receive">;
describe("the id a host leaves of its own session, once somebody signs out and others sign in", () => {
  const OWN = `${COOKIE_NAME}-person`;
  const who = async (jar: ReturnType<typeof browserJar>, host: string) => {
    const answer = await visitHost(jar, host)();
    answer.receive();
    return answer.who;
  };
  /** The dashboard with a session of P in a cookie of its own, the domain with one of Q, and the id left. */
  async function browser() {
    const [ofP, ofQ] = [await versions(0, SOMEONE), await versions(0, Q)];
    const jar = browserWith({ what: "", places: [["", "b"], [DASHBOARD, "a"]], chunks: false }, { a: ofP.a!, b: ofQ.b! });
    await visits(jar, [DASHBOARD, HOME], 4);
    mock.timers.tick(4 * HOUR); // `visits` puts the clock back.
    assert.ok(jar.names().includes(`${OWN} ${DASHBOARD}`), String(jar.names()));
    return jar;
  }

  for (const scope of ["global", "local"] as const) {
    for (const isSeen of [true, false]) {
      it(`is of no use after a sign-out in the other host (${scope}${isSeen ? "" : ", with no visit since"})`, async () => {
        const jar = await browser();
        await signOutOf(jar, HOME, scope);
        if (isSeen) assert.deepEqual([await who(jar, DASHBOARD), await who(jar, HOME)], [undefined, undefined]);
        await signIn(jar, HOME, await supabase.issue("c", "live"));
        if (isSeen) assert.deepEqual([await who(jar, DASHBOARD), await who(jar, HOME)], [SOMEONE, SOMEONE]);
        await signIn(jar, HOME, await supabase.issue("d", "live", { user: Q }));
        const { [HOME]: home, [DASHBOARD]: dashboard } = await visits(jar, [DASHBOARD, HOME], 6);
        assert.deepEqual([home, dashboard], [[Q, Q, Q], [Q, Q, Q]]);
        assert.equal(await signOutOfBoth(jar), "");
      });
    }
  }

  // Without it the dashboard would go on with P, and write P over Q at its next renewal.
  it("is of no use once somebody signs in at the other host, though its session is still there", async () => {
    for (const [first, last] of [[SOMEONE, Q], [Q, SOMEONE], [Q, Q]] as const) {
      const jar = await browser();
      await signIn(jar, HOME, await supabase.issue("c", "live", { user: first }));
      assert.deepEqual([await who(jar, DASHBOARD), await who(jar, HOME)], [first, first]);
      await signIn(jar, HOME, await supabase.issue("d", "live", { user: last }));
      assert.deepEqual(await visits(jar, [DASHBOARD, HOME], 6), { [DASHBOARD]: [last, last, last], [HOME]: [last, last, last] });
      assert.equal(await signOutOfBoth(jar), "");
    }
  });

  // Each host has a clock of its own, and a renewal that ends after a sign-in may have begun before it: what
  // the id says is which sign-ins the visit had seen.
  const answers = {
    "before it": async (jar: Jar, _: number, signingIn: (jar: Browser) => Promise<void>) => {
      await who(jar, DASHBOARD);
      mock.timers.tick(1000);
      await signingIn(jar);
    },
    // Its answer gets to the browser first.
    "while somebody signs in": async (jar: Jar, ahead: number, signingIn: (jar: Browser) => Promise<void>) => {
      const renewal = visitHost(jar, DASHBOARD);
      const lines: [string[], string | undefined][] = [];
      await signingIn({ header: jar.header, receive: (...some) => void lines.push([some[0], some[1]]) });
      mock.timers.tick(3000);
      (await withClock(ahead, renewal)).receive();
      for (const [some, host] of lines) jar.receive(some, host);
    },
    // It gets there last, and writes the session before over the one of the sign-in.
    "until after somebody signs in": async (jar: Jar, ahead: number, signingIn: (jar: Browser) => Promise<void>) => {
      const renewal = visitHost(jar, DASHBOARD);
      await signingIn(jar);
      mock.timers.tick(3000);
      (await withClock(ahead, renewal)).receive();
    },
  };
  for (const [when, run] of Object.entries(answers)) {
    it(`is of no use after a sign-in in the other host, whatever their clocks say, when the dashboard renews ${when}`, async (t) => check(t, "states", async (add) => {
      for (const ahead of [0, 2, 5, 600, 7200, 86400, -2, -5, -600, -7200, -86400]) {
        const jar = await browser();
        const [c, d] = [await supabase.issue("c", "live", { user: Q }), await supabase.issue("d", "live")];
        await withClock(ahead, () => run(jar, ahead, (its) => withClock(-ahead, () => signIn(its, HOME, c))));
        const wrong: string[] = [];
        const see = async (last: string) => {
          for (const host of [HOME, DASHBOARD, DASHBOARD, HOME]) {
            const shown = await withClock(host === HOME ? 0 : ahead, () => who(jar, host));
            // To a clock an hour ahead or more, every token has run out: nobody, as with 0.1.7.
            if (shown !== last && !(host === DASHBOARD && ahead >= 3600 && shown === undefined)) wrong.push(`${host}: ${shown} and not ${last}`);
            mock.timers.tick(HOUR / 2);
          }
        };
        await see(Q);
        // And then somebody else, on the host whose clock may be behind.
        await withClock(ahead, () => signIn(jar, DASHBOARD, d));
        await see(SOMEONE);
        add(`${ahead} s ahead`, { wrong: [...wrong, await signOutOfBoth(jar)].filter(Boolean).join("; ") });
      }
    }));
  }

  // The sign-in cannot see the cookie of its own that a third host reads.
  it("is of no use once somebody signs in, nor is the session cookie of a third host", async () => {
    const jar = await browser();
    const [OTHER, r] = ["other.moilolon.com", await supabase.issue("r", "expired", { user: "r" })];
    supabase.add(r);
    jar.receive(linesOf(r.cookies, ""), OTHER);
    await signIn(jar, HOME, await supabase.issue("c", "live", { user: Q }));
    for (let i = 0; i < 4; i += 1) {
      assert.deepEqual([await who(jar, OTHER), await who(jar, DASHBOARD), await who(jar, HOME)], [Q, Q, Q]);
      mock.timers.tick(HOUR / 2);
    }
  });

  // The sign-in finds that session already kept, and the renewal is removing that cookie.
  it("loses no session when the host that signs somebody in is behind and does not renew it", async () => {
    const [ofP, ofQ] = [await versions(0, SOMEONE), await versions(0, Q)];
    const jar = browserWith({ what: "", places: [["", "b"], [DASHBOARD, "a"]], chunks: false }, { a: ofP.a!, b: ofQ.b! });
    for (const host of [HOME, DASHBOARD, HOME]) await who(jar, host);
    const kept = jar.names().filter((name) => name.includes("-kept-"));
    assert.equal(kept.length, 2, String(jar.names()));
    mock.timers.tick(HOUR);
    const renewal = visitHost(jar, HOME);
    const lines: [string[], string | undefined][] = [];
    await withClock(-600, async () => signIn({ header: jar.header, receive: (...some) => void lines.push([some[0], some[1]]) }, DASHBOARD, await supabase.issue("c", "live", { user: Q })));
    (await renewal()).receive();
    // The copy of the one it renewed stays for one renewal more.
    assert.equal(jar.names().filter((name) => kept.includes(name)).length, 2);
    for (const [some, host] of lines) jar.receive(some, host);
    assert.deepEqual([await who(jar, HOME), await who(jar, DASHBOARD)], [Q, Q]);
    assert.equal(await signOutOfBoth(jar), "");
  });

  // By that clock the new session has run out, so supabase-js renews it at once, in the same request.
  it("is of no use once somebody signs in on a host hours ahead, though the renewal of the other ends after it", async () => {
    for (const ahead of [HOUR / 1000, 7200, 86400]) {
      const jar = await browser();
      const renewal = visitHost(jar, HOME);
      const session = await supabase.issue("c", "live", { user: "r" });
      await withClock(ahead, () => signIn(jar, DASHBOARD, session));
      mock.timers.tick(3000);
      (await renewal()).receive();
      for (let i = 0; i < 4; i++) {
        assert.equal(await who(jar, HOME), "r", `${ahead} s ahead, visit ${i}`);
        mock.timers.tick(HOUR / 2);
      }
      assert.equal(await signOutOfBoth(jar), "");
    }
  });

  // Chunks of the two hosts mix, and those of the dashboard alone may be more or fewer than the ones of the domain.
  it("is of no use once somebody signs in, whatever the sizes of the cookies", async (t) => check(t, "states", async (add) => {
    for (const own of [0, 2500, 5200]) for (const before of [0, 2500, 5200]) for (const size of [0, 2500, 5200]) for (const isOwnLast of [true, false]) {
      const [ofP, ofQ] = [await versions(own, SOMEONE), await versions(before, Q)];
      const places: [string, string][] = [["", "b"], [DASHBOARD, "a"]];
      const jar = browserWith({ what: "", places: isOwnLast ? places : places.toReversed(), chunks: false }, { a: ofP.a!, b: ofQ.b! });
      const wrong: string[] = [];
      for (const [host, user] of [[HOME, "r"], [DASHBOARD, Q]] as const) {
        await signIn(jar, host, await supabase.issue(user, "live", { user, size }));
        const { [HOME]: home, [DASHBOARD]: dashboard } = await visits(jar, [DASHBOARD, HOME], 4);
        if ([...home!, ...dashboard!].some((one) => one !== user)) wrong.push(`${user}: ${home} and ${dashboard}`);
      }
      add(`${own}, ${before} and ${size}`, { wrong: [...wrong, await signOutOfBoth(jar)].filter(Boolean).join("; ") });
    }
  }));

  const ways: Record<string, Parameters<typeof signIn>[3]> = {
    "a code sent by e-mail": (client) => client.auth.verifyOtp({ email: "someone@example.com", token: "123456", type: "email" }),
    "an account they make": (client) => client.auth.signUp({ email: "someone@example.com", password: "x" }),
    "a second factor": async (client, session) => {
      const first = await withPassword(client, session);
      return first.error ? first : client.auth.mfa.verify({ factorId: "00000000-0000-4000-8000-000000000001", challengeId: "x", code: "123456" });
    },
    "a session the site gives": (client, session) => client.auth.setSession(bodyOf(session)),
  };
  for (const [what, signing] of Object.entries(ways)) {
    it(`is of no use once somebody signs in with ${what}`, async () => {
      const jar = await browser();
      await signIn(jar, DASHBOARD, await supabase.issue("d", "live", { user: "r" }));
      assert.equal(await who(jar, HOME), "r");
      const after = await supabase.issue("c", "live", { user: Q });
      await signIn(jar, HOME, await supabase.issue("c", "live", { user: Q }), signing, after);
      if (what === "a second factor") assert.equal(sessionIn(jar)?.refreshToken, bodyOf(after).refresh_token);
      assert.deepEqual(await visits(jar, [DASHBOARD, HOME], 6), { [DASHBOARD]: [Q, Q, Q], [HOME]: [Q, Q, Q] });
      assert.equal(await signOutOfBoth(jar), "");
    });
  }

  // Whatever it says, a sign-in is of who signs in, as when the one planted is a session cookie.
  for (const place of [DOMAIN, ""]) {
    for (const planted of ["the id of the session before", "the person", "the id of a planted session"]) {
      it(`does not come before a sign-in when somebody plants it ${place ? "for the domain" : "in the host"}: ${planted}`, async () => {
        const [a, x] = [await supabase.issue("a", "live"), await supabase.issue("x", "live", { user: "x" })];
        supabase.start([a, x], "families");
        globalThis.fetch = supabase.fetch;
        const jar = browserJar(HOME);
        const { refresh_token } = JSON.parse(Buffer.from(x.cookies[0]!.value.slice(7), "base64url").toString());
        const value = { "the person": SOMEONE, "the id of a planted session": "x.99999999999" }[planted] ?? "a.99999999999";
        jar.receive([...linesOf(a.cookies, DOMAIN), `${OWN}=${value}; Path=/${place}`, `${COOKIE_NAME}-kept-${"9".repeat(16)}=${x.token}.${refresh_token}; Path=/${DOMAIN}`]);
        await signIn(jar, HOME, await supabase.issue("d", "live", { user: Q }));
        assert.ok(!String(jar.names()).includes(OWN), String(jar.names()));
        assert.deepEqual((await visits(jar, [HOME, DASHBOARD], 6)), { [HOME]: [Q, Q, Q], [DASHBOARD]: [Q, Q, Q] });
      });
    }
  }

  it("goes with the next renewal when somebody planted it for the domain", async () => {
    const [a, b] = [await supabase.issue("a", "expired"), await supabase.issue("b", "live", { user: Q })];
    for (const value of ["a", "a.99999999999", "b.99999999999", "nobody"]) {
      supabase.start([a, b], "families");
      globalThis.fetch = supabase.fetch;
      const jar = browserJar(HOME);
      jar.receive([...linesOf(a.cookies, DOMAIN), `${OWN}=${value}; Path=/${DOMAIN}`]);
      assert.equal(await who(jar, HOME), SOMEONE);
      assert.ok(!jar.names().includes(`${OWN} .${HOME}`), `${value}: ${jar.names()}`);
    }
  });

  it("is of no use in a site without the domain, which nobody removes it from", async () => {
    const [a, b] = [await supabase.issue("a", "live"), await supabase.issue("b", "live", { user: Q })];
    const { refresh_token } = JSON.parse(Buffer.from(b.cookies[0]!.value.slice(7), "base64url").toString());
    supabase.start([a, b], "families");
    globalThis.fetch = supabase.fetch;
    const domain = process.env.AUTH_COOKIE_DOMAIN;
    delete process.env.AUTH_COOKIE_DOMAIN;
    try {
      const jar = browserJar(HOME);
      jar.receive([...linesOf(a.cookies, ""), `${COOKIE_NAME}-kept-${"9".repeat(16)}=${b.token}.${refresh_token}; Path=/${DOMAIN}`, `${OWN}=b.99999999999; Path=/${DOMAIN}`]);
      assert.equal(await who(jar, HOME), SOMEONE);
    } finally {
      process.env.AUTH_COOKIE_DOMAIN = domain;
    }
  });
});

// supabase-js reads the session of the cookies as soon as there is a client, and renews it if it has expired:
// in a route with no `proxy.ts`, while somebody signs in.
describe("a sign-in over a session that is being renewed", () => {
  const cases = { "one cookie": {}, "in chunks": { size: 3000 } };
  for (const [what, size] of Object.entries(cases)) {
    for (const answers of ["first", "last"]) {
      for (const isOver of [false, true]) {
        it(`${what}: is of who signs in when the renewal ${isOver ? "says that it is over" : "gives another token"} and answers ${answers}`, async () => {
          const [a, b, d] = [await supabase.issue("a", "expired", size), await supabase.issue("b", "live", { ...size, user: Q }), await supabase.issue("d", "live", { ...size, user: Q })];
          supabase.start(isOver ? [b] : [a, b], "families");
          const jar = browserJar(HOME);
          jar.receive([...linesOf(b.cookies, ""), ...linesOf(a.cookies, DOMAIN)]);
          const session = JSON.parse(Buffer.from(d.cookies.map(({ value }) => value).join("").slice(7), "base64url").toString());
          let [release, isSignedIn] = [() => {}, false];
          const signedIn = new Promise<void>((resolve) => void (release = resolve));
          globalThis.fetch = async (input, init) => {
            if (String(input).includes("grant_type=password")) {
              if (answers === "last") for (let i = 0; i < 50; i++) await new Promise(setImmediate);
              isSignedIn = true;
              return json(200, session);
            }
            if (answers === "last" || isSignedIn || !String(input).includes("grant_type=refresh_token")) return supabase.fetch(input, init);
            await signedIn;
            return supabase.fetch(input, init);
          };
          const request = new NextRequest(`https://${HOME}/callback`, { headers: { cookie: jar.header() } });
          jar.receive(await inRoute(request, async (response) => {
            const signing = createRouteClient(request, response).auth.signInWithPassword({ email: "someone@example.com", password: "x" });
            for (let i = 0; i < 50; i++) await new Promise(setImmediate);
            release();
            assert.equal((await signing).error, null);
            for (let i = 0; i < 50; i++) await new Promise(setImmediate);
          }));
          supabase.add(d);
          globalThis.fetch = supabase.fetch;
          assert.deepEqual((await visits(jar, [HOME], 3))[HOME], [Q, Q, Q]);
          const last = sessionIn(jar);
          assert.equal(last?.id, "d");
        });
      }
    }
  }

  // supabase-js keeps one session and writes the one it has at that moment, so when the two come together it may
  // lose the new one, or write it twice at once.
  describe("keeps the sessions it writes over before the route answers", () => {
    const wait = (ms: number) => new Promise<void>((resolve) => void setTimeout(resolve, ms));
    // How many sessions the browser keeps after a sign-in over two others, each call answered when `answer` says.
    async function keptAfter(answer: (call: "sign-in" | "renewal" | "keys") => Promise<unknown>): Promise<number> {
      const [a, b, d] = [await supabase.issue("a", "expired"), await supabase.issue("b", "expired", { user: Q }), await supabase.issue("d", "live", { user: "r" })];
      supabase.start([a, b], "families");
      supabase.add(d);
      const jar = browserJar(HOME);
      jar.receive([...linesOf(a.cookies, DOMAIN), ...linesOf(b.cookies, "")]);
      globalThis.fetch = async (input, init) => {
        const url = String(input);
        const isSignIn = url.includes("grant_type=password");
        const response = isSignIn ? json(200, bodyOf(d)) : await supabase.fetch(input, init);
        await answer(isSignIn ? "sign-in" : url.includes("jwks.json") ? "keys" : "renewal");
        return response;
      };
      const request = new NextRequest(`https://${HOME}/callback`, { headers: { cookie: jar.header() } });
      jar.receive(await inRoute(request, async (response) => {
        assert.equal((await createRouteClient(request, response).auth.signInWithPassword({ email: "someone@example.com", password: "x" })).error, null);
      }));
      return jar.names().filter((name) => name.includes("-kept-")).length;
    }
    // What gives a name to a kept cookie is the only digest there is, and takes a while here.
    const naming = (t: TestContext, pause: () => Promise<void>) => {
      const digest = crypto.subtle.digest.bind(crypto.subtle);
      t.mock.method(crypto.subtle, "digest", async (...args: Parameters<typeof digest>) => (await pause(), digest(...args)));
    };

    // Which order loses it is a matter of a few microtasks, so all are tried.
    it("in whatever order the sign-in and the renewal are answered", async (t) => {
      naming(t, async () => { for (let i = 0; i < 10; i++) await new Promise(setImmediate); });
      const wrong: string[] = [];
      for (let apart = -20; apart <= 40; apart++) {
        const come: Record<string, () => void> = {};
        const both = Promise.all(["sign-in", "renewal"].map((name) => new Promise<void>((resolve) => void (come[name] = resolve))));
        const kept = await keptAfter(async (call) => {
          if (call === "keys") return;
          come[call]!();
          await both;
          for (let i = 0; i < (call === "sign-in" ? apart : -apart); i++) await undefined;
        });
        if (kept !== 3) wrong.push(`${apart}: ${kept}`); // The two and the copy.
      }
      assert.deepEqual(wrong, []);
    });

    // Whoever reads the cookies waits for the keys a while, each from when it began: the sign-in may be there
    // before the renewal is asked for.
    it("however long the signing keys take", async (t) => {
      const wrong: string[] = [];
      let names = 0;
      naming(t, () => (names > 0 ? wait(names) : Promise.resolve()));
      for (const keys of [100, 300, 600, 3000]) for (const signIn of [0, 100, 200, 300, 400, 700]) for (names of [0, 100]) {
        const { value: kept } = await timed(() => keptAfter((call) => wait(call === "keys" ? keys : call === "sign-in" ? signIn : 50)), withNoKeys());
        if (kept !== 3) wrong.push(`keys ${keys}, sign-in ${signIn}, names ${names}: ${kept}`);
      }
      assert.deepEqual(wrong, []);
    });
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
