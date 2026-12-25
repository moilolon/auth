// How long the `Cookie` header gets. Node.js takes 16 KB of headers in all and answers a 431 to more: nothing of
// the package runs then, so nothing would ever shorten it, and the visitor loses that host for good.
import assert from "node:assert/strict";
import { describe, it, mock } from "node:test";
import { check, DOMAIN, linesOf, supabase, type Jar } from "./sign-out-harness.ts"; // First: it sets Next.js up.
import { DASHBOARD, HOME, signIn, signOutOf, signOutOfBoth, visit } from "./sign-out-hosts-harness.ts";
import { keptCookiesOf, storedSessions } from "../src/stored-session.ts";
import { browserJar, SOMEONE, SUPABASE_URL, type HeldSession } from "./helpers.ts";

const Q = "user-of-b";
const HOUR = 3700_000;
// What is left for the cookies when the other headers take some 800.
const ROOM = 16_384 - 800;

function browser(held: [session: HeldSession, domain: string, host?: string][]): Jar {
  supabase.start(held.map(([session]) => session), "families");
  globalThis.fetch = supabase.fetch;
  const jar = browserJar(HOME);
  for (const [session, domain, host] of held) jar.receive(linesOf(session.cookies, domain), host);
  return jar;
}

/** Visits hosts in turns, an hour every two, on a server that refuses a long header. Returns who each visit shows, and the lengths. */
async function visits(jar: Jar, hosts: string[], times: number) {
  const start = Date.now();
  const [who, lengths]: [(string | undefined)[], number[]] = [[], []];
  for (let i = 0; i < times; i++) {
    const host = hosts[i % hosts.length]!;
    lengths.push(jar.header(host).length);
    if (lengths.at(-1)! > ROOM) who.push("refused");
    else {
      const answer = await visit(jar, host)();
      answer.receive();
      who.push(answer.who);
    }
    if (i % 2) mock.timers.tick(HOUR);
  }
  mock.timers.setTime(start);
  return { who, lengths };
}

describe("a host with a long session cookie from before the domain was set", () => {
  it("alone: no renewal makes it too long, whatever its length", async (t) => check(t, "sizes", async (add) => {
    for (const kind of ["expired", "live"] as const) for (let size = 0; size <= 10_800; size += 600) {
      const jar = browser([[await supabase.issue("a", kind, { size }), "", DASHBOARD]]);
      const first = jar.header(DASHBOARD).length;
      const { who, lengths } = await visits(jar, [DASHBOARD], 8);
      const wrong = who.some((one) => one !== SOMEONE) ? `shows ${who}` : lengths.at(-1)! > first + 200 ? `${lengths}` : "";
      add(`${kind}, ${first} characters`, { wrong: wrong || (await signOutOfBoth(jar)) });
    }
  }));

  // While nothing says which one a host reads both stay, but not with one more that would not fit.
  it("beside one of the domain as long: it is never refused, and neither person takes the place of the other", async (t) => check(t, "sizes", async (add) => {
    for (const kind of ["expired", "live"] as const) for (const user of [SOMEONE, Q]) for (let size = 4600; size <= 5200; size += 200) {
      for (const isOwnLast of [true, false]) for (const hosts of [[DASHBOARD], [DASHBOARD, HOME], [HOME, DASHBOARD]]) {
        const [own, other] = [await supabase.issue("a", kind, { size }), await supabase.issue("b", kind, { size, user })];
        const places: [HeldSession, string, string?][] = [[own, "", DASHBOARD], [other, DOMAIN]];
        const jar = browser(isOwnLast ? places.toReversed() : places);
        const first = jar.header(DASHBOARD).length;
        // A visit of home adds the mark of the domain, and for two renewals a short copy, and does not know of the other one.
        if (first > ROOM - 200) continue;
        const { who, lengths } = await visits(jar, hosts, 10);
        const ofDashboard = new Set(who.filter((_, i) => hosts[i % hosts.length] === DASHBOARD));
        const wrong = ofDashboard.size > 1 || who.some((one) => !one || one === "refused") ? `shows ${who}, ${lengths}` : "";
        add(`${kind}, by ${user}, ${first}, ${isOwnLast ? "own" : "domain"} last, ${hosts}`, { wrong: wrong || (await signOutOfBoth(jar)) });
      }
    }
  }));

  // Home has the session of the domain in a cookie of its own too, and nothing says that it is one.
  it("beside the same one of the domain: that host does not change person when another writes its own", async () => {
    for (const kind of ["expired", "live"] as const) for (const isOwnLast of [true, false]) {
      const [p, q] = [await supabase.issue("a", kind, { size: 4800 }), await supabase.issue("b", kind, { size: 4800, user: Q })];
      const places: [HeldSession, string, string?][] = [[q, "", HOME], [q, DOMAIN]];
      const jar = browser([...(isOwnLast ? places.toReversed() : places), [p, "", DASHBOARD]]);
      const { who, lengths } = await visits(jar, [HOME, DASHBOARD], 10);
      const ofHome = who.filter((_, i) => i % 2 === 0);
      assert.ok(ofHome.every((one) => one === Q), `${kind}, ${isOwnLast ? "own" : "domain"} last: ${who}, ${lengths}`);
      assert.equal(await signOutOfBoth(jar), "");
    }
  });

  it("beside one of the domain as long, of somebody else: it does not change person when that one is written later", async () => {
    for (const kind of ["expired", "live"] as const) for (const isOwnLast of [true, false]) {
      const [own, other] = [await supabase.issue("a", kind, { size: 4800 }), await supabase.issue("b", kind, { size: 4800, user: Q })];
      const places: [HeldSession, string, string?][] = [[own, "", DASHBOARD], [other, DOMAIN]];
      const jar = browser(isOwnLast ? places.toReversed() : places);
      const start = Date.now();
      if (kind === "live") mock.timers.tick(HOUR);
      const late = await visit(jar, HOME)();
      const first = await visit(jar, DASHBOARD)();
      first.receive();
      late.receive();
      const { who, lengths } = await visits(jar, [DASHBOARD], 4);
      assert.ok([first.who, ...who].every((one) => one === first.who), `${kind}, ${isOwnLast ? "own" : "domain"} last: ${first.who}, ${who}, ${lengths}`);
      assert.equal(await signOutOfBoth(jar), "");
      mock.timers.setTime(start);
    }
  });
});

describe("a host whose own cookie is longer than the one of the domain, which no other host sees", () => {
  // At most the 4,000 of the kept ones and the id of the last sign-in: `CLAUDE.md`.
  it("gets no more than 4,200 characters over what 0.1.7 has, and once it renews no more than the others", async (t) => {
    let most = 0;
    await check(t, "sizes", async (add) => {
      for (const size of [3000, 5000, 7000, 8000]) for (const theirs of [{}, { pad: 900 }, { size: 3000 }]) for (const times of [1, 2, 3, 6]) {
        const jar = browser([[await supabase.issue("a", "live", { size, life: 1000 }), "", DASHBOARD]]);
        const own = jar.header(DASHBOARD).length;
        let [held, longest] = [0, 0];
        for (let i = 0; i < times; i++) {
          const session = await supabase.issue(`s${i}`, "live", { ...theirs, user: `u${i}` });
          held = linesOf(session.cookies, "").join("").length;
          await signIn(jar, HOME, session);
          longest = Math.max(longest, jar.header(DASHBOARD).length);
        }
        most = Math.max(most, longest - own - held);
        const { who } = await visit(jar, DASHBOARD)();
        const start = Date.now();
        mock.timers.tick(HOUR);
        (await visit(jar, DASHBOARD)()).receive();
        const after = jar.header(DASHBOARD).length;
        const wrong = [
          ...(longest > Math.max(14_500, own + held + 4_200) ? [`${longest} characters over ${own + held}`] : []),
          ...(after > held + 4_200 || after !== jar.header(HOME).length ? [`${after} after its renewal`] : []),
          ...(who === `u${times - 1}` ? [] : [`shows ${who}`]),
          await signOutOfBoth(jar),
        ].filter(Boolean);
        add(`${size}, ${JSON.stringify(theirs)}, ${times}`, { wrong: wrong.join("; ") });
        mock.timers.setTime(start);
      }
    });
    t.diagnostic(`${most} characters at most over what 0.1.7 has`);
  });
});

describe("the kept sessions, beside long session cookies", () => {
  it("do not make the one of the host alone stay with one of the domain as long, also when they do not fit", async () => {
    for (const user of [SOMEONE, Q]) {
      const [own, other] = [await supabase.issue("a", "expired", { size: 4600 }), await supabase.issue("b", "expired", { size: 4600, user })];
      const jar = browser([[other, DOMAIN], [own, "", DASHBOARD]]);
      for (let i = 0; i < 16; i++) {
        const one = await supabase.issue(`s${i}`, "live", { user: `u${i}` });
        supabase.add(one);
        jar.receive(linesOf(await keptCookiesOf(storedSessions([one.cookies], SUPABASE_URL)[0]!, SUPABASE_URL, true), DOMAIN));
      }
      const { who, lengths } = await visits(jar, [DASHBOARD], 3);
      assert.ok(lengths[0]! > 15_000 && lengths[1]! < 10_000 && !who.includes("refused"), `${who}, ${lengths}`);
      assert.match(jar.header(DASHBOARD), /-kept-more=/);
      assert.match(String(await signOutOf(jar, DASHBOARD)), /more sessions/);
    }
  });

  it("have 1,000 characters in any case: a sign-out finds four sessions of 7,000 characters", async () => {
    const jar = browser([]);
    for (let i = 0; i < 4; i++) await signIn(jar, HOME, await supabase.issue(`s${i}`, "live", { size: 4800, user: `u${i}` }));
    assert.equal(await signOutOf(jar, HOME), null);
    assert.equal(supabase.valid.size, 0);
  });

  it("give way to other cookies of the site at the next renewal, and the sign-out finds them all the same", async () => {
    const jar = browser([]);
    for (let i = 0; i < 5; i++) await signIn(jar, HOME, await supabase.issue(`s${i}`, "live", { pad: 300, user: `u${i}` }));
    const start = Date.now();
    await visits(jar, [HOME], 8);
    mock.timers.tick(5 * HOUR);
    jar.receive([`other=${"x".repeat(15_300 - jar.header().length)}; Path=/${DOMAIN}`]);
    const { who, lengths } = await visits(jar, [HOME], 2);
    assert.ok(lengths[0]! > 15_000 && lengths[1]! < 15_000 && who.every((one) => one === "u4"), `${who}, ${lengths}`);
    assert.equal(await signOutOf(jar, HOME), null);
    assert.equal(supabase.valid.size, 0);
    mock.timers.setTime(start);
  });

  it("go before the header gets too long, and the sign-out says that some may stay", async (t) => check(t, "sizes", async (add) => {
    for (let size = 8_500; size <= 10_500; size += 250) {
      const jar = browser([]);
      const lengths: number[] = [];
      for (let i = 0; i < 8; i++) {
        const session = await supabase.issue(`s${i}`, "live", { size, user: `u${i}` });
        await signIn(jar, HOME, session);
        lengths.push(jar.header().length - linesOf(session.cookies, "").join("").length);
      }
      const start = Date.now();
      const { who } = await visits(jar, [HOME, DASHBOARD], 4);
      const alone = linesOf((await supabase.issue("x", "live", { size })).cookies, "").join("").length;
      const most = Math.max(...lengths) + alone;
      const wrong = [
        ...(most > Math.max(15_250, alone + 250) ? [`${most} characters over ${alone}`] : []),
        ...(who.some((one) => one !== "u7") ? [`shows ${who}`] : []),
        await signOutOfBoth(jar),
      ].filter(Boolean);
      add(`${alone} characters`, { wrong: wrong.join("; ") });
      mock.timers.setTime(start);
    }
  }));
});
