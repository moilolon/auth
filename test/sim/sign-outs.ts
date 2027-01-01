// The families of the simulator: random sign-outs and visits of one client, each made from a seed. A family is what
// the client does (`Act`) in a kind of world (`World`): `one-refused`, `two-any`, `visits-any`…
//
// Every one has a browser with copies of the sessions of one or two people (session cookies of the domain and of the
// host alone, kept cookies whole and short, and copies Supabase did not sign), other devices of those people that no
// cookie here has, a process that may or may not have the signing keys, and a Supabase whose calls may be slow, hang
// or be refused. The row says what was left: which sessions are valid, the error, the calls and their times.
//
// The draws of a seed are made in the order of this file, so a change to it changes what every seed is: the seeds of
// an old report then name other sign-outs.
import type { Cookie } from "../../src/stored-session.ts";
import { clientOf, drawsOf, idOf, keptCookies, later, sessionCookies, START, Supabase, unsignedCopy, type Copy, type KeyName, type Keys, type Tree } from "./supabase.ts";

/**
 * What the client does:
 *
 * - `one`: a sign-out; before it, or while it runs, there may be a visit (`getClaims`, `getUser`, `getSession`).
 * - `two`: two sign-outs, at once or the second a little later.
 * - `beside`: a sign-out, and a visit called while it is on its way.
 * - `visits`: no sign-out; one visit, or two at once.
 */
export const ACTS = ["one", "two", "beside", "visits"] as const;
export type Act = (typeof ACTS)[number];

/**
 * What the browser and Supabase are like:
 *
 * - `any`: what `refused`, `turned` and `kept` have, with no weight on any of it.
 * - `refused`: renewals that Supabase refuses, with the signing key seldom changed.
 * - `turned`: the project has changed its signing key, or no longer publishes the one of the older copies.
 * - `kept`: the session read has run out, or is about to, and its copy before is in a kept cookie; a renewal is
 *   there is always a refusal, of the renewals the schedule says, and the calls that are answered are not slow.
 * - `never`: Supabase will never take some of the refresh tokens of the browser (`validation_failed`), as one it did not
 *   give, or from after its database was put back.
 * - `logout`: some calls to sign out are refused, for no reason of the session.
 */
export const WORLDS = ["any", "refused", "turned", "kept", "never", "logout"] as const;
export type World = (typeof WORLDS)[number];

export const FAMILIES = ACTS.flatMap((act) => WORLDS.map((world) => `${act}-${world}`));

export function familyOf(name: string): { act: Act; world: World } {
  const [act, world] = name.split("-") as [Act, World];
  if (!FAMILIES.includes(name)) throw new Error(`no family ${name}: it is one of ${FAMILIES.join(", ")}`);
  return { act, world };
}

/** What a renewal, or a sign-out, gets when Supabase, or what is before it, refuses it for no reason of the session. */
const REFUSALS = {
  "429": (tree: Tree) => tree.h.json(429, { code: "over_request_rate_limit", message: "x" }),
  "500": (tree: Tree) => tree.h.json(500, {}),
  hook: (tree: Tree) => tree.h.json(422, { code: "hook_timeout", message: "x" }),
  ban: (tree: Tree) => tree.h.json(403, { code: "user_banned", message: "x" }),
  net: (): Response => {
    throw new TypeError("fetch failed");
  },
  empty: (tree: Tree) => tree.h.json(200, {}),
  gateway: () => new Response("<html>bad gateway</html>", { status: 502 }),
};
type Refusal = keyof typeof REFUSALS | "none";

/** One sign-out, or one visit: what it was made of, and what it left. */
export interface Row {
  seed: number;
  family: string;
  /** The life of an access token, in seconds. */
  life: number;
  /** The signing keys: `none` changed, a `new` one, the one of the older copies `gone`, or `both`. */
  keys: "none" | "new" | "gone" | "both";
  /** Whether the project publishes the new key alone. */
  onlyNew: boolean;
  /** The keys the process has. */
  process: string;
  /** The cookies the browser sent, in order: where each copy is and which it is (`a2/3` is the second of three of `a`). */
  cookies: string;
  /** Whether the site has `AUTH_COOKIE_DOMAIN`. */
  domain: boolean;
  refusal: Refusal;
  /** The refresh tokens Supabase never takes, only in the world `never`. */
  never?: string;
  /** What the refused calls to sign out get and which they are, only in the world `logout`. */
  logoutRefusal?: string;
  /** Which renewals are refused: the first ones, the first of each refresh token, those before a time, or all. */
  schedule: string;
  /** How long each answer takes, in milliseconds; the keys may `hang`. */
  refusalMs: number;
  tokenMs: number;
  logoutMs: number;
  keysMs: number | "hang";
  scope: "local" | "global" | "others";
  /** The visit of the client, and when the next thing is called after it. */
  visitOf: "none" | "getClaims" | "getUser" | "getSession";
  offset: "same" | "step" | "turn" | "turns" | "ms" | "done";
  /** The sessions with a copy Supabase gave in the browser, by their letters. */
  browser: string;
  /** The person of each session, all devices included. */
  users: Record<string, string>;
  /** The sessions of the other devices. */
  devices: string;
  /** The error of the sign-out: its code, or its message. With two, the first one there is. */
  error: string | null;
  /** The sessions left valid at Supabase. */
  valid: string;
  /** The refresh tokens that ended a session by coming back too late. */
  reused: string;
  calls: string;
  /** The calls and their answers, with their times. */
  log: string;
  /** What each visit was answered and after how long; of two sign-outs, which returned an error. */
  visit: string;
  /** How many calls had come when the sign-out was called. */
  callsBefore: number;
  /** How long the sign-out took, both when there are two, in milliseconds of the clock of the run. */
  signOutMs: number;
  /** The session cookies left in the browser, or, of visits alone, every cookie written. */
  left: string | number;
  /** What the run threw, when it did not end. */
  failure?: string;
}

/** The rows of `count` seeds of a family from `from`, on the tree and its keys. A seed with no cookie at all has no row. */
export async function* rowsOf(tree: Tree, keys: Keys, family: string, from: number, count: number): AsyncGenerator<Row> {
  for (let seed = from; seed < from + count; seed++) {
    const row = await rowOf(tree, keys, family, seed);
    if (row) yield row;
    await settle(tree);
  }
}

/**
 * What a run left on its way ends here, with the timers it sets dropped, so that nothing of it reaches the next one.
 * So a seed gives the same row in a batch and by itself.
 */
async function settle({ h }: Tree): Promise<void> {
  const { setTimeout: set, clearTimeout: clear } = globalThis;
  globalThis.setTimeout = (() => 0) as never;
  globalThis.clearTimeout = () => {};
  await h.afterTurns(300);
  Object.assign(globalThis, { setTimeout: set, clearTimeout: clear });
}

/** The row of a seed: what it makes, what the client does with it and what that left. */
async function rowOf(tree: Tree, keys: Keys, family: string, seed: number): Promise<Row | undefined> {
  const { h } = tree;
  const { act, world } = familyOf(family);
  const draw = drawsOf(seed);
  const life = draw.pick([600, 3600]);
  const isKept = world === "kept";

  // The signing keys of the project and the ones the process has.
  const turn =
    world === "turned" ? draw.pick(["new", "new", "new", "gone", "both"] as const)
    : world === "refused" || isKept ? draw.pick(["none", "none", "none", "none", "new"] as const)
    : draw.pick(["none", "none", "new", "gone", "both"] as const);
  const hasNew = turn === "new" || turn === "both";
  const onlyNew = hasNew && draw.is(0.15);
  const supabase = new Supabase(tree, keys, { life, signing: hasNew ? "new" : "old", published: hasNew ? (onlyNew ? ["new"] : ["old", "new"]) : ["old"] });
  const inProcess = draw.pick<KeyName[]>(hasNew ? [["old"], ["old"], ["old"], ["old", "new"], []] : [["old"], ["old"], ["old"], ["old"], []]);

  // The sessions: `a` and `c` of one person, `b` of another, and their other devices `d` and `e`. Each is a chain of
  // copies, one for each renewal, made backwards from the last: still good, in its last 90 s, run out or long run out.
  type Link = Copy & { label: string; isLast: boolean };
  const [first, second] = [idOf("1"), idOf("2")];
  const chains: Record<string, Link[]> = {};
  const users: Record<string, string> = {};
  const lastAgo = [30, 30, life - 60, life + 100, life + 100, life + 100, 2 * life + 50];
  /** `cut`: the copies before it are of the key that is gone, and those from it on of the new one, when there is one. */
  async function chain(letter: string, user: string, length: number, cut: number, agos = lastAgo): Promise<Link[]> {
    const times = [START - draw.pick(agos)];
    for (let i = length - 2; i >= 0; i--) times.unshift(times[0]! - draw.pick([life - 60, life - 60, life - 60, 100, Math.round(life / 2), life + 400]));
    const list: Link[] = [];
    users[letter] = user;
    for (let i = 0; i < length; i++) {
      const key: KeyName = (turn === "gone" || turn === "both") && i < cut ? "gone" : hasNew && i >= (turn === "both" ? cut + 1 : cut) ? "new" : "old";
      const copy = await supabase.issue(idOf(letter), user, { at: times[i]!, life, key, named: `${letter}${i + 1}` });
      list.push({ ...copy, label: `${letter}${i + 1}/${length}${key === "old" ? "" : key}`, isLast: i === length - 1 });
    }
    return list;
  }
  const lengthOfA = isKept ? 2 + draw.int(2) : 1 + draw.int(4);
  chains.a = await chain("a", first, lengthOfA, draw.int(lengthOfA + 1), isKept ? [life + 100, life + 100, life - 60, 2 * life + 50] : undefined);
  const a = chains.a;
  if (draw.is(0.25)) {
    const length = 1 + draw.int(2);
    chains.c = await chain("c", first, length, draw.int(length + 1));
  }
  if (draw.is(0.35)) {
    const length = 1 + draw.int(2);
    chains.b = await chain("b", second, length, draw.int(length + 1));
  }
  const copies = Object.values(chains).flat();
  const devices: string[] = [];
  if (draw.is(isKept ? 0.9 : 0.7)) {
    await chain("d", first, 1, 0, [30]);
    devices.push("d");
  }
  if (draw.is(0.5)) {
    await chain("e", second, 1, 0, [30]);
    devices.push("e");
  }

  // The cookies of the browser.
  const sent: Cookie[] = [];
  const cookies: string[] = [];
  /** The copies the browser has that Supabase gave. */
  const given = new Set<Link>();
  const domain = draw.is(0.75);
  const places = isKept ? ["dom"] : draw.pick([["dom"], ["dom"], ["home"], ["dom", "home"], ["home", "dom"], []]);
  for (const place of places) {
    const copy = isKept ? a.at(-1)! : draw.is(0.6) ? a.at(-1 - draw.int(Math.min(2, lengthOfA)))! : draw.pick(copies);
    const mark = place === "dom" && draw.is(isKept ? 0.9 : 0.6);
    sent.push(...sessionCookies(tree, copy, { mark }));
    cookies.push(`${place}${mark ? "*" : ""}:${copy.label}`);
    given.add(copy);
  }
  // The copy a sign-in or a visit keeps: the one before the last, short once it has been renewed.
  if (isKept) {
    const copy = a.at(-2)!;
    const short = draw.is(0.6);
    sent.push(...(await keptCookies(tree, copy, short)));
    cookies.push(`${short ? "short" : "kept"}:${copy.label}`);
    given.add(copy);
  }
  // Other kept ones, before the session cookies or after them.
  for (const copy of copies) {
    if (isKept && copy.id === a[0]!.id) continue;
    if (!((copy.isLast && !given.has(copy) && draw.is(0.85)) || draw.is(0.3))) continue;
    const short = draw.is(0.2);
    const isFirst = !draw.is(0.5);
    sent[isFirst ? "unshift" : "push"](...(await keptCookies(tree, copy, short)));
    cookies.push(`${short ? "short" : "kept"}${isFirst ? "<" : ""}:${copy.label}`);
    given.add(copy);
  }
  // Copies Supabase did not sign, one or two: they say to run out later than the real ones, or before.
  if (draw.is(isKept ? 0.1 : 0.3)) {
    // The draw is made at each turn of the loop, as the seeds of the reports were made.
    for (let n = 0; n < 1 + draw.int(2); n++) {
      const of = draw.pick(copies);
      const [runsOutIn, itsLife] = draw.pick([[7200, 3600], [-60, 3600], [3000, life], [life + 300, life]] as const);
      const key = draw.pick(["bad", "nobody", "nobody"] as const);
      const copy = await unsignedCopy(tree, keys, of, START + runsOutIn, itsLife, key, n);
      if (draw.is(0.3)) {
        sent.push(...sessionCookies(tree, copy));
        cookies.push(`unsigned-${key}-cookie:${of.label[0]}(${runsOutIn})`);
      } else {
        const isFirst = !draw.is(0.5);
        sent[isFirst ? "unshift" : "push"](...(await keptCookies(tree, copy)));
        cookies.push(`unsigned-${key}${isFirst ? "<" : ""}:${of.label[0]}(${runsOutIn})`);
      }
    }
  }

  // What Supabase does with the calls. A schedule says which renewals it refuses.
  const refusal: Refusal =
    world === "never" ? "none"
    : world === "turned" ? draw.pick(["none", "none", "none", "none", "429", "500"] as const)
    : isKept ? draw.pick(["429", "500", "hook", "ban", "net", "empty", "gateway"] as const)
    : draw.pick(["none", "429", "500", "hook", "ban", "net", "empty", "gateway", "429", "500"] as const);
  const schedule = draw.pick(["first1", "first1", "first2", "always", "each1", "each1", "until", "until"] as const);
  const untilMs = draw.pick([5, 300, 2000, 2600, 4000]);
  const refusalMs = isKept ? draw.int(499) * 10 : draw.pick([0, 0, 10, 10, 1000, 2600, 4000, 4990]);
  const tokenMs = isKept ? draw.pick([10, 50, 100, 300, 600]) : draw.pick([0, 10, 10, 10, 300, 1200, 2400, 2600, 4000]);
  const logoutMs = isKept ? draw.pick([10, 50, 100, 300, 600]) : draw.pick([0, 10, 10, 10, 1200, 2400, 2600]);
  const keysMs = draw.pick([0, 10, 10, 200, 260, 1000, "hang"] as const);
  let renewals = 0;
  let signOuts = 0;
  const signOutsOf = new Set<string>();
  const renewalsOf = new Map<string | undefined, number>();
  supabase.fault = async (asked, body) => {
    if (asked.includes("jwks")) {
      if (keysMs === "hang") return h.hang();
      if (keysMs) await later(keysMs);
      return;
    }
    if (asked === "logout" && refusedSignOut) {
      const nth = signOuts++;
      // Of one access token, by the name of its refresh token, as the calls have it.
      const of = supabase.calls.at(-1)!;
      const isFirstOfIt = !signOutsOf.has(of);
      signOutsOf.add(of);
      const { kind, which } = refusedSignOut;
      if (which === "always" || (which === "first1" && nth < 1) || (which === "first2" && nth < 2) || (which === "each1" && isFirstOfIt)) {
        if (logoutMs) await later(logoutMs);
        supabase.faulted(kind);
        return REFUSALS[kind](tree);
      }
    }
    if (asked !== "token") {
      const ms = asked === "logout" ? logoutMs : 10;
      if (ms) await later(ms);
      return;
    }
    if (never?.has(body.refresh_token!)) {
      if (tokenMs) await later(tokenMs);
      supabase.faulted("validation_failed");
      return h.json(400, { code: "validation_failed", message: "Refresh token is not valid" });
    }
    const nth = renewals++;
    const own = renewalsOf.get(body.refresh_token) ?? 0;
    renewalsOf.set(body.refresh_token, own + 1);
    const isRefused =
      refusal !== "none" &&
      (schedule === "always" || (schedule === "first1" && nth < 1) || (schedule === "first2" && nth < 2) || (schedule === "each1" && own < 1) || (schedule === "until" && Date.now() - supabase.began < untilMs));
    if (!isRefused) {
      if (tokenMs) await later(tokenMs);
      return;
    }
    if (refusalMs) await later(refusalMs);
    supabase.faulted(refusal);
    return REFUSALS[refusal](tree);
  };

  const scope = isKept ? draw.pick(["local", "global", "global"] as const) : draw.pick(["local", "local", "global", "global", "others"] as const);
  const visitOf = draw.pick(isKept ? (["none", "none", "none", "none", "getClaims", "getUser"] as const) : (["none", "none", "none", "getClaims", "getUser", "getSession"] as const));
  const offset = draw.pick(["same", "step", "turn", "turns", "ms", "done"] as const);
  // The draws of these two worlds come after all the others, and only in them: they change no seed of the rest.
  const never = world === "never" ? new Set(copies.filter((copy) => draw.is(copy.isLast ? 0.6 : 0.4)).map((copy) => copy.refresh)) : undefined;
  const refusedSignOut =
    world === "logout"
      ? { kind: draw.pick(["429", "500", "hook", "ban", "net", "empty", "gateway"] as const), which: draw.pick(["first1", "first1", "first2", "always", "each1", "each1"] as const) }
      : undefined;
  if (!sent.length) return undefined;

  const made = {
    seed, family, life, keys: turn, onlyNew, process: inProcess.join("+") || "none", cookies: cookies.join(" "), domain, refusal,
    schedule: schedule === "until" ? `until${untilMs}` : schedule, refusalMs, tokenMs, logoutMs, keysMs, scope, visitOf, offset,
    browser: [...new Set([...given].map((copy) => copy.id[0]))].join(""),
    users: Object.fromEntries(Object.entries(users).map(([letter, user]) => [letter, user[0]!])),
    devices: devices.join(""),
    ...(never && { never: [...never].join() }),
    ...(refusedSignOut && { logoutRefusal: `${refusedSignOut.kind} ${refusedSignOut.which}` }),
  };
  const nothing = { error: null, valid: "", reused: "", calls: "", log: "", visit: "", callsBefore: 0, signOutMs: 0, left: 0 };
  try {
    const { value } = await h.timed(async () => {
      await (inProcess.length ? h.giveKeys(...inProcess.map((name) => keys[name])) : h.forgetKeys());
      supabase.began = Date.now();
      const { client, now, writes } = clientOf(tree, supabase, sent, { domain });

      type Answer = { data?: { claims?: { session_id?: string }; user?: { id?: string } | null; session?: unknown } | null; error?: { code?: string; status?: number; message?: string } | null; thrown?: string };
      /** What a visit was answered: the session or the person it knows, by the first letter, nobody (`-`) or the error. */
      const said = (answer: Answer) =>
        answer.thrown ? "threw"
        : answer.error ? `E:${answer.error.code ?? answer.error.status ?? answer.error.message}`
        : `who:${(answer.data?.claims?.session_id ?? (answer.data?.user?.id && "u" + answer.data.user.id) ?? (answer.data?.session ? "s" : "-"))[0]}`;
      const visit = (name: Exclude<Row["visitOf"], "none">, at = Date.now()) =>
        (client.auth[name]() as Promise<Answer>).then((answer) => answer, (thrown) => ({ thrown: String(thrown) })).then((answer) => `${said(answer)}@${Date.now() - at}`);
      /** Waits as the seed says before the next call: nothing, a step, one turn or eight, or some milliseconds. */
      const wait = async () => {
        if (offset === "step") await null;
        else if (offset === "turn") await h.afterTurns(1);
        else if (offset === "turns") await h.afterTurns(8);
        else if (offset === "ms") await later(Math.max(1, Math.round((refusalMs || tokenMs || 20) / 2)));
      };
      const left = () => [...now.keys()].filter((name) => name.startsWith(h.COOKIE_NAME) && !name.endsWith("signed-out")).length;
      const end = () => client.auth.signOut({ scope }).then(({ error }) => ({ error: error as Answer["error"], end: Date.now() }));

      if (act === "visits") {
        const other = offset === "same" ? "getUser" : offset === "step" ? "getClaims" : undefined;
        const [one, two] = [visit(visitOf === "none" ? "getClaims" : visitOf), other ? visit(other) : ""];
        const answers = `${await one} ${await two}`;
        const written = writes.map((cookie) => `${cookie.name.replace(h.COOKIE_NAME, "~")}${cookie.value === "" || cookie.options?.maxAge === 0 ? "-" : "+"}`);
        return { error: null, visit: answers, callsBefore: 0, signOutMs: 0, left: written.join(" ") };
      }
      if (act === "two") {
        const began = Date.now();
        const ended = () => end().catch((thrown) => ({ error: { message: `threw ${thrown}` } as Answer["error"], end: Date.now() }));
        const one = ended();
        await wait();
        const two = ended();
        const [x, y] = [await one, await two];
        return { error: x.error ?? y.error, visit: `${x.error ? "E" : "ok"}/${y.error ? "E" : "ok"}`, callsBefore: 0, signOutMs: Math.max(x.end, y.end) - began, left: left() };
      }
      if (act === "beside") {
        const began = Date.now();
        const ended = end();
        await wait();
        const one = visit(visitOf === "none" ? "getClaims" : visitOf);
        const { error, end: at } = await ended;
        return { error, visit: await one, callsBefore: 0, signOutMs: at - began, left: left() };
      }
      let visited: Promise<string> | undefined;
      if (visitOf !== "none") {
        visited = visit(visitOf);
        if (offset === "done") await visited;
        else await wait();
      }
      const callsBefore = supabase.calls.length;
      const began = Date.now();
      const { error, end: at } = await end();
      return { error, visit: (await visited) ?? "", callsBefore, signOutMs: at - began, left: left() };
    });
    const error = value.error ? String(value.error.code ?? value.error.message).slice(0, 60) : null;
    return { ...made, ...value, error, valid: supabase.valid(), reused: supabase.reused.join(), calls: supabase.calls.join(), log: supabase.log.join(" | ") };
  } catch (thrown) {
    return { ...made, ...nothing, failure: String(thrown).slice(0, 300) };
  }
}
