// Two hosts of the domain and one browser, for `sign-out-hosts` and `sign-out-hosts-race`. Neither host
// sees the cookies the other has for itself alone, so a visit to one cannot know what the other goes on
// with. The placements are every one of two sessions (`a` and `b`, or the version before of each, `A`
// and `B`) in the cookie of the domain and in the one of each host, in every order.
import assert from "node:assert/strict";
import { DOMAIN, inRoute, linesOf, orders, supabase, type Jar } from "./sign-out-harness.ts"; // Before Next.js: it sets it up.
import { NextRequest } from "next/server.js";
import { createRouteClient, getSession, updateSession } from "../src/next.ts";
import { browserJar, forwarded, json, type HeldSession } from "./helpers.ts";

export const HOME = "moilolon.com";
export const DASHBOARD = "dashboard.moilolon.com";
const NAMES: Record<string, string> = { "": "the domain", [HOME]: "home", [DASHBOARD]: "dashboard" };

export interface Placed {
  what: string;
  /** What each place has, in the order the browser sends them. */
  places: [place: string, version: string][];
  chunks: boolean;
}

export const placements: Placed[] = [];
for (const ofDomain of "-aAbB") for (const ofHome of "-aAbB") for (const ofDashboard of "-aAbB") {
  const all = Object.entries({ "": ofDomain, [HOME]: ofHome, [DASHBOARD]: ofDashboard }).filter(([, version]) => version !== "-");
  const text = all.map(([, version]) => version).join("").toLowerCase();
  if (!text.includes("a") || !text.includes("b")) continue;
  for (const places of all.length === 2 ? orders(all.slice(0, 1), all.slice(1)) : permutations(all)) {
    const what = places.map(([place, version]) => `${version} of ${NAMES[place]}`).join(", ");
    placements.push({ what, places, chunks: placements.length % 2 === 1 });
  }
}

/**
 * Whether a host may send an old copy of a session while the other sends the newest: the last cookie it
 * has is an old one, and nothing says that the other host has the newest. When both are asked for at
 * once Supabase may end the session for that, as with 0.1.7.
 */
export const maySendAnOldCopy = ({ places }: Placed): boolean =>
  [HOME, DASHBOARD].some((host) => {
    const last = places.filter(([place]) => place === "" || place === host).at(-1)?.[1] ?? "";
    return last !== last.toLowerCase() && places.some(([, version]) => version === last.toLowerCase());
  });

/**
 * Whose session a host reads when the last cookie it is sent is the one of its own, and there was one of
 * the domain before (if not, the one another host writes later is the last one). It has to be the same
 * person in every visit, whatever the other host does with the one of the domain.
 */
export function ownerOf({ places }: Placed, host: string, sessions: Versions): string | undefined {
  const [place, version = ""] = places.findLast(([one]) => one === "" || one === host) ?? [];
  return place === host && places.some(([one]) => one === "") ? sessions[version]?.user : undefined;
}

function permutations<T>(list: T[]): T[][] {
  return list.length < 2 ? [list] : list.flatMap((one, i) => permutations(list.toSpliced(i, 1)).map((rest) => [one, ...rest]));
}

export type Versions = Record<string, HeldSession>;
export async function versions(size: number, user?: string): Promise<Versions> {
  return {
    A: await supabase.issue("a", "expired", { ago: 4000, size }),
    a: await supabase.issue("a", "expired", { size }),
    B: await supabase.issue("b", "expired", { ago: 4000, size, user }),
    b: await supabase.issue("b", "expired", { ago: 75, size, user }),
  };
}

export function browserWith({ places }: Placed, sessions: Versions): Jar {
  supabase.start(Object.values(sessions), "families");
  globalThis.fetch = supabase.fetch;
  const jar = browserJar(HOME);
  for (const [place, version] of places) jar.receive(linesOf(sessions[version]!.cookies, place ? "" : DOMAIN), place || HOME);
  return jar;
}

/** A page behind `proxy.ts`. What it answers is received apart, as another visit may end before. */
export function visit(jar: Jar, host: string): () => Promise<{ who: string | undefined; receive: () => void }> {
  const url = `https://${host}/`;
  const request = new NextRequest(url, { headers: { cookie: jar.header(host) } });
  return async () => {
    const answer = await updateSession(request);
    let who: string | undefined;
    await inRoute(forwarded(url, answer), async () => void (who = (await getSession())?.userId));
    return { who, receive: () => jar.receive(answer.headers.getSetCookie(), host) };
  };
}

/** What a route of a host does, behind its `proxy.ts`. */
async function route(jar: Pick<Jar, "header" | "receive">, host: string, run: (client: ReturnType<typeof createRouteClient>) => Promise<unknown>): Promise<void> {
  const url = `https://${host}/route`;
  const answer = await updateSession(new NextRequest(url, { headers: { cookie: jar.header(host) } }));
  jar.receive(answer.headers.getSetCookie(), host);
  const request = forwarded(url, answer);
  jar.receive(await inRoute(request, async (response) => void (await run(createRouteClient(request, response)))), host);
}

type SigningIn = (client: ReturnType<typeof createRouteClient>, session: HeldSession) => Promise<{ error: unknown }>;
export const withPassword: SigningIn = (client) => client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });

/** The body Supabase gave a session with. */
export const bodyOf = ({ cookies }: HeldSession) =>
  JSON.parse(Buffer.from(cookies.map(({ value }) => value).join("").slice("base64-".length), "base64url").toString());

/** Signs in on a host, over whatever the browser has: Supabase gives it `session`, and `after` from the second answer on. */
export async function signIn(jar: Pick<Jar, "header" | "receive">, host: string, session: HeldSession, signing = withPassword, after = session): Promise<void> {
  supabase.add(session);
  const { fetch } = globalThis;
  let next = session;
  globalThis.fetch = async (input, init) => {
    if (!/grant_type=password|\/verify$|\/signup$/.test(String(input).replace(/\?redirect_to.*/, ""))) return fetch(input, init);
    const given = next;
    supabase.add(given);
    next = after;
    return json(200, bodyOf(given));
  };
  try {
    await route(jar, host, async (client) => assert.equal((await signing(client, session)).error, null));
  } finally {
    globalThis.fetch = fetch;
  }
}

/** Signs out on a host, and returns the error. */
export async function signOutOf(jar: Jar, host: string, scope: "global" | "local" = "local"): Promise<unknown> {
  let error: unknown;
  await route(jar, host, async (client) => void ({ error } = await client.auth.signOut({ scope })));
  return error;
}

/** Signs out on both hosts, and says which session is still valid if neither gives an error. */
export async function signOutOfBoth(jar: Jar): Promise<string> {
  let isTold = false;
  for (const host of [HOME, DASHBOARD]) isTold = (await signOutOf(jar, host)) !== null || isTold;
  const left = jar.names();
  return [
    ...(supabase.valid.size > 0 && !isTold ? [`still valid: ${[...supabase.valid.keys()]}`] : []),
    ...(left.length > 0 ? [`cookies left: ${left}`] : []),
  ].join("; ");
}

/** The versions of the two sessions, whole and in chunks, of each number of people. */
export const people = { "one person": undefined, "two people": "user-of-b" };
