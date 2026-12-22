// The sign-outs of `sign-out-states`, `sign-out-failures` and `sign-out-chunks`: each one from a
// cookie jar with browser rules, through Next.js's own `cookies()`. They are three files so that
// they run at the same time.
import { after, before, mock } from "node:test";
import "next/dist/server/node-environment-baseline.js"; // First: the two storages need it.
import { workAsyncStorage } from "next/dist/server/app-render/work-async-storage.external.js";
import { workUnitAsyncStorage } from "next/dist/server/app-render/work-unit-async-storage.external.js";
import { createRequestStoreForAPI } from "next/dist/server/async-storage/request-store.js";
import { appendMutableCookies } from "next/dist/server/web/spec-extension/adapters/request-cookies.js";
import { NextRequest, NextResponse } from "next/server.js";
import { createClient, createRouteClient, getSession, updateSession } from "../src/next.ts";
import {
  browserJar,
  COOKIE_NAME,
  forwarded,
  json,
  sessionsAtSupabase,
  SUPABASE_URL,
  type HeldSession,
  type Kind,
  type SessionSize,
} from "./helpers.ts";

const HOST = "moilolon.com";
export const DOMAIN = "; Domain=.moilolon.com";
const url = `https://${HOST}/logout`;
const saved = { ...process.env };
const realFetch = globalThis.fetch;
before(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
  process.env.AUTH_COOKIE_DOMAIN = DOMAIN.slice("; Domain=".length);
  // supabase-js prints each renewal that fails, and @supabase/ssr each cookie it cannot read.
  mock.method(console, "error", () => {});
  mock.method(console, "warn", () => {});
});
after(() => {
  process.env = saved;
  globalThis.fetch = realFetch;
  mock.restoreAll();
});

// Runs a route handler as Next.js does, and returns the `Set-Cookie` lines it sends: those of the
// response merged with what was written through `cookies()`.
async function inRoute(request: NextRequest, handler: (response: NextResponse) => Promise<void>): Promise<string[]> {
  const store = createRequestStoreForAPI(request, request.nextUrl, undefined as never, undefined, undefined as never, undefined);
  const response = NextResponse.json(null);
  await workAsyncStorage.run({ route: "/logout" } as never, () => workUnitAsyncStorage.run(store, () => handler(response)));
  const headers = new Headers(response.headers);
  appendMutableCookies(headers, store.mutableCookies);
  return headers.getSetCookie();
}

// The client that signs out, and another one that reads the session before, and so renews it: the
// two write on the response (`route`) or through `cookies()` (`jar`).
type Writer = "route" | "jar";
export interface Route {
  name: string;
  proxy: boolean;
  first?: Writer;
  last: Writer;
}
const handlers: Omit<Route, "proxy">[] = [
  { name: "createRouteClient", last: "route" },
  { name: "createRouteClient after another one", first: "route", last: "route" },
  { name: "createRouteClient after getSession", first: "jar", last: "route" },
  { name: "createClient", last: "jar" },
  { name: "createClient after getSession", first: "jar", last: "jar" },
];
export const routes: Route[] = [false, true].flatMap((proxy) =>
  handlers.map((one) => ({ ...one, name: `${one.name}, ${proxy ? "with" : "without"} proxy.ts`, proxy })),
);

export const supabase = await sessionsAtSupabase();
const elsewhere = await supabase.issue("elsewhere", "live"); // Of another browser.

/** The `Set-Cookie` lines of a session, of the host alone or with `DOMAIN`. */
export const linesOf = ({ cookies }: HeldSession, place: string) => cookies.map(({ name, value }) => `${name}=${value}; Path=/${place}`);

/**
 * Signs out from a browser that got `lines`, which hold `sessions`. The call number `failing` that
 * the route makes to renew or to sign out is answered with `status`. Returns whether that call was
 * made, and what is wrong of this: no session cookie is left, no session of the browser stays valid
 * at Supabase, no other is revoked, and there is an error only if a call failed and its session may
 * still be valid.
 */
export async function signOut(sessions: HeldSession[], lines: string[], route: Route, failing = -1, status = 429) {
  supabase.start([...sessions, elsewhere]);
  let failed: string | undefined;
  let inProxy = true;
  let asked = false; // Whether the sign-out has been asked for, and whether the call failed then.
  let failedThen = false;
  globalThis.fetch = async (input, init) => {
    if (!inProxy && !String(input).endsWith("jwks.json") && failing-- === 0) {
      failed = supabase.sessionOf(init) ?? "none";
      failedThen = asked;
      return json(status, {});
    }
    return supabase.fetch(input, init);
  };
  const jar = browserJar(HOST);
  jar.receive(lines);
  let request = new NextRequest(url, { headers: { cookie: jar.header() } });
  if (route.proxy) {
    const answer = await updateSession(request);
    jar.receive(answer.headers.getSetCookie());
    request = forwarded(url, answer);
  }
  inProxy = false;
  let error: { status?: number } | null = null;
  jar.receive(await inRoute(request, async (response) => {
    if (route.first === "jar") await getSession();
    if (route.first === "route") await createRouteClient(request, response).auth.getSession();
    const client = route.last === "jar" ? await createClient() : createRouteClient(request, response);
    asked = true;
    ({ error } = await client.auth.signOut());
  }));
  const left = jar.names().filter((name) => name.startsWith(COOKIE_NAME));
  const valid = [...supabase.valid].filter((id) => id !== elsewhere.id);
  // The session of the call that failed is still valid, or was dead and the call was to say so.
  const dead = sessions.some(({ id, kind }) => id === failed && kind === "dead");
  const open = failed !== undefined && (valid.includes(failed) || (dead && failedThen));
  const wrong = [
    ...(left.length ? [`cookies left: ${left}`] : []),
    ...(valid.some((id) => id !== failed) ? [`still valid: ${valid}`] : []),
    ...(supabase.valid.has(elsewhere.id) ? [] : ["revoked the session of another browser"]),
    ...((error !== null) !== open ? [`error ${(error as { status?: number } | null)?.status ?? null}`] : []),
  ];
  return { wrong: wrong.join("; "), failed: failed !== undefined };
}

export interface Case {
  what: string;
  sessions: HeldSession[];
  lines: string[];
}

const kinds: Kind[] = ["live", "expired", "dead"];
/** Two sessions of each kind, stored in each of the ways given, and each in each place. */
export async function everyPair(shapes: Record<string, SessionSize>): Promise<Case[]> {
  const every = (id: string) =>
    Promise.all(kinds.flatMap((kind) =>
      Object.entries(shapes).map(async ([shape, size]) => ({ what: `${kind} ${shape}`, session: await supabase.issue(id, kind, size) })),
    ));
  const [first, second] = [await every("a"), await every("b")];
  return first.flatMap((a) => second.flatMap((b) => [["", DOMAIN], [DOMAIN, ""]].map(([placeA = "", placeB = ""]) => ({
    what: `${a.what} of the ${placeA ? "domain" : "host"}, then ${b.what}`,
    sessions: [a.session, b.session],
    lines: [...linesOf(a.session, placeA), ...linesOf(b.session, placeB)],
  }))));
}
