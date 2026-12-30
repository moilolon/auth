// Fakes for the tests: a Supabase that signs tokens with a key made here, and cookies in memory.
// Nothing touches the network.
import { writeSync } from "node:fs";
import { performance as nodePerformance } from "node:perf_hooks";
import { after, before, mock } from "node:test";
import { stringToBase64URL } from "@supabase/ssr";
import { createClient } from "@supabase/supabase-js";
import { NextRequest, type NextResponse } from "next/server.js";
import { readConfig, type AuthConfig } from "../src/config.ts";
import type { CookieStore, CookieToSet } from "../src/client.ts";
import { rememberKeys } from "../src/keys.ts";
import { claimsOf } from "../src/stored-session.ts";

export const SUPABASE_URL = "https://abcdefgh.supabase.co";
export const COOKIE_NAME = "sb-abcdefgh-auth-token";

export function testConfig(extra: Record<string, string> = {}): AuthConfig {
  return readConfig({ SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY: "sb_publishable_test", ...extra });
}

const b64 = (data: string | Uint8Array) =>
  typeof data === "string" ? stringToBase64URL(data) : Buffer.from(data).toString("base64url");

export interface TestKey {
  kid: string;
  privateKey: CryptoKey;
  jwk: JsonWebKey & { kid: string; alg: string; use: string };
}

let counter = 0;

/**
 * A fresh ES256 key. Each has its own `kid`, because supabase-js caches the keys it fetches by
 * `kid`.
 */
export async function makeKey(named?: string): Promise<TestKey> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  // Always as long: where a session in chunks is cut depends on it.
  const kid = named ?? `test-key-0000000-${++counter}`;
  const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid, alg: "ES256", use: "sig" };
  return { kid, privateKey: pair.privateKey, jwk: jwk as TestKey["jwk"] };
}

/**
 * A token signed with `key` and announcing the `kid` `said`, which may be another key's (a bad signature), or with a whole
 * `header` of its own instead. `sorted` puts its claims in the order of their names.
 */
export async function signToken(
  key: TestKey,
  claims: Record<string, unknown> = {},
  said: string | { header: object } = key.kid,
  sorted = false,
): Promise<string> {
  const header = b64(JSON.stringify(typeof said === "string" ? { alg: "ES256", typ: "JWT", kid: said } : said.header));
  const now = Math.floor(Date.now() / 1000);
  const all = {
    sub: "11111111-1111-4111-8111-111111111111",
    aud: "authenticated",
    role: "authenticated",
    email: "someone@example.com",
    iat: now,
    exp: now + 3600,
    ...claims,
  };
  const payload = b64(JSON.stringify(sorted ? Object.fromEntries(Object.entries(all).sort(([a], [b]) => (a < b ? -1 : 1))) : all));
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key.privateKey,
    new TextEncoder().encode(`${header}.${payload}`),
  );
  return `${header}.${payload}.${b64(new Uint8Array(signature))}`;
}

/** The cookie value @supabase/ssr reads: `base64-` and the session as JSON. */
export function sessionCookie(accessToken: string, extra: Record<string, unknown> = {}): { name: string; value: string } {
  // In the order Supabase answers with, which decides what a chunk is cut in, and with the `exp` of
  // the token as `expires_at`.
  const session = {
    access_token: accessToken,
    token_type: "bearer",
    expires_in: 3600,
    expires_at: claimsOf(accessToken).exp ?? Math.floor(Date.now() / 1000) + 3600,
    refresh_token: "refresh-token-1",
    user: { id: "11111111-1111-4111-8111-111111111111", aud: "authenticated", email: "someone@example.com" },
    ...extra,
  };
  return { name: COOKIE_NAME, value: `base64-${b64(JSON.stringify(session))}` };
}

export function decodeCookie(value: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(value.replace(/^base64-/, ""), "base64url").toString("utf8"));
}

export interface Recorded {
  /** Every cookie write the client asked for, in order. */
  writes: CookieToSet[];
  headers: Record<string, string>[];
  store: CookieStore;
}

export function memoryStore(initial: { name: string; value: string }[] = []): Recorded {
  const writes: CookieToSet[] = [];
  const headers: Record<string, string>[] = [];
  return {
    writes,
    headers,
    store: {
      getAll: () => initial,
      setAll: (cookies, extra) => {
        writes.push(...cookies);
        headers.push(extra);
      },
    },
  };
}

export interface FakeSupabaseOptions {
  keys?: TestKey[];
  /** Replaces what the signing keys endpoint answers. */
  jwks?: () => Response | Promise<Response>;
  /**
   * What `/auth/v1/user` answers (supabase-js asks it to check a token it cannot verify itself).
   * Default: 401.
   */
  user?: (token: string) => Response | Promise<Response>;
  /** What `/auth/v1/logout` answers. Default: no route. */
  logout?: (token: string, scope: string | null) => Response | Promise<Response>;
  /** What `/auth/v1/token` answers; a function, or a ready `Response` factory. */
  token?: (request: { url: URL; grant: string | null; body: unknown }) => Response | Promise<Response>;
}

export interface FakeSupabase {
  fetch: typeof fetch;
  calls: { method: string; url: string; body?: unknown }[];
}

/** A Supabase call that never answers, and ignores the abort signal. */
export const hang = () => new Promise<Response>(() => {});

/**
 * Runs something with a clock of its own, and says how long it took by it. It begins where the clock of the file
 * stands and leaves it where the run ended. Time only goes on when nothing
 * is left to do but wait for it, so what a busy machine takes does not count. A signature is checked in
 * another thread, so the ones on their way are counted. Of several timers that end together, what each one
 * sets off is done before the next runs, as in Node.js: the first to be set is the first to run, or with
 * `isReversed` the last, as when the milliseconds of a real clock put it before.
 */
export async function timed<T>(run: () => Promise<T>, isReversed = false): Promise<{ value: T; took: number }> {
  const isStill = start !== undefined;
  // Where the clock of the file stands, which a test may have moved on: `start` gives the time of the machine back.
  const now = Date.now();
  start?.();
  let checking = 0;
  const subtle = Object.getPrototypeOf(crypto.subtle) as SubtleCrypto;
  const mocks = (["verify", "importKey", "digest", "sign"] as const).map((name) => {
    const own = subtle[name] as (...args: unknown[]) => Promise<unknown>;
    return mock.method(subtle, name, function (this: SubtleCrypto, ...args: unknown[]) {
      checking++;
      return own.apply(this, args).finally(() => void checking--);
    } as never);
  });
  mock.timers.enable({ apis: ["Date", "setTimeout"], now });
  // The clock the timers of the run go by. Not `Date.now()`, which `forgetKeys` holds at 0 for a moment: what the run
  // before left may set a timer then. Nor `new Date()`, which has whole milliseconds only: half of the time left may
  // leave the clock between two.
  const clock = Date.now;
  mocks.push(mock.method(performance, "now", () => Date.now()) as never);
  // When each timer is due, to go straight to the next one.
  const due = new Map<unknown, number>();
  const { setTimeout: set, clearTimeout: clear } = globalThis;
  // The ones that are due, still to run.
  const ending = new Map<unknown, () => void>();
  globalThis.setTimeout = ((run: (...args: unknown[]) => void, ms = 0, ...args: unknown[]) => {
    const timer = set(() => (due.delete(timer), ending.set(timer, () => run(...args))), ms);
    due.set(timer, clock() + ms);
    return timer;
  }) as never;
  // Only its own: what a run before left waiting may still clear one of then, and Node.js would take another from
  // the same place of the queue there is now, which nothing would end.
  globalThis.clearTimeout = ((timer: never) => void (due.delete(timer) ? clear(timer) : ending.delete(timer))) as never;
  const began = Date.now();
  let isDone = false;
  let idle = 0;
  try {
    const running = run().finally(() => void (isDone = true));
    running.catch(() => {});
    while (!isDone) {
      for (let quiet = 0; quiet < 20 && !isDone; quiet = checking > 0 ? 0 : quiet + 1) await afterTurns(1);
      const [timer, end] = [...ending].at(isReversed ? -1 : 0) ?? [];
      // Counted, not timed: however slow the machine is, this only grows while there is nothing to wait for.
      idle = end || due.size > 0 ? 0 : idle + 1;
      if (idle > 10_000) throw new Error("The run waits for something that no timer ends");
      if (end) {
        ending.delete(timer);
        end();
      } else if (!isDone && due.size > 0) mock.timers.tick(Math.max(Math.min(...due.values()) - clock(), 0));
    }
    return { value: await running, took: Date.now() - began };
  } finally {
    Object.assign(globalThis, { setTimeout: set, clearTimeout: clear });
    for (const one of mocks) one.mock.restore();
    const end = clock();
    mock.timers.reset();
    if (isStill) stop(end);
  }
}

/**
 * Stops every clock of the file but for the ticks of a test: `Date`, the timers and the one the time limit of
 * the calls goes by. On a busy machine the limit may run out while nothing waits for an answer. It
 * hides no wait: a call that did would never end, and the test fails for that (`idle`). How long a visit or
 * a sign-out takes is in `visit-time`, `timeout` and `kept`, with `timed`.
 */
export function standStill(): void {
  let watch: NodeJS.Timeout | undefined;
  before(() => {
    stop();
    watch = setInterval(idle, 30_000);
  });
  after(() => {
    clearInterval(watch);
    start?.();
  });
}
// Node.js waits for ever for a test that waits for nothing. This ends the file, which then fails, after half a
// minute in which it had next to nothing to do: with work left it has, however busy the machine is.
let loop = nodePerformance.eventLoopUtilization();
function idle(): void {
  const { active } = loop;
  loop = nodePerformance.eventLoopUtilization();
  if (loop.active - active > 300) return;
  writeSync(2, "A test waits for something that never ends, with the clocks stopped.\n");
  process.exit(1);
}
// Lets the clocks go on again, while they stand still: `timed` has one of its own.
let start: (() => void) | undefined;
function stop(at = Date.now() + secondsAhead * 1000): void {
  mock.timers.enable({ apis: ["Date", "setTimeout"], now: at });
  const now = mock.method(performance, "now", () => Date.now());
  start = () => {
    now.mock.restore();
    mock.timers.reset();
    start = undefined;
  };
}

/**
 * Has the process forget the signing keys, as if it had just begun. This package and supabase-js keep them for ten
 * minutes from when they came, so once a test puts the clock back to before that they look fresh for hours. With
 * `timed`, inside it: what the run before left may clear a timer between two, and Node.js then loses those of the next.
 */
export const forgetKeys = (): Promise<void> => holdKeys([], 0);

/** Has the process know these signing keys and no other, as if Supabase had just given them. With `timed`, inside it too. */
export const giveKeys = (...keys: TestKey[]): Promise<void> => holdKeys(keys.map(({ jwk }) => jwk), Date.now());

async function holdKeys(keys: TestKey["jwk"][], at: number): Promise<void> {
  const clock = mock.method(Date, "now", () => at);
  await rememberKeys(SUPABASE_URL, json(200, { keys }));
  clock.mock.restore();
  // Of all its clients of the project.
  const { auth } = createClient(SUPABASE_URL, "sb_publishable_test", { auth: { storageKey: COOKIE_NAME, persistSession: false, autoRefreshToken: false } });
  if (!("jwks" in auth && "jwks_cached_at" in auth)) throw new Error("supabase-js keeps the signing keys in another place");
  Object.assign(auth, { jwks: { keys }, jwks_cached_at: at });
}

/** Lets so many turns of the event loop go by. */
export async function afterTurns(count: number): Promise<void> {
  for (let i = 0; i < count; i++) await new Promise(setImmediate);
}

/** Lets so many microtasks go by, all in one turn. */
export async function afterSteps(count: number): Promise<void> {
  for (let i = 0; i < count; i++) await null;
}

/** Lets everything that waits for no timer end: what a client does by itself. */
export const settled = (): Promise<void> => afterTurns(100);

let secondsAhead = 0;
/** Runs something on a host whose clock is so many seconds ahead of the one of Supabase, or behind it. */
export async function withClock<T>(seconds: number, run: () => Promise<T>): Promise<T> {
  const move = (by: number) => {
    secondsAhead += by;
    mock.timers.setTime(Date.now() + by * 1000);
  };
  move(seconds);
  try {
    return await run();
  } finally {
    move(-seconds);
  }
}

/** Waits, by the clock of the test. */
export const waiting = (ms: number) => new Promise<void>((resolve) => void setTimeout(resolve, ms));

/** An hour and some more, in milliseconds: a token given before has run out. */
export const HOUR = 3700_000;

// With the version of its API, without which supabase-js does not read the `code` of an error.
export const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "x-supabase-api-version": "2024-01-01" },
  });

/** A Supabase that serves its signing keys and answers the token endpoint as the test says. */
export function fakeSupabase(options: FakeSupabaseOptions = {}): FakeSupabase {
  const calls: FakeSupabase["calls"] = [];
  const fake: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const body = typeof init?.body === "string" && init.body ? JSON.parse(init.body) : undefined;
    calls.push({ method: init?.method ?? "GET", url: url.href, body });
    if (url.pathname.endsWith("/.well-known/jwks.json")) {
      if (options.jwks) return options.jwks();
      return json(200, { keys: (options.keys ?? []).map((key) => key.jwk) });
    }
    const token = (new Headers(init?.headers).get("authorization") ?? "").replace("Bearer ", "");
    if (url.pathname.endsWith("/auth/v1/user")) {
      return options.user ? options.user(token) : json(401, { code: "bad_jwt", message: "invalid JWT" });
    }
    if (url.pathname.endsWith("/auth/v1/logout") && options.logout) {
      return options.logout(token, url.searchParams.get("scope"));
    }
    if (url.pathname.endsWith("/auth/v1/token") && options.token) {
      return options.token({ url, grant: url.searchParams.get("grant_type"), body });
    }
    throw new Error(`The test did not expect a request to ${url.href}`);
  };
  return { fetch: fake, calls };
}

/**
 * `live` and `expired` sessions are valid at Supabase (the second needs a renewal). The ones that
 * are over have an expired token (`dead`) or one that still looks good (`closed`).
 */
export type Kind = "live" | "expired" | "dead" | "closed";

/** A session as a browser holds it. */
export interface HeldSession {
  id: string;
  kind: Kind;
  /** Whose it is. */
  user: string;
  token: string;
  /** The cookies that hold it: one, or chunks. */
  cookies: { name: string; value: string }[];
}

/** The body Supabase gave a session with. */
export const bodyOf = ({ cookies }: HeldSession) =>
  JSON.parse(Buffer.from(cookies.map(({ value }) => value).join("").slice("base64-".length), "base64url").toString());

/** How long a session is: `size` more characters after the tokens, `pad` more in the access one. */
export interface SessionSize {
  size?: number;
  pad?: number;
}

export interface SessionOptions extends SessionSize {
  user?: string;
  /** How long a live token has left. */
  life?: number;
  /** How long ago an expired one ran out. */
  ago?: number;
  /** What its tokens say in `iat`, when it is not when they were issued. With `undefined`, they have none. */
  iat?: unknown;
  /** The size of the session once renewed. By default, the same. */
  after?: SessionSize;
  /** The claims in the order a `custom_access_token_hook` leaves them: by name. */
  hook?: boolean;
  /** As long as the ones of the sites: `ofGitHub`. */
  gitHub?: boolean;
}

/**
 * What Supabase gives after a sign-in with GitHub, for a project that signs with ES256 and has the hook of home,
 * by its documentation and its source: no real answer was measured. With the names of an ordinary profile its
 * token has some 1,270 characters and its cookie some 3,940, in two chunks. The others of the tests are
 * shorter, with no identity: 975 and 1,685.
 */
function ofGitHub(user: string, exp: number) {
  const [email, name, login, at] = ["someuser@example.com", "Nombre Apellido Apellido", "someuser", "2026-09-01T10:00:00.123456Z"];
  const profile = {
    avatar_url: "https://avatars.githubusercontent.com/u/12345678?v=4", email, email_verified: true, full_name: name, iss: "https://api.github.com",
    name, phone_verified: false, preferred_username: login, provider_id: "12345678", sub: "12345678", user_name: login,
  };
  const shared = { aud: "authenticated", role: "authenticated", email, phone: "", app_metadata: { provider: "github", providers: ["github"] }, user_metadata: profile, is_anonymous: false };
  const identity = { identity_id: user, id: "12345678", user_id: user, identity_data: profile, provider: "github", last_sign_in_at: at, created_at: at, updated_at: at, email };
  return {
    claims: { ...shared, iss: "https://abcdefghijklmnopqrst.supabase.co/auth/v1", aal: "aal1", amr: [{ method: "oauth", timestamp: exp - 3600 }], user_role: "owner" },
    held: { id: user, ...shared, email_confirmed_at: at, confirmed_at: at, last_sign_in_at: at, identities: [identity], created_at: at, updated_at: at },
  };
}

const CHUNK = 3180; // @supabase/ssr's
export const SOMEONE = "11111111-1111-4111-8111-111111111111";

/** The cookies @supabase/ssr stores a session in. */
export function cookiesOf(accessToken: string, extra: Record<string, unknown>): { name: string; value: string }[] {
  const { value } = sessionCookie(accessToken, extra);
  const chunks = value.match(new RegExp(`.{1,${CHUNK}}`, "g")) ?? [];
  if (chunks.length === 1) return [{ name: COOKIE_NAME, value }];
  return chunks.map((chunk, i) => ({ name: `${COOKIE_NAME}.${i}`, value: chunk }));
}

/**
 * A Supabase that knows its sessions. As the real one, it refuses an access token that expired or
 * that it did not issue (a wrong signature), and signs out one session (`local`), all those of the
 * user (`global`) or all but that one (`others`). `start` puts it back to the sessions given, so
 * that they can be used again: making one is what takes time.
 */
export async function sessionsAtSupabase() {
  const key = await makeKey();
  // Named as Supabase does, which is longer.
  const gitHubKey = await makeKey(`9b8f1c52-1111-4111-8111-${String(++counter).padStart(12, "0")}`);
  // What it ever issued: whose each access token is, and each refresh token.
  const issued = new Map<string, { id: string; user: string; exp: number; refresh: string }>();
  const refreshes = new Map<string, { id: string; user: string; options: SessionOptions }>();
  const spent = new Set<string>();
  const valid = new Map<string, string>(); // The user of each session.
  const revoked: string[] = [];
  const active = new Map<string, { refresh: string; parent?: string }>(); // Of each session, with `families`.
  const usedAt = new Map<string, number>(); // Of each refresh token given again, with `families`.
  let reuse = false;
  let families = false;
  let count = 0;
  const now = () => Math.floor(Date.now() / 1000) - secondsAhead;

  async function tokens(id: string, exp: number, size: SessionSize, options: SessionOptions) {
    const { user = SOMEONE, hook, gitHub } = options;
    // 12 characters, as a real one.
    const refresh_token = `refresh${String(++count).padStart(5, "0")}`;
    refreshes.set(refresh_token, { id, user, options });
    // What matters of the order is that `session_id` comes after `exp`, and what may make a token
    // long (`user_metadata`), between the two or, with a hook, after them.
    const claims = { sub: user, iat: "iat" in options ? options.iat : exp - (options.life ?? 3600), exp, jti: 100_000 + count, user_metadata: { text: id.repeat(size.pad ?? 0) }, session_id: id, is_anonymous: false };
    const long = gitHub ? ofGitHub(user, exp) : undefined;
    const access_token = await (long ? signToken(gitHubKey, { ...claims, ...long.claims }) : signToken(key, claims, key.kid, hook));
    issued.set(access_token, { id, user, exp, refresh: refresh_token });
    const held = { id: user, user_metadata: { text: id.padEnd(size.size ?? 0, id) } };
    return { access_token, token_type: "bearer", expires_in: 3600, expires_at: exp, refresh_token, user: long?.held ?? held };
  }

  async function issue(id: string, kind: Kind, options: SessionOptions = {}): Promise<HeldSession> {
    const { life = 3600, ago = 60, user = SOMEONE } = options;
    const exp = kind === "live" || kind === "closed" ? now() + life : now() - ago;
    const { access_token, ...rest } = await tokens(id, exp, options, options);
    return { id, kind, user, token: access_token, cookies: cookiesOf(access_token, rest) };
  }

  const { fetch, calls } = fakeSupabase({
    keys: [key, gitHubKey],
    token: async ({ body }) => {
      const { refresh_token } = body as { refresh_token: string };
      const { id = "", options = {} } = refreshes.get(refresh_token) ?? {};
      if (!valid.has(id)) return json(400, { code: "refresh_token_not_found", message: "Not found" });
      if (families) {
        const { refresh, parent } = active.get(id) ?? {};
        if (refresh_token !== refresh && now() - (usedAt.get(refresh_token) ?? Infinity) > 24 * 3600) return json(400, { code: "refresh_token_not_found", message: "Not found" });
        if (refresh && refresh_token === parent) {
          return json(200, { ...(await tokens(id, now() + 3600, options.after ?? options, options)), refresh_token: refresh });
        }
        if (refresh_token !== refresh) {
          valid.delete(id);
          return json(400, { code: "refresh_token_already_used", message: "Used" });
        }
        const renewed = await tokens(id, now() + 3600, options.after ?? options, options);
        active.set(id, { refresh: renewed.refresh_token, parent: refresh_token });
        usedAt.set(refresh_token, now());
        return json(200, renewed);
      }
      if (spent.has(refresh_token) && !reuse) return json(400, { code: "refresh_token_already_used", message: "Used" });
      spent.add(refresh_token);
      return json(200, await tokens(id, now() + 3600, options.after ?? options, options));
    },
    user: (token) => {
      const { id = "", user = "", exp = 0 } = issued.get(token) ?? {};
      if (exp <= now()) return json(403, { code: "bad_jwt", message: "invalid JWT" });
      return valid.has(id) ? json(200, { id: user }) : json(403, { code: "session_not_found", message: "Not found" });
    },
    logout: (token, scope) => {
      const { id = "", user = "", exp = 0 } = issued.get(token) ?? {};
      if (exp <= now()) return json(403, { code: "bad_jwt", message: "invalid JWT" });
      if (!valid.has(id)) return json(403, { code: "session_not_found", message: "Not found" });
      for (const [other, owner] of [...valid]) {
        const ends = scope === "local" ? other === id : owner === user && (scope === "global" || other !== id);
        if (!ends) continue;
        valid.delete(other);
        revoked.push(other);
      }
      return new Response(null, { status: 204 });
    },
  });
  return {
    issue,
    /**
     * With `again`, a refresh token already used is good again, as in the interval Supabase allows
     * for it; without it, good once. With `families`, as Supabase does after that interval: the one
     * used last gives the one it gave, and an older one ends the session. A day after it was used it is
     * deleted, and then Supabase only says that there is none. An older version was used when it ran out.
     */
    start(sessions: HeldSession[], again: boolean | "families" = false) {
      valid.clear();
      spent.clear();
      revoked.length = 0;
      calls.length = 0;
      reuse = again === true;
      families = again === "families";
      active.clear();
      usedAt.clear();
      for (const { token } of sessions) {
        const { refresh, exp } = issued.get(token)!;
        usedAt.set(refresh, exp);
      }
      // Of two versions of one, the last is the one in use and the other the one it came from.
      for (const { id, token } of sessions) active.set(id, { refresh: issued.get(token)?.refresh ?? "", parent: active.get(id)?.refresh });
      for (const { id, kind, user } of sessions) if (kind === "live" || kind === "expired") valid.set(id, user);
    },
    /** Somebody signs in: one more session, which is good from now on. */
    add({ id, token, user }: HeldSession) {
      active.set(id, { refresh: issued.get(token)?.refresh ?? "" });
      valid.set(id, user);
    },
    /** The session a call to renew or to sign out is about, if its token is one it issued. */
    sessionOf(init?: RequestInit): string | undefined {
      const token = (new Headers(init?.headers).get("authorization") ?? "").replace("Bearer ", "");
      return issued.get(token)?.id ?? refreshes.get(JSON.parse(String(init?.body ?? "{}")).refresh_token)?.id;
    },
    /** The session an access token is of, if it issued it. */
    idOf: (accessToken = ""): string | undefined => issued.get(accessToken)?.id,
    /** The session a refresh token is of, if it issued it. */
    ofRefresh: (refreshToken = ""): string | undefined => refreshes.get(refreshToken)?.id,
    /** Whether both tokens are of one session, as it issued them. */
    isPair: ({ accessToken, refreshToken }: { accessToken: string; refreshToken: string }): boolean =>
      issued.get(accessToken)?.id === refreshes.get(refreshToken)?.id,
    /** Whether a refresh token was used, when that makes it no good. */
    isSpent(refreshToken = "") {
      const { refresh, parent } = active.get(refreshes.get(refreshToken)?.id ?? "") ?? {};
      return families ? refreshToken !== refresh && refreshToken !== parent : !reuse && spent.has(refreshToken);
    },
    valid,
    revoked,
    calls,
    fetch,
  };
}

/**
 * The cookies of a session nobody issued, which says it is `session` and expires in `life` seconds:
 * the token is that one's with another `exp`, so its signature is wrong. `header` is what its header says
 * instead, as one with no key, and `iat` when it says it was issued.
 */
export function forge(session: HeldSession, life: number, { size = 0, n = 0, header: said, iat }: { size?: number; n?: number; header?: object; iat?: number } = {}): { name: string; value: string }[] {
  const [header, payload = "", signature] = session.token.split(".");
  const exp = Math.floor(Date.now() / 1000) + life + n;
  const claims = { ...JSON.parse(Buffer.from(payload, "base64url").toString()), exp, ...(iat === undefined ? {} : { iat }) };
  const token = [said ? stringToBase64URL(JSON.stringify(said)) : header, stringToBase64URL(JSON.stringify(claims)), signature].join(".");
  return cookiesOf(token, { expires_at: exp, refresh_token: `forged${n}`, user: { id: session.user, text: "f".repeat(size) } });
}

/** The request a route gets once `proxy.ts` has run, as Next.js builds it. */
export function forwarded(url: string, response: NextResponse): NextRequest {
  const headers = new Headers();
  for (const name of (response.headers.get("x-middleware-override-headers") ?? "").split(",")) {
    headers.set(name, response.headers.get(`x-middleware-request-${name}`) ?? "");
  }
  return new NextRequest(url, { headers });
}

/**
 * The name of the cookie a `Set-Cookie` line is about, as a browser reads it: without the spaces
 * around it.
 */
export const nameOf = (line: string) => line.slice(0, line.indexOf("=")).trim();

/**
 * The cookies of a browser that visits `host` (RFC 6265, 5.2 to 5.4): one per name, domain and
 * path, the one of the host alone apart from the one of a domain, and a cookie written again keeps
 * its place. The paths are all `/` here, and the domains `host`. What another host under it answers
 * or is asked is given with its name.
 */
export function browserJar(host: string) {
  const jar = new Map<string, { name: string; value: string }>();
  return {
    receive(lines: string[], from = host) {
      for (const line of lines) {
        const [pair = "", ...attributes] = line.split(";");
        const at = pair.indexOf("=");
        const [name, value] = [pair.slice(0, at).trim(), pair.slice(at + 1).trim()];
        const all = new Map(attributes.map((one) => {
          const [key = "", ...rest] = one.split("=");
          return [key.trim().toLowerCase(), rest.join("=").trim()];
        }));
        const domain = all.get("domain")?.replace(/^\./, "").toLowerCase();
        // A domain that is not the host's own or a parent of it: the browser ignores the line.
        if (domain && from !== domain && !from.endsWith(`.${domain}`)) continue;
        const key = `${name} ${domain ? `.${domain}` : from} ${all.get("path")}`;
        // `Max-Age` wins over `Expires`.
        const gone = all.has("max-age") ? Number(all.get("max-age")) <= 0 : Date.parse(all.get("expires") ?? "") <= Date.now();
        if (gone) jar.delete(key);
        else jar.set(key, { name, value });
      }
    },
    /** The `Cookie` header of the next request, to `host` or to another one under its domain. */
    header: (to = host) => [...jar]
      .filter(([key]) => {
        const place = key.split(" ")[1]!;
        return place === to || (place.startsWith(".") && `.${to}`.endsWith(place));
      })
      .map(([, { name, value }]) => `${name}=${value}`).join("; "),
    /** The value of each cookie, by its name, domain and path. */
    entries: () => [...jar].map(([key, { value }]) => [key, value] as const),
    /** What it holds: name and domain. Not the ids a sign-out leaves, which are of no use to anybody. */
    names: () => [...jar.keys()].map((key) => key.split(" ").slice(0, 2).join(" "))
      .filter((name) => !name.includes("-auth-token-signed-out ")),
  };
}
