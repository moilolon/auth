import { createServerClient } from "@supabase/ssr";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { AuthConfig } from "./config.ts";
import { cookieOptions, cookieRemoval, hostOnlyName, hostOnlyRemovals, isSessionCookie, isVerifierCookie, sessionCookieName } from "./cookies.ts";
import {
  claimsOf,
  cookieValueOf,
  isSame,
  readableCookies,
  readStoredSession,
  storedSessions,
  type Cookie,
  type StoredSession,
  type TokenClaims,
} from "./stored-session.ts";

type Fetch = typeof fetch;

/**
 * How long Supabase has to answer the calls that verify a visitor (the signing keys, the token
 * refresh and `/auth/v1/user`) and the sign-out before they count as failed.
 */
export const AUTH_TIMEOUT_MS = 5_000;

export interface CookieToSet {
  name: string;
  value: string;
  options: Record<string, unknown>;
}

/** Where a client reads the request's cookies and writes the response's. */
export interface CookieStore {
  /** The cookies the client works with, those `setAll` wrote among them. */
  getAll(): Cookie[];
  setAll(cookies: CookieToSet[], headers: Record<string, string>): void | Promise<void>;
  /**
   * Every cookie this request has seen, one list per place it was seen in: what the browser sent, a
   * repeated name as many times as it came, and what other clients wrote where `getAll` does not
   * look. `getAll` gives the one session the client works with; a sign-out revokes and removes the
   * ones here too.
   */
  seen?(): Promise<Cookie[][]>;
}

export interface ClientDeps {
  /** The `fetch` the client talks to Supabase with. Tests pass a fake; sites never do. */
  fetch?: Fetch;
  /**
   * The time limit of the calls that verify a visitor and of the sign-out. By default,
   * `AUTH_TIMEOUT_MS`.
   */
  timeoutMs?: number;
  /**
   * Do not ask Supabase to renew the token: a renewal this client wants fails at once, as one that
   * got no answer. supabase-js then goes on with the token while it has not expired, and without
   * a session once it has; the cookie stays either way. With `"unexpired"`, only while the token
   * has not expired: an expired one is renewed, as there is nothing else to go on with.
   */
  skipRenewal?: boolean | "unexpired";
  /**
   * Ask for the signing keys together with a renewal, not after it, so that both share one time
   * limit. For `updateSession`, which always needs them next.
   */
  keysWithRenewal?: boolean;
  /**
   * A sign-out ends the session this client reads and does nothing else. For the clients a sign-out
   * makes to revoke the other sessions, which would otherwise look for others in turn.
   */
  onlyItsSession?: boolean;
}

/** What Supabase answered to one client. */
export interface RefreshState {
  /** The refresh failed for a reason that says nothing about the token (429, 5xx, network). */
  transientFailure: boolean;
  /** A call that has the time limit got no answer within it. */
  timedOut?: boolean;
  /**
   * The token a sign-out of this client was asked with, by its claims. When it was renewed on the
   * way it is one Supabase has just issued, maybe not of the session its cookie said: a mix of
   * chunks may have the access token of one session and the refresh token of another.
   */
  asked?: TokenClaims;
  /**
   * What a sign-out of this client ended: a session (`id`), or with the scope `global` all those
   * of a user. It comes from a token Supabase accepted, so it is sure.
   */
  ended?: { id?: string; user?: string };
}

const isTokenUrl = (url: string) => url.includes("/auth/v1/token");
const isRefreshUrl = (url: string) => isTokenUrl(url) && url.includes("grant_type=refresh_token");

const isLogoutUrl = (url: string) => new URL(url).pathname.endsWith("/auth/v1/logout");

// The calls a page waits for before it knows who is visiting, and the one a sign-out waits for.
function hasTimeLimit(url: string, method: string): boolean {
  const path = new URL(url).pathname;
  if (path.endsWith("/auth/v1/.well-known/jwks.json")) return true;
  if (path.endsWith("/auth/v1/user")) return method === "GET";
  if (isLogoutUrl(url)) return true;
  return isRefreshUrl(url);
}

// `fetch` that gives up after `ms`, on the headers or on the body: the body is read here, inside
// the limit. The race is what ends the wait even with a `fetch` that ignores the signal.
async function fetchWithin(base: Fetch, ms: number, input: Parameters<Fetch>[0], init?: RequestInit): Promise<Response> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const error = new DOMException(`Supabase did not answer in ${ms} ms`, "TimeoutError");
      controller.abort(error);
      reject(error);
    }, ms);
  });
  const signal = init?.signal ? AbortSignal.any([init.signal, controller.signal]) : controller.signal;
  const answer = async () => {
    const response = await base(input, { ...init, signal });
    const body = await response.arrayBuffer();
    return new Response(body.byteLength > 0 ? body : null, {
      status: response.status,
      statusText: response.statusText,
      headers: response.headers,
    });
  };
  try {
    return await Promise.race([answer(), expired]);
  } finally {
    clearTimeout(timer);
  }
}

function requestUrl(input: Parameters<Fetch>[0]): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

// A refresh that failed for a reason unrelated to the token. It is answered with a 429, which
// supabase-js treats as final: with a 502/503/504 or a thrown network error it would retry with
// a growing wait for up to 30 seconds, and a proxy cannot hold a page that long.
function transientRefreshFailure(): Response {
  return new Response(
    JSON.stringify({ code: "over_request_rate_limit", message: "The token could not be refreshed now" }),
    { status: 429, headers: { "content-type": "application/json" } },
  );
}

// The GitHub provider token is what lets whoever holds it act on GitHub as the user. Nothing of
// this package needs it, so it never reaches the session cookie: it is cut from the answer
// before supabase-js can store it.
async function withoutProviderTokens(response: Response): Promise<Response> {
  let body: unknown;
  try {
    body = await response.clone().json();
  } catch {
    return response;
  }
  if (typeof body !== "object" || body === null) return response;
  if (!("provider_token" in body) && !("provider_refresh_token" in body)) return response;
  const { provider_token: _t, provider_refresh_token: _r, ...rest } = body as Record<string, unknown>;
  const headers = new Headers(response.headers);
  headers.delete("content-length");
  headers.delete("content-encoding");
  headers.delete("transfer-encoding");
  return new Response(JSON.stringify(rest), {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/**
 * Wraps `fetch` so that (1) a call that verifies the visitor, or the sign-out, fails after
 * `timeoutMs`, (2) a refresh that fails with a 429, a 5xx, a network error or that time limit is
 * recorded in `state` and, unless it was the 429, turned into a final answer, and (3) the GitHub
 * provider token is cut from what the token endpoint returns. When `skipRenewal` says so, a refresh
 * is not sent: it fails at once as in (2). With `keysWithRenewal`, a refresh also asks for the
 * signing keys, and the next call for them gets that answer. `state` also gets what a sign-out
 * ended.
 */
export function guardFetch(
  base: Fetch,
  state: RefreshState,
  timeoutMs: number = AUTH_TIMEOUT_MS,
  options: { skipRenewal?: () => Promise<boolean>; keysWithRenewal?: boolean } = {},
): Fetch {
  let keys: { url: string; answer: Promise<Response> } | undefined;
  return async (input, init) => {
    const url = requestUrl(input);
    const refresh = isRefreshUrl(url);
    if (refresh && (await options.skipRenewal?.())) {
      state.transientFailure = true;
      return transientRefreshFailure();
    }
    if (isLogoutUrl(url)) state.asked = claimsOf(new Headers(init?.headers).get("authorization") ?? "");
    const limited = hasTimeLimit(url, init?.method ?? "GET");
    if (refresh && options.keysWithRenewal) {
      const keysUrl = new URL(".well-known/jwks.json", url).href;
      const apikey = new Headers(init?.headers).get("apikey");
      const answer = fetchWithin(base, timeoutMs, keysUrl, apikey ? { headers: { apikey } } : undefined);
      // Nobody may ask for them (no session is left): a failure then is nobody's.
      answer.catch(() => undefined);
      keys = { url: keysUrl, answer };
    }
    const ahead = keys?.url === url ? keys.answer : undefined;
    if (ahead) keys = undefined;
    let response: Response;
    try {
      response = limited
        ? await (ahead ?? fetchWithin(base, timeoutMs, input, init))
        : await base(input, init);
    } catch (error) {
      // Only the time limit: an error that fails at once has no wait to spare the next client.
      if (limited && (error as Error | undefined)?.name === "TimeoutError") state.timedOut = true;
      if (!refresh) throw error;
      state.transientFailure = true;
      return transientRefreshFailure();
    }
    if (refresh && response.status === 429) {
      state.transientFailure = true;
    } else if (refresh && response.status >= 500) {
      state.transientFailure = true;
      return transientRefreshFailure();
    }
    if (state.asked && isLogoutUrl(url) && response.ok) {
      const { id, user } = state.asked;
      state.ended = new URL(url).searchParams.get("scope") === "global" ? { user } : { id };
    }
    if (isTokenUrl(url) && response.ok) return withoutProviderTokens(response);
    return response;
  };
}

// Whether the token of the session cookie is still good, by the `expires_at` supabase-js goes by.
// It only decides whether to renew: who is visiting is always read from the verified token.
function hasUnexpiredToken(config: AuthConfig, cookies: Cookie[]): boolean {
  const { expiresAt = 0 } = readStoredSession(cookies, config.supabaseUrl) ?? {};
  return expiresAt * 1000 > Date.now();
}

// How many sessions a sign-out revokes besides its own. A browser holds two at most, or three with
// one renewed on the way, and a few mixes when chunks of two are read together: the bound is for a
// header made to send Supabase a call per cookie.
const MAX_OTHER_SESSIONS = 8;

// The answers to a renewal that say the session is over, so there is nothing left to revoke. Only
// by their code: a 400, 403 or 404 may also be of a gateway, a hook of the project or a banned
// user, and then the session is still there. supabase-js takes `session_not_found` for no error.
const OVER = ["refresh_token_not_found", "refresh_token_already_used", "session_expired", "user_not_found"];

const isRemoval = (cookie: CookieToSet) => cookie.value === "" || cookie.options?.maxAge === 0;

export interface SessionClient {
  client: SupabaseClient;
  state: RefreshState;
}

/**
 * The Supabase client for one request, with the session in cookies set as this package says.
 *
 * @supabase/ssr clears the cookie whenever supabase-js drops the session, and supabase-js drops
 * it after a refresh that fails with a 429 (spike S2 saw it). This client never writes a
 * removal after a transient refresh failure, so the cookie stays and the next request tries
 * again; only a refresh Supabase answers with an invalid token (or a sign-out) clears it.
 */
export function createSessionClient(config: AuthConfig, store: CookieStore, deps: ClientDeps = {}): SessionClient {
  const state: RefreshState = { transientFailure: false };
  const { skipRenewal = false, keysWithRenewal, onlyItsSession = false } = deps;
  const ofThisProject = (name: string) =>
    isSessionCookie(name, config.supabaseUrl) || isVerifierCookie(name, config.supabaseUrl);
  // The names of the cookies this client removed, and has not written again.
  const removed = new Set<string>();
  // Its removals are then the ones the sign-out writes at the end.
  let signingOut = false;
  const getAll = () => readableCookies(store.getAll(), config.supabaseUrl);
  const client = createServerClient(config.supabaseUrl, config.publishableKey, {
    cookieOptions: cookieOptions(config),
    cookies: {
      getAll,
      setAll: (cookies, headers) => {
        const allowed = state.transientFailure || signingOut ? cookies.filter((cookie) => !isRemoval(cookie)) : cookies;
        // supabase-js removes a session that is over more than once, with every chunk each time, and
        // Next.js writes all the lines again for each one: with hundreds it takes seconds.
        const toWrite = allowed.filter((cookie) => !isRemoval(cookie) || !removed.has(cookie.name));
        if (toWrite.length === 0) return;
        for (const cookie of toWrite) {
          if (isRemoval(cookie)) removed.add(cookie.name);
          else removed.delete(cookie.name);
        }
        // A removal also carries `Expires`, as `cookieRemoval` says, and @supabase/ssr's own of the
        // host alone get their name, as `hostOnlyRemovals` says.
        const list = (toWrite as CookieToSet[]).map((cookie) => {
          if (!isRemoval(cookie)) return cookie;
          const hostOnly = config.cookieDomain !== undefined && !cookie.options.domain;
          const name = hostOnly ? hostOnlyName(cookie.name) : cookie.name;
          return { ...cookie, name, options: { ...cookie.options, expires: new Date(0) } };
        });
        return store.setAll(list, headers);
      },
    },
    global: {
      fetch: guardFetch(deps.fetch ?? fetch, state, deps.timeoutMs, {
        skipRenewal: async () => (skipRenewal === "unexpired" ? hasUnexpiredToken(config, getAll()) : skipRenewal),
        keysWithRenewal,
      }),
    },
  });
  // A sign-out always clears the cookies, the PKCE verifiers of a sign-in left halfway too. With an
  // expired access token supabase-js refreshes first, and if that refresh fails for a 429, a 5xx or
  // the network, or if the sign-out itself gets no answer in time, it returns without removing the
  // session (and the guard drops the removals it did ask for): the visitor would stay signed in.
  // So whatever signOut did, the removals are written here, past the guard. They cover the cookies
  // of a session renewed on the way too, which may have other names (one cookie, or chunks).
  // supabase-js revokes the one session it reads. All the others the request has seen (`seen`) are
  // revoked at the same time, each by a client of its own that holds nothing else. None is left out
  // for what its token or another one says (that it was renewed, that it expired): a forged cookie
  // could say it of a session that is still valid.
  const signOut = client.auth.signOut.bind(client.auth);
  type SignOut = typeof signOut;
  client.auth.signOut = async (...args: Parameters<SignOut>) => {
    // `others` signs out the other sessions and keeps this one: its cookie stays.
    if (onlyItsSession || args[0]?.scope === "others") return signOut(...args);
    state.asked = state.ended = undefined; // Of an earlier sign-out of this client.
    signingOut = true;
    const seen = async () => [getAll(), ...((await store.seen?.()) ?? [])];
    const read = readStoredSession(getAll(), config.supabaseUrl);
    // supabase-js goes by the `expires_at` of the cookie. If it is not the `exp` of the token, it
    // may not renew when it has to, or see no session: then this one is also asked for apart.
    const others = storedSessions(await seen(), config.supabaseUrl)
      .filter((session) => !(read && read.expiresAt === read.exp && isSame(session, read)))
      .slice(0, MAX_OTHER_SESSIONS);
    const revoking = Promise.all(others.map((session) => revoke(session, args)));
    try {
      const { error } = await settled(signOut(...args));
      const results = [{ session: read, error, state }, ...(await revoking)];
      // A call that failed matters while its session may be valid: not when Supabase says it is
      // over, nor when another call ended it, as with what a renewed session was before. A token
      // that lies about whose it is has no session, so believing it here hides nothing. What
      // supabase-js reads may be no session but chunks of two: its error is of nobody, unless it
      // was renewed.
      const over = ({ id, user }: TokenClaims) =>
        results.some(({ state: { ended } }) => (id && id === ended?.id) || (user && user === ended?.user));
      const failed = results.find(({ session, error, state: { asked = session } }) =>
        asked && error && !OVER.includes(error.code ?? "") && !over(asked));
      return { error: failed?.error ?? null };
    } finally {
      signingOut = false;
      const names = [...new Set((await seen()).flat().map(({ name }) => name))].filter(ofThisProject);
      const removals: CookieToSet[] = [
        ...hostOnlyRemovals(names, config),
        ...names.map((name) => cookieRemoval(name, config)),
      ];
      if (removals.length > 0) await store.setAll(removals, { "Cache-Control": "no-store" });
    }
  };
  // What supabase-js throws is one more error: a sign-out that ended there would not wait for the
  // others, and a site would lose the removals with the answer.
  function settled(signingOut: ReturnType<SignOut>): ReturnType<SignOut> {
    return signingOut.catch((error) => ({ error }));
  }
  async function revoke(session: StoredSession, args: Parameters<SignOut>) {
    const cookie = { name: sessionCookieName(config.supabaseUrl), value: cookieValueOf(session) };
    // The proxy's renewal that hung was not this session's, so an expired one is renewed.
    const own = { ...deps, skipRenewal: skipRenewal && ("unexpired" as const), onlyItsSession: true };
    const other = createSessionClient(config, { getAll: () => [cookie], setAll: () => {} }, own);
    const { error } = await settled(other.client.auth.signOut(...args));
    return { session, error, state: other.state };
  }
  // @supabase/ssr is typed against the CommonJS build of supabase-js and this package against the
  // ES module one: the same class, which TypeScript sees as two.
  return { client: client as unknown as SupabaseClient, state };
}
