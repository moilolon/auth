import { createServerClient } from "@supabase/ssr";
import { AuthApiError, AuthError, type SupabaseClient } from "@supabase/supabase-js";
import type { AuthConfig } from "./config.ts";
import {
  cookieOptions,
  cookieRemoval,
  hostOnlyName,
  hostOnlyRemovals,
  isKeptCookie,
  isSessionCookie,
  isVerifierCookie,
  keptCookieName,
  NOT_ALL_KEPT,
  sessionCookieName,
  signedOutCookieName,
} from "./cookies.ts";
import { keeping } from "./keep.ts";
import { rememberKeys, signatureChecker } from "./keys.ts";
import {
  claimsOf,
  cookieValueOf,
  distinct,
  isId,
  isReadable,
  isSame,
  keptNamesOf,
  keptSessions,
  readableCookies,
  readStoredSession,
  refreshTokenIn,
  storedSessions,
  userOf,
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
  /** Returns `false` when nothing can be written here, as in a server component. */
  setAll(cookies: CookieToSet[], headers: Record<string, string>): void | boolean | Promise<void | boolean>;
  /**
   * Every cookie this request has seen, one list per place it was seen in: what other clients wrote
   * where `getAll` does not look and, the last, what the browser sent, a repeated name as many times
   * as it came. `getAll` gives the one session the client works with; a sign-out revokes and
   * removes the ones here too, and a visit keeps those it writes over.
   */
  seen?(): Promise<Cookie[][]>;
  /** What `setAll` writes on, the same object for every client that writes there. */
  target?: object;
  /**
   * Whether only a sign-out removes the cookies of the host alone here, and not a session that is
   * over or renewed: they may be of another session, which a sign-out has to find later.
   */
  keepsHostOnly?: boolean;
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
  /** The refresh failed, and nobody said that the session is over (429, 5xx, network, a hook…). */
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
   * What a sign-out of this client ended, or was told that is over: a session (`id`), or with the scope
   * `global` all those of a user. It comes from a token Supabase accepted, so it is sure.
   */
  ended?: { id?: string; user?: string };
  /** The refusal of a sign-out that supabase-js takes for done, when the session may be valid. */
  refused?: AuthError;
  /** The refresh tokens Supabase gave another one for, and the ones of a session that is over. */
  used: Set<string>;
  over: Set<string>;
  /** The one Supabase refused because it had been used: its session may not be over. */
  spentToken?: string;
  /** The last refresh token Supabase gave this client, or the one it began with. */
  refreshToken?: string;
  /** What this client waited to know which session to read: every call it makes later has as much less. */
  spent?: number;
  /** When the time of the renewal runs out: what a visit asks about other sessions has what is left. */
  until?: number;
  /** The sessions of the browser that are over, that a renewal replaced or that a visit ended. */
  done: StoredSession[];
  /** Somebody signed in with this client: what it writes says nothing of the session read. */
  signedIn?: boolean;
}

export const newRefreshState = (): RefreshState => ({ transientFailure: false, used: new Set(), over: new Set(), done: [] });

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

// The answers that say the session is over, so there is nothing left to revoke. Only by their code: a
// 400, 403 or 404 may also be of a gateway, a hook of the project or a banned user, and then the
// session is still there.
const OVER = [
  "refresh_token_not_found",
  "refresh_token_already_used",
  "session_expired",
  "session_not_found",
  "user_not_found",
];

// Of those, the ones that leave nothing to revoke. A refresh token that comes back used says that no
// refresh token of the session is good, or with the rotation turned off not even that: an access token
// given before may still be.
const GONE = OVER.filter((code) => code !== "refresh_token_already_used");

interface ErrorBody {
  code?: unknown;
  error_code?: unknown;
  message?: unknown;
}

// What an answer that is not a 2xx says. The code is in one field or the other, by the version of
// the API.
async function errorOf(response: Response): Promise<{ code?: string; message?: string }> {
  try {
    const { code, error_code, message }: ErrorBody = await response.clone().json();
    const text = (value: unknown) => (typeof value === "string" ? value : undefined);
    return { code: text(code) ?? text(error_code), message: text(message) };
  } catch {
    return {}; // Not JSON, or not an object: it is not of Supabase Auth.
  }
}

// Whether a renewal answered with a 2xx has a session, by what supabase-js looks for. For one that
// has none it would drop the session of the cookies, or try again for 30 s.
async function hasTokens(response: Response): Promise<boolean> {
  try {
    const { access_token, refresh_token, expires_in } = await response.clone().json();
    return Boolean(access_token && refresh_token && expires_in);
  } catch {
    return false;
  }
}

// The refusals of a sign-out supabase-js returns no error for.
const TAKEN_FOR_DONE = [401, 403, 404];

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

/** What `guardFetch` may be told besides its time limit. */
export interface GuardOptions {
  skipRenewal?: () => Promise<boolean>;
  keysWithRenewal?: boolean;
  /** Gets what the project answers about its signing keys. */
  onKeys?: (response: Response) => void;
  /**
   * What to answer to a renewal whose session is over, in the time given: the tokens of another session
   * the visitor goes on with, or why it could not be asked for. Nothing when there is no other.
   */
  instead?: (refreshToken: string, timeoutMs: number) => Promise<Response | undefined>;
  /** Whether what a renewal gives is written for every host of the domain: the session says so. */
  ofDomain?: boolean;
}

/**
 * Wraps `fetch` so that (1) a call that verifies the visitor, or the sign-out, fails after
 * `timeoutMs`, (2) a refresh that fails for anything but the end of the session is recorded in
 * `state` and, when supabase-js would try it again (a 5xx, a network error, that time limit, an
 * answer with no session), turned into a final answer, and (3) the GitHub provider token is cut from
 * what the token endpoint returns. When `skipRenewal` says so, a refresh is not sent: it fails at
 * once as in (2). With `keysWithRenewal`, a refresh also asks for the signing keys, and the next
 * call for them gets that answer. `state` also gets what a sign-out ended, or why it was refused; one
 * whose token is refused is asked for again with a new one.
 */
export function guardFetch(
  base: Fetch,
  state: RefreshState,
  timeoutMs: number = AUTH_TIMEOUT_MS,
  { skipRenewal, keysWithRenewal, onKeys, instead, ofDomain = false }: GuardOptions = {},
): Fetch {
  let keys: { url: string; answer: Promise<Response> } | undefined;
  const limit = () => Math.max(timeoutMs - (state.spent ?? 0), 0);

  async function renew(url: string, init: RequestInit | undefined, refreshToken: string): Promise<Response> {
    let response: Response;
    const [ms, start] = [limit(), performance.now()];
    state.until = start + ms;
    try {
      response = await fetchWithin(base, ms, url, init);
    } catch (error) {
      // Only the time limit: an error that fails at once has no wait to spare the next client.
      if ((error as Error | undefined)?.name === "TimeoutError") state.timedOut = true;
      state.transientFailure = true;
      return transientRefreshFailure();
    }
    if (response.status >= 500 || (response.ok && !(await hasTokens(response)))) {
      state.transientFailure = true;
      return transientRefreshFailure();
    }
    if (response.ok) {
      state.used.add(refreshToken);
      const session = await response.json();
      state.refreshToken = session.refresh_token;
      // supabase-js keeps it in the cookie with the rest: `choose` needs it.
      return ofDomain ? Response.json({ ...session, of_domain: true }) : Response.json(session);
    }
    const { code } = await errorOf(response);
    if (response.status === 429 || !OVER.includes(code ?? "")) {
      state.transientFailure = true;
      return response;
    }
    if (GONE.includes(code ?? "")) state.over.add(refreshToken);
    else state.spentToken = refreshToken;
    return (await instead?.(refreshToken, ms - (performance.now() - start))) ?? response;
  }

  // What an answer to a sign-out says: what is over, or why Supabase refused it when its session may be
  // valid. supabase-js takes a 401, a 403 or a 404 for done.
  async function record(response: Response, asked: TokenClaims, isGlobal: boolean): Promise<void> {
    state.refused = undefined;
    const { code, message = "Supabase refused the sign-out" } = response.ok ? {} : await errorOf(response);
    if (response.ok) state.ended = isGlobal ? { user: asked.user } : { id: asked.id };
    else if (GONE.includes(code ?? "")) state.ended = { id: asked.id };
    else if (TAKEN_FOR_DONE.includes(response.status)) state.refused = new AuthApiError(message, response.status, code);
  }

  async function signOut(url: string, init: RequestInit | undefined): Promise<Response> {
    const [ms, start] = [limit(), performance.now()];
    const left = () => Math.max(ms - (performance.now() - start), 0);
    const ask = async (token?: string) => {
      const headers = new Headers(init?.headers);
      if (token) headers.set("authorization", `Bearer ${token}`);
      state.asked = claimsOf(headers.get("authorization") ?? "");
      const response = await fetchWithin(base, left(), url, { ...init, headers });
      await record(response, state.asked, new URL(url).searchParams.get("scope") === "global");
      return response;
    };
    const response = await ask();
    // What a forged cookie or a mix of chunks gets, which have no session, but also a good one whose
    // token Supabase no longer takes: it ran out on the way or by another clock, or its key was
    // revoked. The refresh token tells them apart, as only Supabase gives one that is good.
    if (state.refused?.code !== "bad_jwt" || !state.refreshToken) return response;
    try {
      const apikey = new Headers(init?.headers).get("apikey") ?? "";
      const renewal = await fetchWithin(base, left(), ...refreshRequest(new URL("/auth/v1/", url).href, apikey, state.refreshToken));
      if (renewal.ok && (await hasTokens(renewal))) {
        state.used.add(state.refreshToken);
        return await ask((await renewal.json()).access_token);
      }
      const { code, message = "Supabase refused the renewal" } = await errorOf(renewal);
      state.refused = GONE.includes(code ?? "") ? undefined : new AuthApiError(message, renewal.status, code);
    } catch {
      state.refused = new AuthError("Supabase did not say whether the session is over");
    }
    return response;
  }

  return async (input, init) => {
    const url = requestUrl(input);
    if (isRefreshUrl(url)) {
      if (await skipRenewal?.()) {
        state.transientFailure = true;
        return transientRefreshFailure();
      }
      if (keysWithRenewal) {
        const keysUrl = new URL(".well-known/jwks.json", url).href;
        const apikey = new Headers(init?.headers).get("apikey");
        const answer = fetchWithin(base, limit(), keysUrl, apikey ? { headers: { apikey } } : undefined);
        // Nobody may ask for them (no session is left): a failure then is nobody's.
        answer.catch(() => undefined);
        keys = { url: keysUrl, answer };
      }
      return withoutProviderTokens(await renew(url, init, refreshTokenOf(init)));
    }
    if (isLogoutUrl(url)) return signOut(url, init);
    if (!hasTimeLimit(url, init?.method ?? "GET")) {
      const response = await base(input, init);
      if (!isTokenUrl(url) || !response.ok) return response;
      state.signedIn = true;
      return withoutProviderTokens(response);
    }
    const ahead = keys?.url === url ? keys.answer : undefined;
    if (ahead) keys = undefined;
    try {
      const response = await (ahead ?? fetchWithin(base, limit(), input, init));
      if (url.endsWith("/jwks.json")) onKeys?.(response.clone());
      return response;
    } catch (error) {
      if ((error as Error | undefined)?.name === "TimeoutError") state.timedOut = true;
      throw error;
    }
  };
}

// The call supabase-js makes to renew a session.
const refreshRequest = (authUrl: string, apikey: string, refreshToken: string): [url: string, init: RequestInit] => [
  `${authUrl}token?grant_type=refresh_token`,
  {
    method: "POST",
    headers: { apikey, "content-type": "application/json;charset=UTF-8" },
    body: JSON.stringify({ refresh_token: refreshToken }),
  },
];

function refreshTokenOf(init: RequestInit | undefined): string {
  try {
    return String(JSON.parse(String(init?.body)).refresh_token);
  } catch {
    return "";
  }
}

// Whether the token of the session is still good, by the `expires_at` supabase-js goes by. It only
// decides whether to renew: who is visiting is always read from the verified token.
const isUnexpired = ({ expiresAt = 0 }: Partial<StoredSession> = {}) => expiresAt * 1000 > Date.now();

/**
 * How many sessions a sign-out revokes besides its own when it cannot tell that Supabase signed their
 * tokens. A browser holds a few: the bound is for a header made to send Supabase a call per cookie.
 */
export const MAX_OTHER_SESSIONS = 8;

/** How many it revokes in all. A header of 16 KB, the most Node.js takes, does not hold as many. */
export const MAX_SESSIONS = 32;

/** What the ids a sign-out leaves may take: the ones of `MAX_SESSIONS`, each a UUID. */
const MAX_SIGNED_OUT_LENGTH = MAX_SESSIONS * 37;

// How long an access token may last at Supabase: an hour by default and a week at most.
const [HOUR, WEEK] = [60 * 60, 7 * 24 * 60 * 60];
const lifeOf = (sessions: StoredSession[]) => Math.min(WEEK, Math.max(HOUR, ...sessions.map(({ life = 0 }) => life)));

// supabase-js renews a session with less than this left.
const RENEWAL_MARGIN = 90;
const needsRenewal = ({ exp = 0 }: StoredSession) => exp - Date.now() / 1000 < RENEWAL_MARGIN;
// Whether nothing was issued between two copies of a session: a renewal waits for a token to be about to
// expire, so a copy in between would put them two lives apart.
function isNextOf(newer: StoredSession, older: StoredSession): boolean {
  const issuedAt = ({ exp = Infinity, life = 0 }: StoredSession) => exp - life;
  return older.exp !== undefined && older.exp === older.expiresAt &&
    issuedAt(newer) - issuedAt(older) < 2 * ((older.life ?? 0) - RENEWAL_MARGIN);
}

// What a client has written the session cookies on. The sessions the browser sent are dealt with by
// then: a sign-out revoked them, or a visit kept them.
const written = new WeakSet<object>();

const LEFT_OUT = "The browser holds more sessions than one sign-out revokes: some may still be valid";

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
 * removal after a refresh that failed for anything but the end of the session, so the cookie stays
 * and the next request tries again; only Supabase saying that it is over, by the code of its answer
 * (or a sign-out), clears it.
 */
export function createSessionClient(config: AuthConfig, store: CookieStore, deps: ClientDeps = {}): SessionClient {
  const state: RefreshState = newRefreshState();
  const { skipRenewal = false, keysWithRenewal, onlyItsSession = false, timeoutMs = AUTH_TIMEOUT_MS } = deps;
  const url = config.supabaseUrl;
  const base = deps.fetch ?? fetch;
  const isSession = ({ name }: Cookie) => isSessionCookie(name, url);
  const ofThisProject = (name: string) =>
    [isSessionCookie, isKeptCookie, isVerifierCookie].some((is) => is(name, url));
  // Its removals are then the ones the sign-out writes at the end.
  let signingOut = false;
  // What supabase-js read last: its writes are what changes from there.
  let given: Cookie[] = [];
  const isHostOnly = ({ options }: CookieToSet) => config.cookieDomain !== undefined && !options.domain;
  const seen = async () => [store.getAll(), ...((await store.seen?.()) ?? [])];
  // The places that still say what the browser has: not what it sent, once a client has written.
  const lists = async () => (store.target && written.has(store.target) ? [store.getAll()] : await seen());
  const write = async (list: CookieToSet[], headers: Record<string, string>): Promise<boolean> => {
    if ((await store.setAll(list, headers)) === false) return false;
    if (store.target && list.some(isSession)) written.add(store.target);
    return true;
  };
  const isSigned = signatureChecker(url, (...args) => client.auth.getClaims(...args), () => {
    const headers = { apikey: config.publishableKey };
    // Half the limit: a renewal may come after it, and has to have some of it.
    return spending(fetchWithin(base, timeoutMs / 2, `${url}/auth/v1/.well-known/jwks.json`, { headers }));
  });

  /**
   * The cookies supabase-js reads. Of a name sent twice they have the last one, and that session is the
   * one the visitor goes on with, but for this:
   * - A host may hold an older copy of a session that another host has renewed. Its refresh token was
   *   used, and Supabase ends a session when one comes back: the newest copy is read instead.
   * - What is no session, or has a token Supabase did not sign, is not one to go on with when another
   *   cookie has one. Without another, it stays as it is.
   * - Nor is what a visit wrote after a sign-out, which that sign-out left the id of
   *   (`signedOutCookieName`). Anybody can plant that cookie, so it decides nothing: Supabase is asked
   *   whether the session is over, and only then it is removed.
   * Only a session whose token Supabase signed takes the place of the one read: any host of the
   * domain can plant a cookie that says to be newer.
   */
  const marked = new Map<string, Promise<boolean | undefined>>();
  async function choose(): Promise<Cookie[]> {
    const cookies = readableCookies(store.getAll(), url);
    // After a renewal that hung there is no time to look for another one.
    if (onlyItsSession || skipRenewal) return cookies;
    const read = readStoredSession(cookies, url);
    const all = await lists();
    const signedOut = signedOutIn(all);
    const inCookies = storedSessions(all, url);
    const isMarked = !signingOut && read?.id !== undefined && signedOut.includes(read.id) && isUnexpired(read);
    // Once for each client, as supabase-js reads the cookies several times.
    if (isMarked && !marked.has(read.accessToken)) marked.set(read.accessToken, spending(isOver(read, timeoutMs / 2)));
    const isOut = isMarked && (await marked.get(read.accessToken));
    // Supabase did not say: this request has no session, and nothing is written.
    if (isMarked && isOut === undefined) return cookies.filter((cookie) => !isSession(cookie));
    if (isOut) state.done.push(...inCookies.filter(({ id }) => id === read?.id));
    const good = inCookies.filter(({ expiresAt, exp, text = "" }) => expiresAt === exp && isReadable(text));
    const newer = [...good, ...keptSessions(all, url)].filter(({ id, exp = 0 }) => id && id === read?.id && exp > (read.exp ?? 0));
    let chosen = read && !isOut ? await firstSigned(newer) : undefined;
    // Unless the newer one may be of this host alone. Then the others have the older one, and may send
    // it at the same time: Supabase takes the refresh token before the last one, but not the one before
    // that. So when both copies need a renewal the older is sent, and every host gets the same session.
    if (read && chosen && !chosen.isOfDomain && needsRenewal(chosen) && isNextOf(chosen, read) && (await isSigned(read.accessToken))) return cookies;
    const others = good.filter((one) => one.id && !signedOut.includes(one.id) && !(read && isSame(one, read)));
    // Not in a sign-out, which asks for all of them.
    const isWanted = async () => !read || isOut || (await isSigned(read.accessToken)) === false;
    if (!chosen && others.length > 0 && !signingOut && (await isWanted())) chosen = await firstSigned(others);
    if (!chosen && !isOut) return cookies;
    // `{}` is what supabase-js takes for a session that is broken, and removes.
    const value = chosen ? (chosen.text ?? cookieValueOf(chosen)) : "{}";
    return [...cookies.filter((cookie) => !isSession(cookie)), { name: sessionCookieName(url), value }];
  }
  // Asks Supabase whether a session is over, with its access token alone: a refresh token beside it may
  // be of another session, which would end if it were an old one. With `isToEnd`, it ends that one session.
  // `undefined` when Supabase did not say.
  async function isOver({ accessToken }: StoredSession, ms: number, isToEnd = false): Promise<boolean | undefined> {
    const headers = { apikey: config.publishableKey, authorization: `Bearer ${accessToken}` };
    const [path, method] = isToEnd ? ["logout?scope=local", "POST"] : ["user", "GET"];
    try {
      const response = await fetchWithin(base, ms, `${url}/auth/v1/${path}`, { method, headers });
      return response.ok ? isToEnd : GONE.includes((await errorOf(response)).code ?? "") || undefined;
    } catch (error) {
      if (!isToEnd && (error as Error | undefined)?.name === "TimeoutError") state.timedOut = true;
      return undefined;
    }
  }
  async function spending<T>(work: Promise<T>): Promise<T> {
    const start = performance.now();
    try {
      return await work;
    } finally {
      state.spent = (state.spent ?? 0) + performance.now() - start;
    }
  }
  async function firstSigned(sessions: StoredSession[]): Promise<StoredSession | undefined> {
    const newestFirst = sessions.toSorted((a, b) => (b.exp ?? 0) - (a.exp ?? 0));
    for (const session of newestFirst.slice(0, MAX_OTHER_SESSIONS)) {
      if (session.accessToken && (await isSigned(session.accessToken))) return session;
    }
    return undefined;
  }
  const signedOutIn = (all: Cookie[][]) =>
    all.flat().filter(({ name }) => name === signedOutCookieName(url)).flatMap(({ value }) => value.split("."));
  // supabase-js reads them several times in each call: the answer is the same while they are.
  let chosenFrom = "";
  const getAll = async () => {
    const from = JSON.stringify([signingOut, store.getAll()]);
    if (from !== chosenFrom) given = await choose();
    chosenFrom = from;
    return given;
  };

  // The session read is over, but the browser may hold another one of the same person, and nobody
  // asked to sign out: supabase-js gets that one, as if it were what the renewal gave. Never one of
  // somebody else, as the visitor would change accounts and not know. A token that is still good is
  // given as it is, with no call.
  async function goOnWithAnother(refreshToken: string, left: number): Promise<Response | undefined> {
    if (onlyItsSession || signingOut) return undefined;
    const deadline = performance.now() + left;
    const all = await lists();
    const signedOut = signedOutIn(all);
    const read = readStoredSession(given, url);
    if (!read?.user) return undefined;
    const others = [...storedSessions(all, url).filter(({ expiresAt, exp }) => expiresAt === exp), ...keptSessions(all, url)]
      .filter(({ id, user, refreshToken: own }) => user === read.user && id && id !== read.id && !signedOut.includes(id) && own !== refreshToken)
      .toSorted((a, b) => (b.exp ?? 0) - (a.exp ?? 0));
    // The newest copy of each: Supabase ends a session when an old refresh token comes back.
    const newest = others.filter(({ id }, i) => others.findIndex((one) => one.id === id) === i);
    for (const other of newest.slice(0, MAX_OTHER_SESSIONS)) {
      if (!other.accessToken || !(await isSigned(other.accessToken))) continue;
      const time = deadline - performance.now();
      if (time <= 0) break;
      const now = Math.floor(Date.now() / 1000);
      const { access_token, refresh_token } = { access_token: other.accessToken, refresh_token: other.refreshToken };
      if (other.exp && other.exp > now) {
        const user = userOf(other) ?? { id: other.user };
        return Response.json({ access_token, refresh_token, token_type: "bearer", expires_in: other.exp - now, expires_at: other.exp, user });
      }
      const its: RefreshState = { ...newRefreshState(), used: state.used, over: state.over };
      const answer = await guardFetch(base, its, time)(...refreshRequest(`${url}/auth/v1/`, config.publishableKey, refresh_token));
      if (its.timedOut) state.timedOut = true;
      if (answer.ok) return answer;
      if (its.transientFailure) {
        state.transientFailure = true;
        return answer;
      }
    }
    return undefined;
  }

  // Writing a session, or removing one that is over, takes the cookies of the others the browser
  // holds: those of the same names, and all the chunks when the one read is a single cookie. No
  // sign-out could find them later, so each is ended (`ending`) or its tokens are kept in cookies of
  // their own, for a sign-out.
  // Returns what gives, once `list` is written, the cookies to write then.
  async function settling(list: CookieToSet[]): Promise<() => Promise<CookieToSet[]>> {
    if (onlyItsSession || signingOut || !list.some(isSession)) return async () => [];
    // The session as it will be. @supabase/ssr writes only the chunks that change, and the last one,
    // the end of the `user`, often does not: what is written alone may not read as a session.
    const after = new Map(given.filter(isSession).map(({ name, value }) => [name, value]));
    for (const cookie of list.filter(isSession)) {
      if (isRemoval(cookie)) after.delete(cookie.name);
      else after.set(cookie.name, cookie.value);
    }
    const cookies = [...after].map(([name, value]) => ({ name, value }));
    const now = readStoredSession(cookies, url);
    const read = readStoredSession(given, url);
    const last = readStoredSession(store.getAll(), url);
    const all = await lists();
    // Supabase answered about the one read: it is over, or renewed. But what is read may be chunks of
    // two sessions, and then the answer was about one of them.
    const isReadOver = read && state.over.has(read.refreshToken) && read.expiresAt === read.exp;
    const isRenewed = read && state.used.has(read.refreshToken) && read.id === now?.id;
    if (isReadOver || isRenewed) state.done.push(read);
    // A token that says it is of the session Supabase has just given either is, and that one stays, or
    // has no session.
    const isOfNow = ({ id }: StoredSession) => id !== undefined && id === now?.id;
    const stored = storedSessions(all, url);
    state.done.push(...stored.filter(({ refreshToken, expiresAt, exp }) => state.over.has(refreshToken) && expiresAt === exp));
    const known = [...state.done, ...(now ? [now] : [])];
    const dropped = distinct(stored.filter((session) => !isOfNow(session)), known);
    const names = [...new Set(all.flat().filter(isSession).map(({ name }) => name))];
    // Cookies supabase-js did not read, when another session took the place of the one they have.
    const unread = store.getAll().filter((one) => isSession(one) && !after.has(one.name) && !list.some(({ name }) => name === one.name));
    return async () => {
      // Whether the browser loses the others for sure. Through `cookies()` when the one read is over it
      // may not: the one of the host alone stays there, and the visitor may go on with it. Nor
      // without a domain: what is written is of the host alone, and the other one, of a domain, stays.
      const isLosing = config.cookieDomain !== undefined && !(store.keepsHostOnly && !now);
      const others = isLosing && !state.signedIn ? await ending(dropped, now) : dropped;
      state.done.push(...dropped.filter((one) => !others.includes(one)));
      const gone = [...state.done, ...(now ? [now] : [])];
      // Those kept before that are now the session of the browser, as it was, or that are over.
      const stale = keptNamesOf((one) => isOfNow(one) || gone.some(({ refreshToken }) => refreshToken === one.refreshToken), all, url);
      const removals = [...stale, ...unread.map(({ name }) => name)].map((name) => cookieRemoval(name, config));
      // Also with none to keep, when the visitor goes on with another session or another copy of it than
      // the last cookie has: that one would stay in the cookie of the host alone, and be read again.
      const isAnother = now !== undefined && (read?.id !== now.id || (last && !(read && isSame(last, read))));
      // Nor when the browser has an older copy of it, which would stay in this host for good.
      const hasOlder = isLosing && stored.some((one) => isOfNow(one) && !(read && isSame(one, read)));
      if (dropped.length === 0 && !isAnother && !hasOlder) return removals;
      // A visit to another host at the same time does not see the cookie of this host alone, and may
      // write its own answer over the one of the domain, which is now the only one with the session
      // the browser goes on with. So that one is kept too, where nobody else writes: a sign-out finds
      // it, and its next renewal removes it.
      const copy = isLosing && dropped.length > 0 ? now : undefined;
      const rest = all.map((cookies) => cookies.filter(({ name }) => !stale.includes(name)));
      const { cookies: kept, areAll } = await keeping(config, others.map((session) => ({ session, maxAge: maxAgeOf(session) })), copy, rest);
      // The browser is left with one session in the session cookies: one of the host alone that is read
      // before the renewed one would be renewed on every visit. So every chunk is written, also those
      // that are the same in the cookies read, which may be the ones of the host alone, and those are
      // removed. Not when a session did not fit: it may be there.
      const unchanged = cookies.filter(({ name }) => !list.some((cookie) => cookie.name === name));
      return [
        ...(isLosing && areAll ? hostOnlyRemovals(names, config) : []),
        ...removals,
        ...unchanged.map((cookie) => ({ ...cookie, options: { ...cookieOptions(config) } })),
        ...kept,
      ] as CookieToSet[];
    };
    // Supabase refused its refresh token because it was used, and then no refresh token of that session
    // is good: what may be is an access token somebody got before, for as long as those last.
    function maxAgeOf({ refreshToken }: StoredSession): number | undefined {
      return state.spentToken === refreshToken ? lifeOf(stored) : undefined;
    }
  }

  // Ends the sessions the browser has just lost, all at once and in what is left of the time of the
  // renewal, and returns the ones to keep. Only one of the person who goes on, and with a token that is
  // still good, as `isOver` says; of the others, it only asks whether they are over, and one whose token
  // has expired is kept with no call.
  // Another host may go on with one of them from a cookie of its own, which nobody sees here. It then
  // goes on with this one (`goOnWithAnother`), but not if it had ended this one at the same time: so a
  // session never ends one with a greater id, and of any number of them one is always left.
  async function ending(sessions: StoredSession[], now?: StoredSession): Promise<StoredSession[]> {
    const left = (state.until ?? performance.now() + timeoutMs / 2) - performance.now();
    if (left <= 0) return sessions;
    const isMine = ({ id, user }: StoredSession) => Boolean(now?.id && now.user && user === now.user && id && id < now.id);
    const asked = sessions.filter(({ accessToken, id, exp = 0 }) => accessToken && id && exp * 1000 > Date.now()).slice(0, MAX_OTHER_SESSIONS);
    const over = (await Promise.all(asked.map(async (one) => ((await isOver(one, left, isMine(one))) ? one.id : undefined)))).filter(Boolean);
    return sessions.filter(({ id }) => !over.includes(id));
  }

  // A client that holds one session and nothing else.
  function clientOf(session: StoredSession, own: ClientDeps): SessionClient {
    const cookie = { name: sessionCookieName(url), value: cookieValueOf(session) };
    // The proxy's renewal that hung was not this session's, so an expired one is renewed.
    const all = { ...own, skipRenewal: skipRenewal && ("unexpired" as const), onlyItsSession: true };
    return createSessionClient(config, { getAll: () => [cookie], setAll: () => {} }, all);
  }
  const client = createServerClient(url, config.publishableKey, {
    cookieOptions: cookieOptions(config),
    cookies: {
      getAll,
      setAll: async (cookies, headers) => {
        // supabase-js removes a session it signs out several times, with every chunk each time, and
        // Next.js writes all the lines again for each one: with hundreds it takes seconds.
        const toWrite = (cookies as CookieToSet[]).filter((cookie) => !isRemoval(cookie) ||
          !(state.transientFailure || signingOut || (store.keepsHostOnly && isHostOnly(cookie))));
        if (toWrite.length === 0) return;
        // A removal also carries `Expires`, as `cookieRemoval` says, and @supabase/ssr's own of the
        // host alone get their name, as `hostOnlyRemovals` says.
        const list = toWrite.map((cookie) => {
          if (!isRemoval(cookie)) return cookie;
          const name = isHostOnly(cookie) ? hostOnlyName(cookie.name) : cookie.name;
          return { ...cookie, name, options: { ...cookie.options, expires: new Date(0) } };
        });
        const settle = await settling(list);
        if (!(await write(list, headers))) return;
        const more = await settle();
        if (more.length > 0) await write(more, headers);
      },
    },
    global: {
      fetch: guardFetch(base, state, timeoutMs, {
        skipRenewal: async () => (skipRenewal === "unexpired" ? isUnexpired(readStoredSession(given, url)) : skipRenewal),
        keysWithRenewal,
        onKeys: (response) => void rememberKeys(url, response),
        instead: goOnWithAnother,
        ofDomain: config.cookieDomain !== undefined,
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
  // revoked too, each by a client of its own that holds nothing else. None is left out for what its
  // token or another one says (that it was renewed, that it expired): a forged cookie could say it of
  // a session that is still valid.
  const supabaseSignOut = client.auth.signOut.bind(client.auth);
  type SignOut = typeof supabaseSignOut;
  const signOut = async (...args: Parameters<SignOut>) => {
    state.refused = undefined;
    state.refreshToken = readStoredSession(await getAll(), url)?.refreshToken;
    const { error } = await supabaseSignOut(...args);
    return { error: error ?? state.refused ?? null };
  };
  client.auth.signOut = async (...args: Parameters<SignOut>) => {
    // `others` signs out the other sessions and keeps this one: its cookie stays.
    if (onlyItsSession || args[0]?.scope === "others") return signOut(...args);
    state.asked = state.ended = undefined; // Of an earlier sign-out of this client.
    signingOut = true;
    const start = performance.now();
    const all = await seen();
    let current: StoredSession[] = [];
    let endedIds: (string | undefined)[] = [];
    try {
      const cookies = await getAll();
      const read = readStoredSession(cookies, url);
      // A mix of chunks may have a refresh token beside what is no token of Supabase. Whatever comes of
      // that one says nothing, but the refresh token may be all there is left of a session.
      const refreshToken = read ? undefined : refreshTokenIn(cookies, url);
      const rest = refreshToken ? [{ accessToken: "", refreshToken }] : [];
      // supabase-js goes by the `expires_at` of the cookie. If it is not the `exp` of the token, it
      // may not renew when it has to, or see no session: then this one is also asked for apart.
      const known = read && read.expiresAt === read.exp ? [read] : [];
      const stored = storedSessions(all, url);
      const inCookies = distinct([...stored, ...rest], known);
      current = [...known, ...inCookies, ...distinct(keptSessions(all, url), [...known, ...inCookies])];
      const { asking, leftOut } = await bounded(current.slice(known.length));
      // Supabase ends a session when an old refresh token comes back, and then the newest one cannot
      // sign it out. So the older copies of a session wait for the first ones, but not for long: what a
      // cookie says to be may be a lie, and the session behind it has to be asked for too.
      const isOlder = (one: StoredSession, i: number) => one.id !== undefined && [...known, ...asking.slice(0, i)].some(({ id }) => id === one.id);
      const [first, older] = [asking.filter((one, i) => !isOlder(one, i)), asking.filter(isOlder)];
      const left = () => timeoutMs - (performance.now() - start);
      const firstDone = Promise.all([
        settled(signOut(...args)).then(({ error }) => ({ session: read, error: read ? error : null, state })),
        ...first.map((session) => revoke(session, args, left())),
      ]);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const half = new Promise((resolve) => {
        if (older.length > 0) timer = setTimeout(resolve, left() / 2);
      });
      const olderDone = older.length === 0 ? [] : Promise.race([firstDone, half]).then(() => {
        clearTimeout(timer);
        return Promise.all(older.map((session) => revoke(session, args, left())));
      });
      const results = [...(await firstDone), ...(await olderDone)];
      endedIds = results.map(({ state: { ended, asked } }) => ended?.id ?? (ended && asked?.id));
      // A call that failed matters while its session may be valid: not when Supabase says it is
      // over, nor when another call ended it, as with what a renewed session was before. A token
      // that lies about whose it is has no session, so believing it here hides nothing. But when the
      // renewal failed the session is the one of the refresh token, and chunks of two sessions may have
      // it beside the token of the other: then all that it may be have to be over.
      const over = ({ id, user }: TokenClaims) =>
        results.some(({ state: { ended } }) => (id && id === ended?.id) || (user && user === ended?.user));
      const isEnded = async (session: StoredSession, code?: string) => {
        if (results.some(({ state: { ended, used } }) => ended && used.has(session.refreshToken))) return true;
        const same = stored.filter((one) => one.refreshToken === session.refreshToken && !isSame(one, session));
        if ([session, ...same].every(over)) return true;
        // An old refresh token beside a token Supabase did not sign, as a planted chunk leaves it: the
        // browser had no such session, and the one the refresh token is of is in another cookie.
        return code === "refresh_token_already_used" && (await isSigned(session.accessToken)) === false;
      };
      let failed: AuthError | undefined;
      for (const { session, error, state: { asked } } of results) {
        if (failed || !error || !(asked ?? session) || GONE.includes(error.code ?? "") || (asked && over(asked))) continue;
        if (!(session && (await isEnded(session, error.code)))) failed = error;
      }
      // The ones beyond the bound were not asked for, nor the ones an earlier visit had no room to
      // keep. Of a visit of this request, the browser sent them all.
      const isMissing = leftOut.some((session) => !over(session)) ||
        all.at(-1)?.some(({ name, value }) => value && name === keptCookieName(NOT_ALL_KEPT, url));
      return { error: failed ?? (isMissing ? new AuthError(LEFT_OUT) : null) };
    } finally {
      signingOut = false;
      const names = [...new Set((await seen()).flat().map(({ name }) => name))].filter(ofThisProject);
      const removals: CookieToSet[] = [
        ...hostOnlyRemovals(names, config),
        ...names.map((name) => cookieRemoval(name, config)),
      ];
      // A visit that is still running may write one of these sessions after this, renewed.
      const ids = [...new Set([...endedIds, ...current.map(({ id }) => id), ...signedOutIn(all)])].filter(isId).slice(0, MAX_SESSIONS);
      while (ids.join(".").length > MAX_SIGNED_OUT_LENGTH) ids.pop();
      const signedOut = { name: signedOutCookieName(url), value: ids.join("."), options: { ...cookieOptions(config), maxAge: lifeOf(current) } };
      if (removals.length > 0) await write([...removals, ...(ids.length > 0 ? [signedOut] : [])], { "Cache-Control": "no-store" });
    }
  };
  // Which sessions a sign-out asks for. When there are more than it asks for without looking, first the
  // ones Supabase signed the token of: forged ones cannot take their place.
  async function bounded(sessions: StoredSession[]): Promise<{ asking: StoredSession[]; leftOut: StoredSession[] }> {
    if (sessions.length <= MAX_OTHER_SESSIONS) return { asking: sessions, leftOut: [] };
    const signed = await Promise.all(sessions.map(({ accessToken }) => (accessToken ? isSigned(accessToken) : undefined)));
    const good = sessions.filter((_, i) => signed[i]);
    const rest = sessions.filter((_, i) => !signed[i]).slice(0, MAX_OTHER_SESSIONS);
    const asking = [...good, ...rest].slice(0, MAX_SESSIONS);
    return { asking, leftOut: sessions.filter((one) => !asking.includes(one)) };
  }
  // What supabase-js throws is one more error: a sign-out that ended there would not wait for the
  // others, and a site would lose the removals with the answer.
  function settled(signingOut: ReturnType<SignOut>): ReturnType<SignOut> {
    return signingOut.catch((error) => ({ error }));
  }
  async function revoke(session: StoredSession, args: Parameters<SignOut>, time: number) {
    const other = clientOf(session, { ...deps, timeoutMs: Math.max(time, 0) });
    const { error } = await settled(other.client.auth.signOut(...args));
    return { session, error, state: other.state };
  }
  // @supabase/ssr is typed against the CommonJS build of supabase-js and this package against the
  // ES module one: the same class, which TypeScript sees as two.
  return { client: client as unknown as SupabaseClient, state };
}
