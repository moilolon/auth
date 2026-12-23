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
} from "./cookies.ts";
import {
  claimsOf,
  cookieValueOf,
  isSame,
  keptSessions,
  keptCookiesOf,
  keptValueOf,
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
   * What a sign-out of this client ended: a session (`id`), or with the scope `global` all those
   * of a user. It comes from a token Supabase accepted, so it is sure.
   */
  ended?: { id?: string; user?: string };
  /** The refusal of a sign-out that supabase-js takes for done, when the session may be valid. */
  refused?: AuthError;
  /** Somebody signed in with this client: what it writes is not of a visit. */
  signedIn?: boolean;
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

/**
 * Wraps `fetch` so that (1) a call that verifies the visitor, or the sign-out, fails after
 * `timeoutMs`, (2) a refresh that fails for anything but the end of the session is recorded in
 * `state` and, when supabase-js would try it again (a 5xx, a network error, that time limit, an
 * answer with no session), turned into a final answer, and (3) the GitHub provider token is cut from
 * what the token endpoint returns. When `skipRenewal` says so, a refresh is not sent: it fails at
 * once as in (2). With `keysWithRenewal`, a refresh also asks for the signing keys, and the next
 * call for them gets that answer. `state` also gets what a sign-out ended, or why it was refused.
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
    if (refresh) {
      if (response.status >= 500 || (response.ok && !(await hasTokens(response)))) {
        state.transientFailure = true;
        return transientRefreshFailure();
      }
      if (!response.ok && (response.status === 429 || !OVER.includes((await errorOf(response)).code ?? ""))) {
        state.transientFailure = true;
      }
    }
    if (state.asked && isLogoutUrl(url)) {
      const { id, user } = state.asked;
      if (response.ok) {
        state.ended = new URL(url).searchParams.get("scope") === "global" ? { user } : { id };
      } else if (TAKEN_FOR_DONE.includes(response.status)) {
        const { code, message = "Supabase refused the sign-out" } = await errorOf(response);
        // `bad_jwt` is what a forged cookie or a mix of chunks gets, which have no session.
        if (code !== "bad_jwt" && !OVER.includes(code ?? "")) state.refused = new AuthApiError(message, response.status, code);
      }
    }
    if (!isTokenUrl(url) || !response.ok) return response;
    if (!refresh) state.signedIn = true;
    return withoutProviderTokens(response);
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
export const MAX_OTHER_SESSIONS = 8;

// How long the session cookies may be with the ones a visit keeps, unless the browser sent more:
// Node.js takes 16 KB of headers, and a mix of chunks is one more to keep.
const MAX_KEPT_LENGTH = 13_000;

// What a client has written the session cookies on. The sessions the browser sent are dealt with by
// then: a sign-out revoked them, or a visit kept them.
const written = new WeakSet<object>();

const LEFT_OUT = "The browser holds more sessions than one sign-out revokes: some may still be valid";

const isRemoval = (cookie: CookieToSet) => cookie.value === "" || cookie.options?.maxAge === 0;

// What some cookies take of the `Cookie` header.
const lengthOf = (cookies: Cookie[]) =>
  cookies.reduce((sum, { name, value }) => sum + name.length + encodeURIComponent(value).length + "=; ".length, 0);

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
  const state: RefreshState = { transientFailure: false };
  const { skipRenewal = false, keysWithRenewal, onlyItsSession = false } = deps;
  const ofThisProject = (name: string) =>
    [isSessionCookie, isKeptCookie, isVerifierCookie].some((is) => is(name, config.supabaseUrl));
  // Its removals are then the ones the sign-out writes at the end.
  let signingOut = false;
  const isHostOnly = ({ options }: CookieToSet) => config.cookieDomain !== undefined && !options.domain;
  const getAll = () => readableCookies(store.getAll(), config.supabaseUrl);
  const seen = async () => [store.getAll(), ...((await store.seen?.()) ?? [])];
  const write: CookieStore["setAll"] = async (list, headers) => {
    await store.setAll(list, headers);
    if (store.target && list.some(({ name }) => isSessionCookie(name, config.supabaseUrl))) written.add(store.target);
  };
  // Writing a session, or removing one that is over, takes the cookies of the others the browser
  // holds: those of the same names, and all the chunks when the one read is a single cookie. A
  // sign-out could not find them later, so a visit keeps their tokens in cookies of their own, which
  // only a sign-out reads and removes. It does not revoke them: nothing says which cookie of a name
  // the browser loses, and the other session may be the one it goes on with; and a call that failed
  // would leave them lost. What nobody verified decides nothing here but this: a token that says it
  // is of the session Supabase has just renewed either is, and that one stays, or has no session.
  async function kept(list: CookieToSet[]): Promise<CookieToSet[]> {
    if (signingOut || state.signedIn || !list.some(({ name }) => isSessionCookie(name, config.supabaseUrl))) return [];
    const added = list.filter((cookie) => !isRemoval(cookie));
    const now = readStoredSession(added, config.supabaseUrl);
    const read = readStoredSession(getAll(), config.supabaseUrl);
    // Supabase answered about the one read: it is over, or renewed. But what is read may be chunks of
    // two sessions, and then the answer was about one of them.
    const isAnswered = read && (now ? read.id === now.id : read.expiresAt === read.exp);
    const lists = store.target && written.has(store.target) ? [store.getAll()] : await seen();
    const already = keptSessions(lists, config.supabaseUrl);
    const known = [...already, ...(isAnswered ? [read] : []), ...(now ? [now] : [])];
    const lost = storedSessions(lists, config.supabaseUrl)
      .filter((session) => !known.some((one) => isSame(one, session)) && !(now?.id && session.id === now.id))
      // First the ones that are as Supabase gave them: a mix of chunks may not be.
      .sort((a, b) => Number(a.expiresAt !== a.exp) - Number(b.expiresAt !== b.exp));
    if (lost.length === 0) return [];
    const sent = Math.max(...lists.map((cookies) => lengthOf(cookies.filter(({ name }) => ofThisProject(name)))));
    let room = Math.max(sent, MAX_KEPT_LENGTH) - lengthOf(added);
    room -= lengthOf(already.map((session) => ({ name: keptCookieName("", config.supabaseUrl), value: keptValueOf(session) })));
    const cookies: Cookie[] = [];
    for (const session of lost) {
      if (keptValueOf(session).length > room) break;
      const own = await keptCookiesOf(session, config.supabaseUrl);
      cookies.push(...own);
      room -= lengthOf(own);
    }
    if (keptSessions([cookies], config.supabaseUrl).length < lost.length) {
      cookies.push({ name: keptCookieName(NOT_ALL_KEPT, config.supabaseUrl), value: "1" });
    }
    return cookies.map((cookie) => ({ ...cookie, options: { ...cookieOptions(config) } }));
  }
  const client = createServerClient(config.supabaseUrl, config.publishableKey, {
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
        await write([...list, ...(await kept(list))], headers);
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
  const supabaseSignOut = client.auth.signOut.bind(client.auth);
  type SignOut = typeof supabaseSignOut;
  const signOut = async (...args: Parameters<SignOut>) => {
    state.refused = undefined;
    const { error } = await supabaseSignOut(...args);
    return { error: error ?? state.refused ?? null };
  };
  client.auth.signOut = async (...args: Parameters<SignOut>) => {
    // `others` signs out the other sessions and keeps this one: its cookie stays.
    if (onlyItsSession || args[0]?.scope === "others") return signOut(...args);
    state.asked = state.ended = undefined; // Of an earlier sign-out of this client.
    signingOut = true;
    const read = readStoredSession(getAll(), config.supabaseUrl);
    // supabase-js goes by the `expires_at` of the cookie. If it is not the `exp` of the token, it
    // may not renew when it has to, or see no session: then this one is also asked for apart.
    const lists = await seen();
    const current = storedSessions(lists, config.supabaseUrl);
    const others = [
      ...current.filter((session) => !(read && read.expiresAt === read.exp && isSame(session, read))),
      ...keptSessions(lists, config.supabaseUrl).filter((session) => !current.some((one) => isSame(one, session))),
    ];
    const revoking = Promise.all(others.slice(0, MAX_OTHER_SESSIONS).map((session) => revoke(session, args)));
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
      // The ones beyond the bound were not asked for, nor the ones an earlier visit had no room to
      // keep. Of a visit of this request, the browser sent them all.
      const leftOut = others.slice(MAX_OTHER_SESSIONS).some((session) => !over(session)) ||
        lists.at(-1)?.some(({ name, value }) => value && name === keptCookieName(NOT_ALL_KEPT, config.supabaseUrl));
      return { error: failed?.error ?? (leftOut ? new AuthError(LEFT_OUT) : null) };
    } finally {
      signingOut = false;
      const names = [...new Set((await seen()).flat().map(({ name }) => name))].filter(ofThisProject);
      const removals: CookieToSet[] = [
        ...hostOnlyRemovals(names, config),
        ...names.map((name) => cookieRemoval(name, config)),
      ];
      if (removals.length > 0) await write(removals, { "Cache-Control": "no-store" });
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
