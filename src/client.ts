import { createServerClient } from "@supabase/ssr";
import { AuthApiError, AuthError, type SupabaseClient } from "@supabase/supabase-js";
import { authUrlOf, type AuthConfig } from "./config.ts";
import {
  cookieOptions,
  cookieRemoval,
  hostOnlyName,
  hostOnlyRemovals,
  isKeptCookie,
  isSessionCookie,
  isVerifierCookie,
  keptCookieName,
  neverCookieName,
  NOT_ALL_KEPT,
  personCookieName,
  sessionCookieName,
  signedInCookieName,
  signedOutCookieName,
} from "./cookies.ts";
import { keeping, lengthOf, lengthWithBoth, MAX_LENGTH, MAX_WITH_SHORT } from "./keep.ts";
import { hasKeyOf, hasKeys, knownKeys, namesKey, rememberKeys, signatureChecker } from "./keys.ts";
import { refusalOf, type Refusal } from "./refusal.ts";
import {
  claimsOf,
  cookieValueOf,
  distinct,
  isId,
  isOfOneCookie,
  isReadable,
  isSame,
  keptCookiesOf,
  keptNamesOf,
  keptSessions,
  readableCookies,
  readStoredSession,
  refreshTokenIn,
  storedSessions,
  tagOf,
  toRenew,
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
   * What `proxy.ts` said of a renewal of this request that Supabase refused (`refusalHeader`): this client gets that
   * answer, and does not ask again. Only for that refresh token, only in a visit and only for two time limits.
   */
  told?: string;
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
  /**
   * The only person a sign-out with the scope `global` may end the sessions of. When the token it is asked
   * with turns out to be of somebody else, as a renewal may say, it ends that one session.
   */
  onlyOf?: string;
}

/** A session somebody signed in with, and what Supabase gave. */
type SignIn = StoredSession & { given: Tokens };

interface Question {
  /** Whose the token is, or why Supabase refuses it. Nothing when nobody answered, or said nothing of the token. */
  answer: Promise<Response | undefined>;
  /** When its time runs out. Nobody gets the answer later: by then it may not be so. */
  until: number;
}

/** What Supabase answered to one client. */
export interface RefreshState {
  /** The refresh failed, and nobody said that the session is over (429, 5xx, network, a hook…). */
  transientFailure: boolean;
  /** That refusal, when somebody answered: not after an error of the network, nor when the time ran out. */
  refusedRenewal?: Refusal;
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
  /** The marks (`tagOf`) of the refresh tokens Supabase has said it will never take. */
  never: Set<string>;
  /** `getClaims` answered with an older copy of the session: the one read has run out and was not renewed. */
  isByOlder?: boolean;
  /** The last refresh token Supabase gave this client, or the one it began with. */
  refreshToken?: string;
  /** The users Supabase has just given with a token, by that token: nobody has to ask about them again. */
  users: Map<string, object>;
  /** What this client has asked Supabase by itself about a token, until supabase-js asks the same and gets that answer. */
  questions: Map<string, Question>;
  /** The tokens Supabase has just said that the session of is over. */
  endedTokens: Set<string>;
  /**
   * When the time runs out of the last renewal, or of the call that said whose the session read is, or that it is
   * over: what a visit asks about other sessions has what is left. supabase-js calls `getSession` in between, which
   * starts the one of the client again. None after `updateUser()`, which has no limit.
   */
  until?: number;
  /** The sessions of the browser that are over, that a renewal replaced or that a visit ended. */
  done: StoredSession[];
  /**
   * Somebody signed in with this client: the session, as Supabase gave it or as it was renewed since. What
   * it writes from then on says nothing of the session read before.
   */
  signedIn?: { refresh_token: string; access_token: string };
  /** The session the site has given, while supabase-js takes it: Supabase has just given it, or said that it is good. */
  given?: { refresh_token: string };
  /**
   * Every session somebody signed in with, as it was last given. Of several sign-ins at once supabase-js writes
   * one, and the others are kept.
   */
  entered: SignIn[];
  /** A sign-in on its way, until its answer has been read. */
  signingIn?: Promise<void>;
  /** What a renewal that had to wait for a sign-in gave, until supabase-js writes it. */
  unwritten?: { done: Promise<void>; end: () => void };
  /**
   * The renewal on its way, or the last there was, until its answer is here, and what each session is after its last
   * one. Whoever signs in meanwhile writes over them, and keeps them.
   */
  renewing?: Promise<void>;
  renewed: StoredSession[];
}

export const newRefreshState = (): RefreshState => ({ transientFailure: false, used: new Set(), over: new Set(), never: new Set(), users: new Map(), questions: new Map(), endedTokens: new Set(), done: [], entered: [], renewed: [] });

interface Tokens {
  access_token: string;
  refresh_token: string;
}
const asStored = ({ access_token, refresh_token }: Tokens): StoredSession => ({ accessToken: access_token, refreshToken: refresh_token, ...claimsOf(access_token) });

const withLast = <T extends StoredSession>(sessions: T[], last: T) => [...sessions.filter(({ id }) => id !== last.id), last];

function enterWith(state: RefreshState, session: Tokens): void {
  state.signedIn = session;
  state.entered = withLast(state.entered, { ...asStored(session), given: session });
}

/** Has a renewal wait for a sign-in, which is on its way until `answer` is here and what it gives is in the state. */
async function signingIn<T>(state: RefreshState, answer: Promise<T>): Promise<T> {
  const done = answer.then(() => undefined, () => undefined);
  state.signingIn = done;
  try {
    return await answer;
  } finally {
    if (state.signingIn === done) state.signingIn = undefined;
  }
}

/**
 * What a call asks Supabase Auth. `sign-in` is any that gives a session and is no renewal: a password, a code, an
 * account somebody makes, a second factor or a passkey.
 */
type AuthCall = "keys" | "user" | "update-user" | "renewal" | "sign-in" | "sign-out";

// Which one it is, by its whole address. supabase-js sends everything through the same `fetch`, and the path of a file
// of Storage or of a function may end as any of these: its content is of whoever wrote it, and says nothing of keys
// nor of sessions.
function authCall(url: string, method: string, authUrl: string): AuthCall | undefined {
  const { origin, pathname, searchParams } = new URL(url);
  if (!(origin + pathname).startsWith(authUrl)) return undefined;
  const path = (origin + pathname).slice(authUrl.length);
  if (path === ".well-known/jwks.json") return "keys";
  if (path === "user") return method === "GET" ? "user" : "update-user";
  if (path === "logout") return "sign-out";
  if (path === "token") return searchParams.get("grant_type") === "refresh_token" ? "renewal" : "sign-in";
  return /^(signup|(.+\/)?verify)$/.test(path) ? "sign-in" : undefined;
}

// The calls a page waits for before it knows who is visiting, and the one a sign-out waits for.
const hasTimeLimit = (call?: AuthCall) => call === "keys" || call === "user" || call === "renewal" || call === "sign-out";

// What is left until a time. A timer of Node.js leaves out the fraction and may end up to a millisecond before, by this
// clock: less than two is nothing, or one more call would be sent with no time for its answer.
function msUntil(end: number): number {
  const ms = end - performance.now();
  return ms < 2 ? 0 : ms;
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

// The same, for what is of no use without its answer: with no time left it is not sent.
async function askWithin(base: Fetch, ms: number, input: Parameters<Fetch>[0], init?: RequestInit): Promise<Response> {
  if (ms <= 0) throw new DOMException("There is no time left to ask Supabase", "TimeoutError");
  return fetchWithin(base, ms, input, init);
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

// What Supabase answered before to a refresh token it will never take, for supabase-js to read as it did then.
const neverTaken = () =>
  new Response(JSON.stringify({ code: "validation_failed", message: "Refresh token is not valid" }), {
    status: 400,
    headers: { "content-type": "application/json", "x-supabase-api-version": "2024-01-01" },
  });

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

// What supabase-js calls a token that is no token of the project and a session that is not there: it gives
// `session_not_found` that name, and no code.
const NOBODY_NAMES = ["AuthInvalidJwtError", "AuthSessionMissingError"];

// The codes of Supabase that say there is nobody: the ones for which a visit drops the session it read (`OVER`, and
// `validation_failed` to its renewal, `isNever` in `askToRenew`) and `bad_jwt`, its answer about a token that is not good.
const NOBODY_CODES = [...OVER, "validation_failed", "bad_jwt"];

/**
 * Whether the error `getClaims()` or `getUser()` returned to a visit says that there is nobody: by its code or its
 * name, never by its status. Any other error says nothing of the visitor, who may have a session: a 429, a 5xx, no
 * answer, a refusal of the hook or a ban, a publishable key that is refused. It is for the error of a visit: to a
 * sign-in, `validation_failed` is a bad request.
 *
 * Only for the first call of a client that has just been made: after a renewal that failed, supabase-js says to the
 * next one that there is no session.
 */
export function saysNobody(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const { name, code } = error as { name?: unknown; code?: unknown };
  return (typeof name === "string" && NOBODY_NAMES.includes(name)) || (typeof code === "string" && NOBODY_CODES.includes(code));
}

// The state of each client, for `hasLostSession`.
const states = new WeakMap<object, RefreshState>();

/**
 * Whether a renewal of this client failed and nobody said that the session is over. supabase-js holds no session from
 * then on, and answers the next call as if there were none, with no error: that says nothing of the visitor.
 */
export const hasLostSession = (client: SupabaseClient): boolean => states.get(client)?.transientFailure === true;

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

// Whether Supabase says that a sign-out is done: only with a 204. Any other 2xx is of somebody in between.
const isDone = ({ status }: Response) => status === 204;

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

// The user in the body of an answer, or nothing when it has none.
async function userIn(response: Response, read = (body: any) => body): Promise<{ id: string } | undefined> {
  try {
    const user = read(await response.clone().json());
    return typeof user?.id === "string" ? user : undefined;
  } catch {
    return undefined;
  }
}

// An answer to whose a token is, when it says that or why Supabase refuses it. A 5xx, a 429 or what a gateway answers
// says nothing of the token, and whoever asks again may know.
async function aboutToken(response: Response): Promise<Response | undefined> {
  if (response.status >= 500 || response.status === 429) return undefined;
  return (await userIn(response)) || (await errorOf(response)).code ? response : undefined;
}

/** What `guardFetch` may be told besides its time limit. */
export interface GuardOptions {
  /** What is left of the time all the calls of what the client is doing share. Without it, each has its own. */
  left?: () => number;
  skipRenewal?: () => Promise<boolean>;
  /** The session whose renewal is asked for, as the cookies have it. */
  read?: () => StoredSession | undefined;
  /** The answer `proxy.ts` got to the renewal of a session, when it says nothing of the session. */
  told?: (session: StoredSession) => Promise<Response | undefined>;
  keysWithRenewal?: () => boolean;
  /** Gets each answer of the project about its signing keys, once. */
  onKeys?: (response: Response) => Promise<unknown>;
  /** Half the time of a renewal has gone with no answer. Gets the call for the keys, if there is one. */
  onHalf?: (keys?: Promise<Response>) => void;
  /**
   * What to answer to a renewal whose session is over: the tokens of another session
   * the visitor goes on with, or why it could not be asked for. Nothing when there is no other.
   */
  instead?: (refreshToken: string, until: number) => Promise<Response | undefined>;
  /**
   * What to answer to a renewal nobody answered, or that failed for no reason of the session, of a copy of a
   * session when the browser has the newest one with a token that is still good.
   */
  newest?: () => Promise<Response | undefined>;
  /** Whether Supabase has already said that it will never take a refresh token, and is not to be asked again. */
  isNever?: (refreshToken: string) => boolean;
  /**
   * Whether what Supabase gives is written for every host of the domain, which its cookie then says.
   */
  isOfDomain?: () => boolean;
  /** Waits for something as long as there is time. Without it, for as long as it takes. */
  inTime?: (done: Promise<void>) => Promise<void>;
  /** `ClientDeps.onlyOf`. */
  onlyOf?: string;
  /** Resolves when supabase-js has read the session it begins with. */
  started?: () => Promise<unknown>;
}

/**
 * Wraps `fetch` so that (1) a call that verifies the visitor, or the sign-out, fails after
 * `timeoutMs`, (2) a refresh that fails for anything but the end of the session is recorded in
 * `state` and, when supabase-js would try it again (a 5xx, a network error, that time limit, an
 * answer with no session), turned into a final answer, and (3) the GitHub provider token is cut from
 * what the token endpoint returns. When `skipRenewal` says so, a refresh is not sent: it fails at
 * once as in (2). With `keysWithRenewal`, a refresh also asks for the signing keys, and whoever asks for
 * them while that call is on its way, or right after, gets its answer. The calls of Supabase Auth are those to
 * `authUrl` (`authUrlOf`), and any other goes on as it came. `state` also gets what a sign-out ended, or why it was refused; one
 * whose token is refused is asked for again with a new one.
 */
export function guardFetch(
  base: Fetch,
  state: RefreshState,
  authUrl: string,
  timeoutMs: number = AUTH_TIMEOUT_MS,
  { left = () => timeoutMs, skipRenewal, read, told, keysWithRenewal, onKeys, onHalf, instead, newest, isNever: isRefusedForGood, isOfDomain = () => false, inTime = (done) => done, onlyOf, started }: GuardOptions = {},
): Fetch {
  let keys: Promise<Response> | undefined;
  let keysAt = Infinity;
  // One call for the keys, whoever needs them. The one of a renewal may be the only one that wants it. Its answer is for
  // who asks in the time of one call of the site, and no later: supabase-js keeps it for ten minutes from when it gets it,
  // so in a client that lives for long the keys would last for ever.
  function askForKeys(init?: RequestInit): Promise<Response> {
    if (Date.now() - keysAt > 2 * timeoutMs) keys = undefined;
    if (!keys) {
      keysAt = Infinity;
      const answer = askWithin(base, left(), `${authUrl}.well-known/jwks.json`, init).then(async (response) => {
        if (response.ok) await onKeys?.(response.clone());
        return response;
      });
      keys = answer;
      const forget = () => {
        if (keys === answer) keys = undefined;
      };
      answer.then(({ ok }) => (ok ? void (keysAt = Date.now()) : forget()), forget);
    }
    return keys.then((response) => response.clone());
  }
  // A session Supabase gives is for every host when its cookie is, and `choose` needs to know. The mark goes
  // before the tokens, in their chunk: at the end, a mix of chunks would give it to another one.
  const marked = <T extends object>(session: T): T => (isOfDomain() ? { of_domain: true, ...session } : session);

  async function failing(answer: Response, asked?: StoredSession): Promise<Response> {
    const other = await newest?.();
    if (other) return Response.json(marked(await other.json()));
    state.transientFailure = true;
    if (asked) state.refusedRenewal = { session: asked, answer: answer.clone(), at: Date.now() };
    return answer;
  }

  // Whether somebody has signed in since this session was read. supabase-js reads the one of the cookies as
  // soon as there is a client, and may be renewing it then: what comes of that would take the place of the
  // new one.
  const isReplaced = (refreshToken: string) => state.signedIn !== undefined && state.signedIn.refresh_token !== refreshToken;

  async function signIn(input: Parameters<Fetch>[0], init: RequestInit | undefined): Promise<Response> {
    const response = await base(input, init);
    if (!response.ok) return response;
    const session = await withoutProviderTokens(response);
    if (!(await hasTokens(session))) return session;
    const given = marked(await session.json());
    // supabase-js may still be removing the session it began with, as when it is over: that would take the new one.
    // And a sign-in answered while it starts returns before its session is written, so the route could answer with
    // no cookie. No limit here: what the start asks for has its own, and a busy process may find that one gone.
    if (started) await started();
    enterWith(state, given);
    return Response.json(given);
  }

  async function renew(url: string, init: RequestInit | undefined, refreshToken: string): Promise<Response> {
    if (state.given?.refresh_token === refreshToken) return Response.json(state.given);
    const asking = isReplaced(refreshToken) ? undefined : askToRenew(url, init, refreshToken);
    if (asking) state.renewing = asking.then(() => undefined, () => undefined);
    const response = await asking;
    let end = () => {};
    const done = new Promise<void>((resolve) => (end = resolve));
    if (response?.ok && state.signingIn) state.unwritten = { done, end };
    // supabase-js keeps one session, so what comes of this renewal could take the place of the new one between
    // its being kept and written, and nothing of the sign-in would reach the browser.
    if (state.signingIn) await inTime(state.signingIn);
    if (response && !isReplaced(refreshToken)) return response;
    end();
    return Response.json(state.signedIn);
  }

  async function askToRenew(url: string, init: RequestInit | undefined, refreshToken: string): Promise<Response> {
    let response: Response;
    const ms = left();
    const until = (state.until = performance.now() + ms);
    // Of one that does not say its id nothing is told, and it is asked for again: a hash of the refresh token alone
    // could be undone.
    const held = read?.();
    const asked = held?.refreshToken === refreshToken && isId(held.id) ? held : undefined;
    const answer = told && asked && (await told(asked));
    if (answer) return failing(answer);
    if (isRefusedForGood?.(refreshToken)) response = neverTaken();
    else {
      const half = onHalf && setTimeout(() => onHalf(keys), ms / 2);
      try {
        response = await askWithin(base, ms, url, init);
      } catch (error) {
        // Only the time limit: an error that fails at once has no wait to spare the next client.
        if ((error as Error | undefined)?.name === "TimeoutError") {
          state.timedOut = true;
        }
        return failing(transientRefreshFailure());
      } finally {
        clearTimeout(half);
      }
    }
    if (response.status >= 500 || (response.ok && !(await hasTokens(response)))) return failing(transientRefreshFailure(), asked);
    if (response.ok) {
      state.used.add(refreshToken);
      const session = await response.json();
      state.refreshToken = session.refresh_token;
      state.renewed = withLast(state.renewed, asStored(session));
      if (typeof session.user?.id === "string") state.users.set(session.access_token, session.user);
      // supabase-js keeps the marks in the cookie with the rest.
      const given = marked({ follows: tagOf(refreshToken), ...session });
      if (state.signedIn?.refresh_token === refreshToken) enterWith(state, given);
      return Response.json(given);
    }
    const { code } = await errorOf(response);
    // A refresh token that is none of Supabase's, or from after its database was put back: it will never be taken.
    const isNever = code === "validation_failed";
    if (response.status === 429 || !(OVER.includes(code ?? "") || isNever)) return failing(response, asked);
    if (isNever) state.never.add(tagOf(refreshToken));
    if (GONE.includes(code ?? "")) state.over.add(refreshToken);
    else state.spentToken = refreshToken;
    const other = await instead?.(refreshToken, until);
    return other?.ok ? Response.json(marked(await other.json())) : (other ?? response);
  }

  // What an answer to a sign-out says: what is over, or why Supabase refused it when its session may be
  // valid. supabase-js takes a 401, a 403 or a 404 for done.
  async function record(response: Response, asked: TokenClaims, isGlobal: boolean): Promise<void> {
    state.refused = undefined;
    const { code, message = "Supabase refused the sign-out" } = response.ok ? {} : await errorOf(response);
    if (isDone(response)) state.ended = isGlobal ? { user: asked.user } : { id: asked.id };
    else if (response.ok) state.refused = new AuthError("The answer to the sign-out is not one of Supabase");
    else if (GONE.includes(code ?? "")) state.ended = { id: asked.id };
    else if (TAKEN_FOR_DONE.includes(response.status)) state.refused = new AuthApiError(message, response.status, code);
  }

  async function signOut(url: string, init: RequestInit | undefined): Promise<Response> {
    const until = performance.now() + left();
    const ms = () => Math.max(until - performance.now(), 0);
    const ask = async (token?: string) => {
      const headers = new Headers(init?.headers);
      if (token) headers.set("authorization", `Bearer ${token}`);
      const asked = (state.asked = claimsOf(headers.get("authorization") ?? ""));
      const to = new URL(url);
      if (onlyOf !== undefined && asked.user !== onlyOf) to.searchParams.set("scope", "local");
      const response = await fetchWithin(base, ms(), to.href, { ...init, headers });
      await record(response, asked, to.searchParams.get("scope") === "global");
      return response;
    };
    const response = await ask();
    // What a forged cookie or a mix of chunks gets, which have no session, but also a good one whose
    // token Supabase no longer takes: it ran out on the way or by another clock, or its key was
    // revoked. The refresh token tells them apart, as only Supabase gives one that is good.
    if (state.refused?.code !== "bad_jwt" || !state.refreshToken) return response;
    try {
      const apikey = new Headers(init?.headers).get("apikey") ?? "";
      const renewal = await fetchWithin(base, ms(), ...refreshRequest(authUrl, apikey, state.refreshToken));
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
    const call = authCall(url, init?.method ?? "GET", authUrl);
    if (call === "renewal") {
      if (await skipRenewal?.()) {
        state.transientFailure = true;
        return transientRefreshFailure();
      }
      if (keysWithRenewal?.()) {
        const apikey = new Headers(init?.headers).get("apikey");
        // Nobody may want them (no session is left): a failure then is nobody's.
        askForKeys(apikey ? { headers: { apikey } } : undefined).catch(() => undefined);
      }
      return withoutProviderTokens(await renew(url, init, refreshTokenOf(init)));
    }
    if (call === "sign-out") return signOut(url, init);
    if (call === "sign-in") return signingIn(state, signIn(input, init));
    if (call === "update-user") state.until = undefined;
    if (!hasTimeLimit(call)) return base(input, init);
    const token = (new Headers(init?.headers).get("authorization") ?? "").replace(/^Bearer /i, "");
    const user = state.users.get(token);
    if (user) return Response.json(user);
    try {
      if (call === "keys") return await askForKeys(init);
      const question = state.questions.get(token);
      const answer = question && msUntil(question.until) > 0 ? question.answer : Promise.resolve(undefined);
      const said = await Promise.race([answer, undefined]);
      const ms = left();
      const until = performance.now() + ms;
      // An answer that is not here yet may never come. So this is asked as well, and the first of the two is taken.
      let isHandedOn = Boolean(said);
      let own: Promise<Response> | undefined;
      const ask = () => {
        const mine = (own = askWithin(base, ms, input, init));
        return Promise.race([mine, answer.then((late) => (late ? ((isHandedOn = true), late.clone()) : mine))]);
      };
      let response = said?.clone() ?? (await ask());
      // Supabase may take back a refusal a moment later, so one that was got before is asked about again, when there
      // is time. That one stands when this gets nothing that says more. A question already on its way is that one.
      if (isHandedOn && !response.ok && !GONE.includes((await errorOf(response)).code ?? "") && (own || msUntil(until) > 0)) {
        const refusal = response;
        const again = own ?? askWithin(base, msUntil(until), input, init);
        response = await again.then(async (one) => (await aboutToken(one)) ?? refusal, () => refusal);
      }
      // A renewal on its way has its own, which no other call of the site makes longer.
      state.until = msUntil(state.until ?? 0) > 0 ? Math.min(state.until!, until) : until;
      if (response.ok) return response;
      if (GONE.includes((await errorOf(response.clone())).code ?? "")) state.endedTokens.add(token);
      return response;
    } catch (error) {
      if ((error as Error | undefined)?.name === "TimeoutError") state.timedOut = true;
      throw error;
    } finally {
      state.questions.delete(token); // Whatever came of it, the next one asks again.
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

// Whether a session is over when Supabase does not have its refresh token. It deletes one a day after it was used,
// so of a session given longer ago than that nothing says whether it was renewed since, in another cookie, and goes
// on. An hour less, for a clock that is behind.
const isSurelyOver = ({ exp = 0, life = Infinity }: StoredSession) => Date.now() / 1000 - (exp - life) < 23 * HOUR;

// Whether the token of the session is still good, by the `expires_at` supabase-js goes by. It only
// decides whether to renew: who is visiting is always read from the verified token.
const isUnexpired = ({ expiresAt = 0 }: Partial<StoredSession> = {}) => expiresAt * 1000 > Date.now();

/**
 * How many other sessions a visit looks at, a sign-out asks for without looking at their signatures, and it asks for once
 * more among those Supabase did not sign. A browser holds a few: the bound is for a header made to send Supabase a call
 * per cookie.
 */
export const MAX_OTHER_SESSIONS = 8;

/**
 * How many it revokes one by one in all. A header of 16 KB, the most Node.js takes, does not hold as many.
 * Of the ones Supabase signed beyond them, it signs out of everywhere the people they are of (`endAll`).
 */
export const MAX_SESSIONS = 32;

/** What the ids a sign-out leaves may take: the ones of `MAX_SESSIONS`, each a UUID. */
const MAX_SIGNED_OUT_LENGTH = MAX_SESSIONS * 37;

// How long the access tokens of some sessions last, by the longest: a week at most, as at Supabase, and never less than
// an hour, its default, also where the project gives them less: a session kept with no access token does not say it.
const [HOUR, WEEK] = [60 * 60, 7 * 24 * 60 * 60];
const lifeOf = (sessions: StoredSession[]) => Math.min(WEEK, Math.max(HOUR, ...sessions.map(({ life = 0 }) => life)));

// supabase-js renews a session with less than this left.
const RENEWAL_MARGIN = 90;
const needsRenewal = ({ exp = 0 }: StoredSession) => exp - Date.now() / 1000 < RENEWAL_MARGIN;
// Whether the expiry of a cookie is the one of its token, as Supabase gives them. A kept one has the token's.
const isAsGiven = ({ expiresAt, exp, text }: StoredSession) => text === undefined || expiresAt === exp;
// When each of some sessions was issued, to compare them. The one that runs out last may not be the last one issued, as
// the project may have shortened the life of its tokens since. Supabase says it in each token: when one of them does not,
// or says what cannot be, all go by when they run out, or the two times would be compared with each other.
function issueOf(sessions: StoredSession[]): (session: StoredSession) => number {
  const isSaid = ({ exp, life = 0 }: StoredSession) => exp === undefined || (life > 0 && life <= WEEK);
  const areSaid = sessions.every(isSaid);
  return ({ exp = 0, life = 0 }) => (areSaid ? exp - life : exp);
}
// The order of the copies of one session: before all, those with a token that needs no renewal, as nothing is sent of
// them, and then the last one issued, as Supabase ends a session when an old refresh token comes back. `needs` says
// which ones need it: all of them, when the one read is sent or written whatever its token (`readingLast`).
type Needs = (session: StoredSession) => boolean;
function newestFirst(sessions: StoredSession[], needs: Needs = needsRenewal): (a: StoredSession, b: StoredSession) => number {
  const issuedAt = issueOf(sessions);
  return (a, b) => Number(needs(a)) - Number(needs(b)) || issuedAt(b) - issuedAt(a);
}
const lastsLongest = (a: StoredSession, b: StoredSession) => (b.exp ?? 0) - (a.exp ?? 0);
// Whether the one of two copies of a session that runs out last is not the newest, by what they say. With tokens of equal
// life, as Supabase gives them, it always is.
function areInDoubt(a: StoredSession, b: StoredSession, needs?: Needs): boolean {
  const order = newestFirst([a, b], needs)(a, b);
  return Boolean(a.id) && a.id === b.id && order !== 0 && order * lastsLongest(a, b) <= 0;
}
// The copies of each session together, and before the others the session with the one that runs out last. That does not
// change with the time of the visit, as which copy needs a renewal does: with sessions of two people the visitor would be
// one and then the other, with no sign-in.
// Of one session, the ones Supabase `signed` go by which is the newest, among themselves. What another one says of when it
// was issued may be a lie, so it stays where the time it runs out at puts it.
function sorted(sessions: StoredSession[], signed: Set<StoredSession>, needs?: Needs): StoredSession[] {
  const copies = new Map<unknown, StoredSession[]>();
  for (const one of sessions.toSorted(lastsLongest)) copies.set(one.id || one, [...(copies.get(one.id || one) ?? []), one]);
  return [...copies.values()].flatMap((ofOne) => {
    const sure = ofOne.filter((one) => signed.has(one));
    const newest = sure.toSorted(newestFirst(sure, needs));
    return ofOne.map((one) => (signed.has(one) ? newest.shift()! : one));
  });
}

/**
 * What part of the time limit a renewal waits for the signing keys, to know whose cookie to read, before
 * it goes on as if there were one: it has to have the rest. They are asked for only if this process has none.
 */
const PATIENCE = 1 / 20;
/** How long the signing keys have to serve after the time limit of a renewal: its timer ends late on a busy machine. */
const MARGIN_MS = 1_000;
// Whether nothing was issued between two copies of a session, by their times. A token is renewed when it is about to
// expire, so one in between would have been given a life of the older one after it, and the newer one a life of that one
// later. Nobody has that one here, so its life is taken for the shorter of the two: the project may have changed what it
// gives, and one that lasted longer only puts them further apart. When it is wrong is in `CLAUDE.md`, *The limits that
// stay*. In doubt it says no, and the newer one is read: an older one that is two behind would end the session.
function isNextOf(newer: StoredSession, older: StoredSession): boolean {
  const issuedAt = ({ exp = Infinity, life = 0 }: StoredSession) => exp - life;
  // A copy that a renewal gave says what it was asked with: when that is not the refresh token of the older one, there
  // is another between them, whatever their times say.
  if (newer.follows !== undefined && newer.follows !== tagOf(older.refreshToken) && newer.refreshToken !== older.refreshToken) return false;
  return older.exp !== undefined && older.exp === older.expiresAt &&
    issuedAt(newer) - issuedAt(older) < (older.life ?? 0) + Math.min(older.life ?? 0, newer.life ?? 0) - 2 * RENEWAL_MARGIN;
}

// What a client has written the session cookies on. The sessions the browser sent are dealt with by
// then: a sign-out revoked them, or a visit kept them.
const written = new WeakSet<object>();

const LEFT_OUT = "The browser holds more sessions than one sign-out revokes: some may still be valid";
const UNASKED = "The session could not be renewed, so the others were not signed out";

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
  const { skipRenewal = false, told, keysWithRenewal, onlyItsSession = false, timeoutMs = AUTH_TIMEOUT_MS, onlyOf } = deps;
  const url = config.supabaseUrl;
  const authUrl = authUrlOf(url);
  const base = deps.fetch ?? fetch;
  const isSession = ({ name }: Cookie) => isSessionCookie(name, url);
  const ofThisProject = (name: string) =>
    [personCookieName(url), signedInCookieName(url), neverCookieName(url)].includes(name) || [isSessionCookie, isKeptCookie, isVerifierCookie].some((is) => is(name, url));
  // Its removals are then the ones the sign-out writes at the end.
  let signingOut = false;
  // How many sign-outs of this client are on their way.
  let leavingNow = 0;
  // While supabase-js signs out, with any scope: a renewal then is for a token to do it with.
  let isRevoking = false;
  // Somebody has called `signOut`, with any scope, also when it still waits for a sign-in.
  let hasToSignOut = false;
  // The site has asked for the session, or for who is visiting.
  let isVisit = false;
  // How many calls of the site are on their way that send the refresh token of the session read, or write that session
  // again, whatever its token: `refreshSession()` and `updateUser()`.
  let givingBack = 0;
  // Every copy of a session with an access token that `choose` saw in the browser.
  let seenCopies: StoredSession[] = [];
  // Then the one read is the last copy issued, as when all need a renewal (`choose`): an older one with a token still
  // good would go back to Supabase two renewals behind, or over the newest. Not in a sign-out, which asks for all of them
  // (but with the scope `others`, which reads one).
  const readsLast = () => givingBack > 0 && !signingOut;
  function readingLast<T>(call: () => Promise<T>): Promise<T> {
    givingBack += 1;
    const answer = call();
    const end = () => void (givingBack -= 1);
    // Beside the answer, so that nobody gets it a turn later.
    answer.then(end, end);
    return answer;
  }
  // What supabase-js read last: its writes are what changes from there.
  let given: Cookie[] = [];
  // The host has a cookie of its own whose chunks are mixed with those of somebody else's for the domain:
  // what is renewed goes on in that one, and the hosts that read the other keep it.
  let isApart = false;
  const isHostOnly = ({ options }: CookieToSet) => config.cookieDomain !== undefined && !options.domain;
  const seen = async () => [store.getAll(), ...((await store.seen?.()) ?? [])];
  // The places that still say what the browser has: not what it sent, once a client has written.
  const lists = async () => (store.target && written.has(store.target) ? [store.getAll()] : await seen());
  const write = async (list: CookieToSet[], headers: Record<string, string>): Promise<boolean> => {
    if ((await store.setAll(list, headers)) === false) return false;
    if (store.target && list.some(isSession)) written.add(store.target);
    return true;
  };

  // All that a call of the site to this client asks Supabase shares one time limit, from the first thing it does.
  // With several calls of the site at once, that of the last one (`isNew`): what another has used is not its own.
  // A sign-out has a second one once it has renewed the token: it is what ends the session. What has no limit,
  // as a sign-in or a data query, takes no part in it: it would use up the one of the rest.
  let doing = 0;
  let deadline = 0;
  const restart = () => void (deadline = performance.now() + timeoutMs);
  const left = () => (doing > 0 ? msUntil(deadline) : timeoutMs);
  async function sharing<T>(work: () => Promise<T>, isNew = false): Promise<T> {
    if (doing++ === 0 || isNew) restart();
    try {
      return await work();
    } finally {
      // No timer may have said it: a process that was busy finds the time gone when an answer comes.
      if (left() <= 0) state.timedOut = true;
      doing--;
    }
  }
  // Nobody asks here who is visiting.
  const isForNobody = () => onlyItsSession || signingOut || isRevoking;
  // Only a visit goes by what `proxy.ts` said. A sign-out asks again, as a session is ended only with a token Supabase
  // takes, and so does what supabase-js begins by itself: the site may sign out or in next, and waits for it then. And so
  // does a visit with a newer copy of the session when the process has no signing keys: they may come meanwhile, and it
  // goes on with that copy. The client that asks about a session the site gives has read none, so nothing is told of it.
  const goesByTold = () => isVisit && !hasToSignOut;
  const toldOf = told === undefined ? undefined : async (session: StoredSession): Promise<Response | undefined> => {
    const answer = goesByTold() ? await refusalOf(told, session, 2 * timeoutMs) : undefined;
    // Somebody may have called `signOut` meanwhile.
    if (!answer || !goesByTold()) return undefined;
    return !hasKeys(url) && (await newerThan(session)).length > 0 ? undefined : answer;
  };
  const guarded = guardFetch(base, state, authUrl, timeoutMs, {
    left,
    skipRenewal: async () => (skipRenewal === "unexpired" ? isUnexpired(readStoredSession(given, url)) : skipRenewal),
    read: () => readStoredSession(given, url),
    told: toldOf,
    // Not when nobody will verify a token, nor when the ones there are still serve once the renewal has ended and
    // supabase-js verifies one with them. A sign-out counts from the start: supabase-js may have begun a renewal by
    // itself, which gets here while the cookies are read.
    keysWithRenewal: () => {
      const { accessToken = "" } = readStoredSession(given, url) ?? {};
      return keysWithRenewal ?? !(isForNobody() || (namesKey(accessToken) ? hasKeyOf(url, accessToken, timeoutMs + MARGIN_MS) : hasKeys(url)));
    },
    onKeys: (response) => rememberKeys(url, response),
    // The renewal may take all the time, and then none is left to ask whose a token is that no key of the project
    // verifies. So it is asked now, and supabase-js gets that answer. Of one that names a key, once the keys say that it
    // is not one of the project: without them supabase-js would not go by the answer.
    onHalf: (keys) => {
      const read = readStoredSession(given, url);
      if (isForNobody() || !read || !isUnexpired(read) || state.users.has(read.accessToken)) return;
      const ask = () => void askAbout(read, left());
      if (!namesKey(read.accessToken)) ask();
      else keys?.then(({ ok }) => ok && !hasKeyOf(url, read.accessToken) && ask(), () => undefined);
    },
    instead: goOnWithAnother,
    newest: goOnWithNewest,
    isNever,
    isOfDomain: () => config.cookieDomain !== undefined && !isApart,
    // A sign-out has waited for the sign-in already (`after`), and ends what still comes of it.
    inTime: async (done) => void (isRevoking || (await by(done, deadline))),
    onlyOf,
    started: () => client.auth.initialize(),
  });
  const { isSigned, load: loadKeys } = signatureChecker(url, (...args) => verifying(...args), () =>
    guarded(`${authUrl}.well-known/jwks.json`, { headers: { apikey: config.publishableKey } }));
  // The same, but `undefined` when it is not known by then: the call for the keys goes on.
  const isSignedBy = (token: string, until: number) => by(isSigned(token), until);
  // By the keys the process has, with no call.
  const isSignedNow = async (token: string) => (hasKeyOf(url, token) ? isSigned(token) : undefined);
  // The copies in doubt that Supabase signed: only they are compared by when they were issued. When there are any in doubt
  // and the process has no keys, those are waited for until then, and with no `until` they are not. A token that names no
  // key, or one that is not among the keys the process has, goes by when it runs out: nothing here can say that Supabase
  // signed it.
  async function signedOf(sessions: StoredSession[], until?: number, needs?: Needs): Promise<Set<StoredSession>> {
    const named = sessions.filter(({ accessToken }) => namesKey(accessToken));
    const inDoubt = named.filter((one) => named.some((other) => areInDoubt(one, other, needs)));
    const areSigned = await Promise.all(inDoubt.map(async ({ accessToken }) =>
      (await isSignedNow(accessToken)) ?? (until === undefined || hasKeys(url) ? undefined : isSignedBy(accessToken, until))));
    return new Set(inDoubt.filter((_, i) => areSigned[i]));
  }
  const ranked = async (sessions: StoredSession[], until?: number, needs?: Needs) => sorted(sessions, await signedOf(sessions, until, needs), needs);
  // Of two timers that end together either may be the first, so the one that runs out says it too: whoever
  // reads the state then does not wait for the other.
  async function by<T>(answer: Promise<T>, until: number): Promise<T | undefined> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<undefined>((resolve) => {
      timer = setTimeout(() => {
        if (doing > 0 && left() <= 0) state.timedOut = true;
        resolve(undefined);
      }, Math.ceil(Math.max(until - performance.now(), 0)));
    });
    try {
      return await Promise.race([answer, late]);
    } finally {
      clearTimeout(timer);
    }
  }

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
   * - Where the cookie of the host alone was of somebody else than the one of the domain, a visit left the
   *   id of its session (`personCookieName`): that one is read, wherever it is, while the browser has it.
   * - And before all that, the session of the last sign-in, when it left its id (`signedInCookieName`): a
   *   host may have a cookie of its own, or a visit that was still running write over the one of the sign-in.
   * Only a session whose token Supabase signed takes the place of the one read: any host of the
   * domain can plant a cookie that says to be newer.
   */
  async function choose(): Promise<Cookie[]> {
    // Which copies count as needing a renewal, to say which one is the newest: all of them when the one read is sent or
    // written anyway, so one with a token still good does not go before the last one issued.
    const needs: Needs = readsLast() ? () => true : needsRenewal;
    const cookies = readableCookies(store.getAll(), url);
    if (onlyItsSession) return cookies;
    const without = cookies.filter((cookie) => !isSession(cookie));
    const giving = (session: StoredSession) =>
      [...without, { name: sessionCookieName(url), value: session.text ?? cookieValueOf(session) }];
    const last = readStoredSession(cookies, url);
    const all = await lists();
    const signedOut = signedOutIn(all);
    const good = storedSessions(all, url).filter((one) => isAsGiven(one) && isReadable(one.text ?? ""));
    const kept = keptSessions(all, url);
    const both = [...good, ...kept.filter(({ accessToken }) => accessToken)];
    // Not one of a session that a sign-out of this browser left the id of: nothing here says that it goes on.
    seenCopies = both.filter(({ id }) => id !== undefined && !signedOut.includes(id));
    const latest = signingOut ? [] : latestIn(all);
    const isIn = (one?: StoredSession) => one?.id !== undefined && latest.includes(one.id);
    const hasLatest = [...both, ...kept].some(isIn);
    const owner = last || signingOut || hasLatest ? undefined : ownerIn(good);
    isApart = owner !== undefined;
    const pinned = signingOut ? undefined : pinnedIn(all);
    // Its chunks may be mixed with those of a visit that ended later, in a site with a version before 0.1.8.
    const isLastIn = isIn(last) && isAsGiven(last!);
    const isOwn = hasLatest ? (one: StoredSession) => !isLastIn && isIn(one)
      : owner ? ({ id }: StoredSession) => id === owner.id
      : ({ id }: StoredSession) => pinned !== undefined && pinned.user !== last?.user && id === pinned.id;
    const own = both.filter(isOwn).toSorted(lastsLongest);
    // One kept with no room for its access token has to be renewed first: Supabase gives another, or says why not.
    const found = signingOut ? undefined : kept.find((one) => !one.accessToken && isOwn(one));
    const short = found && toRenew(found);
    // After a renewal that hung there is no time to ask for anything: the token is verified later.
    if (skipRenewal) return own[0] || short ? giving(own[0] ?? short!) : cookies;
    // A sign-out asks for all the copies, and one with a good token ends the session as well as another.
    const first = own[0] ?? short ?? last;
    if (signingOut && first && !needsRenewal(first)) return cookies;

    // A renewal has to have most of the time. A token that needs none is verified with the same keys.
    const end = performance.now() + left();
    const upTo = (part: number) => (first && !needsRenewal(first) ? end : end - timeoutMs * (1 - part));
    // Without the keys too: the others are of somebody else.
    const mine = await firstSigned(own, upTo(PATIENCE), true);
    if (!mine && short) return giving(short);
    const read = mine ?? last;
    const isMarked = !signingOut && read?.id !== undefined && signedOut.includes(read.id) && (read.exp ?? 0) * 1000 > Date.now();
    const isOut = isMarked && (await isOver(read, needsRenewal(read) ? left() / 2 : left()));
    // Supabase did not say: this request has no session, and nothing is written.
    if (isMarked && isOut === undefined) return without;
    if (isOut) {
      state.until = end;
      state.done.push(...both.filter(({ id }) => id === read.id));
      const next = await nextOf(read, all, end);
      // `{}` is what supabase-js takes for a session that is broken, and removes.
      if (!next) return [...without, { name: sessionCookieName(url), value: "{}" }];
      return next === "unknown" ? without : giving(next);
    }
    const asRead = read === last ? cookies : giving(read!);
    // When the last cookie has none, the chunks sent may be of two people. Then only the session every host
    // has will do: another would be written for the domain, and the hosts that read that one would change
    // accounts.
    const isOfTwo = new Set(good.map(({ user }) => user)).size > 1;
    const others = good.filter((one) => one.id && !signedOut.includes(one.id) && !(read && isSame(one, read)) && (read || !isOfTwo || one.isOfDomain));
    // Not in a sign-out, which asks for all of them.
    if (others.length > 0 && !signingOut && (!read || (await isForged(read, upTo(PATIENCE))))) {
      // The one the browser would show without the forged one, or the choice might change with each renewal.
      const under = read && lastIn((all.at(-1) ?? []).filter(({ value }) => !read.text?.includes(value)));
      const copies = both.filter(({ id }) => id && id === under?.id);
      const other = (await firstSigned(copies, upTo(PATIENCE), false, needs)) ?? (await firstSigned(others, upTo(PATIENCE), false, needs));
      return other ? giving(other) : asRead;
    }
    // The newer one may be of this host alone. Then the others have the older one, and may send it at the
    // same time: Supabase takes the refresh token before the last one, but not the one before that. So
    // when both copies need a renewal the older is sent, and every host gets the same session. But a kept copy
    // is of the whole domain, as one with the mark.
    const isEverywhere = (one: StoredSession) => one.isOfDomain || (config.cookieDomain !== undefined && kept.some((its) => isSame(its, one)));
    const isSentAnyway = (one: StoredSession) => needsRenewal(one) && !isEverywhere(one) && isNextOf(one, read!);
    // A sign-out does not wait for the keys: it asks for the others too, so a forged one hides none.
    const known = upTo(signingOut ? PATIENCE : 1 / 2);
    const copies = both.filter(({ id }) => id && id === read?.id);
    // Those issued between the one read and another. Not one with the refresh token of either: Supabase gives the last one
    // again when the one before it comes back.
    // Nor when the process has the keys and one of the two copies names another: nothing here can say that Supabase signed
    // it, and the renewal would wait for the keys.
    const canTell = ({ accessToken }: StoredSession) => !hasKeys(url) || hasKeyOf(url, accessToken);
    const between = (one: StoredSession, newer: StoredSession[]) => (canTell(one) ? newer.filter(canTell) : []).filter((its) => {
      const issuedAt = issueOf([read!, its, one]);
      return ![read!, one].some(({ refreshToken }) => refreshToken === its.refreshToken) && issuedAt(its) > issuedAt(read!) && issuedAt(its) < issuedAt(one);
    });
    // But when the browser has one of those, which Supabase signed, the older one is two behind.
    const isReadSent = (newer: StoredSession[]) => newer.every((one) => isSentAnyway(one) && between(one, newer).length === 0);
    // Whichever of them Supabase signed: then nobody waits to know it.
    const byIssue = (one: StoredSession) => newestFirst([one, read!], needs)(one, read!);
    if (isReadSent(copies.filter((one) => byIssue(one) < 0 || lastsLongest(one, read!) < 0))) return asRead;
    const signed = await signedOf([read!, ...copies], known, needs);
    // With the keys here, one that names another is waited for only when it runs out after all those they verify and the
    // one read is not sent anyway: the project may have changed its key.
    const lasting = copies.filter((one) => lastsLongest(one, read!) < 0).toSorted(lastsLongest);
    const isLeftOut = (one: StoredSession) => !canTell(one) &&
      (lasting.every(isSentAnyway) || lasting.slice(0, lasting.indexOf(one)).some((its) => signed.has(its)));
    const newer = copies.filter((one) => (signed.has(one) && signed.has(read!) ? byIssue(one) : lastsLongest(one, read!)) < 0 && !isLeftOut(one));
    // One left out still counts here: when it is not next to the one read, that one is not sent before its signature is looked at.
    const areSentAnyway = [...newer, ...lasting.filter((one) => !canTell(one))].every(isSentAnyway);
    const chosen = await firstSigned(newer, known, signingOut && !areSentAnyway, needs);
    const isNext = chosen && isSentAnyway(chosen) && !(await firstSigned(between(chosen, newer), known));
    if (isNext && areSentAnyway) return asRead;
    // Nor is the one read waited for, when it names another key and the one that runs out last is not next to it.
    const isReadWaitedFor = () => canTell(read!) || isSentAnyway([chosen!, ...lasting.filter((one) => signed.has(one))].toSorted(lastsLongest)[0]!);
    if (isNext && isReadWaitedFor() && (await isSignedBy(read!.accessToken, known))) return asRead;
    return chosen ? giving(chosen) : asRead;
  }
  // The session in the cookie of the host alone, when its chunks are mixed with those of somebody else's for the
  // domain: the one with no mark while the other has it. Not another one of the same person, as a kept one: it
  // would be written over this one, which nobody would know of any more.
  function ownerIn(good: StoredSession[]): StoredSession | undefined {
    const ofDomain = good.find(({ isOfDomain }) => isOfDomain);
    return ofDomain && good.filter(({ id, user, isOfDomain }) => !isOfDomain && id && user && user !== ofDomain.user).toSorted(lastsLongest)[0];
  }
  // Whether Supabase did not sign the token of a session. When its key is not one of the project, only
  // Supabase can say, and it is asked while the token has not run out; a renewal says it of the others.
  async function isForged(session: StoredSession, until: number): Promise<boolean> {
    const signed = await isSignedBy(session.accessToken, until);
    // A token that names no key says nothing of the project's, and without them nobody would ask.
    if (signed === undefined && !needsRenewal(session) && !hasKeys(url)) await by(loadKeys(), until);
    if (signed !== undefined || needsRenewal(session) || !hasKeys(url)) return signed === false;
    return (await askAbout(session, left())).code === "bad_jwt";
  }
  // What Supabase says of an access token: whose it is, or the code of its refusal, or nothing. A refresh
  // token beside it may be of another session, which would end if it were an old one, so it is not sent.
  // Once for each token, as supabase-js reads the cookies several times.
  type About = { user?: string; code?: string };
  const asked = new Map<string, Promise<About>>();
  function askAbout({ accessToken }: StoredSession, ms: number): Promise<About> {
    const answer = asked.get(accessToken) ?? askUser(accessToken, ms);
    asked.set(accessToken, answer);
    return answer;
  }
  async function askUser(accessToken: string, ms: number): Promise<About> {
    const headers = { apikey: config.publishableKey, authorization: `Bearer ${accessToken}` };
    try {
      const answer = askWithin(base, ms, `${authUrl}user`, { headers });
      state.questions.set(accessToken, { answer: answer.then(aboutToken, () => undefined), until: performance.now() + ms });
      const response = await answer;
      if (!response.ok) return await errorOf(response);
      const user = await userIn(response);
      if (user) state.users.set(accessToken, user);
      return { user: user?.id };
    } catch (error) {
      if ((error as Error | undefined)?.name === "TimeoutError") state.timedOut = true;
      return {};
    }
  }
  // Whether a session is over. `undefined` when Supabase did not say.
  async function isOver(session: StoredSession, ms: number): Promise<boolean | undefined> {
    const { user, code = "" } = await askAbout(session, ms);
    return user ? false : GONE.includes(code) || undefined;
  }
  // Ends one session, with its access token alone, and says whether it is over.
  async function end({ accessToken }: StoredSession, ms: number): Promise<boolean> {
    const headers = { apikey: config.publishableKey, authorization: `Bearer ${accessToken}` };
    try {
      const response = await fetchWithin(base, ms, `${authUrl}logout?scope=local`, { method: "POST", headers });
      return isDone(response) || GONE.includes((await errorOf(response)).code ?? "");
    } catch {
      return false;
    }
  }
  // The newest copy of the session that lasts longest, of those with a token Supabase signed, or that nobody can tell by
  // then if `takesUnknown`. Which session it is comes first, as a forged copy may say to last longer than the good one.
  async function firstSigned(sessions: StoredSession[], until: number, takesUnknown = false, needs?: Needs): Promise<StoredSession | undefined> {
    const firstOf = async (list: StoredSession[]) => {
      for (const session of list.slice(0, MAX_OTHER_SESSIONS)) {
        const signed = session.accessToken ? await isSignedBy(session.accessToken, until) : false;
        if (signed || (takesUnknown && signed === undefined)) return session;
      }
      return undefined;
    };
    const longest = await firstOf(sessions.toSorted(lastsLongest));
    if (!longest?.id) return longest;
    return (await firstOf(await ranked(sessions.filter(({ id }) => id === longest.id), until, needs))) ?? longest;
  }
  // The session the visitor goes on with when the one read is over: the newest one of the same person,
  // never of somebody else, as the visitor would change accounts and not know. The person may have signed
  // out everywhere from another device, so Supabase is asked about a token that is still good; with one
  // that has run out, `renew` asks it. "unknown" when there is one and Supabase did not say by `until`: one time for
  // them all, whatever other call starts its own meanwhile.
  async function nextOf(read: StoredSession, all: Cookie[][], until: number, renew?: (session: StoredSession, ms: number) => Promise<"over" | "unknown" | "good">): Promise<StoredSession | "unknown" | undefined> {
    const rest = () => msUntil(until);
    const signedOut = signedOutIn(all);
    const others = await ranked([...storedSessions(all, url).filter((one) => isAsGiven(one) && isReadable(one.text ?? "")), ...keptSessions(all, url)]
      .filter(({ id, user, accessToken, refreshToken }) =>
        accessToken && user && user === read.user && id && id !== read.id && !signedOut.includes(id) && refreshToken !== read.refreshToken), until);
    // The newest copy of each: Supabase ends a session when an old refresh token comes back.
    const newest = others.filter(({ id }, i) => others.findIndex((one) => one.id === id) === i);
    for (const other of newest.slice(0, MAX_OTHER_SESSIONS)) {
      const signed = await isSignedBy(other.accessToken, until);
      if (rest() <= 0 || (signed === undefined && state.timedOut)) return "unknown";
      if (signed === false) continue;
      if ((other.exp ?? 0) * 1000 > Date.now()) {
        const over = await isOver(other, rest());
        if (over === false) return other;
        if (over === undefined && signed) return "unknown";
        if (over) state.done.push(other);
      } else if (signed) {
        const answer = (await renew?.(other, rest())) ?? "good";
        if (answer !== "over") return answer === "good" ? other : answer;
      }
    }
    return undefined;
  }
  // The session of the last cookie of each name, which is the one everybody reads.
  const lastIn = (cookies: Cookie[]) => readStoredSession([...new Map(cookies.map((cookie) => [cookie.name, cookie])).values()], url);
  const valuesOf = (wanted: string, all: Cookie[][]) => all.flat().filter(({ name, value }) => name === wanted && value).map(({ value }) => value);
  // The last sign-in. A site without the domain cannot write that cookie, so its own sign-in would count for nothing.
  const latestIn = (all: Cookie[][]) => (config.cookieDomain === undefined ? [] : valuesOf(signedInCookieName(url), all).filter(isId));
  const signedOutIn = (all: Cookie[][]) => valuesOf(signedOutCookieName(url), all).flatMap((value) => value.split("."));
  // The session this host goes on with, by the id it left. With none of that id in the browser the cookie is
  // of no use: somebody signed out, here or in another host, or the session is over. Nor when somebody has
  // signed in since, in any host: this one would write its own over that. The cookie has the id of the last
  // sign-in there was, and no time: each host has a clock of its own. Nor without the domain, where nobody
  // writes it.
  function pinnedIn(all: Cookie[][]): StoredSession | undefined {
    if (config.cookieDomain === undefined) return undefined;
    const pins = valuesOf(personCookieName(url), all).map((value) => value.split("."));
    if (pins.length === 0) return undefined;
    const latest = latestIn(all);
    return [...storedSessions(all, url).filter(isAsGiven), ...keptSessions(all, url)].toSorted(lastsLongest).find(({ id, user }) =>
      id && user && pins.some(([its, seen]) => its === id && latest.every((one) => one === seen)));
  }
  // supabase-js reads them several times in each call: the answer is the same while they are.
  let chosenFrom = "";
  const getAll = async () => {
    const from = JSON.stringify([signingOut, readsLast(), store.getAll()]);
    if (from !== chosenFrom) given = await sharing(choose);
    chosenFrom = from;
    return given;
  };

  // The session read is over, but the browser may hold another one of the same person, and nobody
  // asked to sign out: supabase-js gets that one, as if it were what the renewal gave. When Supabase does
  // not say of it, the visitor is unknown, and the cookies stay for the next request.
  async function goOnWithAnother(refreshToken: string, until: number): Promise<Response | undefined> {
    const read = readStoredSession(given, url);
    if (onlyItsSession || signingOut || !read) return undefined;
    let renewed: Response | undefined;
    // In what is left of the time of the renewal that said it.
    const next = await nextOf({ ...read, refreshToken }, await lists(), until, async (other, ms) => {
      const its: RefreshState = { ...newRefreshState(), used: state.used, over: state.over, never: state.never, users: state.users };
      renewed = await guardFetch(base, its, authUrl, ms, { read: () => other, told: toldOf, isNever })(...refreshRequest(authUrl, config.publishableKey, other.refreshToken));
      if (its.timedOut) state.timedOut = true;
      state.refusedRenewal = its.refusedRenewal;
      if (renewed.ok) return "good";
      return its.transientFailure ? "unknown" : "over";
    });
    if (next === "unknown") {
      state.transientFailure = true;
      return transientRefreshFailure();
    }
    if (!next) return undefined;
    if (renewed?.ok) {
      state.renewed = withLast(state.renewed, asStored(await renewed.clone().json()));
      return renewed;
    }
    return answerOf(next);
  }

  // The renewal of an older copy failed, as when the keys came too late to choose the newest: that one, when
  // Supabase signed its token and it is still good.
  async function goOnWithNewest(): Promise<Response | undefined> {
    const read = readStoredSession(given, url);
    if (onlyItsSession || signingOut || !read || !hasKeys(url)) return undefined;
    const newer = await newerThan(read);
    // Nor is the signature of the one read looked at then: a sign-out that comes meanwhile would get the refusal.
    if (newer.length === 0) return undefined;
    // Not one that Supabase issued before the one read, though it runs out later: supabase-js would write it over that one.
    const isBefore = (one: StoredSession) => {
      const issuedAt = issueOf([one, read]);
      return issuedAt(one) < issuedAt(read);
    };
    // No call: the keys are here. Whether Supabase signed the one read is looked at only for one of those, as it takes time.
    // Once one of those is left out, the keys are not asked for again for the ones after it.
    let isOneLeftOut = false;
    for (const one of newer) {
      if (!(await (isOneLeftOut ? isSignedNow : isSigned)(one.accessToken))) continue;
      isOneLeftOut = isBefore(one) && Boolean(await isSignedNow(read.accessToken));
      if (!isOneLeftOut) return answerOf(one);
    }
    return undefined;
  }
  // The marks of the refresh tokens Supabase will never take, which an earlier visit left (`neverCookieName`).
  const neverIn = (cookies: Cookie[]) => cookies.findLast(({ name }) => name === neverCookieName(url))?.value.split(".").filter(Boolean) ?? [];
  // A visit does not ask again about one of those: it goes on as it did when Supabase said so. A sign-out asks.
  function isNever(refreshToken: string): boolean {
    return goesByTold() && neverIn(store.getAll()).includes(tagOf(refreshToken));
  }

  // The copies of a session that run out after it, with a token that needs no renewal, whoever signed it.
  async function newerThan({ id, exp = 0 }: StoredSession): Promise<StoredSession[]> {
    if (!id) return [];
    const all = await lists();
    const copies = [...storedSessions(all, url).filter((one) => isAsGiven(one) && isReadable(one.text ?? "")), ...keptSessions(all, url)]
      .filter((one) => one.accessToken && one.id === id && !needsRenewal(one) && (one.exp ?? 0) > exp);
    return (await ranked(copies)).slice(0, MAX_OTHER_SESSIONS);
  }
  // A session the browser has, as if a renewal had given it.
  function answerOf(session: StoredSession): Response {
    const { accessToken: access_token, refreshToken: refresh_token, exp: expires_at = 0 } = session;
    const user = userOf(session) ?? state.users.get(access_token) ?? { id: session.user };
    const expires_in = expires_at - Math.floor(Date.now() / 1000);
    return Response.json({ access_token, refresh_token, token_type: "bearer", expires_in, expires_at, user });
  }

  // Writing a session, or removing one that is over, takes the cookies of the others the browser
  // holds: those of the same names, and all the chunks when the one read is a single cookie. No
  // sign-out could find them later, so each is ended (`ending`) or its tokens are kept in cookies of
  // their own, for a sign-out.
  // Returns what gives, once `list` is written, the cookies to write then.
  async function settling(list: CookieToSet[]): Promise<() => Promise<CookieToSet[]>> {
    if (onlyItsSession || signingOut || !list.some(isSession)) return async () => [];
    const cookies = afterWriting(list);
    const now = readStoredSession(cookies, url);
    const read = readStoredSession(given, url);
    const all = await lists();
    const last = readStoredSession(store.getAll(), url);
    // Which of two cookies of one name the browser sent last, by what it sent: the one of the domain says
    // so, once 0.1.8 or a later version has written it, and then the other one is of the host alone.
    const sent = all.at(-1) ?? [];
    const sentLast = lastIn(sent);
    const ofDomain = storedSessions([sent], url).filter((one) => one.isOfDomain && isAsGiven(one));
    const isOwnLast = !(sentLast ?? read)?.isOfDomain && ofDomain.length > 0;
    const pinned = pinnedIn(all);
    const hasPin = all.flat().some(({ name }) => name === personCookieName(url));
    const latest = latestIn(all);
    // Whether the last one is of no use: it is over, or Supabase never gave it.
    const isLastBad = !sentLast || !isAsGiven(sentLast) ||
      state.over.has(sentLast.refreshToken) || state.spentToken === sentLast.refreshToken || state.done.some((one) => isSame(one, sentLast)) ||
      (!(read && isSame(read, sentLast)) && (await isSignedBy(sentLast.accessToken, performance.now())) === false);
    // Supabase answered about the one read: it is over, or renewed. But what is read may be chunks of
    // two sessions, and then the answer was about one of them.
    const isReadOver = read && state.over.has(read.refreshToken) && read.expiresAt === read.exp;
    const isRenewed = read && state.used.has(read.refreshToken) && read.id === now?.id;
    if (isReadOver || isRenewed) state.done.push(read);
    // A token that says it is of the session Supabase has just given either is, and that one stays, or
    // has no session.
    const isOfNow = ({ id }: StoredSession) => id !== undefined && id === now?.id;
    const stored = storedSessions(all, url);
    // The ones before, as they were renewed while somebody signed in: no cookie has them, and the tokens they have were
    // used. Both tokens tell them apart, as Supabase may give the same refresh token again.
    const renewed = state.signedIn ? state.renewed : [];
    state.done.push(...[...stored, ...keptSessions(all, url)].filter((one) => state.used.has(one.refreshToken) && renewed.some((its) => its.id === one.id && !isSame(its, one))));
    state.done.push(...stored.filter(({ refreshToken, expiresAt, exp }) => state.over.has(refreshToken) && expiresAt === exp));
    // The copy a sign-in left of it has an older refresh token, which the next visit would send for nothing. But
    // only when it is of the session that is over: Supabase signed the token that says it, and no chunk of
    // another session has the refresh token. And when the session is: the copy may be the one that was renewed.
    if (isReadOver && isSurelyOver(read) && isOfOneCookie(read, all.flat()) && (await isSignedBy(read.accessToken, performance.now() + Math.min(left(), timeoutMs * PATIENCE)))) {
      state.done.push(...keptSessions(all, url).filter(({ id }) => id === read.id));
    }
    const known = [...state.done, ...(now ? [now] : [])];
    const dropped = distinct([...stored, ...state.entered, ...renewed].filter((session) => !isOfNow(session)), known);
    const names = [...new Set(all.flat().filter(isSession).map(({ name }) => name))];
    // Cookies supabase-js did not read, when another session took the place of the one they have.
    const unread = store.getAll().filter((one) => isSession(one) && !cookies.some(({ name }) => name === one.name) && !list.some(({ name }) => name === one.name));
    // A kept one with a token that is still good may have been ended elsewhere. It is asked about when something else was
    // asked of Supabase, and no more often: at a renewal, or when the one read is over. With a token that has run out only
    // its refresh token would tell, which is not sent about a session the visit does not go on with.
    const held = state.signedIn || !(isRenewed || isReadOver) ? [] : distinct(keptSessions(all, url), [...stored, ...known])
      .filter(({ id, accessToken, exp = 0 }) => accessToken && id && id !== now?.id && !stored.some((one) => one.id === id) && exp * 1000 > Date.now())
      .slice(0, MAX_OTHER_SESSIONS);
    // The refresh tokens Supabase will never take, for the next visit not to ask again, as long as such a session is kept.
    const marked = neverIn(store.getAll());
    const marks: CookieToSet[] = [...state.never].every((one) => marked.includes(one)) ? [] : [{
      name: neverCookieName(url),
      value: [...new Set([...state.never, ...marked])].slice(0, MAX_OTHER_SESSIONS).join("."),
      options: { ...cookieOptions(config), maxAge: lifeOf(stored) },
    }];
    return async () => {
      // Whether the browser loses the others for sure. Through `cookies()` when the one read is over it
      // may not: the one of the host alone stays there, and the visitor may go on with it. Nor
      // without a domain: what is written is of the host alone, and the other one, of a domain, stays.
      const isLosing = config.cookieDomain !== undefined && !(store.keepsHostOnly && !now);
      const ms = msUntil(state.until ?? performance.now() + timeoutMs / 2);
      const asking = held.length > 0 && ms > 0 ? Promise.all(held.map(async (one) =>
        // Only with a token the keys the process has say Supabase signed, as no call is made nor waited for to tell.
        ((await isSignedNow(one.accessToken)) && (await isOver(one, ms)) ? one : undefined))) : undefined;
      const lost = isLosing && !state.signedIn ? await ending(dropped, now) : dropped;
      if (asking) state.done.push(...(await asking).filter((one) => one !== undefined));
      state.done.push(...dropped.filter((one) => !lost.includes(one)));
      const gone = [...state.done, ...(now ? [now] : [])];
      // Those kept before that are now the session of the browser, as it was, or that are over. The one read may
      // be among them: `before`, below.
      const stale = keptNamesOf((one) => isOfNow(one) || gone.some(({ refreshToken }) => refreshToken === one.refreshToken), all, url);
      // The host alone may have a session cookie, and which one it reads is by which was there first, that
      // of the domain or its own. Another host may write somebody else's for the domain at any time. So
      // when the host reads its own, the id of its session stays in its place (`personCookieName`): without it,
      // the visitor would change accounts here. One for the domain was planted, and goes too: a sign-in would
      // not be read under it. And while nothing says which one it reads, both stay: what is
      // written now has the mark that says it at the next renewal.
      // But not when both would not fit in the header: the server would refuse this host from then on, and nothing
      // here would run to shorten it. The visitor goes on with the one read, whichever it was.
      const others = lengthOf(sent.filter((one) => !isSession(one) && !isKeptCookie(one.name, url)));
      const isTooLong = others + lengthWithBoth(sent.filter(isSession), cookies) > MAX_WITH_SHORT;
      const isHostKnown = Boolean(state.signedIn || isOwnLast || sentLast?.isOfDomain || isLastBad || isTooLong);
      const isOwnGone = isOwnLast || (isTooLong && !sentLast?.isOfDomain);
      // Nor for the session of the last sign-in, which every host reads. That one leaves its id: a host may
      // have another in a cookie of its own, which nobody sees here, or be writing it now (`choose`).
      const goesOn = !state.signedIn && isId(now?.id) && !latest.includes(now.id) && (isOwnGone || (pinned && pinned.user === now.user)) ? now.id : undefined;
      const ofHost = { ...config, cookieDomain: undefined };
      const signedIn = claimsOf(state.signedIn?.access_token ?? "").id;
      const whose: CookieToSet[] = isLosing && isId(signedIn) ? [{ name: signedInCookieName(url), value: signedIn, options: { ...cookieOptions(config) } }] : [];
      // One of the host alone was planted: this package writes it for the domain, and no other host sees that one.
      if (isLosing && (isId(signedIn) || all.flat().some(({ name }) => name === signedInCookieName(url)))) whose.push(...hostOnlyRemovals([signedInCookieName(url)], config));
      if (isLosing && (goesOn || hasPin)) whose.push(
        goesOn ? { name: personCookieName(url), value: `${goesOn}.${latest[0] ?? ""}`, options: { ...cookieOptions(ofHost) } } : cookieRemoval(personCookieName(url), ofHost),
        // Another name for Next.js, as `hostOnlyName` says.
        ...(hasPin ? [cookieRemoval(hostOnlyName(personCookieName(url)), config)] : []),
      );
      // Also with none to keep, when the visitor goes on with another session or another copy of it than
      // the last cookie has: that one would stay in the cookie of the host alone, and be read again.
      const isAnother = now !== undefined && (read?.id !== now.id || (last && !(read && isSame(last, read))));
      // Nor when the browser has an older copy of it, which would stay in this host for good.
      const hasOlder = isLosing && stored.some((one) => isOfNow(one) && !(read && isSame(one, read)));
      // A sign-in always leaves a copy: what may write over it is a visit or a sign-in still running, maybe of a
      // host with a cookie of its own, and nothing here says that there is any. So does its renewal long before
      // its time, as in a host whose clock is ahead: they may be running yet. The times are of its two tokens,
      // both of Supabase.
      const isEarly = Boolean(isRenewed && now?.exp && read.exp && now.exp - read.exp < (now.life ?? 0) / 2);
      // Nor did the other hosts see one that was not for the domain, so what they are writing keeps nothing of it.
      // And a visit to another host at the same time does not see the cookie of this host alone, and may
      // write its own answer over the one of the domain, which is now the only one with the session
      // the browser goes on with. So that one is kept too, where nobody else writes: a sign-out finds it.
      const isMoved = now?.id !== undefined && !stored.some((one) => isOfNow(one) && one.isOfDomain);
      const copy = isLosing && (state.signedIn || isEarly || isMoved || dropped.length > 0) ? now : undefined;
      // The copy there was of the one read stays until the next renewal, with no access token. Whoever signs in
      // while this visit runs keeps that session in the same cookie, and removing it now would leave none.
      const before = !copy && isRenewed && keptSessions(all, url).some(({ id, refreshToken }) => id === read.id && refreshToken === read.refreshToken)
        ? { accessToken: "", refreshToken: read.refreshToken, id: read.id, user: read.user } : undefined;
      // @supabase/ssr writes only the chunks that change. Somebody may have signed in meanwhile, and the browser would
      // have some of each: so all are written.
      const unchanged = cookies.filter(({ name }) => !list.some((cookie) => cookie.name === name))
        .map((cookie) => ({ ...cookie, options: { ...cookieOptions(config) } }));
      const rest = all.map((cookies) => cookies.filter(({ name }) => !stale.includes(name)));
      const beside = others + (isHostKnown ? lengthOf(cookies) : lengthWithBoth(sent.filter(isSession), cookies));
      const isFull = beside + lengthOf((rest.at(-1) ?? []).filter(({ name }) => isKeptCookie(name, url))) > MAX_LENGTH;
      const removing = (kept: Cookie[]) => [...stale, ...unread.map(({ name }) => name)]
        .filter((name) => !kept.some((one) => one.name === name)).map((name) => cookieRemoval(name, config));
      if (!copy && dropped.length === 0 && !isAnother && !hasOlder && !isFull) {
        const kept = before ? await keptCookiesOf(before, url) : [];
        return [...removing(kept), ...marks, ...whose, ...unchanged, ...kept.map((one) => ({ ...one, options: { ...cookieOptions(config) } }))];
      }
      const toKeep = [...lost, ...(before ? [before] : [])].map((session) => ({ session, maxAge: maxAgeOf(session) }));
      // Twice, as another host may have one of its own as long, which nobody sees here.
      const elsewhere = isHostKnown ? beside + lengthOf(cookies) : beside;
      const { cookies: kept, areAll } = await keeping(config, toKeep, copy, rest, { beside, elsewhere }, state.signedIn ? MAX_OTHER_SESSIONS : 0);
      // The browser is left with one session in the session cookies: one of the host alone that is read
      // before the renewed one would be renewed on every visit. So every chunk is written, also those
      // that are the same in the cookies read, which may be the ones of the host alone, and those are
      // removed. Not when a session did not fit: it may be there. But for a header that would be too long, and then
      // the mark says it.
      return [
        ...(isLosing && (areAll || isTooLong) && isHostKnown ? hostOnlyRemovals(names, config) : []),
        ...marks,
        ...whose,
        ...removing(kept),
        ...unchanged,
        ...kept,
      ] as CookieToSet[];
    };
    // Supabase refused its refresh token because it was used, and then no refresh token of that session
    // is good: what may be is an access token somebody got before, for as long as those last.
    function maxAgeOf({ refreshToken }: StoredSession): number | undefined {
      return state.spentToken === refreshToken ? lifeOf(stored) : undefined;
    }
  }

  // The session cookies as they will be. @supabase/ssr writes only the chunks that change, and the last one,
  // the end of the `user`, often does not: what is written alone may not read as a session.
  function afterWriting(list: CookieToSet[]): Cookie[] {
    const after = new Map(given.filter(isSession).map(({ name, value }) => [name, value]));
    for (const cookie of list.filter(isSession)) {
      if (isRemoval(cookie)) after.delete(cookie.name);
      else after.set(cookie.name, cookie.value);
    }
    return [...after].map(([name, value]) => ({ name, value }));
  }

  // The sessions somebody signed in with that a sign-out ends and removes the cookies of. One it no longer waited for may
  // be on its way to the browser, which would show it, over as it is.
  let closed: StoredSession[] = [];

  // Whether what is to be written is not of the session somebody has signed in with since: the one before,
  // or its removal. Or it is of one of those.
  function isOutdated(list: CookieToSet[]): boolean {
    if (!state.signedIn || !list.some(isSession)) return false;
    const written = readStoredSession(afterWriting(list), url);
    if (closed.some(({ id }) => id !== undefined && id === written?.id)) return true;
    const { refresh_token: current } = state.signedIn;
    if (signingOut || state.over.has(current) || state.spentToken === current) return false;
    return written?.refreshToken !== current;
  }

  // What a visit writes, for this host alone and with none of the chunks it had there.
  async function ofHostAlone(list: CookieToSet[]): Promise<CookieToSet[]> {
    const set = list.filter((cookie) => !isRemoval(cookie)).map(({ name, value }) =>
      ({ name, value, options: { ...cookieOptions({ ...config, cookieDomain: undefined }) } }));
    const names = [...new Set((await lists()).flat().filter(isSession).map(({ name }) => name))];
    return [...hostOnlyRemovals(names.filter((name) => !set.some((one) => one.name === name)), config), ...set];
  }

  // Ends the sessions the browser has just lost, all at once and in what is left of the time of the
  // renewal, or of the call that said whose the one read is, and returns the ones to keep. Only one of the
  // person who goes on, and with a token that is still good, as `isOver` says; of the others, it only asks whether
  // they are over, and one whose token has expired is kept with no call.
  // Another host may go on with one of them from a cookie of its own, which nobody sees here. It then
  // goes on with this one (`goOnWithAnother`), but not if it had ended this one at the same time: so a
  // session never ends one with a greater id, and of any number of them one is always left.
  async function ending(dropped: StoredSession[], now?: StoredSession): Promise<StoredSession[]> {
    const sessions = dropped.filter(({ accessToken }) => !state.endedTokens.has(accessToken));
    const ms = msUntil(state.until ?? performance.now() + timeoutMs / 2);
    if (ms <= 0) return sessions;
    const isMine = ({ id, user }: StoredSession) => Boolean(now?.id && now.user && user === now.user && id && id < now.id);
    const asked = sessions.filter(({ accessToken, id, exp = 0 }) => accessToken && id && exp * 1000 > Date.now()).slice(0, MAX_OTHER_SESSIONS);
    const over = (await Promise.all(asked.map(async (one) => ((await (isMine(one) ? end(one, ms) : isOver(one, ms))) ? one.id : undefined)))).filter(Boolean);
    return sessions.filter(({ id }) => !over.includes(id));
  }

  // A client that holds one session and nothing else.
  function clientOf(session: StoredSession, own: ClientDeps): SessionClient {
    const cookie = { name: sessionCookieName(url), value: cookieValueOf(session) };
    // The proxy's renewal that hung was not this session's, so an expired one is renewed.
    const all = { ...own, skipRenewal: skipRenewal && ("unexpired" as const), onlyItsSession: true };
    return createSessionClient(config, { getAll: () => [cookie], setAll: () => {} }, all);
  }
  // One write after another. supabase-js may save the session of a sign-in twice, for the sign-in and for the
  // renewal it had begun by itself, which gets the new one too. When both are written at the same time the
  // second finds nothing left to keep and ends before the first, and the route would answer without the
  // cookies of the others.
  let writing: Promise<void> | undefined;
  function inTurn(run: () => Promise<void>): Promise<void> {
    writing = writing ? writing.then(run, run) : run();
    return writing;
  }
  // The last of what the client is writing. When the renewal of the session before is answered beside a sign-in,
  // supabase-js saves the new session for that one, and the call that signs in finds nothing left to write: it would
  // return first, and the route answer without the cookies of the others.
  let saving: Promise<void> | undefined;
  // And when Supabase refuses it, the renewal, which waited for that answer, is written after: the route would
  // answer without the token it gave.
  async function saved<T>(answer: Promise<T>): Promise<T> {
    const result = await answer;
    if (state.unwritten) await by(state.unwritten.done, performance.now() + timeoutMs);
    await saving;
    return result;
  }
  const client = createServerClient(url, config.publishableKey, {
    cookieOptions: cookieOptions(config),
    cookies: {
      getAll,
      setAll: (cookies, headers) => (saving = sharing(() => inTurn(async () => {
        if ((cookies as CookieToSet[]).some(isSession)) state.unwritten?.end();
        // supabase-js removes a session it signs out several times, with every chunk each time, and
        // Next.js writes all the lines again for each one: with hundreds it takes seconds.
        // After a renewal that failed nothing is removed, but for the chunks a session written now has no use for:
        // somebody signed in, and the new one would not read with them.
        const hasSession = (cookies as CookieToSet[]).some((cookie) => isSession(cookie) && !isRemoval(cookie));
        const toWrite = (cookies as CookieToSet[]).filter((cookie) => !isRemoval(cookie) ||
          !((state.transientFailure && !hasSession) || signingOut || (store.keepsHostOnly && isHostOnly(cookie))));
        if (toWrite.length === 0) return;
        // Of several sign-ins at once supabase-js writes the one it saved last, which may not be the one answered last:
        // the last one is then that, or neither would be written. A code written alone says nothing of it: the cookies
        // read may still have another of them, and the next renewal would change the visitor.
        const toSave = hasSession ? readStoredSession(afterWriting(toWrite), url) : undefined;
        const its = state.entered.find(({ refreshToken }) => refreshToken === toSave?.refreshToken);
        if (its) state.signedIn = its.given;
        // A removal also carries `Expires`, as `cookieRemoval` says, and @supabase/ssr's own of the
        // host alone get their name, as `hostOnlyRemovals` says.
        const list = toWrite.map((cookie) => {
          if (!isRemoval(cookie)) return cookie;
          const name = isHostOnly(cookie) ? hostOnlyName(cookie.name) : cookie.name;
          return { ...cookie, name, options: { ...cookie.options, expires: new Date(0) } };
        });
        if (isApart && !state.signedIn && !signingOut) return void (await write(await ofHostAlone(list), headers));
        const settle = await settling(list);
        // Somebody may sign in meanwhile, and what is then written is of the session before, which the sign-in keeps.
        if (isOutdated(list)) return;
        if (!(await write(list, headers))) return;
        const more = await settle();
        // By now the session of a sign-in may have been renewed, as when the clock of the host is ahead by the life of
        // its token, and that write come first. It no longer saw the ones this one took the cookies of: they are kept all
        // the same, and the id of the sign-in left.
        const isLeft = (one: CookieToSet) => !isRemoval(one) && (isKeptCookie(one.name, url) || one.name === signedInCookieName(url));
        const after = isOutdated(list) ? more.filter(isLeft) : more;
        if (after.length > 0) await write(after, headers);
      }).then(async () => {
        // The renewal of the session before may still be on its way, and only its answer has the token that one goes on
        // with. The new one is written by now, so a route that gives up on the sign-in answers with it all the same.
        const list = cookies as CookieToSet[];
        // A code of a sign-in goes before the session, and waits for nothing. Nor does what a sign-out removes.
        if (!state.signedIn || !state.renewing || signingOut || !list.some(isSession)) return;
        await state.renewing;
        await inTurn(async () => void (isOutdated(list) || (await write(await (await settling(list))(), headers))));
      }))),
    },
    global: {
      fetch: (input, init) => {
        const call = authCall(requestUrl(input), init?.method ?? "GET", authUrl);
        if (!hasTimeLimit(call)) return guarded(input, init);
        return sharing(async () => {
          // With the scope `local` supabase-js says that nobody is signed in, and waits for whoever hears of it, before
          // it asks. What they took is not of what ends the session.
          if (isRevoking && call === "sign-out" && left() <= 0) restart();
          const response = await guarded(input, init);
          if (isRevoking && call === "renewal") restart();
          return response;
        });
      },
    },
  });
  // For what this client verifies by itself, which has the time of the call it is for.
  // With a token nothing here can tell it calls `getUser`, which is then no new call: it gets the one of supabase-js.
  const verifying = client.auth.getClaims.bind(Object.create(client.auth, { getUser: { value: client.auth.getUser.bind(client.auth) } }) as typeof client.auth);
  const { setSession, refreshSession } = client.auth;
  // What a site calls to know who is visiting. supabase-js makes several calls for each, and calls some of these by
  // itself too, which then start the time again as well.
  for (const [name, its] of Object.entries({
    // Read when a token is verified, after its renewal: another client may have been given the keys meanwhile.
    getClaims: (jwt?: string, options: Parameters<typeof verifying>[1] = {}) => {
      const its = { ...options, get jwks() { return options?.jwks ?? (knownKeys(url) as NonNullable<typeof options>["jwks"]); } };
      const answer = verifying(jwt, its);
      if (jwt !== undefined) return answer;
      // The renewal of the session read failed for no reason of the session, and its token has run out: another copy of
      // it may have one that is still good, as when an older one was given a longer life. The visitor is known by that
      // access token, verified with the keys the process has. Nothing of that copy is stored, written or sent: its refresh
      // token may be two behind. This is one turn more for every call with no token.
      return answer.then((said) => {
        // Nor once somebody signs out with this client, nor when it is the next session that failed and Supabase has said
        // that the one read is over.
        const read = !said.data && state.transientFailure && !hasToSignOut ? readStoredSession(given, url) : undefined;
        if (!read?.id || (read.exp ?? 0) * 1000 > Date.now() || state.over.has(read.refreshToken) || state.spentToken === read.refreshToken) return said;
        const copies = seenCopies
          .filter((copy) => copy.id === read.id && (copy.exp ?? 0) * 1000 > Date.now() && hasKeyOf(url, copy.accessToken))
          .toSorted(lastsLongest).slice(0, MAX_OTHER_SESSIONS);
        if (copies.length === 0) return said;
        return (async () => {
          // One that Supabase did not sign hides none, and what supabase-js throws of it is no answer.
          for (const copy of copies) if (await isSignedNow(copy.accessToken)) {
            const other = await verifying(copy.accessToken, its);
            if (!other.data || hasToSignOut) return said;
            state.isByOlder = true;
            return other;
          }
          return said;
        })();
      });
    },
    getUser: client.auth.getUser.bind(client.auth),
    getSession: client.auth.getSession.bind(client.auth),
    refreshSession: refreshSession.bind(client.auth),
  })) Object.assign(client.auth, {
    [name]: (...args: unknown[]) => {
      isVisit = true;
      return sharing(() => (its as (...args: unknown[]) => Promise<unknown>)(...args), true);
    },
  });
  // Whoever is given a session signs in with it. Supabase is asked first, by a client that holds nothing and
  // writes nowhere: until it says yes, nothing of what this one does, as a renewal supabase-js began by itself,
  // knows of that session, and when it says no the visitor is who it was.
  type Auth = typeof client.auth;
  type Entered = ReturnType<Auth["setSession"]>;
  async function enter(ask: (auth: Auth) => Entered): Entered {
    const trial = createSessionClient(config, { getAll: () => [], setAll: () => {} },
      { ...deps, skipRenewal: false, onlyItsSession: true, timeoutMs: left() });
    // The renewal of the one before waits for this, as for any sign-in: supabase-js would remove the new one when that
    // fails at the same time.
    const answer = await signingIn(state, ask(trial.client.auth as unknown as Auth).then((answer) => {
      const { session, user } = answer.data;
      if (answer.error || !session) return answer;
      enterWith(state, session);
      closed = closed.filter(({ id }) => id !== claimsOf(session.access_token).id);
      // supabase-js asks whose it is again or, where the clock of the host is ahead by the life of the token, for its
      // renewal: the answers are here, so nothing can fail by now.
      if (user) state.users.set(session.access_token, user);
      state.given = session;
      return answer;
    }));
    const { session } = answer.data;
    if (answer.error || !session) return answer;
    const isIt = ({ data }: Awaited<Entered>) => data.session && claimsOf(data.session.access_token).id === claimsOf(session.access_token).id;
    let entered = await setSession.call(client.auth, session);
    // With a renewal of the one before on its way, supabase-js answers with what comes of that one.
    if (!isIt(entered)) entered = await setSession.call(client.auth, session);
    state.given = undefined;
    // And on a host whose clock is that far ahead, with the one that somebody signs in with at the same time.
    return entered.error || isIt(entered) ? entered : answer;
  }
  // Whether a refresh token is of the session the client has, as when none is given.
  const isOwnToken = async (its?: string) =>
    !its || [readStoredSession(await getAll(), url)?.refreshToken, state.refreshToken, state.signedIn?.refresh_token].includes(its);
  if (!onlyItsSession) Object.assign(client.auth, {
    setSession: (tokens: Parameters<Auth["setSession"]>[0]) => sharing(() => enter((auth) => auth.setSession(tokens)), true),
  });
  // A sign-in and a sign-out of one client go one after the other, in the order they were called: at once, the
  // sign-out would remove the cookies of a session it had not seen, and nobody would end it. Each has its own time.
  // They wait no longer than what the other may take, from when its own turn came: a sign-in has no limit, so it has
  // the one of any other call, and a sign-out has two. Whoever hears of one from supabase-js may do the other there,
  // and be waited for. With `isNone` a call may turn out to be neither: then it waits for nobody, nor anybody for it.
  interface Running {
    /** When its turn came. */
    began: Promise<number>;
    done: Promise<void>;
  }
  const [entering, leaving]: [Running[], Running[]] = [[], []];
  function after<T>(others: Running[], limit: number, own: Running[], call: () => Promise<T>, isNone?: Promise<boolean>): Promise<T> {
    const all = others.length > 0 ? Promise.all(others.map(async ({ began, done }) => by(done, (await began) + limit))) : undefined;
    const turn = isNone ? isNone.then((is) => (is ? undefined : all)) : all;
    const began = turn ? turn.then(() => performance.now()) : Promise.resolve(performance.now());
    const answer = turn ? began.then(call) : call();
    const done = answer.then(() => undefined, () => undefined);
    own.push({ began, done: isNone ? isNone.then((is) => (is ? undefined : done)) : done });
    return answer;
  }
  type Call = (...args: unknown[]) => Promise<unknown>;
  const { auth } = client;
  // By their names, as the turn is given when they are called: what they ask (`authCall`) comes later, and
  // nothing says then whose call it is of. A test calls all that supabase-js has, and goes by what they ask.
  const isSignIn = (name: string) => /^(signIn|signUp$|exchangeCodeForSession$|linkIdentity|setSession$|verify|challengeAndVerify$)/.test(name);
  for (const on of [auth, auth.mfa, auth.mfa.recoveryCodes, auth.passkey] as unknown as Record<string, Call>[]) {
    const names = new Set<string>();
    for (let its = on; its && its !== Object.prototype; its = Object.getPrototypeOf(its)) for (const name of Object.getOwnPropertyNames(its)) names.add(name);
    for (const name of names) if (isSignIn(name)) {
      const own = on[name]!.bind(on);
      on[name] = (...args) => after(leaving, 2 * timeoutMs, entering, () => saved(own(...args)));
    }
  }
  // `refreshSession` is one only with the token of another session. What it gives otherwise is of the session a
  // sign-out ends whichever is first, and each would wait for the other where supabase-js tells of it.
  if (!onlyItsSession) auth.refreshSession = (tokens) => sharing(() => {
    isVisit ||= !tokens;
    const isOwn = isOwnToken(tokens?.refresh_token);
    const hasToWait = leaving.length > 0;
    return after(leaving, 2 * timeoutMs, entering, async () => {
      // With a token the site gives, that one is sent, whatever is read.
      if (await isOwn) return tokens ? refreshSession.call(client.auth, tokens) : readingLast(() => refreshSession.call(client.auth));
      if (hasToWait) restart();
      return saved(enter((its) => its.refreshSession(tokens)));
    }, isOwn);
  }, true);
  // `updateUser()` writes the session it read again, with the user Supabase gives: the last copy issued, renewed first
  // when its token has run out, or an older one would be written over it.
  const updateUser = auth.updateUser.bind(auth);
  if (!onlyItsSession) auth.updateUser = (...args) => readingLast(() => updateUser(...args));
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
  // The session supabase-js signs out: the one it reads or, where it tells of a sign-in, the new one, whose cookies
  // may not be written yet.
  function own(cookies: Cookie[]): StoredSession | undefined {
    const read = readStoredSession(cookies, url);
    const entered = state.entered.find(({ refreshToken }) => refreshToken === state.signedIn?.refresh_token);
    return entered ? { ...entered, expiresAt: entered.exp } : read;
  }
  const signOut = async (...args: Parameters<SignOut>) => {
    state.refused = undefined;
    state.refreshToken = own(await getAll())?.refreshToken;
    isRevoking = true;
    try {
      const { error } = await supabaseSignOut(...args);
      return { error: error ?? state.refused ?? null };
    } finally {
      isRevoking = false;
    }
  };
  client.auth.signOut = (...args: Parameters<SignOut>) => {
    hasToSignOut = true;
    return after(entering, timeoutMs, leaving, () => sharing(() => signOutInTurn(...args), true));
  };
  async function signOutInTurn(...args: Parameters<SignOut>): ReturnType<SignOut> {
    const before = [...closed, ...state.entered];
    const { error } = await signOutOfAll(...args);
    if (onlyItsSession || args[0]?.scope === "others") return { error };
    // Of a sign-in it no longer waited for, and that came meanwhile: its cookies may be removed by now. It has a
    // time of its own, as this sign-out may have used up the one it has.
    const late = closed.filter((one) => !before.some((other) => isSame(one, other)));
    if (late.length > 0) restart();
    const ofLate = await Promise.all(late.map(async (one) => {
      const first = await revoke(one, args, left());
      // Once more when it fails, with the tokens its renewal gave if it had one.
      if (!first.error || [...OVER, "validation_failed"].includes(first.error.code ?? "") || left() <= 0) return first;
      return revoke(first.state.renewed.at(-1) ?? one, args, left());
    }));
    return { error: error ?? ofLate.find((one) => one.error)?.error ?? null };
  }
  async function signOutOfAll(...args: Parameters<SignOut>): ReturnType<SignOut> {
    // `others` signs out the other sessions and keeps this one: its cookie stays.
    if (onlyItsSession) return signOut(...args);
    state.asked = state.ended = undefined; // Of an earlier sign-out of this client.
    if (args[0]?.scope === "others") {
      const read = own(await getAll());
      const { error } = await signOut(...args);
      return { error: error ?? (read && !state.asked ? new AuthError(UNASKED) : null) };
    }
    signingOut = true;
    leavingNow += 1;
    const start = performance.now();
    const all = await seen();
    let current: StoredSession[] = [];
    let endedIds: (string | undefined)[] = [];
    try {
      const cookies = await getAll();
      const read = own(cookies);
      // A mix of chunks may have a refresh token beside what is no token of Supabase. Whatever comes of
      // that one says nothing, but the refresh token may be all there is left of a session.
      const refreshToken = read ? undefined : refreshTokenIn(cookies, url);
      const rest = refreshToken ? [{ accessToken: "", refreshToken }] : [];
      // supabase-js goes by the `expires_at` of the cookie. If it is not the `exp` of the token, it
      // may not renew when it has to, or see no session: then this one is also asked for apart.
      const known = read && read.expiresAt === read.exp ? [read] : [];
      const stored = storedSessions(all, url);
      // Of a sign-in whose cookies are not written yet, as where supabase-js tells of it, too.
      // And the one before as it was renewed meanwhile, which no cookie may have, or only a kept one.
      const inCookies = distinct([...stored, ...rest, ...state.entered, ...state.renewed], known);
      current = [...known, ...inCookies, ...distinct(keptSessions(all, url), [...known, ...inCookies])];
      const { asking: found, leftOut, good, beyond, oneTry } = await bounded(current.slice(known.length), read);
      const ms = () => timeoutMs - (performance.now() - start);
      // When somebody signs in with this client meanwhile, supabase-js signs that session out, and the one read
      // has to be asked for apart: at once, whatever comes of the new one. So it has when a renewal of it failed for no
      // reason of the session. Before this, and supabase-js no longer holds it, asks for nothing and returns no error; or
      // while this waits for it, and then supabase-js returns that refusal and asks for nothing either. Nothing tells whose
      // renewal that was, as all of one client share it, so one that only this wanted is asked for again as well. Once, in
      // what is left of its time, after everything else this asks for (`isRefused`).
      // Not when supabase-js fails for something else, nor when Supabase says that the refresh token was used.
      const isOpen = ({ refreshToken }: StoredSession, error: unknown) => !state.over.has(refreshToken) && (!error || (state.transientFailure && state.spentToken !== refreshToken));
      const isPassedOver = (error: unknown) => (state.signedIn ? state.asked?.id !== read?.id : !state.asked && known.some((one) => isOpen(one, error)));
      // Whether the one read is to be asked for once more, when its renewal was refused while this waited for it: after
      // all the other sessions and copies, as the refresh token of another copy may still give the last one, and would be
      // two behind once this has renewed. And only when none of them ended it, nor signed its person out of everywhere.
      // Not while another sign-out of this client is on its way either (`leavingNow`): that one has copies of its own to send.
      let isRefused = false;
      const ofRead = settled(signOut(...args)).then(async ({ error }) => {
        const result = { session: read, error: read ? error : null, state };
        if (!read || !isPassedOver(error)) return [result];
        if (!error || state.signedIn) return [result, await revoke(read, args, ms())];
        isRefused = true;
        return [result];
      });
      // Once that one is on its way: supabase-js would begin a renewal by itself while the signatures are looked at.
      // What the keys the process has say of the one read, before they are asked for again: the new ones may not have
      // the key it names any more, and then they say nothing of it.
      const isReadForged = read !== undefined && (await isSignedNow(read.accessToken)) === false;
      const { asking, asBefore } = await signedFirst(found, start + timeoutMs * PATIENCE);
      // Supabase ends a session when an old refresh token comes back, and then the newest one cannot
      // sign it out. So the older copies of a session wait for the first ones, but not for long: what a
      // cookie says to be may be a lie, and the session behind it has to be asked for too. None waits for the one read
      // when the keys here say that Supabase did not sign it.
      const before = read && (isReadForged || (await isSignedNow(read.accessToken)) === false) ? [] : known;
      const isOlder = (one: StoredSession, i: number) => one.id !== undefined && [...before, ...asking.slice(0, i)].some(({ id }) => id === one.id);
      const [first, older] = [asking.filter((one, i) => !isOlder(one, i)), asking.filter(isOlder)];
      const firstDone = Promise.all([ofRead, ...first.map(async (session) => [await revoke(session, args, ms())])]).then((all) => all.flat());
      const everywhere = endAll(beyond, ms);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const half = new Promise((resolve) => {
        if (older.length > 0) timer = setTimeout(resolve, ms() / 2);
      });
      // The ones `release` sends before their time, which takes nothing from the rest: at their time the others go as
      // always, and also one of these that has not ended its session by then.
      const early = new Map<StoredSession, ReturnType<typeof revoke>>();
      const done = new Set<StoredSession>();
      let isTime = false;
      if (older.length > 0) void firstDone.then(() => (isTime = true));
      release(older, [...before, ...first], () => isTime, (one) => {
        const call = revoke(one, args, ms());
        early.set(one, call);
        void call.then(({ error }) => void (error || done.add(one)));
      });
      const olderDone = older.length === 0 ? [] : Promise.race([firstDone, half]).then(() => {
        clearTimeout(timer);
        isTime = true;
        // They go at the same moment, so the newest first is no better: once it has renewed, the one before is two behind.
        // In the order the keys the process had gave them, as until 0.2.3.
        const sent = new Map(asBefore.filter((one) => older.includes(one) && !done.has(one)).map((session) => [session, revoke(session, args, ms())]));
        return Promise.all([...older.flatMap((session) => sent.get(session) ?? []), ...early.values()]);
      });
      const ofPeople = await everywhere;
      const asked = [...(await firstDone), ...(await olderDone)];
      const endedIn = (list: typeof asked, one?: TokenClaims) => list.some(({ state: { ended } }) => ended && ((ended.id && ended.id === one?.id) || (ended.user && ended.user === one?.user)));
      const isOver = endedIn(asked, read);
      const canAsk = leavingNow === 1 && ms() > 0;
      const isReadOpen = read !== undefined && isRefused && !isOver && canAsk;
      // The other sessions and copies are asked for once more too, each by a client of its own as before: the ones whose
      // renewal was refused for no reason of the session, so that nothing was asked with a token of theirs, when none of
      // all those calls ended them. Of the copies of one session refused so, only the one asked for first: once it has
      // renewed, the refresh token of another would be two behind.
      const apart = !canAsk ? [] : asked.filter(({ session, error, state: its }) =>
        session && session !== read && error && !its.asked && its.transientFailure && !endedIn(asked, session)).map(({ session }) => session!);
      // Of those Supabase did not sign, only the first `MAX_OTHER_SESSIONS` asked for have a second try, of either kind (but for the newer copy of the one read, below).
      const others = apart.filter((one) => (one.id === undefined || one.id !== read?.id) && !oneTry.has(one)).filter(({ id }, i, all) => id === undefined || all.findIndex((other) => other.id === id) === i);
      // Of the session read, only a copy issued after the one read (any, when Supabase did not sign that
      // one, as it may say anything), and that one goes in its place: the refresh token read may be two behind by now, and would end the session before the newer copy signs out. Only a copy Supabase
      // signed, by the keys the process has, as one that nobody signed may say to be the newer. With no keys the first
      // one is taken at its word and they are asked for: if they come and say that Supabase did not sign it, the one
      // read is asked for then, beside it. And in any case after it, when that try did not end the session either.
      const issue = issueOf(read ? [read, ...apart.filter(({ id }) => id === read.id)] : []);
      const after = read?.id === undefined ? [] : apart.filter((one) => one.id === read.id && (isReadForged || issue(one) > issue(read)));
      const isUnknown = after.length > 0 && !hasKeys(url);
      // A copy may name a key the process does not have, as after the project changes it: then they are asked for.
      const isNamed = (token: string) => isReadOpen && namesKey(token) && !hasKeyOf(url, token);
      const areSigned = after.length > 0 && !isUnknown ? await Promise.all(after.map(({ accessToken }) =>
        isNamed(accessToken) ? isSignedBy(accessToken, performance.now() + Math.min(ms(), timeoutMs * PATIENCE)) : isSignedNow(accessToken))) : [];
      const newer = isUnknown ? after[0] : after.find((_, i) => areSigned[i]);
      const retry = (session: StoredSession) => revoke(session, args, ms());
      const ofReadAgain = isReadOpen && !newer ? retry(read) : undefined;
      const ofNewer = newer && (async () => {
        const trying = retry(newer);
        const inDoubt = new Promise<undefined>((resolve) => void (isUnknown && isReadOpen && isSigned(newer.accessToken).then((signed) => signed === false && resolve(undefined))));
        const one = await Promise.race([trying, inDoubt]);
        if (!isReadOpen || leavingNow !== 1 || ms() <= 0 || (one && endedIn([...asked, one], read))) return [one ?? (await trying)];
        const ofRead = retry(read);
        return [one ?? (await trying), await ofRead];
      })();
      // And the ones whose renewal was taken and whose sign-out then failed, with the tokens it gave: one more call each.
      const renewed = !canAsk ? [] : asked.flatMap(({ session, error, state: its }) => {
        const last = its.asked && its.renewed.findLast(({ id }) => id === its.asked!.id);
        return session && !oneTry.has(session) && last && error && !GONE.includes(error.code ?? "") && !endedIn(asked, session) ? [last] : [];
      }).filter(({ id }, i, all) => all.findIndex((other) => other.id === id) === i);
      const ofOthers = [...others, ...renewed].map(retry);
      const again = [...(ofReadAgain ? [await ofReadAgain] : []), ...(ofNewer ? await ofNewer : []), ...(ofOthers.length > 0 ? await Promise.all(ofOthers) : [])];
      const results = [...asked, ...again, ...ofPeople];
      endedIds = results.map(({ state: { ended, asked } }) => ended?.id ?? (ended && asked?.id));
      // A call that failed matters while its session may be valid: not when Supabase says it is
      // over, nor when another call ended it, as with what a renewed session was before. A token
      // that lies about whose it is has no session, so believing it here hides nothing. But when the
      // renewal failed the session is the one of the refresh token, and chunks of two sessions may have
      // it beside the token of the other: then all that it may be have to be over.
      // What `endAll` ended says nothing of a session nobody knows to be of that person: without the
      // signature, its refresh token may be of another one.
      const isOfPeople = new Set(ofPeople.map(({ state }) => state));
      const over = ({ id, user }: TokenClaims, session?: StoredSession) => results.some(({ state }) =>
        (id && id === state.ended?.id) ||
        (user && user === state.ended?.user && (!isOfPeople.has(state) || (session && good.includes(session)))));
      // An old refresh token of a session that was good ends it, and nobody else: when that came before the newest copy
      // was signed out with the scope `global`, that one is over and the other sessions of the person are not. The answer
      // that would say so may not come in time either, so with that scope a call that failed is an error unless another
      // one ended all those of the person (`isOut`): no excuse goes by the session being over then, nor by this client
      // having used its refresh token.
      const isGlobal = (args[0]?.scope ?? "global") === "global";
      const isOut = (user?: string) => !isGlobal || results.some(({ state: { ended } }) => ended?.user && ended.user === user);
      const isEnded = async (session: StoredSession, code?: string) => {
        if (!isOut(session.user)) return false;
        if (results.some(({ state: { ended, used } }) => ended && used.has(session.refreshToken))) return true;
        // A mix of chunks others explain is none of them: the one its refresh token is of is here too.
        const same = stored.filter((one) => !one.isMix && one.refreshToken === session.refreshToken && !isSame(one, session));
        if ([session, ...same].every((one) => over(one, one === session ? one : good.find((other) => isSame(one, other))))) return true;
        // An old refresh token beside a token Supabase did not sign, as a planted chunk leaves it: the
        // browser had no such session, and the one the refresh token is of is in another cookie.
        return code === "refresh_token_already_used" && (await isSignedBy(session.accessToken, performance.now() + left())) === false;
      };
      let failed: AuthError | undefined;
      for (const { session, error, state: { asked } } of results) {
        if (failed || !error || !(asked ?? session) || GONE.includes(error.code ?? "") || (asked && isOut(asked.user) && over(asked, session))) continue;
        if (!(session && (await isEnded(session, error.code)))) failed = error;
      }
      // The ones beyond the bound were not asked for, nor the ones an earlier visit had no room to
      // keep. Of a visit of this request, the browser sent them all.
      const isMissing = leftOut.some((session) => !over(session, session)) ||
        all.at(-1)?.some(({ name, value }) => value && name === keptCookieName(NOT_ALL_KEPT, url));
      return { error: failed ?? (isMissing ? new AuthError(LEFT_OUT) : null) };
    } finally {
      leavingNow -= 1;
      signingOut = false;
      closed.push(...state.entered);
      state.entered = [];
      state.renewed = [];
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
  }
  // Which sessions a sign-out asks for. When there are more than it asks for without looking, first the
  // ones Supabase signed the token of: forged ones cannot take their place. When those are more than
  // `MAX_SESSIONS`, `beyond` has the others, by person. What counts is the sessions, by their ids, and not
  // the cookies: planted chunks can make any number of copies of a token that is good.
  async function bounded(sessions: StoredSession[], read?: StoredSession) {
    if (sessions.length <= MAX_OTHER_SESSIONS) return { asking: sessions, leftOut: [], good: [], beyond: [], oneTry: new Set<StoredSession>() };
    const until = performance.now() + left() / 2;
    const signed = await Promise.all(sessions.map(({ accessToken }) => (accessToken ? isSignedBy(accessToken, until) : undefined)));
    const good = sessions.filter((_, i) => signed[i]);
    const rest = sessions.filter((_, i) => !signed[i]);
    let first = good;
    let beyond: StoredSession[][] = [];
    if (good.length > MAX_SESSIONS) {
      const ids = new Set(read && (await isSignedBy(read.accessToken, until)) ? [read.id] : []);
      const each = sorted(good, new Set(good)).filter(({ id }) => id && !ids.has(id) && ids.add(id));
      const people = new Map<string | undefined, StoredSession[]>();
      for (const one of each) people.set(one.user, [...(people.get(one.user) ?? []), one]);
      // The people with the fewest go first, and of those the visitor: so the ones to sign out of everywhere
      // are as few as can be, and whoever plants many sessions of their own is one of them. Of each one,
      // the newest go last, as a token that is still good needs no renewal.
      const inOrder = [...people.values()].toSorted((a, b) => a.length - b.length || Number(b[0]?.user === read?.user) - Number(a[0]?.user === read?.user));
      const others = inOrder.flatMap((ofOne) => ofOne.toReversed());
      const isBeyond = new Set(others.slice(MAX_SESSIONS));
      beyond = inOrder.map((ofOne) => ofOne.filter((one) => one.user && isBeyond.has(one))).filter(({ length }) => length > 0);
      first = [...others, ...good.filter((one) => !others.includes(one))];
    }
    const asking = [...first, ...rest].slice(0, MAX_SESSIONS);
    return { asking, leftOut: sessions.filter((one) => !asking.includes(one)), good, beyond, oneTry: new Set(rest.slice(MAX_OTHER_SESSIONS)) };
  }
  // The order to ask for them in. The first copy of each session is asked for at once and the others wait for it, so the ones
  // Supabase signed go first, the newest before the rest, or a forged one would make the real one wait. The keys the process
  // has say it: they are here when `bounded` asked for them. The others stay as they came, and so does what may be a mix of
  // chunks, as it says nothing sure of its times. Nobody looks at a session with one copy, as nothing waits for it.
  // The project may have changed its key since the process got them. So they are asked for again, and waited for until then,
  // when a copy names another key and would go before all those they verify: an older one sent first would end the session,
  // and with the scope `global` no other one of that person. With no keys at all nothing waits for them: they are asked for
  // beside the sign-out (`release`).
  // `asBefore` is the order by the keys the process had, for the copies that are asked for at the same moment.
  async function signedFirst(sessions: StoredSession[], until: number): Promise<{ asking: StoredSession[]; asBefore: StoredSession[] }> {
    const copiesOf = ({ id }: StoredSession) => (id === undefined ? [] : sessions.filter((one) => one.id === id));
    const signedIn = async (list: StoredSession[]) => {
      const areSigned = await Promise.all(list.map(({ accessToken }) => isSignedNow(accessToken)));
      return list.filter((_, i) => areSigned[i]);
    };
    const several = sessions.filter((one) => isAsGiven(one) && copiesOf(one).length > 1);
    let signed = await signedIn(several);
    const inOrder = (first: StoredSession[]) => [...sorted(first, new Set(first)), ...sessions.filter((one) => !first.includes(one))];
    // By the keys the process had: the order of those that do not wait for each other, as until 0.2.3.
    const asBefore = inOrder(signed);
    const isInDoubt = (one: StoredSession) => namesKey(one.accessToken) && !hasKeyOf(url, one.accessToken) &&
      copiesOf(one).every((other) => !signed.includes(other) || newestFirst([one, other])(one, other) < 0);
    const inDoubt = hasKeys(url) ? several.filter(isInDoubt) : [];
    if (inDoubt.length > 0) {
      await Promise.all(inDoubt.map(({ accessToken }) => isSignedBy(accessToken, until)));
      // What the keys the process had said of a copy holds: the ones that come may not have its key any more, and then
      // they say nothing of it, and a forged copy would go before it.
      const now = await signedIn(several);
      signed = several.filter((one) => signed.includes(one) || now.includes(one));
    }
    return { asking: inOrder(signed), asBefore };
  }
  // Signs out of everywhere (`global`) the people with sessions beyond the ones a sign-out asks for, whatever
  // its scope: it takes one call for each of them, with the token of one of those sessions. When that one was
  // over, another of the same person may not be: it is asked for next, while there is time left. A call that
  // fails is made once more, with the tokens its renewal gave if it had one.
  async function endAll(people: StoredSession[][], ms: () => number) {
    const ofEach = await Promise.all(people.toReversed().map(async (sessions) => {
      const results: Awaited<ReturnType<typeof revoke>>[] = [];
      for (const session of sessions) {
        if (ms() <= 0) break;
        let one = await revoke(session, [{ scope: "global" }], ms(), session.user);
        results.push(one);
        if (one.error && ![...OVER, "validation_failed"].includes(one.error.code ?? "") && leavingNow === 1 && ms() > 0) {
          one = await revoke(one.state.renewed.at(-1) ?? session, [{ scope: "global" }], ms(), session.user);
          results.push(one);
        }
        if (one.state.ended?.user || (one.error && !OVER.includes(one.error.code ?? ""))) break;
      }
      return results;
    }));
    return ofEach.flat();
  }
  // With no signing keys nothing says which of two copies of a session is forged, and a real one may be waiting for one
  // that is. The keys are asked for beside the sign-out, and nothing waits for them: when they come and say that Supabase
  // signed none of the copies a session's others wait for, the newest of the ones it signed goes at once. Not one that has
  // to be renewed first: the copy before it would be two behind, and at its time it would end the session before that one
  // signs out.
  function release(older: StoredSession[], ahead: StoredSession[], isLate: () => boolean, send: (one: StoredSession) => void): void {
    if (hasKeys(url)) return;
    for (const id of new Set(older.map((one) => one.id))) {
      const waiting = older.filter((one) => one.id === id);
      const before = ahead.filter((one) => one.id === id);
      // With a token of its own to verify, which a short kept one has none of.
      if (!waiting.some(({ accessToken }) => namesKey(accessToken)) || before.length === 0) continue;
      void Promise.all([...before, ...waiting].map(({ accessToken }) => isSigned(accessToken))).then((signed) => {
        if (isLate() || signed.slice(0, before.length).some((its) => its !== false)) return;
        const real = waiting.filter((_, i) => signed[before.length + i]);
        real.toSorted(newestFirst(real)).slice(0, 1).filter((one) => !needsRenewal(one)).forEach(send);
      }, () => undefined);
    }
  }
  // What supabase-js throws is one more error: a sign-out that ended there would not wait for the
  // others, and a site would lose the removals with the answer.
  function settled(signingOut: ReturnType<SignOut>): ReturnType<SignOut> {
    return signingOut.catch((error) => ({ error }));
  }
  async function revoke(session: StoredSession, args: Parameters<SignOut>, time: number, onlyOf?: string) {
    const other = clientOf(session, { ...deps, onlyOf, timeoutMs: Math.max(time, 0) });
    const { error } = await settled(other.client.auth.signOut(...args));
    return { session, error, state: other.state };
  }
  states.set(client, state);
  // @supabase/ssr is typed against the CommonJS build of supabase-js and this package against the
  // ES module one: the same class, which TypeScript sees as two.
  return { client: client as unknown as SupabaseClient, state };
}
