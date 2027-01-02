import { AuthApiError, AuthError } from "@supabase/supabase-js";
import { aboutToken, errorOf, GONE, hasTokens, isDone, neverTaken, OVER, TAKEN_FOR_DONE, transientRefreshFailure, withoutProviderTokens } from "./answers.ts";
import { authCall, hasTimeLimit, refreshRequest, refreshTokenOf, requestUrl } from "./auth-call.ts";
import { asStored, enterWith, signingIn, withLast, type RefreshState } from "./state.ts";
import { claimsOf, isId, tagOf, type StoredSession, type TokenClaims } from "./stored-session.ts";
import { askWithin, AUTH_TIMEOUT_MS, fetchWithin, msUntil, type Fetch } from "./within.ts";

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
  // A session Supabase gives is for every host when its cookie is, and `choose` (`choose.ts`) needs to know.
  // The mark goes before the tokens, in their chunk: at the end, a mix of chunks would give it to another one.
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
        if ((error as Error | undefined)?.name === "TimeoutError") state.timedOut = true;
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
