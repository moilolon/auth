import { createServerClient } from "@supabase/ssr";
import type { SupabaseClient } from "@supabase/supabase-js";
import { authCall, hasTimeLimit, isExchange, requestUrl } from "./auth-call.ts";
import { browserOf, isRemoval } from "./browser.ts";
import { chooseOf } from "./choose.ts";
import { authUrlOf, type AuthConfig } from "./config.ts";
import { cookieOptions, hostOnlyName, isKeptCookie, isVerifierCookie, signedInCookieName } from "./cookies.ts";
import { guardFetch } from "./guard.ts";
import { hasKeyOf, hasKeys, knownKeys, namesKey, rememberKeys, signatureChecker } from "./keys.ts";
import { isUnexpired, lastsLongest, MARGIN_MS, MAX_OTHER_SESSIONS, MAX_SESSIONS } from "./rank.ts";
import { settleOf } from "./settle.ts";
import { signOutOf } from "./sign-out.ts";
import { newRefreshState, states, type ClientDeps, type CookieStore, type CookieToSet, type RefreshState, type SessionClient, type SharedState } from "./state.ts";
import { readStoredSession } from "./stored-session.ts";
import { isSignIn, turnsOf } from "./turns.ts";
import { AUTH_TIMEOUT_MS } from "./within.ts";

export { saysNobody } from "./answers.ts";
export { guardFetch };
export { hasLostSession } from "./state.ts";
export type { ClientDeps, CookieStore, CookieToSet, SessionClient } from "./state.ts";
export { newRefreshState };
export { AUTH_TIMEOUT_MS };
export { MAX_OTHER_SESSIONS, MAX_SESSIONS };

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
  // What the parts of this client share.
  const shared: SharedState = {
    config,
    url,
    authUrl,
    base,
    store,
    state,
    deps,
    skipRenewal,
    told,
    keysWithRenewal,
    onlyItsSession,
    timeoutMs,
    onlyOf,
    another: createSessionClient,
    // They are made below, from this object: each is looked up when it is called.
    isSigned: (token) => isSigned(token),
    loadKeys: () => loadKeys(),
    supabaseSignOut: (...args) => supabaseSignOut(...args),
    supabaseSetSession: (session) => setSession.call(client.auth, session),
    // A sign-out with the scope local or global is on its way: no removal is written but the ones it writes at the end.
    signingOut: false,
    // How many sign-outs of this client are on their way.
    leavingNow: 0,
    // This client has a sign-in of its own: it stored a PKCE verifier, or asked to exchange a code.
    hasFlow: false,
    // @supabase/ssr gives the cache headers with its first write only: kept from one that wrote nothing, for the next.
    heldHeaders: {},
    // While supabase-js signs out, with any scope: a renewal then is for a token to do it with.
    isRevoking: false,
    // Somebody has called `signOut`, with any scope, also when it still waits for a sign-in.
    hasToSignOut: false,
    // The site has asked for the session, or for who is visiting.
    isVisit: false,
    // How many calls of the site are on their way that send the refresh token of the session read, or write that session
    // again, whatever its token: `refreshSession()` and `updateUser()`.
    givingBack: 0,
    // Every copy of a session with an access token that `choose` (`choose.ts`) saw in the browser.
    seenCopies: [],
    // The ids of the sessions a sign-out of this browser left, as `choose` read them last.
    signedOut: [],
    // What supabase-js read last: its writes are what changes from there.
    given: [],
    // The host has a cookie of its own whose chunks are mixed with those of somebody else's for the domain:
    // what is renewed goes on in that one, and the hosts that read the other keep it.
    isApart: false,
    // All that a call of the site to this client asks Supabase shares one time limit, from the first thing it does.
    // With several calls of the site at once, that of the last one (`isNew` of `sharing`, in `turns.ts`): what another
    // has used is not its own. A sign-out has a second one once it has renewed the token: it is what ends the session.
    // What has no limit, as a sign-in or a data query, takes no part in it: it would use up the one of the rest.
    doing: 0,
    deadline: 0,
    // What Supabase says of each access token this client asks it about, by that token: once for each (`askAbout` in
    // `choose.ts`).
    asked: new Map(),
    // What `getAll` (`choose.ts`) chose from last: the cookies, and what else the choice goes by. supabase-js reads
    // them several times in each call: the answer is the same while that is.
    chosenFrom: "",
    // The sessions somebody signed in with that a sign-out ends and removes the cookies of. One it no longer waited for may
    // be on its way to the browser, which would show it, over as it is.
    closed: [],
    // One write after another. supabase-js may save the session of a sign-in twice, for the sign-in and for the
    // renewal it had begun by itself, which gets the new one too. When both are written at the same time the
    // second finds nothing left to keep and ends before the first, and the route would answer without the
    // cookies of the others.
    writing: undefined,
    // The last of what the client is writing. When the renewal of the session before is answered beside a sign-in,
    // supabase-js saves the new session for that one, and the call that signs in finds nothing left to write: it would
    // return first, and the route answer without the cookies of the others.
    saving: undefined,
    // Every sign-in and every sign-out of this client, in the order they were called, also once they have ended
    // (`after` in `turns.ts`).
    entering: [],
    leaving: [],
  };
  const turns = turnsOf(shared);
  const { restart, left, sharing, by, inTurn, saved, enter, after } = turns;
  const browser = browserOf(shared);
  const { isSession, isHostOnly, write } = browser;
  const choose = chooseOf(shared, turns, browser);
  const { getAll, toldOf, isNever, goOnWithAnother, goOnWithNewest, askAbout, isSignedNow } = choose;
  const { settling, afterWriting, isOutdated, ofHostAlone } = settleOf(shared, turns, browser, choose);
  const { signOutInTurn } = signOutOf(shared, turns, browser, choose);
  // While `call` is on its way, the session read is the last copy issued (`readsLast` in `choose.ts`).
  function readingLast<T>(call: () => Promise<T>): Promise<T> {
    shared.givingBack += 1;
    const answer = call();
    const end = () => void (shared.givingBack -= 1);
    // Beside the answer, so that nobody gets it a turn later.
    answer.then(end, end);
    return answer;
  }

  // Nobody asks here who is visiting.
  const isForNobody = () => onlyItsSession || shared.signingOut || shared.isRevoking;
  const guarded = guardFetch(base, state, authUrl, timeoutMs, {
    left,
    skipRenewal: async () => (skipRenewal === "unexpired" ? isUnexpired(readStoredSession(shared.given, url)) : skipRenewal),
    read: () => readStoredSession(shared.given, url),
    told: toldOf,
    // Not when nobody will verify a token, nor when the ones there are still serve once the renewal has ended and
    // supabase-js verifies one with them. A sign-out counts from the start: supabase-js may have begun a renewal by
    // itself, which gets here while the cookies are read.
    keysWithRenewal: () => {
      const { accessToken = "" } = readStoredSession(shared.given, url) ?? {};
      return keysWithRenewal ?? !(isForNobody() || (namesKey(accessToken) ? hasKeyOf(url, accessToken, timeoutMs + MARGIN_MS) : hasKeys(url)));
    },
    onKeys: (response) => rememberKeys(url, response),
    // The renewal may take all the time, and then none is left to ask whose a token is that no key of the project
    // verifies. So it is asked now, and supabase-js gets that answer. Of one that names a key, once the keys say that it
    // is not one of the project: without them supabase-js would not go by the answer.
    onHalf: (keys) => {
      const read = readStoredSession(shared.given, url);
      if (isForNobody() || !read || !isUnexpired(read) || state.users.has(read.accessToken)) return;
      const ask = () => void askAbout(read, left());
      if (!namesKey(read.accessToken)) ask();
      else keys?.then(({ ok }) => ok && !hasKeyOf(url, read.accessToken) && ask(), () => undefined);
    },
    instead: goOnWithAnother,
    newest: goOnWithNewest,
    isNever,
    isOfDomain: () => config.cookieDomain !== undefined && !shared.isApart,
    // A sign-out has waited for the sign-in already (`after`), and ends what still comes of it.
    inTime: async (done) => void (shared.isRevoking || (await by(done, shared.deadline))),
    onlyOf,
    started: () => client.auth.initialize(),
  });
  const { isSigned, load: loadKeys } = signatureChecker(url, (...args) => verifying(...args), () =>
    guarded(`${authUrl}.well-known/jwks.json`, { headers: { apikey: config.publishableKey } }));

  const client = createServerClient(url, config.publishableKey, {
    cookieOptions: cookieOptions(config),
    cookies: {
      getAll,
      setAll: (cookies, headers) => (shared.saving = sharing(() => inTurn(async () => {
        if ((cookies as CookieToSet[]).some(isSession)) state.unwritten?.end();
        // supabase-js removes a session it signs out several times, with every chunk each time, and
        // Next.js writes all the lines again for each one: with hundreds it takes seconds.
        // After a renewal that failed nothing is removed, but for the chunks a session written now has no use for:
        // somebody signed in, and the new one would not read with them.
        const hasSession = (cookies as CookieToSet[]).some((cookie) => isSession(cookie) && !isRemoval(cookie));
        // supabase-js removes the PKCE verifiers with a session it drops, and a visit would so break the sign-in this
        // browser has under way: its callback could not exchange the code. Only a client with a sign-in of its own
        // removes them here. A sign-out and `clearVerifiers` write their removals without coming through here.
        shared.hasFlow ||= (cookies as CookieToSet[]).some((cookie) => !isRemoval(cookie) && isVerifierCookie(cookie.name, url));
        const toWrite = (cookies as CookieToSet[]).filter((cookie) => !isRemoval(cookie) ||
          !((state.transientFailure && !hasSession) || shared.signingOut || (store.keepsHostOnly && isHostOnly(cookie)) ||
            (!shared.hasFlow && isVerifierCookie(cookie.name, url))));
        // @supabase/ssr does not give the cache headers again, so what writes nothing holds them for the next write: a
        // response that sets or removes a session cookie must never be cacheable.
        headers = { ...shared.heldHeaders, ...headers };
        if (toWrite.length === 0) return void Object.assign(shared.heldHeaders, headers);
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
        if (shared.isApart && !state.signedIn && !shared.signingOut) return void (await write(await ofHostAlone(list), headers));
        const settle = await settling(list);
        // Somebody may sign in meanwhile, and what is then written is of the session before, which the sign-in keeps.
        if (isOutdated(list)) return void Object.assign(shared.heldHeaders, headers);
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
        if (!state.signedIn || !state.renewing || shared.signingOut || !list.some(isSession)) return;
        await state.renewing;
        await inTurn(async () => void (isOutdated(list) || (await write(await (await settling(list))(), headers))));
      }))),
    },
    global: {
      fetch: (input, init) => {
        const call = authCall(requestUrl(input), init?.method ?? "GET", authUrl);
        if (call === "sign-in" && isExchange(requestUrl(input))) shared.hasFlow = true;
        if (!hasTimeLimit(call)) return guarded(input, init);
        return sharing(async () => {
          // With the scope `local` supabase-js says that nobody is signed in, and waits for whoever hears of it, before
          // it asks. What they took is not of what ends the session.
          if (shared.isRevoking && call === "sign-out" && left() <= 0) restart();
          const response = await guarded(input, init);
          if (shared.isRevoking && call === "renewal") restart();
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
        const read = !said.data && state.transientFailure && !shared.hasToSignOut ? readStoredSession(shared.given, url) : undefined;
        if (!read?.id || (read.exp ?? 0) * 1000 > Date.now() || state.over.has(read.refreshToken) || state.spentToken === read.refreshToken) return said;
        const copies = shared.seenCopies
          .filter((copy) => copy.id === read.id && (copy.exp ?? 0) * 1000 > Date.now() && hasKeyOf(url, copy.accessToken))
          .toSorted(lastsLongest).slice(0, MAX_OTHER_SESSIONS);
        if (copies.length === 0) return said;
        return (async () => {
          // One that Supabase did not sign hides none, and what supabase-js throws of it is no answer.
          for (const copy of copies) if (await isSignedNow(copy.accessToken)) {
            const other = await verifying(copy.accessToken, its);
            if (!other.data || shared.hasToSignOut) return said;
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
      shared.isVisit = true;
      return sharing(() => (its as (...args: unknown[]) => Promise<unknown>)(...args), true);
    },
  });
  type Auth = typeof client.auth;
  // Whether a refresh token is of the session the client has, as when none is given.
  const isOwnToken = async (its?: string) =>
    !its || [readStoredSession(await getAll(), url)?.refreshToken, state.refreshToken, state.signedIn?.refresh_token].includes(its);
  if (!onlyItsSession) Object.assign(client.auth, {
    setSession: (tokens: Parameters<Auth["setSession"]>[0]) => sharing(() => enter((auth) => auth.setSession(tokens)), true),
  });
  type Call = (...args: unknown[]) => Promise<unknown>;
  const { auth } = client;
  for (const on of [auth, auth.mfa, auth.mfa.recoveryCodes, auth.passkey] as unknown as Record<string, Call>[]) {
    const names = new Set<string>();
    for (let its = on; its && its !== Object.prototype; its = Object.getPrototypeOf(its)) for (const name of Object.getOwnPropertyNames(its)) names.add(name);
    for (const name of names) if (isSignIn(name)) {
      const own = on[name]!.bind(on);
      on[name] = (...args) => after(shared.leaving, 2 * timeoutMs, shared.entering, () => saved(own(...args)));
    }
  }
  // `refreshSession` is one only with the token of another session. What it gives otherwise is of the session a
  // sign-out ends whichever is first, and each would wait for the other where supabase-js tells of it.
  if (!onlyItsSession) auth.refreshSession = (tokens) => sharing(() => {
    shared.isVisit ||= !tokens;
    const isOwn = isOwnToken(tokens?.refresh_token);
    const hasToWait = shared.leaving.length > 0;
    return after(shared.leaving, 2 * timeoutMs, shared.entering, async () => {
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
  const supabaseSignOut = client.auth.signOut.bind(client.auth);
  // What it does is in `sign-out.ts`: here it gets its turn, as the sign-ins do above.
  client.auth.signOut = (...args) => {
    shared.hasToSignOut = true;
    return after(shared.entering, timeoutMs, shared.leaving, () => sharing(() => signOutInTurn(...args), true));
  };
  states.set(client, state);
  // @supabase/ssr is typed against the CommonJS build of supabase-js and this package against the
  // ES module one: the same class, which TypeScript sees as two.
  return { client: client as unknown as SupabaseClient, state };
}
