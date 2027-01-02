import { createServerClient } from "@supabase/ssr";
import { AuthError, type SupabaseClient } from "@supabase/supabase-js";
import { GONE, OVER } from "./answers.ts";
import { authCall, hasTimeLimit, requestUrl } from "./auth-call.ts";
import { browserOf, isRemoval } from "./browser.ts";
import { chooseOf } from "./choose.ts";
import { authUrlOf, type AuthConfig } from "./config.ts";
import {
  cookieOptions,
  cookieRemoval,
  hostOnlyName,
  hostOnlyRemovals,
  isKeptCookie,
  keptCookieName,
  NOT_ALL_KEPT,
  sessionCookieName,
  signedInCookieName,
  signedOutCookieName,
} from "./cookies.ts";
import { guardFetch } from "./guard.ts";
import { hasKeyOf, hasKeys, knownKeys, namesKey, rememberKeys, signatureChecker } from "./keys.ts";
import { isAsGiven, issueOf, isUnexpired, lastsLongest, lifeOf, MARGIN_MS, MAX_OTHER_SESSIONS, MAX_SESSIONS, MAX_SIGNED_OUT_LENGTH, needsRenewal, newestFirst, PATIENCE, sorted } from "./rank.ts";
import { newRefreshState, states, type ClientDeps, type CookieStore, type CookieToSet, type RefreshState, type SessionClient, type SharedState } from "./state.ts";
import {
  cookieValueOf,
  distinct,
  isId,
  isSame,
  keptSessions,
  readStoredSession,
  refreshTokenIn,
  storedSessions,
  type Cookie,
  type StoredSession,
  type TokenClaims,
} from "./stored-session.ts";
import { settleOf } from "./settle.ts";
import { isSignIn, turnsOf } from "./turns.ts";
import { AUTH_TIMEOUT_MS } from "./within.ts";

export { saysNobody } from "./answers.ts";
export { guardFetch };
export { hasLostSession } from "./state.ts";
export type { ClientDeps, CookieStore, CookieToSet, SessionClient } from "./state.ts";
export { newRefreshState };
export { AUTH_TIMEOUT_MS };
export { MAX_OTHER_SESSIONS, MAX_SESSIONS };

const LEFT_OUT = "The browser holds more sessions than one sign-out revokes: some may still be valid";
const UNASKED = "The session could not be renewed, so the others were not signed out";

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
    // Its removals are then the ones the sign-out writes at the end.
    signingOut: false,
    // How many sign-outs of this client are on their way.
    leavingNow: 0,
    // While supabase-js signs out, with any scope: a renewal then is for a token to do it with.
    isRevoking: false,
    // Somebody has called `signOut`, with any scope, also when it still waits for a sign-in.
    hasToSignOut: false,
    // The site has asked for the session, or for who is visiting.
    isVisit: false,
    // How many calls of the site are on their way that send the refresh token of the session read, or write that session
    // again, whatever its token: `refreshSession()` and `updateUser()`.
    givingBack: 0,
    // Every copy of a session with an access token that `choose` saw in the browser.
    seenCopies: [],
    // What supabase-js read last: its writes are what changes from there.
    given: [],
    // The host has a cookie of its own whose chunks are mixed with those of somebody else's for the domain:
    // what is renewed goes on in that one, and the hosts that read the other keep it.
    isApart: false,
    // All that a call of the site to this client asks Supabase shares one time limit, from the first thing it does.
    // With several calls of the site at once, that of the last one (`isNew`): what another has used is not its own.
    // A sign-out has a second one once it has renewed the token: it is what ends the session. What has no limit,
    // as a sign-in or a data query, takes no part in it: it would use up the one of the rest.
    doing: 0,
    deadline: 0,
    asked: new Map(),
    // supabase-js reads them several times in each call: the answer is the same while they are.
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
    entering: [],
    leaving: [],
  };
  const turns = turnsOf(shared);
  const { restart, left, sharing, by, inTurn, saved, enter, after } = turns;
  const browser = browserOf(shared);
  const { isSession, ofThisProject, isHostOnly, seen, write } = browser;
  const choose = chooseOf(shared, turns, browser);
  const { getAll, toldOf, isNever, goOnWithAnother, goOnWithNewest, askAbout, isSignedBy, isSignedNow, signedOutIn } = choose;
  const { settling, afterWriting, isOutdated, ofHostAlone } = settleOf(shared, turns, browser, choose);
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
      setAll: (cookies, headers) => (shared.saving = sharing(() => inTurn(async () => {
        if ((cookies as CookieToSet[]).some(isSession)) state.unwritten?.end();
        // supabase-js removes a session it signs out several times, with every chunk each time, and
        // Next.js writes all the lines again for each one: with hundreds it takes seconds.
        // After a renewal that failed nothing is removed, but for the chunks a session written now has no use for:
        // somebody signed in, and the new one would not read with them.
        const hasSession = (cookies as CookieToSet[]).some((cookie) => isSession(cookie) && !isRemoval(cookie));
        const toWrite = (cookies as CookieToSet[]).filter((cookie) => !isRemoval(cookie) ||
          !((state.transientFailure && !hasSession) || shared.signingOut || (store.keepsHostOnly && isHostOnly(cookie))));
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
        if (shared.isApart && !state.signedIn && !shared.signingOut) return void (await write(await ofHostAlone(list), headers));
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
        if (!state.signedIn || !state.renewing || shared.signingOut || !list.some(isSession)) return;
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
    shared.isRevoking = true;
    try {
      const { error } = await supabaseSignOut(...args);
      return { error: error ?? state.refused ?? null };
    } finally {
      shared.isRevoking = false;
    }
  };
  client.auth.signOut = (...args: Parameters<SignOut>) => {
    shared.hasToSignOut = true;
    return after(shared.entering, timeoutMs, shared.leaving, () => sharing(() => signOutInTurn(...args), true));
  };
  async function signOutInTurn(...args: Parameters<SignOut>): ReturnType<SignOut> {
    const before = [...shared.closed, ...state.entered];
    const { error } = await signOutOfAll(...args);
    if (onlyItsSession || args[0]?.scope === "others") return { error };
    // Of a sign-in it no longer waited for, and that came meanwhile: its cookies may be removed by now. It has a
    // time of its own, as this sign-out may have used up the one it has.
    const late = shared.closed.filter((one) => !before.some((other) => isSame(one, other)));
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
    shared.signingOut = true;
    shared.leavingNow += 1;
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
      const canAsk = shared.leavingNow === 1 && ms() > 0;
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
        if (!isReadOpen || shared.leavingNow !== 1 || ms() <= 0 || (one && endedIn([...asked, one], read))) return [one ?? (await trying)];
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
      shared.leavingNow -= 1;
      shared.signingOut = false;
      shared.closed.push(...state.entered);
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
        if (one.error && ![...OVER, "validation_failed"].includes(one.error.code ?? "") && shared.leavingNow === 1 && ms() > 0) {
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
