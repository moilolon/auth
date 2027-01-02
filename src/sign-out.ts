import { AuthError } from "@supabase/supabase-js";
import { GONE, OVER } from "./answers.ts";
import type { browserOf } from "./browser.ts";
import type { chooseOf } from "./choose.ts";
import { cookieOptions, cookieRemoval, hostOnlyRemovals, keptCookieName, NOT_ALL_KEPT, sessionCookieName, signedOutCookieName } from "./cookies.ts";
import { hasKeyOf, hasKeys, namesKey } from "./keys.ts";
import { isAsGiven, issueOf, lifeOf, MAX_OTHER_SESSIONS, MAX_SESSIONS, MAX_SIGNED_OUT_LENGTH, needsRenewal, newestFirst, PATIENCE, sorted } from "./rank.ts";
import type { ClientDeps, CookieToSet, SessionClient, SharedState } from "./state.ts";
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
import type { turnsOf } from "./turns.ts";

const LEFT_OUT = "The browser holds more sessions than one sign-out revokes: some may still be valid";
const UNASKED = "The session could not be renewed, so the others were not signed out";

type SignOut = SharedState["supabaseSignOut"];

/**
 * What a sign-out of one client asks for, in which order, and what it returns and removes. It works on what the parts of
 * that client share: what is taken from the object here is set when the client is made and never again, and the rest is
 * read from it at each call.
 */
export function signOutOf(shared: SharedState, turns: ReturnType<typeof turnsOf>, browser: ReturnType<typeof browserOf>, choose: ReturnType<typeof chooseOf>) {
  const { config, url, state, deps, skipRenewal, onlyItsSession, timeoutMs, isSigned } = shared;
  const { restart, left } = turns;
  const { ofThisProject, seen, write } = browser;
  const { getAll, isSignedBy, isSignedNow, signedOutIn } = choose;

  // A client that holds one session and nothing else.
  function clientOf(session: StoredSession, own: ClientDeps): SessionClient {
    const cookie = { name: sessionCookieName(url), value: cookieValueOf(session) };
    // The proxy's renewal that hung was not this session's, so an expired one is renewed.
    const all = { ...own, skipRenewal: skipRenewal && ("unexpired" as const), onlyItsSession: true };
    return shared.another(config, { getAll: () => [cookie], setAll: () => {} }, all);
  }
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
      const { error } = await shared.supabaseSignOut(...args);
      return { error: error ?? state.refused ?? null };
    } finally {
      shared.isRevoking = false;
    }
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
      // Of those Supabase did not sign, only the first `MAX_OTHER_SESSIONS` asked for have a second try, of either kind
      // (but for the newer copy of the one read, below).
      const others = apart.filter((one) => (one.id === undefined || one.id !== read?.id) && !oneTry.has(one)).filter(({ id }, i, all) => id === undefined || all.findIndex((other) => other.id === id) === i);
      // Of the session read, only a copy issued after the one read (any, when Supabase did not sign that one, as it may
      // say anything), and that one goes in its place: the refresh token read may be two behind by now, and would end
      // the session before the newer copy signs out. Only a copy Supabase signed, by the keys the process has, as one
      // that nobody signed may say to be the newer. With no keys the first one is taken at its word and they are asked
      // for: if they come and say that Supabase did not sign it, the one read is asked for then, beside it. And in any
      // case after it, when that try did not end the session either.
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

  return { signOutInTurn };
}
