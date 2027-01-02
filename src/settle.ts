import { isRemoval, type browserOf } from "./browser.ts";
import type { chooseOf } from "./choose.ts";
import {
  cookieOptions,
  cookieRemoval,
  hostOnlyName,
  hostOnlyRemovals,
  isKeptCookie,
  neverCookieName,
  personCookieName,
  signedInCookieName,
} from "./cookies.ts";
import { keeping, lengthOf, lengthWithBoth, MAX_LENGTH, MAX_WITH_SHORT } from "./keep.ts";
import { isAsGiven, isSurelyOver, lifeOf, MAX_OTHER_SESSIONS, PATIENCE } from "./rank.ts";
import type { CookieToSet, SharedState } from "./state.ts";
import {
  claimsOf,
  distinct,
  isId,
  isOfOneCookie,
  isSame,
  keptCookiesOf,
  keptNamesOf,
  keptSessions,
  readStoredSession,
  storedSessions,
  type Cookie,
  type StoredSession,
} from "./stored-session.ts";
import type { turnsOf } from "./turns.ts";
import { msUntil } from "./within.ts";

/**
 * What settles the browser's cookies once Supabase has answered one client or a session is over. It works on what the
 * parts of that client share: what is taken from the object here is set when the client is made and never again, and
 * the rest is read from it at each call.
 */
export function settleOf(shared: SharedState, turns: ReturnType<typeof turnsOf>, browser: ReturnType<typeof browserOf>, choose: ReturnType<typeof chooseOf>) {
  const { config, url, store, state, onlyItsSession, timeoutMs } = shared;
  const { left } = turns;
  const { isSession, lists } = browser;
  const { isSignedBy, isSignedNow, isOver, end, lastIn, pinnedIn, latestIn, neverIn } = choose;

  // Writing a session, or removing one that is over, takes the cookies of the others the browser
  // holds: those of the same names, and all the chunks when the one read is a single cookie. No
  // sign-out could find them later, so each is ended (`ending`) or its tokens are kept in cookies of
  // their own, for a sign-out.
  // Returns what gives, once `list` is written, the cookies to write then.
  async function settling(list: CookieToSet[]): Promise<() => Promise<CookieToSet[]>> {
    if (onlyItsSession || shared.signingOut || !list.some(isSession)) return async () => [];
    const cookies = afterWriting(list);
    const now = readStoredSession(cookies, url);
    const read = readStoredSession(shared.given, url);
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
      // have another in a cookie of its own, which nobody sees here, or be writing it now (`choose` in `choose.ts`).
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
    const after = new Map(shared.given.filter(isSession).map(({ name, value }) => [name, value]));
    for (const cookie of list.filter(isSession)) {
      if (isRemoval(cookie)) after.delete(cookie.name);
      else after.set(cookie.name, cookie.value);
    }
    return [...after].map(([name, value]) => ({ name, value }));
  }

  // Whether what is to be written is not of the session somebody has signed in with since: the one before,
  // or its removal. Or it is of one of those.
  function isOutdated(list: CookieToSet[]): boolean {
    if (!state.signedIn || !list.some(isSession)) return false;
    const written = readStoredSession(afterWriting(list), url);
    if (shared.closed.some(({ id }) => id !== undefined && id === written?.id)) return true;
    const { refresh_token: current } = state.signedIn;
    if (shared.signingOut || state.over.has(current) || state.spentToken === current) return false;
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
  // goes on with this one (`goOnWithAnother` in `choose.ts`), but not if it had ended this one at the same time: so a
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

  return { settling, afterWriting, isOutdated, ofHostAlone };
}
