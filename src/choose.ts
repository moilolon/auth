import { aboutToken, errorOf, GONE, isDone, transientRefreshFailure, userIn } from "./answers.ts";
import { refreshRequest } from "./auth-call.ts";
import type { browserOf } from "./browser.ts";
import {
  neverCookieName,
  personCookieName,
  sessionCookieName,
  signedInCookieName,
  signedOutCookieName,
} from "./cookies.ts";
import { guardFetch } from "./guard.ts";
import { hasKeyOf, hasKeys, namesKey } from "./keys.ts";
import {
  areInDoubt,
  isAsGiven,
  isNextOf,
  issueOf,
  lastsLongest,
  MAX_OTHER_SESSIONS,
  needsRenewal,
  newestFirst,
  PATIENCE,
  sorted,
  type Needs,
} from "./rank.ts";
import { refusalOf } from "./refusal.ts";
import { asStored, newRefreshState, withLast, type About, type RefreshState, type SharedState } from "./state.ts";
import {
  cookieValueOf,
  isId,
  isReadable,
  isSame,
  keptSessions,
  readableCookies,
  readStoredSession,
  storedSessions,
  tagOf,
  toRenew,
  userOf,
  type Cookie,
  type StoredSession,
} from "./stored-session.ts";
import type { turnsOf } from "./turns.ts";
import { askWithin, fetchWithin, msUntil } from "./within.ts";

/**
 * What chooses the session one client reads, and what asks Supabase about a token of the others. It works on what the
 * parts of that client share: what is taken from the object here is set when the client is made and never again, and
 * the rest is read from it at each call.
 */
export function chooseOf(shared: SharedState, turns: ReturnType<typeof turnsOf>, browser: ReturnType<typeof browserOf>) {
  const { config, url, authUrl, base, store, state, skipRenewal, told, onlyItsSession, timeoutMs, isSigned, loadKeys } = shared;
  const { left, sharing, by } = turns;
  const { isSession, lists } = browser;

  // While `refreshSession()` or `updateUser()` is on its way (`givingBack`), the one read is the last copy issued, as
  // when all need a renewal (`choose`): an older one with a token still good would go back to Supabase two renewals
  // behind, or over the newest. Not in a sign-out, which asks for all of them (but with the scope `others`, which reads
  // one).
  const readsLast = () => shared.givingBack > 0 && !shared.signingOut;

  // Only a visit goes by what `proxy.ts` said. A sign-out asks again, as a session is ended only with a token Supabase
  // takes, and so does what supabase-js begins by itself: the site may sign out or in next, and waits for it then. And so
  // does a visit with a newer copy of the session when the process has no signing keys: they may come meanwhile, and it
  // goes on with that copy. The client that asks about a session the site gives has read none, so nothing is told of it.
  const goesByTold = () => shared.isVisit && !shared.hasToSignOut;
  const toldOf = told === undefined ? undefined : async (session: StoredSession): Promise<Response | undefined> => {
    const answer = goesByTold() ? await refusalOf(told, session, 2 * timeoutMs) : undefined;
    // Somebody may have called `signOut` meanwhile.
    if (!answer || !goesByTold()) return undefined;
    return !hasKeys(url) && (await newerThan(session)).length > 0 ? undefined : answer;
  };

  // What `isSigned` says, but `undefined` when it is not known by then: the call for the keys goes on.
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
    shared.seenCopies = both.filter(({ id }) => id !== undefined && !signedOut.includes(id));
    const latest = shared.signingOut ? [] : latestIn(all);
    const isIn = (one?: StoredSession) => one?.id !== undefined && latest.includes(one.id);
    const hasLatest = [...both, ...kept].some(isIn);
    const owner = last || shared.signingOut || hasLatest ? undefined : ownerIn(good);
    shared.isApart = owner !== undefined;
    const pinned = shared.signingOut ? undefined : pinnedIn(all);
    // Its chunks may be mixed with those of a visit that ended later, in a site with a version before 0.1.8.
    const isLastIn = isIn(last) && isAsGiven(last!);
    const isOwn = hasLatest ? (one: StoredSession) => !isLastIn && isIn(one)
      : owner ? ({ id }: StoredSession) => id === owner.id
      : ({ id }: StoredSession) => pinned !== undefined && pinned.user !== last?.user && id === pinned.id;
    const own = both.filter(isOwn).toSorted(lastsLongest);
    // One kept with no room for its access token has to be renewed first: Supabase gives another, or says why not.
    const found = shared.signingOut ? undefined : kept.find((one) => !one.accessToken && isOwn(one));
    const short = found && toRenew(found);
    // After a renewal that hung there is no time to ask for anything: the token is verified later.
    if (skipRenewal) return own[0] || short ? giving(own[0] ?? short!) : cookies;
    // A sign-out asks for all the copies, and one with a good token ends the session as well as another.
    const first = own[0] ?? short ?? last;
    if (shared.signingOut && first && !needsRenewal(first)) return cookies;

    // A renewal has to have most of the time. A token that needs none is verified with the same keys.
    const end = performance.now() + left();
    const upTo = (part: number) => (first && !needsRenewal(first) ? end : end - timeoutMs * (1 - part));
    // Without the keys too: the others are of somebody else.
    const mine = await firstSigned(own, upTo(PATIENCE), true);
    if (!mine && short) return giving(short);
    const read = mine ?? last;
    // A session a sign-out of this browser left the id of is not taken at the word of a token that is still good, of
    // whichever copy: Supabase is asked about it first.
    const isMarked = (one?: StoredSession) =>
      !shared.signingOut && one?.id !== undefined && signedOut.includes(one.id) && (one.exp ?? 0) * 1000 > Date.now();
    // What is read in the place of such a one when Supabase says it is over, or does not say. Nothing when it goes on.
    const insteadOf = async (one: StoredSession): Promise<Cookie[] | undefined> => {
      const isOut = await isOver(one, needsRenewal(one) ? left() / 2 : left());
      // Supabase did not say: this request has no session, and nothing is written.
      if (isOut === undefined) return without;
      if (!isOut) return undefined;
      state.until = end;
      state.done.push(...both.filter(({ id }) => id === one.id));
      const next = await nextOf(one, all, end);
      // `{}` is what supabase-js takes for a session that is broken, and removes.
      if (!next) return [...without, { name: sessionCookieName(url), value: "{}" }];
      return next === "unknown" ? without : giving(next);
    };
    if (isMarked(read)) {
      const instead = await insteadOf(read!);
      if (instead) return instead;
    }
    // Another copy than the one read, when nothing was asked of that session yet: the one read has run out, or is of
    // another session. With nothing to ask, no turn more is taken.
    const taking = (one: StoredSession): Cookie[] | Promise<Cookie[]> =>
      isMarked(one) && !(one.id === read?.id && isMarked(read)) ? insteadOf(one).then((instead) => instead ?? giving(one)) : giving(one);
    const asRead = read === last ? cookies : giving(read!);
    // When the last cookie has none, the chunks sent may be of two people. Then only the session every host
    // has will do: another would be written for the domain, and the hosts that read that one would change
    // accounts.
    const isOfTwo = new Set(good.map(({ user }) => user)).size > 1;
    const others = good.filter((one) => one.id && !signedOut.includes(one.id) && !(read && isSame(one, read)) && (read || !isOfTwo || one.isOfDomain));
    // Not in a sign-out, which asks for all of them.
    if (others.length > 0 && !shared.signingOut && (!read || (await isForged(read, upTo(PATIENCE))))) {
      // The one the browser would show without the forged one, or the choice might change with each renewal.
      const under = read && lastIn((all.at(-1) ?? []).filter(({ value }) => !read.text?.includes(value)));
      const copies = both.filter(({ id }) => id && id === under?.id);
      const other = (await firstSigned(copies, upTo(PATIENCE), false, needs)) ?? (await firstSigned(others, upTo(PATIENCE), false, needs));
      return other ? taking(other) : asRead;
    }
    // The newer one may be of this host alone. Then the others have the older one, and may send it at the
    // same time: Supabase takes the refresh token before the last one, but not the one before that. So
    // when both copies need a renewal the older is sent, and every host gets the same session. But a kept copy
    // is of the whole domain, as one with the mark.
    const isEverywhere = (one: StoredSession) => one.isOfDomain || (config.cookieDomain !== undefined && kept.some((its) => isSame(its, one)));
    const isSentAnyway = (one: StoredSession) => needsRenewal(one) && !isEverywhere(one) && isNextOf(one, read!);
    // A sign-out does not wait for the keys: it asks for the others too, so a forged one hides none.
    const known = upTo(shared.signingOut ? PATIENCE : 1 / 2);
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
    const chosen = await firstSigned(newer, known, shared.signingOut && !areSentAnyway, needs);
    const isNext = chosen && isSentAnyway(chosen) && !(await firstSigned(between(chosen, newer), known));
    if (isNext && areSentAnyway) return asRead;
    // Nor is the one read waited for, when it names another key and the one that runs out last is not next to it.
    const isReadWaitedFor = () => canTell(read!) || isSentAnyway([chosen!, ...lasting.filter((one) => signed.has(one))].toSorted(lastsLongest)[0]!);
    if (isNext && isReadWaitedFor() && (await isSignedBy(read!.accessToken, known))) return asRead;
    return chosen ? taking(chosen) : asRead;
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
  function askAbout({ accessToken }: StoredSession, ms: number): Promise<About> {
    const answer = shared.asked.get(accessToken) ?? askUser(accessToken, ms);
    shared.asked.set(accessToken, answer);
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
  const getAll = async () => {
    const from = JSON.stringify([shared.signingOut, readsLast(), store.getAll()]);
    if (from !== shared.chosenFrom) shared.given = await sharing(choose);
    shared.chosenFrom = from;
    return shared.given;
  };

  // The session read is over, but the browser may hold another one of the same person, and nobody
  // asked to sign out: supabase-js gets that one, as if it were what the renewal gave. When Supabase does
  // not say of it, the visitor is unknown, and the cookies stay for the next request.
  async function goOnWithAnother(refreshToken: string, until: number): Promise<Response | undefined> {
    const read = readStoredSession(shared.given, url);
    if (onlyItsSession || shared.signingOut || !read) return undefined;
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
    const read = readStoredSession(shared.given, url);
    if (onlyItsSession || shared.signingOut || !read || !hasKeys(url)) return undefined;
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
      if (isOneLeftOut) continue;
      // `choose` left out of `seenCopies` the sessions a sign-out left the id of: Supabase is asked about one of those.
      if (!shared.seenCopies.some(({ id }) => id === one.id) && (await isOver(one, left())) !== false) return undefined;
      return answerOf(one);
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

  return { getAll, toldOf, isNever, goOnWithAnother, goOnWithNewest, askAbout, isOver, end, isSignedBy, isSignedNow, lastIn, pinnedIn, latestIn, signedOutIn, neverIn };
}
