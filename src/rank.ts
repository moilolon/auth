import { tagOf, type StoredSession } from "./stored-session.ts";

// Whether a session is over when Supabase does not have its refresh token. It deletes one a day after it was used,
// so of a session given longer ago than that nothing says whether it was renewed since, in another cookie, and goes
// on. An hour less, for a clock that is behind.
export const isSurelyOver = ({ exp = 0, life = Infinity }: StoredSession) => Date.now() / 1000 - (exp - life) < 23 * HOUR;

// Whether the token of the session is still good, by the `expires_at` supabase-js goes by. It only
// decides whether to renew: who is visiting is always read from the verified token.
export const isUnexpired = ({ expiresAt = 0 }: Partial<StoredSession> = {}) => expiresAt * 1000 > Date.now();

/**
 * How many other sessions a visit looks at, a sign-out asks for without looking at their signatures, and it asks for once
 * more among those Supabase did not sign. A browser holds a few: the bound is for a header made to send Supabase a call
 * per cookie.
 */
export const MAX_OTHER_SESSIONS = 8;

/**
 * How many it revokes one by one in all. A header of 16 KB, the most Node.js takes, does not hold as many.
 * Of the ones Supabase signed beyond them, it signs out of everywhere the people they are of (`endAll` in
 * `sign-out.ts`).
 */
export const MAX_SESSIONS = 32;

/** What the ids a sign-out leaves may take: the ones of `MAX_SESSIONS`, each a UUID. */
export const MAX_SIGNED_OUT_LENGTH = MAX_SESSIONS * 37;

// How long the access tokens of some sessions last, by the longest: a week at most, as at Supabase, and never less than
// an hour, its default, also where the project gives them less: a session kept with no access token does not say it.
const [HOUR, WEEK] = [60 * 60, 7 * 24 * 60 * 60];
export const lifeOf = (sessions: StoredSession[]) => Math.min(WEEK, Math.max(HOUR, ...sessions.map(({ life = 0 }) => life)));

// supabase-js renews a session with less than this left.
const RENEWAL_MARGIN = 90;
export const needsRenewal = ({ exp = 0 }: StoredSession) => exp - Date.now() / 1000 < RENEWAL_MARGIN;
// Whether the expiry of a cookie is the one of its token, as Supabase gives them. A kept one has the token's.
export const isAsGiven = ({ expiresAt, exp, text }: StoredSession) => text === undefined || expiresAt === exp;
// When each of some sessions was issued, to compare them. The one that runs out last may not be the last one issued, as
// the project may have shortened the life of its tokens since. Supabase says it in each token: when one of them does not,
// or says what cannot be, all go by when they run out, or the two times would be compared with each other.
export function issueOf(sessions: StoredSession[]): (session: StoredSession) => number {
  const isSaid = ({ exp, life = 0 }: StoredSession) => exp === undefined || (life > 0 && life <= WEEK);
  const areSaid = sessions.every(isSaid);
  return ({ exp = 0, life = 0 }) => (areSaid ? exp - life : exp);
}
// The order of the copies of one session: before all, those with a token that needs no renewal, as nothing is sent of
// them, and then the last one issued, as Supabase ends a session when an old refresh token comes back. `needs` says
// which ones need it: all of them, when the one read is sent or written whatever its token (`readingLast` in
// `client.ts`).
export type Needs = (session: StoredSession) => boolean;
export function newestFirst(sessions: StoredSession[], needs: Needs = needsRenewal): (a: StoredSession, b: StoredSession) => number {
  const issuedAt = issueOf(sessions);
  return (a, b) => Number(needs(a)) - Number(needs(b)) || issuedAt(b) - issuedAt(a);
}
export const lastsLongest = (a: StoredSession, b: StoredSession) => (b.exp ?? 0) - (a.exp ?? 0);
// Whether the one of two copies of a session that runs out last is not the newest, by what they say. With tokens of equal
// life, as Supabase gives them, it always is.
export function areInDoubt(a: StoredSession, b: StoredSession, needs?: Needs): boolean {
  const order = newestFirst([a, b], needs)(a, b);
  return Boolean(a.id) && a.id === b.id && order !== 0 && order * lastsLongest(a, b) <= 0;
}
// The copies of each session together, and before the others the session with the one that runs out last. That does not
// change with the time of the visit, as which copy needs a renewal does: with sessions of two people the visitor would be
// one and then the other, with no sign-in.
// Of one session, the ones Supabase `signed` go by which is the newest, among themselves. What another one says of when it
// was issued may be a lie, so it stays where the time it runs out at puts it.
export function sorted(sessions: StoredSession[], signed: Set<StoredSession>, needs?: Needs): StoredSession[] {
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
export const PATIENCE = 1 / 20;
/** How long the signing keys have to serve after the time limit of a renewal: its timer ends late on a busy machine. */
export const MARGIN_MS = 1_000;
// Whether nothing was issued between two copies of a session, by their times. A token is renewed when it is about to
// expire, so one in between would have been given a life of the older one after it, and the newer one a life of that one
// later. Nobody has that one here, so its life is taken for the shorter of the two: the project may have changed what it
// gives, and one that lasted longer only puts them further apart. When it is wrong is in `CLAUDE.md`, *The limits that
// stay*. In doubt it says no, and the newer one is read: an older one that is two behind would end the session.
export function isNextOf(newer: StoredSession, older: StoredSession): boolean {
  const issuedAt = ({ exp = Infinity, life = 0 }: StoredSession) => exp - life;
  // A copy that a renewal gave says what it was asked with: when that is not the refresh token of the older one, there
  // is another between them, whatever their times say.
  if (newer.follows !== undefined && newer.follows !== tagOf(older.refreshToken) && newer.refreshToken !== older.refreshToken) return false;
  return older.exp !== undefined && older.exp === older.expiresAt &&
    issuedAt(newer) - issuedAt(older) < (older.life ?? 0) + Math.min(older.life ?? 0, newer.life ?? 0) - 2 * RENEWAL_MARGIN;
}
