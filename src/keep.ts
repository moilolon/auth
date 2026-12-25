// What a visit writes to keep the sessions it takes from the session cookies: only which cookies, and
// what they hold. When it does is in `client.ts`.
import type { AuthConfig } from "./config.ts";
import { cookieOptions, cookieRemoval, isKeptCookie, keptCookieName, NOT_ALL_KEPT } from "./cookies.ts";
import { distinct, keptCookiesOf, keptSessions, type Cookie, type StoredSession } from "./stored-session.ts";

/**
 * What all the kept cookies of a browser may take of its `Cookie` header, names included and
 * whatever the visits: some twenty-five sessions, of which the newest have their access token too.
 * Node.js takes 16 KB of headers, and the session itself may need most of them.
 */
export const MAX_KEPT_LENGTH = 4_000;

/**
 * How long all the cookies may be together, so that the rest of the headers fits in the 16 KB: with whole
 * kept sessions, and with short ones. Of these, `MIN_KEPT_LENGTH` also beyond that, up to `MAX_LENGTH`: a
 * server that refuses the header runs nothing that could shorten it.
 */
const [MAX_WITH_WHOLE, MIN_KEPT_LENGTH] = [12_000, 1_000];
export const MAX_WITH_SHORT = 14_000;
export const MAX_LENGTH = 15_000;

/** What some cookies take of the `Cookie` header. */
export const lengthOf = (cookies: Cookie[]) =>
  cookies.reduce((sum, { name, value }) => sum + name.length + encodeURIComponent(value).length + "=; ".length, 0);

/**
 * What the session cookies take when the ones of the host alone and those of the domain stay, and new ones are
 * written for the domain: at most, as only of a name sent twice it is sure that one goes.
 */
export const lengthWithBoth = (sent: Cookie[], written: Cookie[]) =>
  lengthOf([...sent, ...written]) - written.reduce((sum, { name }) => {
    const same = sent.filter((one) => one.name === name).map((one) => lengthOf([one]));
    return sum + (same.length > 1 ? Math.min(...same) : 0);
  }, 0);

export interface ToKeep {
  session: StoredSession;
  /** How long its cookie lasts, when it is not as long as the one of a session. */
  maxAge?: number;
}

/**
 * The cookies to write so that the browser keeps these sessions, the first ones before, and the ones
 * it had: all of them within `MAX_KEPT_LENGTH`. The access token of a session may take most of that,
 * and the refresh token is enough to end it, so the ones that do not fit whole are kept short. When
 * not even that fits, `areAll` is false and a mark makes the next sign-out say so. `copy` is the
 * session the browser goes on with: it is the last one to get a place, and no mark says it has none. With
 * `copyBefore`, for a sign-in, it is the first one, and its access token too while the others are no more than
 * that: a sign-out asks for as many also when they are short. `beside` is what the other cookies take of the
 * header here, and `elsewhere` what they may take in another host.
 */
export async function keeping(
  config: AuthConfig,
  sessions: ToKeep[],
  copy: StoredSession | undefined,
  lists: Cookie[][],
  { beside, elsewhere }: { beside: number; elsewhere: number } = { beside: 0, elsewhere: 0 },
  copyBefore = 0,
): Promise<{ cookies: (Cookie & { options: object })[]; areAll: boolean }> {
  const url = config.supabaseUrl;
  const mark = { name: keptCookieName(NOT_ALL_KEPT, url), value: "1" };
  const had = keptSessions(lists, url);
  const ageOf = (one: StoredSession) => sessions.find(({ session }) => session === one)?.maxAge;
  // One cookie for each refresh token of a session, whatever the access token beside it.
  const wanted = distinct([...sessions.map(({ session }) => session), ...had]).filter(({ id, refreshToken }, i, list) =>
    list.findIndex((one) => one.id === id && one.refreshToken === refreshToken) === i);
  const all = await Promise.all([...wanted, ...(copy ? distinct([copy], wanted) : [])].map(async (session) => {
    const [short, whole] = [await keptCookiesOf(session, url, true), await keptCookiesOf(session, url)];
    return { session, short, whole, cookies: undefined as Cookie[] | undefined };
  }));
  const byCopy = (isFirst: boolean) => (a: { session: StoredSession }, b: { session: StoredSession }) =>
    (Number(a.session === copy) - Number(b.session === copy)) * (isFirst ? -1 : 1);
  const inOrder = all.toSorted((a, b) => byCopy(copyBefore > 0)(a, b) || lengthOf(a.short) - lengthOf(b.short));
  let room = Math.min(MAX_KEPT_LENGTH, Math.max(MAX_WITH_SHORT - elsewhere, Math.min(MIN_KEPT_LENGTH, MAX_LENGTH - beside))) - lengthOf([mark]);
  // The shortest first: a planted one may have a refresh token of any length, and takes nobody's place.
  for (const one of inOrder) {
    if (lengthOf(one.short) > room) continue;
    one.cookies = one.short;
    room -= lengthOf(one.short);
  }
  room = Math.min(room, MAX_WITH_WHOLE - elsewhere - lengthOf(all.flatMap(({ cookies = [] }) => cookies)));
  for (const one of all.toSorted(byCopy(wanted.length <= copyBefore))) {
    const more = lengthOf(one.whole) - lengthOf(one.short);
    if (!one.cookies || more > room) continue;
    one.cookies = one.whole;
    room -= more;
  }
  const areAll = all.every(({ session, cookies }) => cookies || session === copy);
  const kept = all.flatMap(({ session, cookies = [] }) =>
    cookies.map((cookie) => ({ ...cookie, options: { ...cookieOptions(config), ...(ageOf(session) ? { maxAge: ageOf(session) } : {}) } })));
  if (!areAll) kept.push({ ...mark, options: { ...cookieOptions(config) } });
  // The ones the browser has are not written again, but for the sessions it loses now: another visit at the
  // same time, as a renewal in another host, may be removing that cookie.
  const lost = all.filter(({ session }) => sessions.some((one) => one.session === session)).flatMap(({ cookies = [] }) => cookies);
  const has = (one: Cookie) => !lost.some(({ name }) => name === one.name) &&
    lists.flat().some((cookie) => cookie.name === one.name && cookie.value === one.value);
  const names = [...new Set(lists.flat().map(({ name }) => name))].filter((name) => isKeptCookie(name, url) && name !== mark.name);
  return {
    cookies: [...names.filter((name) => !kept.some((cookie) => cookie.name === name)).map((name) => cookieRemoval(name, config)), ...kept.filter((cookie) => !has(cookie))],
    areAll,
  };
}
