// One visit through the client the package builds, with cookies in memory: what the visitor is, what it
// writes and what it asks for. For `kept`, `accounts` and `visit-time`.
import { createSessionClient, type CookieStore } from "../src/client.ts";
import { cookieValueOf, keptSessions, storedSessions, type Cookie } from "../src/stored-session.ts";
import { COOKIE_NAME, memoryStore, sessionsAtSupabase, SUPABASE_URL, testConfig, timed, type HeldSession } from "./helpers.ts";

export const supabase = await sessionsAtSupabase();
export const KEPT = `${COOKIE_NAME}-kept-`;
export const SIGNED_OUT = `${COOKIE_NAME}-signed-out`;
export const SOMEONE_ELSE = "someone-else";
export type Answer = (path: string) => Response | undefined | Promise<Response | undefined>;

export interface VisitOptions {
  /** What Supabase answers instead, to the calls it is given for. */
  answer?: Answer;
  store?: Partial<CookieStore>;
  domain?: string;
  /** The sessions Supabase knows, when they are not the ones sent. Of one that comes twice, the last. */
  known?: HeldSession[];
  /** What it talks to Supabase with, instead of the fake. */
  fetch?: typeof fetch;
}

/** A client that sees `sent`, whose last cookie is the one it works with, and what it writes and asks. */
export function clientWith(sent: Cookie[], { answer, store: more, domain = ".moilolon.com", fetch = supabase.fetch }: VisitOptions = {}) {
  const last = new Map(sent.map(({ name, value }) => [name, value]));
  const { store, writes } = memoryStore([...last].map(([name, value]) => ({ name, value })));
  const paths: string[] = [];
  const { client } = createSessionClient(
    testConfig(domain ? { AUTH_COOKIE_DOMAIN: domain } : {}),
    { ...store, seen: async () => [sent], ...more },
    {
      fetch: async (input, init) => {
        const path = new URL(String(input)).pathname.replace("/auth/v1/", "");
        if (!path.includes("jwks")) paths.push(path);
        return (await answer?.(path)) ?? fetch(input, init);
      },
    },
  );
  return { client, writes, paths };
}

/** Reads who is visiting. */
export async function visit(sent: (HeldSession | Cookie)[], options: VisitOptions = {}) {
  supabase.start(options.known ?? sent.filter((one) => "cookies" in one), "families");
  const { client, writes, paths } = clientWith(sent.flatMap((one) => ("cookies" in one ? one.cookies : [one])), options);
  const { value: { data }, took } = await timed(() => client.auth.getClaims());
  const kept = writes.filter(({ name, value }) => name.startsWith(KEPT) && value);
  return { client, kept, writes, paths, took, who: data?.claims.session_id as string | undefined };
}

/** The cookie of a session as this package writes it for every host of the domain. */
export function ofDomain(session: HeldSession): Cookie {
  const stored = storedSessions([session.cookies], SUPABASE_URL)[0]!;
  return { name: COOKIE_NAME, value: JSON.stringify({ of_domain: true, ...JSON.parse(cookieValueOf(stored)) }) };
}

/** The ids of the sessions some cookies keep. */
export const idsOf = (kept: Cookie[]) => keptSessions([kept], SUPABASE_URL).map(({ id }) => id);
