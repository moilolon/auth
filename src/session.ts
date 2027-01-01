import type { SupabaseClient } from "@supabase/supabase-js";
import { hasLostSession, saysNobody } from "./client.ts";
import { readAddresses, type AuthConfig } from "./config.ts";
import { safeNext } from "./safe-next.ts";

export interface Session {
  /** The user's id (the token's `sub`). */
  userId: string;
  email: string | undefined;
  /** The claim `user_role`, written into the token by the Supabase project; `null` when absent. */
  role: string | null;
  /** The verified claims of the token. */
  claims: Record<string, unknown>;
}

/** Supabase could not say who is visiting: there may be a session. Not «nobody». */
export const UNKNOWN = "unknown";

/** A session, nobody (`null`), or `UNKNOWN`. */
export type Visitor = Session | null | typeof UNKNOWN;

// What `getClaims` throws, and does not return, for a token whose `alg` is not the one of its key: supabase-js for
// one it does not know, and Node.js when the key is of another kind. No key can verify that token, so it is no
// session. A key that is broken says something else («Invalid keyData»), and nothing of the visitor.
const isWrongAlg = (error: unknown): boolean =>
  error instanceof Error && (error.message === "Invalid alg claim" || /^(Invalid )?JWK "(kty|crv|alg)"/.test(error.message));

// One reading for `readSession` and `readVisitor`, which differ only in what they answer when Supabase did not say.
async function read<U>(client: SupabaseClient, unknown: U): Promise<Session | null | U> {
  try {
    const { data, error } = await client.auth.getClaims();
    if (error) return saysNobody(error) ? null : unknown;
    if (!data) return hasLostSession(client) ? unknown : null;
    const claims = data.claims as Record<string, unknown> | undefined;
    if (!claims || typeof claims.sub !== "string" || claims.sub === "") return null;
    return {
      userId: claims.sub,
      email: typeof claims.email === "string" ? claims.email : undefined,
      role: typeof claims.user_role === "string" && claims.user_role !== "" ? claims.user_role : null,
      claims,
    };
  } catch (error) {
    return isWrongAlg(error) ? null : unknown;
  }
}

/**
 * Who is visiting, from a token whose signature was verified (`getClaims`): never from what the
 * cookie says. `null` when there is no session, the token is expired or invalid, or it could not
 * be checked: failing to verify is never a session.
 */
export function readSession(client: SupabaseClient): Promise<Session | null> {
  return read(client, null);
}

/**
 * Who is visiting, as `readSession`, but telling «nobody» from «Supabase did not say»: `null` only when there is no
 * session, no key can verify the token, or Supabase said by its code that there is none (`saysNobody`); `UNKNOWN` for
 * any other error, for whatever else `getClaims` throws, and for no session in a client one of whose renewals failed.
 * Neither is a session.
 */
export function readVisitor(client: SupabaseClient): Promise<Visitor> {
  return read(client, UNKNOWN);
}

export const NO_ACCESS_PATH = "/no-access";

/** The sign-in URL with `?next=` pointing back at the page the visitor wanted. */
export function loginRedirectUrl(config: Pick<AuthConfig, "loginUrl" | "allowedHosts">, next?: string | null): string {
  const url = new URL(config.loginUrl);
  const back = safeNext(next, { allowedHosts: config.allowedHosts });
  if (back) url.searchParams.set("next", back);
  return url.href;
}

/** The «no access» page, which lives next to the sign-in (`AUTH_LOGIN_URL`, when no configuration is given). */
export function noAccessUrl(config: Pick<AuthConfig, "loginUrl"> = readAddresses()): string {
  return new URL(NO_ACCESS_PATH, config.loginUrl).href;
}

/**
 * Where the sign-in is (`AUTH_LOGIN_URL`), with `?next=` when `next` is a place the sign-in may send the visitor
 * back to (`safeNext`), and without it when not.
 */
export function loginUrl(next?: string | null, config: Pick<AuthConfig, "loginUrl" | "allowedHosts"> = readAddresses()): string {
  return loginRedirectUrl(config, next);
}

export interface RequireRoleContext {
  config: Pick<AuthConfig, "loginUrl" | "allowedHosts">;
  /** The URL of the page being asked for, for `?next=`. */
  next?: string | null;
  /** Next.js's `redirect`; it never returns. */
  redirect: (url: string) => never;
}

/**
 * The session, if it has the role, or one of them. No session: redirect to the sign-in with `?next=`.
 * A session with another role, or none: redirect to the «no access» page, as with an empty list.
 */
export async function requireRoleWith(
  client: SupabaseClient,
  role: string | readonly string[],
  context: RequireRoleContext,
): Promise<Session> {
  const session = await readSession(client);
  if (!session) return context.redirect(loginRedirectUrl(context.config, context.next));
  // What is asked for is made a list: "owner".includes("own") is true, also of a String object.
  const roles = [role].flat();
  if (session.role === null || !roles.includes(session.role)) return context.redirect(noAccessUrl(context.config));
  return session;
}

/**
 * `requireRole(role, { next })` has no host to resolve a relative `next` against (the sign-in is
 * on another host, so `/p/panel` would send the visitor to the sign-in's host): it must be an
 * absolute URL. Throws on anything else.
 */
export function assertAbsoluteNext(next: string): string {
  if (!URL.canParse(next)) {
    throw new Error(`requireRole: options.next must be an absolute URL (https://site/page), not "${next}"`);
  }
  return next;
}
