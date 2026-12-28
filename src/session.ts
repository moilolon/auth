import type { SupabaseClient } from "@supabase/supabase-js";
import type { AuthConfig } from "./config.ts";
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

/**
 * Who is visiting, from a token whose signature was verified (`getClaims`): never from what the
 * cookie says. `null` when there is no session, the token is expired or invalid, or it could not
 * be checked: failing to verify is never a session.
 */
export async function readSession(client: SupabaseClient): Promise<Session | null> {
  try {
    const { data, error } = await client.auth.getClaims();
    if (error || !data) return null;
    const claims = data.claims as Record<string, unknown>;
    if (typeof claims.sub !== "string" || claims.sub === "") return null;
    return {
      userId: claims.sub,
      email: typeof claims.email === "string" ? claims.email : undefined,
      role: typeof claims.user_role === "string" && claims.user_role !== "" ? claims.user_role : null,
      claims,
    };
  } catch {
    return null;
  }
}

export const NO_ACCESS_PATH = "/no-access";

/** The sign-in URL with `?next=` pointing back at the page the visitor wanted. */
export function loginRedirectUrl(config: Pick<AuthConfig, "loginUrl" | "allowedHosts">, next?: string | null): string {
  const url = new URL(config.loginUrl);
  const back = safeNext(next, { allowedHosts: config.allowedHosts });
  if (back) url.searchParams.set("next", back);
  return url.href;
}

/** The «no access» page, which lives next to the sign-in. */
export function noAccessUrl(config: Pick<AuthConfig, "loginUrl">): string {
  return new URL(NO_ACCESS_PATH, config.loginUrl).href;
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
 * on another host, so `/messages` would send the visitor to the sign-in's host): it must be an
 * absolute URL. Throws on anything else.
 */
export function assertAbsoluteNext(next: string): string {
  if (!URL.canParse(next)) {
    throw new Error(`requireRole: options.next must be an absolute URL (https://site/page), not "${next}"`);
  }
  return next;
}
