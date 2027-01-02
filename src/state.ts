import type { SupabaseClient, AuthError } from "@supabase/supabase-js";
import type { ClientDeps, CookieStore, SessionClient } from "./client.ts";
import type { AuthConfig } from "./config.ts";
import type { Refusal } from "./refusal.ts";
import { claimsOf, type Cookie, type StoredSession, type TokenClaims } from "./stored-session.ts";
import type { Fetch } from "./within.ts";

/** A session somebody signed in with, and what Supabase gave. */
type SignIn = StoredSession & { given: Tokens };

interface Question {
  /** Whose the token is, or why Supabase refuses it. Nothing when nobody answered, or said nothing of the token. */
  answer: Promise<Response | undefined>;
  /** When its time runs out. Nobody gets the answer later: by then it may not be so. */
  until: number;
}

/** What Supabase answered to one client. */
export interface RefreshState {
  /** The refresh failed, and nobody said that the session is over (429, 5xx, network, a hook…). */
  transientFailure: boolean;
  /** That refusal, when somebody answered: not after an error of the network, nor when the time ran out. */
  refusedRenewal?: Refusal;
  /** A call that has the time limit got no answer within it. */
  timedOut?: boolean;
  /**
   * The token a sign-out of this client was asked with, by its claims. When it was renewed on the
   * way it is one Supabase has just issued, maybe not of the session its cookie said: a mix of
   * chunks may have the access token of one session and the refresh token of another.
   */
  asked?: TokenClaims;
  /**
   * What a sign-out of this client ended, or was told that is over: a session (`id`), or with the scope
   * `global` all those of a user. It comes from a token Supabase accepted, so it is sure.
   */
  ended?: { id?: string; user?: string };
  /** The refusal of a sign-out that supabase-js takes for done, when the session may be valid. */
  refused?: AuthError;
  /** The refresh tokens Supabase gave another one for, and the ones of a session that is over. */
  used: Set<string>;
  over: Set<string>;
  /** The one Supabase refused because it had been used: its session may not be over. */
  spentToken?: string;
  /** The marks (`tagOf`) of the refresh tokens Supabase has said it will never take. */
  never: Set<string>;
  /** `getClaims` answered with an older copy of the session: the one read has run out and was not renewed. */
  isByOlder?: boolean;
  /** The last refresh token Supabase gave this client, or the one it began with. */
  refreshToken?: string;
  /** The users Supabase has just given with a token, by that token: nobody has to ask about them again. */
  users: Map<string, object>;
  /** What this client has asked Supabase by itself about a token, until supabase-js asks the same and gets that answer. */
  questions: Map<string, Question>;
  /** The tokens Supabase has just said that the session of is over. */
  endedTokens: Set<string>;
  /**
   * When the time runs out of the last renewal, or of the call that said whose the session read is, or that it is
   * over: what a visit asks about other sessions has what is left. supabase-js calls `getSession` in between, which
   * starts the one of the client again. None after `updateUser()`, which has no limit.
   */
  until?: number;
  /** The sessions of the browser that are over, that a renewal replaced or that a visit ended. */
  done: StoredSession[];
  /**
   * Somebody signed in with this client: the session, as Supabase gave it or as it was renewed since. What
   * it writes from then on says nothing of the session read before.
   */
  signedIn?: { refresh_token: string; access_token: string };
  /** The session the site has given, while supabase-js takes it: Supabase has just given it, or said that it is good. */
  given?: { refresh_token: string };
  /**
   * Every session somebody signed in with, as it was last given. Of several sign-ins at once supabase-js writes
   * one, and the others are kept.
   */
  entered: SignIn[];
  /** A sign-in on its way, until its answer has been read. */
  signingIn?: Promise<void>;
  /** What a renewal that had to wait for a sign-in gave, until supabase-js writes it. */
  unwritten?: { done: Promise<void>; end: () => void };
  /**
   * The renewal on its way, or the last there was, until its answer is here, and what each session is after its last
   * one. Whoever signs in meanwhile writes over them, and keeps them.
   */
  renewing?: Promise<void>;
  renewed: StoredSession[];
}

export const newRefreshState = (): RefreshState => ({ transientFailure: false, used: new Set(), over: new Set(), never: new Set(), users: new Map(), questions: new Map(), endedTokens: new Set(), done: [], entered: [], renewed: [] });

/** What Supabase says of an access token: whose it is, or the code of its refusal, or nothing. */
export type About = { user?: string; code?: string };

/** A sign-in or a sign-out of a client that has its turn, or waits for it. */
export interface Running {
  /** When its turn came. */
  began: Promise<number>;
  done: Promise<void>;
}

/**
 * What the parts of one session client share: what it was made with, and what it keeps from one call to another.
 * `createSessionClient` makes one.
 */
export interface SharedState {
  config: AuthConfig;
  url: string;
  authUrl: string;
  base: Fetch;
  store: CookieStore;
  state: RefreshState;
  deps: ClientDeps;
  skipRenewal: boolean | "unexpired";
  told: string | undefined;
  keysWithRenewal: boolean | undefined;
  onlyItsSession: boolean;
  timeoutMs: number;
  onlyOf: string | undefined;
  /** Whether Supabase signed a token, by the keys of the project (`signatureChecker`). */
  isSigned: (token: string) => Promise<boolean | undefined>;
  /** Asks for those keys. */
  loadKeys: () => Promise<unknown>;
  /** The `signOut` of supabase-js, before this package wraps it: it asks with the session it reads, and with no other. */
  supabaseSignOut: SupabaseClient["auth"]["signOut"];
  /** The `setSession` of supabase-js, before this package wraps it. */
  supabaseSetSession: SupabaseClient["auth"]["setSession"];
  /** Another client, with a state of its own: `createSessionClient`, which the modules that take this do not import. */
  another: (config: AuthConfig, store: CookieStore, deps: ClientDeps) => SessionClient;
  signingOut: boolean;
  leavingNow: number;
  isRevoking: boolean;
  hasToSignOut: boolean;
  isVisit: boolean;
  givingBack: number;
  seenCopies: StoredSession[];
  given: Cookie[];
  isApart: boolean;
  doing: number;
  deadline: number;
  asked: Map<string, Promise<About>>;
  chosenFrom: string;
  closed: StoredSession[];
  writing: Promise<void> | undefined;
  saving: Promise<void> | undefined;
  entering: Running[];
  leaving: Running[];
}

interface Tokens {
  access_token: string;
  refresh_token: string;
}
export const asStored = ({ access_token, refresh_token }: Tokens): StoredSession => ({ accessToken: access_token, refreshToken: refresh_token, ...claimsOf(access_token) });

export const withLast = <T extends StoredSession>(sessions: T[], last: T) => [...sessions.filter(({ id }) => id !== last.id), last];

export function enterWith(state: RefreshState, session: Tokens): void {
  state.signedIn = session;
  state.entered = withLast(state.entered, { ...asStored(session), given: session });
}

/** Has a renewal wait for a sign-in, which is on its way until `answer` is here and what it gives is in the state. */
export async function signingIn<T>(state: RefreshState, answer: Promise<T>): Promise<T> {
  const done = answer.then(() => undefined, () => undefined);
  state.signingIn = done;
  try {
    return await answer;
  } finally {
    if (state.signingIn === done) state.signingIn = undefined;
  }
}

// The state of each client, for `hasLostSession`.
export const states = new WeakMap<object, RefreshState>();

/**
 * Whether a renewal of this client failed and nobody said that the session is over. supabase-js holds no session from
 * then on, and answers the next call as if there were none, with no error: that says nothing of the visitor.
 */
export const hasLostSession = (client: SupabaseClient): boolean => states.get(client)?.transientFailure === true;
