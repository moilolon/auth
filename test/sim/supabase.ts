// The Supabase of the simulator and the browser that visits it, over one tree of the package: the `src/` and the
// `test/helpers.ts` of a checkout, so that two versions can be given the same sign-outs and compared (`compare.ts`).
// It is no test: `npm test` does not run it. What it models and what it does not is in CLAUDE.md, «The simulator».
import { createHash, createPublicKey, KeyObject, sign, verify } from "node:crypto";
import path from "node:path";
import { pathToFileURL } from "node:url";
import type { CookieStore } from "../../src/client.ts";
import type { Cookie } from "../../src/stored-session.ts";
import type { TestKey } from "../helpers.ts";

/** What the simulator uses of a tree. The types are those of this one: of an older tree it uses only what it names here. */
export interface Tree {
  h: Pick<
    typeof import("../helpers.ts"),
    "makeKey" | "signToken" | "json" | "hang" | "timed" | "afterTurns" | "giveKeys" | "forgetKeys" | "testConfig" | "COOKIE_NAME" | "SUPABASE_URL"
  >;
  createSessionClient: typeof import("../../src/client.ts").createSessionClient;
  stored: Pick<typeof import("../../src/stored-session.ts"), "claimsOf" | "keptCookiesOf">;
}

/**
 * The package of the checkout at `root`, with its own helpers: they hold the signing keys of the process in the modules
 * of that tree, so the ones of another would not do. Its dependencies are the ones Node.js finds from there.
 */
export async function load(root: string): Promise<Tree> {
  const at = (file: string) => import(pathToFileURL(path.join(path.resolve(root), file)).href);
  const [h, client, stored] = await Promise.all([at("test/helpers.ts"), at("src/client.ts"), at("src/stored-session.ts")]);
  return { h, createSessionClient: client.createSessionClient, stored };
}

/**
 * The signing keys of a project over time: the one the process has, the one the project signs with after a change, one
 * that is no longer published, one that says to be the first and is not, and one nobody knows.
 */
export type KeyName = "old" | "new" | "gone" | "bad" | "nobody";
export type Keys = Record<KeyName, TestKey>;

export async function makeKeys({ h }: Tree): Promise<Keys> {
  return {
    old: await h.makeKey("sim-key-old"),
    new: await h.makeKey("sim-key-new"),
    gone: await h.makeKey("sim-key-gone"),
    bad: await h.makeKey("sim-key-old"),
    nobody: await h.makeKey("sim-key-nobody"),
  };
}

/** The time of every sign-out, in seconds: each one begins at `START`, so a seed gives the same tokens on every run. */
export const START = 1_800_000_000;

/** Puts the clock of the process at `START`. `timed`, of the tree, goes on from there, and leaves it there again. */
export function holdClock(): void {
  Date.now = () => START * 1000;
}

/**
 * Has the signatures and the hashes made in the thread of the run, each answered `turns` turns of the event loop
 * later (one unless said), and not in the pool of Node.js: from there each comes back a turn sooner or later as the machine is busy, and calls that
 * go at once then go in another order on each run (some 1 row in 100 differed between two runs of one tree). So a
 * seed gives the same row every time. Of what the package and supabase-js ask of `crypto.subtle` it knows the ES256 of
 * the tokens and the SHA hashes, and fails on anything else, so that nothing goes back to the pool unseen.
 */
export function holdCrypto(turns = 1): void {
  const subtle = Object.getPrototypeOf(crypto.subtle) as SubtleCrypto;
  const bytes = (data: BufferSource) => (ArrayBuffer.isView(data) ? Buffer.from(data.buffer, data.byteOffset, data.byteLength) : Buffer.from(data));
  const buffer = (data: Buffer) => data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
  const nameOf = (algorithm: AlgorithmIdentifier) => (typeof algorithm === "string" ? algorithm : algorithm.name);
  /** The name node:crypto has for the hash of an ES256 signature. */
  const hashOf = (algorithm: AlgorithmIdentifier) => {
    const hash = typeof algorithm === "string" ? undefined : (algorithm as EcdsaParams).hash;
    if (nameOf(algorithm) !== "ECDSA" || !hash || nameOf(hash) !== "SHA-256") throw new Error(`the simulator signs with ES256 only, not with ${JSON.stringify(algorithm)}`);
    return "sha256";
  };
  const now = <T>(run: () => T): Promise<T> =>
    new Promise((resolve, reject) => {
      const turn = (left: number): void =>
        void setImmediate(() => {
          if (left > 1) return turn(left - 1);
          try {
            resolve(run());
          } catch (thrown) {
            reject(thrown);
          }
        });
      turn(turns);
    });
  Object.assign(subtle, {
    digest: (algorithm: AlgorithmIdentifier, data: BufferSource) => now(() => buffer(createHash(nameOf(algorithm).replace("-", "").toLowerCase()).update(bytes(data)).digest())),
    sign: (algorithm: AlgorithmIdentifier, key: CryptoKey, data: BufferSource) =>
      now(() => buffer(sign(hashOf(algorithm), bytes(data), { key: KeyObject.from(key), dsaEncoding: "ieee-p1363" }))),
    verify: (algorithm: AlgorithmIdentifier, key: CryptoKey, signature: BufferSource, data: BufferSource) =>
      now(() => verify(hashOf(algorithm), bytes(data), { key: KeyObject.from(key), dsaEncoding: "ieee-p1363" }, bytes(signature))),
    importKey: (format: string, data: JsonWebKey, algorithm: EcKeyImportParams, extractable: boolean, usages: KeyUsage[]) =>
      now(() => {
        if (format !== "jwk" || algorithm.name !== "ECDSA" || data.d) throw new Error(`the simulator imports the public keys of ES256 only, not ${format} ${JSON.stringify(algorithm)}`);
        return createPublicKey({ key: data, format: "jwk" }).toCryptoKey(algorithm, extractable, usages);
      }),
  });
}

/** The draws of a seed (mulberry32): the same seed gives the same ones, in the same order, on every machine. */
export interface Draws {
  /** A whole number from 0 to `below`, not included. */
  int(below: number): number;
  pick<T>(list: readonly T[]): T;
  /** True with the probability `chance`. */
  is(chance: number): boolean;
}

export function drawsOf(seed: number): Draws {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  // The first two of close seeds are close too.
  next();
  next();
  return { int: (below) => Math.floor(next() * below), pick: (list) => list[Math.floor(next() * list.length)]!, is: (chance) => next() < chance };
}

/** The id of the session, or of the person, that a letter or a digit names in the rows. */
export const idOf = (letter: string) => `${letter.repeat(8)}-1111-4111-8111-111111111111`;

export const later = (ms: number) => new Promise<void>((resolve) => void setTimeout(resolve, ms));

/** One copy of a session: the tokens Supabase gave at one renewal, and the body it answered with. */
export interface Copy {
  id: string;
  user: string;
  access: string;
  refresh: string;
  exp: number;
  body: Record<string, unknown>;
}

interface Session {
  user: string;
  valid: boolean;
  /** The refresh token it gave last, and the one before: the only two it takes. */
  active?: string;
  parent?: string;
}

/** What a call gets in place of its answer, if anything. It may wait first, or hang, or throw as the network does. */
export type Fault = (path: string, body: { refresh_token?: string }) => Promise<Response | undefined>;

/**
 * A Supabase Auth that holds sessions as the real one does, as far as a sign-out and a renewal go:
 *
 * - **A refresh token is used once.** A renewal with the last one gives the next; with the one before, the last one
 *   again, with a new access token; with an older one the session ends, and the answer is `refresh_token_already_used`.
 *   One of a session that is over, or that it never gave, gets `refresh_token_not_found`.
 * - **An access token** is taken while it has not run out, its key is published and its session is valid: if not,
 *   `bad_jwt` or `session_not_found`, in that order.
 * - **A sign-out** ends the session of the token (`local`), every one of its person (`global`) or the others of that
 *   person (`others`), and answers 204.
 *
 * What a call does is done when it is answered, at once: a call that gets a fault (`fault`) does nothing.
 */
export class Supabase {
  readonly life: number;
  /** The key the tokens it issues from now on are signed with. */
  readonly signing: KeyName;
  /** The keys its endpoint gives. */
  readonly published: KeyName[];
  /** Every call, in the order they came: what it asked and with which refresh token, or the one of its access token. */
  readonly calls: string[] = [];
  /** The calls and their answers, each with the milliseconds since `began`. */
  readonly log: string[] = [];
  /** The refresh tokens that ended a session by coming back too late. */
  readonly reused: string[] = [];
  fault: Fault = async () => undefined;
  /** When the sign-out or the visit began, for the times of `log`. */
  began = 0;
  private readonly tree: Tree;
  private readonly keys: Keys;
  private readonly sessions = new Map<string, Session>();
  private readonly refreshTokens = new Map<string, { id: string; user: string }>();
  private readonly accessTokens = new Map<string, { id: string; user: string; exp: number; key: KeyName; refresh: string }>();
  private issued = 0;

  constructor(tree: Tree, keys: Keys, { life, signing, published }: { life: number; signing: KeyName; published: KeyName[] }) {
    this.tree = tree;
    this.keys = keys;
    this.life = life;
    this.signing = signing;
    this.published = published;
  }

  private now(): number {
    return Math.floor(Date.now() / 1000);
  }

  /**
   * A new copy of the session `id`, of `user`, issued at `at`. With `again`, the refresh token the session gave last
   * goes with a new access token, as when the one before comes back; `named` names the refresh token, for the rows.
   */
  async issue(id: string, user: string, { at = this.now(), life = this.life, key = this.signing, again, named }: { at?: number; life?: number; key?: KeyName; again?: string; named?: string } = {}): Promise<Copy> {
    const refresh = again ?? named ?? `${id[0]}N${++this.issued}`;
    const exp = at + life;
    const access = await this.tree.h.signToken(this.keys[key], { sub: user, iat: at, exp, jti: `${refresh}/${++this.issued}`, session_id: id });
    this.accessTokens.set(access, { id, user, exp, key, refresh });
    const session = this.sessions.get(id) ?? { user, valid: true };
    if (!again) {
      this.refreshTokens.set(refresh, { id, user });
      session.parent = session.active;
      session.active = refresh;
    }
    this.sessions.set(id, session);
    return { id, user, access, refresh, exp, body: { access_token: access, token_type: "bearer", expires_in: life, expires_at: exp, refresh_token: refresh, user: { id: user } } };
  }

  private answer(status: number, body: unknown, said: string): Response {
    this.log.push(`${this.elapsed()} < ${status} ${said}`);
    return status === 204 ? new Response(null, { status }) : this.tree.h.json(status, body);
  }

  private refuse(status: number, code: string): Response {
    return this.answer(status, { code, message: code }, code);
  }

  private elapsed(): number {
    return Math.round(Date.now() - this.began);
  }

  private async renew(refresh: string | undefined): Promise<Response> {
    const known = refresh === undefined ? undefined : this.refreshTokens.get(refresh);
    const session = known && this.sessions.get(known.id);
    if (!known || !session?.valid) return this.refuse(400, "refresh_token_not_found");
    if (refresh === session.active || refresh === session.parent) {
      const copy = await this.issue(known.id, known.user, refresh === session.parent ? { again: session.active } : {});
      return this.answer(200, copy.body, `-> ${copy.refresh}`);
    }
    session.valid = false;
    this.reused.push(refresh!);
    return this.refuse(400, "refresh_token_already_used");
  }

  /** The `fetch` a client of the package is given. */
  fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const asked = url.pathname.replace("/auth/v1/", "");
    const body = (typeof init?.body === "string" && init.body ? JSON.parse(init.body) : {}) as { refresh_token?: string };
    const bearer = (new Headers(init?.headers).get("authorization") ?? "").replace("Bearer ", "");
    const token = this.accessTokens.get(bearer);
    const scope = url.searchParams.get("scope");
    const isKeys = asked.endsWith("jwks.json");
    const what = isKeys ? "keys" : asked === "token" ? `token:${body.refresh_token}` : `${asked}${asked === "logout" ? `(${scope})` : ""}:${token ? token.refresh : "?"}`;
    this.calls.push(what);
    this.log.push(`${this.elapsed()} ${what}`);
    const fault = await this.fault(asked, body);
    if (fault) return fault;
    if (isKeys) return this.answer(200, { keys: this.published.map((name) => this.keys[name].jwk) }, "keys");
    if (asked === "token") return this.renew(body.refresh_token);
    if (!token || token.exp <= this.now() || !this.published.includes(token.key)) return this.refuse(403, "bad_jwt");
    const session = this.sessions.get(token.id);
    if (!session?.valid) return this.refuse(403, "session_not_found");
    if (asked === "user") return this.answer(200, { id: token.user }, "user");
    if (asked !== "logout") throw new Error(`the simulator has no ${asked}`);
    for (const [id, other] of this.sessions) {
      const isEnded = scope === "local" ? id === token.id : other.user === token.user && (scope !== "others" || id !== token.id);
      if (isEnded) other.valid = false;
    }
    return this.answer(204, null, "signed out");
  };

  /** Says in `log` that a call got `said` and not an answer of this Supabase. */
  faulted(said: string): void {
    this.log.push(`${this.elapsed()} < ${said}`);
  }

  /** The letters of the sessions that are valid, in order. */
  valid(): string {
    return [...this.sessions].filter(([, session]) => session.valid).map(([id]) => id[0]).sort().join("");
  }
}

/** The length @supabase/ssr cuts a session cookie into chunks at. */
const CHUNK = 3180;

/** The session cookie of a copy, whole or in chunks, as @supabase/ssr writes it; with `mark`, as a renewal of the package does, for the domain. */
export function sessionCookies({ h }: Tree, copy: Copy, { mark = false } = {}): Cookie[] {
  const value = "base64-" + Buffer.from(JSON.stringify({ ...(mark ? { of_domain: true } : {}), ...copy.body })).toString("base64url");
  if (value.length <= CHUNK) return [{ name: h.COOKIE_NAME, value }];
  return value.match(new RegExp(`.{1,${CHUNK}}`, "g"))!.map((chunk, i) => ({ name: `${h.COOKIE_NAME}.${i}`, value: chunk }));
}

/** The cookies the package keeps a copy in: with its access token or, `short`, without it. */
export function keptCookies({ h, stored }: Tree, copy: Copy, short = false): Promise<Cookie[]> {
  return stored.keptCookiesOf({ accessToken: copy.access, refreshToken: copy.refresh, ...stored.claimsOf(copy.access) }, h.SUPABASE_URL, short);
}

/** A copy of the session of `of` that Supabase did not sign: it runs out at `exp`, and its refresh token is none of Supabase's. */
export async function unsignedCopy({ h }: Tree, keys: Keys, of: Copy, exp: number, life: number, key: KeyName, n: number): Promise<Copy> {
  const refresh = `F${n}`;
  const access = await h.signToken(keys[key], { sub: of.user, iat: exp - life, exp, session_id: of.id, jti: refresh });
  return { id: of.id, user: of.user, access, refresh, exp, body: { access_token: access, token_type: "bearer", expires_in: life, expires_at: exp, refresh_token: refresh, user: { id: of.user } } };
}

/** A client of the package in a route that can write, for a browser that sent `sent`. `now` has the cookies as its writes leave them. */
export function clientOf({ h, createSessionClient }: Tree, supabase: Supabase, sent: Cookie[], { domain = true } = {}) {
  const now = new Map(sent.map(({ name, value }) => [name, value]));
  const writes: { name: string; value: string; options?: { maxAge?: number } }[] = [];
  const store: CookieStore = {
    target: {},
    getAll: () => [...now].map(([name, value]) => ({ name, value })),
    seen: async () => [sent],
    setAll: (list) => {
      for (const cookie of list) {
        writes.push(cookie);
        // The removal of the one of the host alone has a space after its name: it is of no cookie here.
        if (cookie.name !== cookie.name.trim()) continue;
        if (cookie.value === "" || cookie.options?.maxAge === 0) now.delete(cookie.name);
        else now.set(cookie.name, cookie.value);
      }
    },
  };
  const { client } = createSessionClient(h.testConfig(domain ? { AUTH_COOKIE_DOMAIN: ".moilolon.com" } : {}), store, { fetch: supabase.fetch });
  return { client, writes, now };
}
