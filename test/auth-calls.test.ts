// Which calls are of Supabase Auth: those to its address, whole, and no other. supabase-js sends everything through
// the `fetch` of the package, and anybody may choose the path of a file of Storage: one that ends as the call for the
// signing keys has the keys its author wrote.
import assert from "node:assert/strict";
import { describe, it, mock } from "node:test";
import { AUTH_TIMEOUT_MS, createSessionClient, guardFetch, newRefreshState } from "../src/client.ts";
import { authUrlOf } from "../src/config.ts";
import { signatureChecker } from "../src/keys.ts";
import { readSession } from "../src/session.ts";
import { forgetKeys, hang, json, makeKey, memoryStore, sessionCookie, signToken, standStill, SUPABASE_URL, testConfig, timed, waiting, type TestKey } from "./helpers.ts";

standStill();
mock.method(console, "error", () => {}); // supabase-js prints each renewal that fails.

const now = () => Math.floor(Date.now() / 1000);
/** What the token endpoint gives. */
const session = async (id: string, by: TestKey) => {
  const exp = now() + 3600;
  return { access_token: await signToken(by, { session_id: id, sub: id, exp }), refresh_token: `of-${id}`, token_type: "bearer", expires_in: 3600, expires_at: exp, user: { id } };
};
const cookieBy = async (by: TestKey, id: string, life: number) => sessionCookie(await signToken(by, { session_id: id, sub: id, exp: now() + life }), { refresh_token: `of-${id}` });

interface ProjectOptions {
  url?: string;
  /** What its Storage answers to whatever is asked for. */
  file?: () => Response | Promise<Response>;
  /** What it answers about its keys and to a sign-out, when it is something else. */
  jwks?: () => Response | undefined;
  logout?: () => Response | undefined;
}

/** A project at an address, with a key of its own. */
async function project({ url = SUPABASE_URL, file = () => json(200, {}), jwks, logout }: ProjectOptions = {}) {
  const key = await makeKey();
  const calls: string[] = [];
  // Written here, and not taken from the package.
  const auth = `${url.replace(/\/$/, "")}/auth/v1/`;
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const to = String(input);
    calls.push(to.replace(auth, ""));
    if (to === `${auth}.well-known/jwks.json`) return jwks?.() ?? json(200, { keys: [key.jwk] });
    if (to === `${auth}token?grant_type=refresh_token`) return json(200, await session(JSON.parse(String(init?.body)).refresh_token.slice(3), key));
    if (to.startsWith(`${auth}logout?`)) return logout?.() ?? new Response(null, { status: 204 });
    if (to === `${auth}user`) return json(403, { code: "bad_jwt", message: "invalid JWT" });
    if (to.includes("/storage/v1/object/files/")) return file();
    throw new Error(`The test did not expect a request to ${to}`);
  };
  const clientOf = (...cookies: { name: string; value: string }[]) => {
    const { store, writes } = memoryStore(cookies.slice(-1)); // All of one name.
    return { ...createSessionClient(testConfig({ SUPABASE_URL: url, AUTH_COOKIE_DOMAIN: ".moilolon.com" }), { ...store, seen: async () => [cookies] }, { fetch }), writes };
  };
  const who = async (client: ReturnType<typeof clientOf>["client"]) => (await readSession(client))?.userId;
  return { clientOf, who, calls, cookieOf: (id: string, life: number) => cookieBy(key, id, life) };
}

const URLS = [SUPABASE_URL, `${SUPABASE_URL}/`, `${SUPABASE_URL}/one/two`, `${SUPABASE_URL}/one/two/`];

describe("a file of Storage at a path like the one of the signing keys", () => {
  const paths = ["u1/auth/v1/.well-known/jwks.json", "auth/v1/.well-known/jwks.json", "u1?at=/auth/v1/.well-known/jwks.json", "u1#/auth/v1/.well-known/jwks.json"];
  for (const url of URLS) for (const path of paths) it(`${path} of ${url}: a token its author signed is nobody, in that client and in any other`, async () => {
    const evil = await makeKey();
    const { clientOf, who, cookieOf } = await project({ file: () => json(200, { keys: [evil.jwk] }), url });
    const forged = await cookieBy(evil, "victim", 3600);
    for (const own of [[], [forged]]) {
      const { client } = clientOf(...own);
      const { data } = await client.storage.from("files").download(path);
      assert.deepEqual(JSON.parse((await data?.text()) ?? ""), { keys: [evil.jwk] });
      assert.deepEqual([await who(client), await who(clientOf(forged).client)], [undefined, undefined]);
    }
    assert.equal(await who(clientOf(await cookieOf("me", 3600)).client), "me");
  });
});

describe("a file of Storage at a path like the one of another call of Supabase Auth", () => {
  const download = async (client: ReturnType<Awaited<ReturnType<typeof project>>["clientOf"]>["client"], path: string) => {
    const { data, error } = await client.storage.from("files").download(path);
    return error ? error.name : await data.text();
  };

  // The package answers by itself for a token whose user it has just been given.
  for (const path of ["u1/auth/v1/user", "u1?at=/auth/v1/user"]) it(`${path}: it is the file, and not the user`, async () => {
    const { clientOf, who, cookieOf } = await project({ file: () => new Response("file") });
    const { client } = clientOf(await cookieOf("me", -60));
    assert.equal(await who(client), "me");
    assert.equal(await download(client, path), "file");
  });

  // It would be asked for again with a new token, after a renewal nobody needs.
  it("u1/auth/v1/logout: one that Storage refuses renews nothing and is asked for once", async () => {
    const { clientOf, who, calls, cookieOf } = await project({ file: () => json(403, { code: "bad_jwt", message: "invalid JWT" }) });
    const { client, state } = clientOf(await cookieOf("me", -60));
    assert.equal(await who(client), "me");
    calls.length = 0;
    assert.equal(await download(client, "u1/auth/v1/logout"), "StorageApiError");
    assert.deepEqual(calls, [`${SUPABASE_URL}/storage/v1/object/files/u1/auth/v1/logout`]);
    assert.deepEqual([state.asked, state.refused], [undefined, undefined]);
  });

  // The session in it would be the one somebody signed in with, and the next renewal give it to the visitor.
  for (const path of ["u1/auth/v1/token", "u1/auth/v1/signup", "u1/auth/v1/verify", "u1?at=/auth/v1/token"]) it(`${path}: a session in it is no sign-in`, async () => {
    const file = JSON.stringify({ ...(await session("somebody-else", await makeKey())), provider_token: "x" });
    const { clientOf, who, cookieOf } = await project({ file: () => new Response(file) });
    const { client, state } = clientOf(await cookieOf("me", 3600));
    assert.equal(await download(client, path), file);
    assert.deepEqual([state.signedIn, state.entered], [undefined, []]);
    await client.auth.refreshSession();
    assert.equal(await who(client), "me");
  });

  // Supabase has 5 s only for what a page waits for to know who is visiting, and a failure is then a renewal that failed.
  for (const path of ["u1/auth/v1/.well-known/jwks.json", "u1/auth/v1/user", "u1/auth/v1/logout", "u1/auth/v1/token?grant_type=refresh_token"]) it(`${path}: it has no time limit, and says nothing of the session`, async () => {
    for (const status of [200, 503]) {
      const { value: { took, text, isUnknown } } = await timed(async () => {
        const { clientOf } = await project({ file: () => waiting(2 * AUTH_TIMEOUT_MS).then(() => new Response("file", { status })) });
        const { client, state } = clientOf();
        await client.auth.initialize();
        const start = Date.now();
        const text = await download(client, path);
        return { took: Date.now() - start, text, isUnknown: state.transientFailure || state.timedOut };
      });
      assert.deepEqual([took, text, isUnknown ?? false], [2 * AUTH_TIMEOUT_MS, status === 200 ? "file" : "StorageApiError", false]);
    }
  });
});

describe("the calls of Supabase Auth", () => {
  for (const url of URLS) it(`with ${url}: a visit renews, the session is ended, and each call goes to its address`, async () => {
    const { clientOf, who, calls, cookieOf } = await project({ url });
    const { client } = clientOf(await cookieOf("me", -60));
    assert.equal(await who(client), "me");
    assert.equal((await client.auth.signOut()).error, null);
    // The package itself asks about the session a visit writes over.
    assert.equal(await who(clientOf(await cookieOf("a", 3600), await cookieOf("b", -60)).client), "b");
    assert.deepEqual(new Set(calls), new Set([".well-known/jwks.json", "token?grant_type=refresh_token", "logout?scope=global", "user"]));
  });

  // As when its key was revoked: the refresh token says whether there is a session.
  for (const url of URLS) it(`with ${url}: a sign-out refused for its token asks for another one there, and ends the session with it`, async () => {
    let refusals = 0;
    const { clientOf, calls, cookieOf } = await project({ url, logout: () => (refusals++ === 0 ? json(403, { code: "bad_jwt", message: "invalid JWT" }) : undefined) });
    assert.equal((await clientOf(await cookieOf("me", 3600)).client.auth.signOut()).error, null);
    assert.deepEqual(calls, ["logout?scope=global", "token?grant_type=refresh_token", "logout?scope=global"]);
  });

  // Of a gateway, or of whoever could write what one answers.
  for (const status of [500, 404]) it(`the keys that come with a ${status} are not the ones of the project`, async () => {
    const evil = await makeKey();
    const brings = () => json(status, { keys: [evil.jwk] });
    let isBroken = true;
    const { clientOf, who, cookieOf } = await project({ jwks: () => (isBroken ? brings() : undefined) });
    await forgetKeys();
    const forged = await cookieBy(evil, "victim", 3600);
    // In the client that gets them, in the next one, and once Supabase answers again.
    for (const isBrokenNow of [true, true, false]) {
      isBroken = isBrokenNow;
      assert.equal(await who(clientOf(forged).client), undefined);
    }
    assert.equal(await who(clientOf(await cookieOf("me", 3600)).client), "me");
    await forgetKeys();
    const { isSigned } = signatureChecker(SUPABASE_URL, clientOf().client.auth.getClaims, async () => brings());
    assert.equal(await isSigned(await signToken(evil)), undefined);
  });

  for (const url of URLS) it(`with ${url}: they have the time limit`, async () => {
    const guarded = guardFetch(hang, newRefreshState(), authUrlOf(url));
    for (const path of [".well-known/jwks.json", "user", "logout?scope=local", "token?grant_type=refresh_token"]) {
      const { took } = await timed(async () => guarded(`${url.replace(/\/$/, "")}/auth/v1/${path}`).catch(() => undefined));
      assert.equal(took, AUTH_TIMEOUT_MS, path);
    }
  });

  // As a function of the site that calls one with the `fetch` of the client.
  for (const at of ["https://other.example.com", "http://abcdefgh.supabase.co", "https://abcdefgh.supabase.co:8443", "https://abcdefgh.supabase.co.example.com", `${SUPABASE_URL}/one`]) it(`those of ${at} are not of the project`, async () => {
    const evil = await makeKey();
    const state = newRefreshState();
    let given = 0;
    const body = JSON.stringify({ ...(await session("somebody-else", evil)), keys: [evil.jwk], provider_token: "x" });
    const guarded = guardFetch(async () => new Response(body), state, authUrlOf(SUPABASE_URL), undefined, { onKeys: async () => void given++ });
    for (const path of [".well-known/jwks.json", "user", "logout", "token?grant_type=refresh_token", "token?grant_type=password", "verify"]) {
      assert.equal(await (await guarded(`${at}/auth/v1/${path}`)).text(), body, path);
    }
    assert.deepEqual([given, state], [0, newRefreshState()]);
  });

  // With `keysWithRenewal` a renewal asks for them, and supabase-js right after.
  it("the answer about the keys is given once, whoever asks for it, and another one is asked for later", async () => {
    const { value: { asked, given } } = await timed(async () => {
      let [asked, given] = [0, 0];
      const url = authUrlOf(SUPABASE_URL);
      const guarded = guardFetch(async () => json(200, { keys: [], n: ++asked }), newRefreshState(), url, undefined, { onKeys: async () => void given++ });
      const ask = async () => (await (await guarded(`${url}.well-known/jwks.json`)).json()).n;
      assert.deepEqual([await ask(), await ask()], [1, 1]);
      await waiting(AUTH_TIMEOUT_MS);
      assert.equal(await ask(), 1);
      await waiting(2 * AUTH_TIMEOUT_MS);
      assert.deepEqual([await ask(), await ask()], [2, 2]);
      return { asked, given };
    });
    assert.deepEqual([asked, given], [2, 2]);
  });
});
