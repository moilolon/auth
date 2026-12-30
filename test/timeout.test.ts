import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, type AddressInfo, type Socket } from "node:net";
import { afterEach, beforeEach, describe, it } from "node:test";
import { NextRequest } from "next/server.js";
import { AUTH_TIMEOUT_MS, createSessionClient, guardFetch, newRefreshState } from "../src/client.ts";
import { authUrlOf } from "../src/config.ts";
import { updateSession } from "../src/next.ts";
import { readSession, requireRoleWith } from "../src/session.ts";
import { afterSteps, afterTurns, fakeSupabase, forgetKeys, hang, makeKey, memoryStore, sessionCookie, signToken, SUPABASE_URL, testConfig, timed, type FakeSupabaseOptions, type TestKey } from "./helpers.ts";

const saved = { ...process.env };
beforeEach(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
});
afterEach(() => {
  process.env = { ...saved };
});

const now = () => Math.floor(Date.now() / 1000);
const AUTH_URL = authUrlOf(SUPABASE_URL);

// The tests go by the constant, so none of them would notice that it is another.
it("Supabase has 5 seconds to answer", () => assert.equal(AUTH_TIMEOUT_MS, 5_000));

// Half of a limit may leave the clock of `timed` between two milliseconds, and a timer set then is due at that half too.
it("`timed` ends a timer that is set when its clock stands at half a millisecond", async () => {
  const wait = (ms: number) => new Promise((done) => setTimeout(done, ms));
  const { took } = await timed(async () => {
    await wait(12.5);
    await wait(100);
  });
  assert.equal(took, 112.5);
});

// The number is that of the calls of `updateSession`: with a renewal it asks for the keys too.
const cases: [string, number, number, (key: TestKey) => FakeSupabaseOptions][] = [
  ["the signing keys", 3600, 1, () => ({ jwks: hang })],
  ["the refresh", -60, 2, (key) => ({ keys: [key], token: hang })],
];

describe("a call Supabase never answers", () => {
  for (const [name, lifetime, calls, options] of cases) {
    async function setup() {
      const key = await makeKey();
      const exp = now() + lifetime;
      const cookie = sessionCookie(await signToken(key, { user_role: "owner", exp }), { expires_at: exp });
      return { cookie, supabase: fakeSupabase(options(key)) };
    }

    it(`${name}: updateSession goes on, and writes no cookie`, async () => {
      const { cookie, supabase } = await setup();
      const request = new NextRequest("https://dashboard.moilolon.com/p/panel", {
        headers: { cookie: `${cookie.name}=${cookie.value}` },
      });
      const { value: response, took } = await timed(() => updateSession(request, { fetch: supabase.fetch }));
      assert.equal(took, AUTH_TIMEOUT_MS);
      assert.equal(response.status, 200);
      assert.deepEqual(response.headers.getSetCookie(), []);
      assert.equal(supabase.calls.length, calls);
    });

    it(`${name}: requireRole sends to the sign-in, and the cookie stays`, async () => {
      const { cookie, supabase } = await setup();
      const recorded = memoryStore([cookie]);
      const { client } = createSessionClient(testConfig(), recorded.store, { fetch: supabase.fetch });
      const redirect = (url: string): never => {
        throw new Error(url);
      };
      const { took } = await timed(() =>
        assert.rejects(requireRoleWith(client, "owner", { config: testConfig(), redirect }), /moilolon\.com\/login/));
      assert.equal(took, AUTH_TIMEOUT_MS);
      assert.deepEqual(recorded.writes, []);
    });
  }

  it(`has ${AUTH_TIMEOUT_MS} ms by default`, async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    let failure: unknown;
    const guarded = guardFetch(hang, newRefreshState(), AUTH_URL);
    const call = guarded(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`).catch((error) => (failure = error));
    t.mock.timers.tick(AUTH_TIMEOUT_MS - 1);
    await afterTurns(1);
    assert.equal(failure, undefined);
    t.mock.timers.tick(1);
    // Not for the call alone: with a longer limit nothing would end it, nor this file.
    await Promise.race([call, afterTurns(1)]);
    assert.equal((failure as unknown as Error | undefined)?.name, "TimeoutError");
  });

  it("the check of a token the keys cannot verify: no session, and the cookie stays", async () => {
    const key = await makeKey();
    // No `kid`: supabase-js asks `/auth/v1/user` instead of verifying it with the keys.
    const cookie = sessionCookie(await signToken(key, { user_role: "owner" }, ""));
    const supabase = fakeSupabase({ user: hang });
    const recorded = memoryStore([cookie]);
    const { client } = createSessionClient(testConfig(), recorded.store, { fetch: supabase.fetch });
    assert.deepEqual(await timed(() => readSession(client)), { value: null, took: AUTH_TIMEOUT_MS });
    assert.equal(supabase.calls.length, 1);
    assert.ok(supabase.calls[0]?.url.endsWith("/auth/v1/user"));
    assert.deepEqual(recorded.writes, []);
  });

  const unlimited: [string, string, string][] = [
    ["the code exchange", "POST", "/auth/v1/token?grant_type=pkce"],
    ["a change of the user", "PUT", "/auth/v1/user"],
    ["a data query", "GET", "/rest/v1/messages"],
  ];
  for (const [name, method, path] of unlimited) {
    it(`${name} has no time limit`, async (t) => {
      t.mock.timers.enable({ apis: ["setTimeout"] });
      let signal: AbortSignal | null | undefined;
      let settled = false;
      const base: typeof fetch = (_input, init) => {
        signal = init?.signal;
        return hang();
      };
      const settle = () => (settled = true);
      void guardFetch(base, newRefreshState(), AUTH_URL)(`${SUPABASE_URL}${path}`, { method }).then(settle, settle);
      t.mock.timers.tick(AUTH_TIMEOUT_MS * 10);
      await afterTurns(1);
      assert.equal(settled, false);
      assert.equal(signal, undefined);
    });
  }

  const endings: [string, () => Promise<Response>][] = [
    ["an answer", async () => new Response("{}")],
    ["a network error", async () => Promise.reject(new TypeError("fetch failed"))],
  ];
  for (const [name, ending] of endings) {
    it(`leaves no timer behind after ${name}`, async (t) => {
      t.mock.timers.enable({ apis: ["setTimeout"] });
      let signal: AbortSignal | null | undefined;
      const base: typeof fetch = (_input, init) => {
        signal = init?.signal;
        return ending();
      };
      const guarded = guardFetch(base, newRefreshState(), AUTH_URL);
      await guarded(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`).catch(() => undefined);
      t.mock.timers.tick(AUTH_TIMEOUT_MS);
      // A timer still running would have aborted the call by now.
      assert.equal(signal?.aborted, false);
    });
  }

  it("a sign-out from several sessions: all the calls at once, and an error", async () => {
    const key = await makeKey();
    const cookies = await Promise.all([1, 2, 3, 4].map(async (n) => sessionCookie(await signToken(key, { session_id: `${n}` }))));
    const supabase = fakeSupabase({ logout: hang });
    const { store, writes } = memoryStore(cookies.slice(0, 1));
    // How many calls there were when the first one ran out of time: all, or they wait in turn.
    let asked = 0;
    const fetch: typeof globalThis.fetch = (input, init) => {
      init?.signal?.addEventListener("abort", () => (asked ||= supabase.calls.length));
      return supabase.fetch(input, init);
    };
    const { client } = createSessionClient(testConfig(), { ...store, seen: async () => [cookies] }, { fetch });
    const { value: { error }, took } = await timed(() => client.auth.signOut());
    assert.equal(took, AUTH_TIMEOUT_MS);
    assert.equal(error?.name, "AuthRetryableFetchError");
    assert.equal(asked, 4);
    assert.equal(supabase.calls.length, 4);
    const session = writes.filter(({ name }) => !name.endsWith("-signed-out"));
    assert.ok(session.length > 0 && session.every(({ value }) => value === ""));
  });

  // supabase-js begins a renewal by itself when the client is made, and it may be sent before or after the
  // sign-out has read the cookies, as the machine goes.
  it("a sign-out with an expired token asks for no signing keys, however long the cookies take", async () => {
    const key = await makeKey();
    const cookie = sessionCookie(await signToken(key, { exp: now() - 60 }), { expires_at: now() - 60 });
    for (const read of [0, 1, 2, 3]) {
      for (const steps of [0, 30, 100]) {
        const supabase = fakeSupabase({ jwks: hang, token: hang, logout: hang });
        let reads = 0;
        const seen = async () => {
          if (reads++ === read) await afterSteps(steps);
          return [[cookie]];
        };
        const { took } = await timed(async () => {
          await forgetKeys();
          await createSessionClient(testConfig(), { ...memoryStore([cookie]).store, seen }, { fetch: supabase.fetch }).client.auth.signOut();
        });
        assert.equal(took, AUTH_TIMEOUT_MS);
        assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname), ["/auth/v1/token"], `${read}, ${steps}`);
      }
    }
  });

  // The only one by the clock of the machine, as nothing else ends a real socket. Its limit is 100 ms, and
  // the runner's is there for a run that never ends: a slow machine does not reach it.
  it("covers a real fetch whose body never ends", { timeout: 60_000 }, async () => {
    const sockets: Socket[] = [];
    const server = createServer((socket) => {
      sockets.push(socket);
      socket.write("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n{");
    }).listen(0, "127.0.0.1");
    await once(server, "listening");
    const { port } = server.address() as AddressInfo;
    try {
      const guarded = guardFetch(fetch, newRefreshState(), `http://127.0.0.1:${port}/auth/v1/`, 100);
      await assert.rejects(guarded(`http://127.0.0.1:${port}/auth/v1/.well-known/jwks.json`), { name: "TimeoutError" });
    } finally {
      for (const socket of sockets) socket.destroy();
      server.close();
    }
  });
});
