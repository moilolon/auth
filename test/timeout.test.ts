import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, type AddressInfo, type Socket } from "node:net";
import { afterEach, beforeEach, describe, it } from "node:test";
import { NextRequest } from "next/server.js";
import { AUTH_TIMEOUT_MS, createSessionClient, guardFetch } from "../src/client.ts";
import { updateSession } from "../src/next.ts";
import { requireRoleWith } from "../src/session.ts";
import { fakeSupabase, hang, makeKey, memoryStore, sessionCookie, signToken, SUPABASE_URL, testConfig, type FakeSupabaseOptions, type TestKey } from "./helpers.ts";

const saved = { ...process.env };
beforeEach(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
});
afterEach(() => {
  process.env = { ...saved };
});

const now = () => Math.floor(Date.now() / 1000);

const cases: [string, number, (key: TestKey) => FakeSupabaseOptions][] = [
  ["the signing keys", 3600, () => ({ jwks: hang })],
  ["the refresh", -60, (key) => ({ keys: [key], token: hang })],
];

describe("a call Supabase never answers", () => {
  for (const [name, lifetime, options] of cases) {
    async function setup() {
      const key = await makeKey();
      const exp = now() + lifetime;
      const cookie = sessionCookie(await signToken(key, { user_role: "owner", exp }), { expires_at: exp });
      return { cookie, supabase: fakeSupabase(options(key)) };
    }

    it(`${name}: updateSession goes on, and writes no cookie`, { timeout: 5000 }, async () => {
      const { cookie, supabase } = await setup();
      const request = new NextRequest("https://dashboard.moilolon.com/messages", {
        headers: { cookie: `${cookie.name}=${cookie.value}` },
      });
      const response = await updateSession(request, { fetch: supabase.fetch, timeoutMs: 20 });
      assert.equal(response.status, 200);
      assert.deepEqual(response.headers.getSetCookie(), []);
      assert.equal(supabase.calls.length, 1);
    });

    it(`${name}: requireRole sends to the sign-in, and the cookie stays`, { timeout: 5000 }, async () => {
      const { cookie, supabase } = await setup();
      const recorded = memoryStore([cookie]);
      const { client } = createSessionClient(testConfig(), recorded.store, { fetch: supabase.fetch, timeoutMs: 20 });
      const redirect = (url: string): never => {
        throw new Error(url);
      };
      await assert.rejects(requireRoleWith(client, "owner", { config: testConfig(), redirect }), /moilolon\.com\/login/);
      assert.deepEqual(recorded.writes, []);
    });
  }

  it(`has ${AUTH_TIMEOUT_MS} ms by default`, async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    let failure: unknown;
    const guarded = guardFetch(hang, { transientFailure: false });
    const call = guarded(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`).catch((error) => (failure = error));
    t.mock.timers.tick(AUTH_TIMEOUT_MS - 1);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(failure, undefined);
    t.mock.timers.tick(1);
    await call;
    assert.equal((failure as unknown as Error).name, "TimeoutError");
  });

  it("covers a real fetch whose body never ends", { timeout: 5000 }, async () => {
    const sockets: Socket[] = [];
    const server = createServer((socket) => {
      sockets.push(socket);
      socket.write("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n{");
    }).listen(0, "127.0.0.1");
    await once(server, "listening");
    const { port } = server.address() as AddressInfo;
    try {
      const guarded = guardFetch(fetch, { transientFailure: false }, 100);
      await assert.rejects(guarded(`http://127.0.0.1:${port}/auth/v1/.well-known/jwks.json`), { name: "TimeoutError" });
    } finally {
      for (const socket of sockets) socket.destroy();
      server.close();
    }
  });
});
