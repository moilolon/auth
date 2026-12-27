import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createSessionClient } from "../src/client.ts";
import { assertAbsoluteNext, readSession, requireRoleWith } from "../src/session.ts";
import { fakeSupabase, makeKey, memoryStore, sessionCookie, signToken, standStill, testConfig } from "./helpers.ts";

standStill();

class Redirected extends Error {
  url: string;
  constructor(url: string) {
    super(`redirect to ${url}`);
    this.url = url;
  }
}
const redirect = (url: string): never => {
  throw new Redirected(url);
};

const config = testConfig();

let lastCalls: { method: string; url: string }[] = [];
const askedSupabaseToCheck = () => lastCalls.some((call) => call.url.includes("/auth/v1/user"));

async function setup(cookiesFor: (key: Awaited<ReturnType<typeof makeKey>>) => Promise<{ name: string; value: string }[]>) {
  const key = await makeKey();
  const supabase = fakeSupabase({ keys: [key] });
  lastCalls = supabase.calls;
  const { client } = createSessionClient(config, memoryStore(await cookiesFor(key)).store, { fetch: supabase.fetch });
  return client;
}

const withToken = (claims: Record<string, unknown>) => async (key: Awaited<ReturnType<typeof makeKey>>) => [
  sessionCookie(await signToken(key, claims)),
];

async function outcome(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
    return "allowed";
  } catch (error) {
    if (error instanceof Redirected) return error.url;
    throw error;
  }
}

const next = "https://dashboard.moilolon.com/messages?x=1";
const ask = (client: Awaited<ReturnType<typeof setup>>, role = "owner") =>
  requireRoleWith(client, role, { config, next, redirect });

describe("requireRole", () => {
  it("no session: redirects to the sign-in with ?next=", async () => {
    const client = await setup(async () => []);
    const url = new URL(await outcome(ask(client)));
    assert.equal(url.origin + url.pathname, "https://moilolon.com/login");
    assert.equal(url.searchParams.get("next"), next);
  });

  it("no session and no next: redirects to the bare sign-in", async () => {
    const client = await setup(async () => []);
    const out = await outcome(requireRoleWith(client, "owner", { config, redirect }));
    assert.equal(out, "https://moilolon.com/login");
  });

  it("does not forward a next that is not on the list", async () => {
    const client = await setup(async () => []);
    const out = await outcome(requireRoleWith(client, "owner", { config, next: "https://evil.com/x", redirect }));
    assert.equal(out, "https://moilolon.com/login");
  });

  it("a session without the role: redirects to «no access»", async () => {
    const client = await setup(withToken({}));
    assert.equal(await outcome(ask(client)), "https://moilolon.com/no-access");
  });

  it("a session with another role: redirects to «no access»", async () => {
    const client = await setup(withToken({ user_role: "viewer" }));
    assert.equal(await outcome(ask(client)), "https://moilolon.com/no-access");
  });

  it("the role: lets through and returns the session", async () => {
    const client = await setup(withToken({ user_role: "owner" }));
    const session = await requireRoleWith(client, "owner", { config, next, redirect });
    assert.equal(session.role, "owner");
    assert.equal(session.userId, "11111111-1111-4111-8111-111111111111");
    assert.equal(session.email, "someone@example.com");
  });

  it("the role, but the signature is another key's: treated as no session", async () => {
    // Claims say owner, the kid is the real key's, the signature is not.
    const client = await setup(async (key) => {
      const forger = await makeKey();
      return [sessionCookie(await signToken(forger, { user_role: "owner" }, key.kid))];
    });
    const url = new URL(await outcome(ask(client)));
    assert.equal(url.pathname, "/login");
  });

  it("the role, but the key is not one of the project's: treated as no session", async () => {
    const client = await setup(async () => {
      const forger = await makeKey();
      return [sessionCookie(await signToken(forger, { user_role: "owner" }))];
    });
    const out = await outcome(ask(client));
    assert.notEqual(out, "allowed");
    assert.ok(askedSupabaseToCheck(), "Supabase was asked, and answered 401: that is the rejection");
  });

  it("the role, but the payload was edited after signing: treated as no session", async () => {
    const client = await setup(async (key) => {
      const token = await signToken(key, { user_role: "viewer" });
      const [header, , signature] = token.split(".");
      const edited = Buffer.from(
        JSON.stringify({ sub: "11111111-1111-4111-8111-111111111111", exp: Math.floor(Date.now() / 1000) + 3600, user_role: "owner" }),
      ).toString("base64url");
      return [sessionCookie(`${header}.${edited}.${signature}`)];
    });
    const url = new URL(await outcome(ask(client)));
    assert.equal(url.pathname, "/login");
  });

  it("an unsigned token (alg none) is no session", async () => {
    const client = await setup(async () => {
      const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
      const token = `${part({ alg: "none", typ: "JWT" })}.${part({ sub: "x", exp: Math.floor(Date.now() / 1000) + 3600, user_role: "owner" })}.`;
      return [sessionCookie(token)];
    });
    assert.notEqual(await outcome(ask(client)), "allowed");
    assert.ok(askedSupabaseToCheck(), "Supabase was asked, and answered 401: that is the rejection");
  });
});

describe("getSession", () => {
  it("is null with no cookie", async () => {
    assert.equal(await readSession(await setup(async () => [])), null);
  });

  it("is the session for a verified token, with no role when the claim is missing", async () => {
    const session = await readSession(await setup(withToken({})));
    assert.equal(session?.role, null);
    assert.equal(session?.userId, "11111111-1111-4111-8111-111111111111");
  });
});

describe("assertAbsoluteNext", () => {
  it("lets an absolute URL through", () => {
    assert.equal(assertAbsoluteNext("https://dashboard.moilolon.com/messages"), "https://dashboard.moilolon.com/messages");
  });
  for (const value of ["/messages", "messages", "//dashboard.moilolon.com/x", ""]) {
    it(`refuses ${JSON.stringify(value)} with a clear message`, () => {
      assert.throws(() => assertAbsoluteNext(value), /must be an absolute URL/);
    });
  }
});
