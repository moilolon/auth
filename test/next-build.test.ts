// Builds and starts a small Next.js app that imports the package as a site does: what Node
// accepts is not always what Turbopack does. `npm test` builds `dist/` before this runs.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createServer as createHttpServer } from "node:http";
import { createServer, type AddressInfo } from "node:net";
import { join } from "node:path";
import { after, it, type TestContext } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { makeKey, sessionCookie, signToken } from "./helpers.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const next = createRequire(import.meta.url).resolve("next/dist/bin/next");
// Inside the repository, so `next` and the peer dependencies resolve from its node_modules.
const app = mkdtempSync(join(root, "test", "fixtures", ".next-build-"));
// No request of this test reaches Supabase: the visitor has no session.
const env = {
  ...process.env,
  NEXT_TELEMETRY_DISABLED: "1",
  NODE_ENV: "production" as const,
  SUPABASE_URL: "https://abcdefgh.supabase.co",
  SUPABASE_PUBLISHABLE_KEY: "sb_publishable_test",
};

const servers: ReturnType<typeof spawn>[] = [];
let log = "";
after(async () => {
  for (const server of servers) {
    if (server.exitCode !== null || server.signalCode !== null) continue;
    server.kill();
    await once(server, "exit");
  }
  rmSync(app, { recursive: true, force: true, maxRetries: 5 });
});

// Two servers start at once: a port is never given twice.
const given = new Set<number>();
async function freePort(): Promise<number> {
  const probe = createServer().listen(0, "localhost");
  await once(probe, "listening");
  const { port } = probe.address() as AddressInfo;
  probe.close();
  if (given.has(port)) return freePort();
  given.add(port);
  return port;
}

// `next start` of the built app, once it accepts connections.
async function serve(extra: Record<string, string>): Promise<number> {
  const port = await freePort();
  const server = spawn(process.execPath, [next, "start", "-H", "localhost", "-p", String(port)], {
    cwd: app,
    env: { ...env, AUTH_ALLOWED_HOSTS: `localhost:${port}`, ...extra },
  });
  servers.push(server);
  server.stdout?.on("data", (chunk) => (log += chunk));
  server.stderr?.on("data", (chunk) => (log += chunk));
  for (let attempt = 0; attempt < 100 && server.exitCode === null; attempt++) {
    // A file `public/` does not have: it runs neither the proxy nor a route.
    if (await fetch(`http://localhost:${port}/ready.txt`).then(() => true, () => false)) return port;
    await sleep(200);
  }
  assert.fail(`the server did not answer\n${log}`);
}

it("a Next.js app that imports the package builds and runs", { timeout: 300_000 }, async (t) => {
  cpSync(join(root, "test", "fixtures", "next-app"), app, { recursive: true });
  // The package as npm installs it: its package.json and `dist/`.
  const installed = join(app, "node_modules", "@moilolon", "auth");
  mkdirSync(installed, { recursive: true });
  cpSync(join(root, "package.json"), join(installed, "package.json"));
  cpSync(join(root, "dist"), join(installed, "dist"), { recursive: true });
  writeFileSync(join(app, "package.json"), JSON.stringify({ private: true, type: "module" }));
  writeFileSync(join(app, "next.config.mjs"), `export default { turbopack: { root: ${JSON.stringify(root)} } };\n`);

  const build = spawnSync(process.execPath, [next, "build"], { cwd: app, env, encoding: "utf8", timeout: 220_000 });
  assert.equal(build.status, 0, `${build.stdout}\n${build.stderr}`);

  // The build does not run `proxy.ts`; a request does, and reaches `redirect` in `requireRole`.
  const port = await serve({});
  const response = await fetch(`http://localhost:${port}/api/session`, { redirect: "manual" });
  assert.equal(response.status, 307, log);
  const location = new URL(response.headers.get("location") ?? "");
  assert.equal(location.origin + location.pathname, "https://moilolon.com/login", log);
  // `?next=` comes from the header the proxy sets.
  assert.equal(location.searchParams.get("next"), `http://localhost:${port}/api/session`, log);

  await Promise.all([unreachable(t), renewalHangs(t), signsOut(t)]);
});

// A Supabase on this machine that leaves every request unanswered until it is given keys.
async function unreachable(t: TestContext) {
  const key = await makeKey();
  const asked: string[] = [];
  let answers = false;
  let resets = 0;
  const supabase = createHttpServer((request, response) => {
    asked.push(request.url ?? "");
    if (resets > 0 && resets--) return void request.socket.destroy();
    if (answers) response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ keys: [key.jwk] }));
  }).listen(0, "127.0.0.1");
  await once(supabase, "listening");
  t.after(() => {
    supabase.closeAllConnections();
    supabase.close();
  });
  const port = await serve({ SUPABASE_URL: `http://127.0.0.1:${(supabase.address() as AddressInfo).port}` });
  const session = sessionCookie(await signToken(key, { user_role: "owner" }));
  // The ref of `127.0.0.1` is its first label.
  const cookie = `sb-127-auth-token=${session.value}`;
  const forged = { "x-moilolon-auth-unreachable": "1" };

  async function get(path: string, headers: Record<string, string> = {}, method = "GET") {
    asked.length = 0;
    const started = Date.now();
    const response = await fetch(`http://localhost:${port}${path}`, { method, headers: { cookie, ...headers }, redirect: "manual" });
    const body = response.status === 200 ? await response.json() : null;
    return { response, body, calls: asked.length, ms: Date.now() - started };
  }

  // The keys hang. With `proxy.ts`: one call and one time limit, for `requireRole` and `getSession`.
  for (const path of ["/api/session", "/api/who"]) {
    const result = await get(path);
    t.diagnostic(`keys hung, ${path}: ${result.ms} ms, ${result.calls} call(s)`);
    assert.equal(result.calls, 1, log);
    assert.ok(result.ms >= 4_900, `${result.ms} ms`);
    assert.equal(result.response.status, path === "/api/who" ? 200 : 307, log);
    assert.equal(result.body, null);
    assert.deepEqual(result.response.headers.getSetCookie(), []);
  }
  // The renewal and the keys both hang: with `proxy.ts` the two calls share one time limit and the
  // page adds none, or the sign-out's; without it they are one after the other.
  const expiring = await signToken(key, { user_role: "owner", exp: Math.floor(Date.now() / 1000) + 60 });
  const both = {
    cookie: `sb-127-auth-token=${sessionCookie(expiring, { expires_at: Math.floor(Date.now() / 1000) + 60 }).value}`,
  };
  const past = Math.floor(Date.now() / 1000) - 60;
  const expired = {
    cookie: `sb-127-auth-token=${sessionCookie(await signToken(key, { exp: past }), { expires_at: past }).value}`,
  };
  // At once, so the calls counted are those of the two.
  const signOut = `/api/session?next=${encodeURIComponent(`http://localhost:${port}/`)}`;
  const visits: [string, number, typeof both, string?][] = [
    ["/api/who", 1, both],
    ["/api/who", 1, expired],
    ["/api/direct", 2, both],
    [signOut, 2, both, "POST"],
    [signOut, 2, expired, "POST"],
  ];
  await Promise.all(visits.map(async ([path, limits, visitor, method]) => {
    const result = await get(path, visitor, method);
    const token = visitor === expired ? "expired" : "near expiry";
    t.diagnostic(`renewal and keys hung, ${method ? "sign-out" : path}, ${token}: ${result.ms} ms`);
    assert.ok(result.ms >= limits * 5_000 - 100, `${path}: ${result.ms} ms`);
    assert.equal(result.body, null);
    const removed = result.response.headers.getSetCookie().some((line) => line.startsWith("sb-127-auth-token=;"));
    assert.equal(removed, method === "POST");
  }));
  // Five renewals and five times the keys, one sign-out, and the renewal the sign-out with an
  // expired token tries again.
  assert.equal(asked.length, 12, asked.join(" "));
  assert.equal(asked.filter((url) => url.includes("/logout")).length, 1);
  // Without `proxy.ts` the page asks for itself, as before.
  const direct = await get("/api/direct");
  t.diagnostic(`keys hung, /api/direct: ${direct.ms} ms, ${direct.calls} call(s)`);
  assert.equal(direct.calls, 1, log);
  assert.equal(direct.body, null);
  // A forged header there only denies, and costs Supabase nothing, whatever the token.
  for (const visitor of [{}, both, expired]) {
    const denied = await get("/api/direct", { ...visitor, ...forged });
    assert.equal(denied.calls, 0, log);
    assert.equal(denied.body, null);
  }

  // Supabase answers: `proxy.ts` removes a forged header, and the page verifies the token itself.
  answers = true;
  // An instant network error in `proxy.ts` sets no header: the page asks again and gets the keys.
  resets = 1;
  const blip = await get("/api/who");
  assert.equal((blip.body as { role?: string } | null)?.role, "owner", log);
  assert.equal(blip.calls, 2, log);
  const allowed = await get("/api/who", forged);
  assert.equal((allowed.body as { role?: string } | null)?.role, "owner", log);
  assert.ok(allowed.calls > 0);
}

// A Supabase whose renewal never answers, while the keys and the data do. The access token has a
// minute left, so every client wants to renew it.
async function renewalHangs(t: TestContext) {
  const key = await makeKey();
  // The renewals asked for and the token of each data query, by the visit they belong to.
  const renewals: string[] = [];
  const queries: (string | undefined)[] = [];
  let renewed: (() => Promise<string>) | undefined;
  const supabase = createHttpServer(async (request, response) => {
    const answer = (body: unknown) => response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(body));
    const url = request.url ?? "";
    if (url.endsWith("/jwks.json")) return void answer({ keys: [key.jwk] });
    if (url.startsWith("/rest/v1/messages")) {
      queries.push(request.headers.authorization);
      return void answer([{ id: 1 }]);
    }
    let body = "";
    for await (const chunk of request) body += chunk;
    renewals.push(JSON.parse(body).refresh_token);
    if (!renewed) return;
    const user = { id: "11111111-1111-4111-8111-111111111111" };
    const expires_at = Math.floor(Date.now() / 1000) + 3600;
    answer({ access_token: await renewed(), refresh_token: "next", token_type: "bearer", expires_in: 3600, expires_at, user });
  }).listen(0, "127.0.0.1");
  await once(supabase, "listening");
  t.after(() => {
    supabase.closeAllConnections();
    supabase.close();
  });
  const port = await serve({ SUPABASE_URL: `http://127.0.0.1:${(supabase.address() as AddressInfo).port}` });
  const forged = { "x-moilolon-auth-skip-renewal": "1" };
  let visits = 0;

  // A visit with a token of its own, so that several can run at once.
  async function visitor(lifetime = 60, signer = key) {
    const exp = Math.floor(Date.now() / 1000) + lifetime;
    const refresh = `refresh-${++visits}`;
    const token = await signToken(signer, { user_role: "owner", exp, visit: visits }, key.kid);
    const cookie = `sb-127-auth-token=${sessionCookie(token, { expires_at: exp, refresh_token: refresh }).value}`;
    const get = async (path: string, headers: Record<string, string> = {}) => {
      const before = renewals.length;
      const started = Date.now();
      const response = await fetch(`http://localhost:${port}${path}`, { headers: { cookie, ...headers }, redirect: "manual" });
      const body = response.status === 200 ? ((await response.json()) as { role?: string; rows?: unknown[] } | null) : null;
      const ms = Date.now() - started;
      const asked = renewals.slice(before).filter((one) => one === refresh).length;
      return { status: response.status, body, ms, renewals: asked, cookies: response.headers.getSetCookie() };
    };
    return { get, asked: () => queries.filter((one) => one === `Bearer ${token}`).length };
  }

  // How many waits there were is told by the renewals, not by an upper bound of the time, which a
  // busy machine breaks.
  // [route, time limits it waits for]: with `proxy.ts`, one whatever the page creates; without it,
  // one per client, as each one asks for itself.
  const cases: [string, number][] = [["/api/who", 1], ["/api/data", 1], ["/api/direct", 1], ["/api/direct-data", 2]];
  // An expired token is no session after one time limit, on both kinds of route.
  const expired = ["/api/who", "/api/direct"].map(async (path) => {
    const result = await (await visitor(-60)).get(path);
    t.diagnostic(`renewal of an expired token hung, ${path}: ${result.ms} ms, ${result.renewals} renewal(s)`);
    assert.equal(result.body, null);
    assert.equal(result.renewals, 1, log);
    assert.ok(result.ms >= 4_900, `${path}: ${result.ms} ms`);
    assert.deepEqual(result.cookies, []);
  });
  await Promise.all([...expired, ...cases.map(async ([path, limits]) => {
    const { get, asked } = await visitor();
    const result = await get(path);
    t.diagnostic(`renewal hung, ${path}: ${result.ms} ms, ${result.renewals} renewal(s)`);
    assert.equal(result.status, 200, log);
    assert.equal(result.body?.role, "owner", log);
    assert.equal(result.renewals, limits, log);
    assert.ok(result.ms >= limits * 5_000 - 100, `${path}: ${result.ms} ms`);
    // The data is asked for with the token the visitor came with, and the cookie stays.
    if (path.endsWith("data")) {
      assert.deepEqual(result.body?.rows, [{ id: 1 }]);
      assert.equal(asked(), 1);
    }
    assert.deepEqual(result.cookies, []);
    // The next request tries the renewal again: the signal lasts one request.
    if (path === "/api/data") assert.equal((await get(path)).renewals, 1);
  })]);

  // A forged header without `proxy.ts`: a valid token is used without being renewed, and nothing else.
  const valid = await (await visitor()).get("/api/direct-data", forged);
  assert.equal(valid.body?.role, "owner", log);
  assert.equal(valid.renewals, 0);
  assert.deepEqual(valid.cookies, []);
  for (const [lifetime, signer] of [[-60, key], [60, await makeKey()]] as const) {
    const denied = await (await visitor(lifetime, signer)).get("/api/direct", forged);
    assert.equal(denied.body, null);
    assert.equal(denied.renewals, 0);
  }

  // With `proxy.ts` it is removed: the token is renewed, and one signed by another key is no session.
  renewed = () => signToken(key, { user_role: "owner" });
  const again = await (await visitor()).get("/api/who", forged);
  assert.equal(again.body?.role, "owner", log);
  assert.equal(again.renewals, 1);
  assert.ok(again.cookies.some((line) => line.startsWith("sb-127-auth-token=base64-")));
  assert.equal((await (await visitor(3600, await makeKey())).get("/api/who", forged)).body, null);
}

// A sign-out in a route that also writes through `cookies()`, with a domain: what Next.js sends.
async function signsOut(t: TestContext) {
  const key = await makeKey();
  let renewals = 0;
  // The renewed session needs chunks, and the one the visitor brings is one cookie.
  const user = { id: "11111111-1111-4111-8111-111111111111", user_metadata: { text: "x".repeat(4000) } };
  const supabase = createHttpServer(async (request, response) => {
    const url = request.url ?? "";
    const answer = (body: unknown) => response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(body));
    if (url.endsWith("/jwks.json")) return void answer({ keys: [key.jwk] });
    if (url.includes("/logout")) return void response.writeHead(204).end();
    // A refresh token is good once: the client of the route cannot renew what `getSession` did.
    if (renewals++ > 0) return void response.writeHead(400).end('{"code":"refresh_token_already_used"}');
    const expires_at = Math.floor(Date.now() / 1000) + 3600;
    const access_token = await signToken(key, { user_role: "owner" });
    answer({ access_token, refresh_token: "next", token_type: "bearer", expires_in: 3600, expires_at, user });
  }).listen(0, "127.0.0.1");
  await once(supabase, "listening");
  t.after(() => {
    supabase.closeAllConnections();
    supabase.close();
  });
  const SUPABASE_URL = `http://127.0.0.1:${(supabase.address() as AddressInfo).port}`;
  const port = await serve({ SUPABASE_URL, AUTH_COOKIE_DOMAIN: ".example.com" });
  const name = "sb-127-auth-token";
  const past = Math.floor(Date.now() / 1000) - 60;
  const visit = async (path: string, expires_at: number) => {
    const { value } = sessionCookie(await signToken(key, { exp: expires_at }), { expires_at });
    const response = await fetch(`http://localhost:${port}${path}`, { method: "POST", headers: { cookie: `${name}=${value}` } });
    assert.equal(response.status, 200, log);
    return response.headers.getSetCookie();
  };
  const ofSession = (lines: string[]) => lines.filter((line) => line.startsWith(name));
  const assertRemovals = (lines: string[]) => {
    for (const line of ofSession(lines)) assert.match(line, /^[^=]+=;.*Expires=Thu, 01 Jan 1970/i);
  };

  // Only the response: both removals, the one of the host alone first, and the route's own cookie.
  const plain = await visit("/api/sign-out", past + 3660);
  assertRemovals(plain);
  assert.deepEqual(ofSession(plain).map((line) => /Domain=\.example\.com/i.test(line)), [false, true]);
  assert.ok(plain.some((line) => line.startsWith("marker=1")));

  // `getSession` renews through `cookies()` first, into chunks that the response does not have.
  // Next.js merges both and keeps one line per name, which has to be the removal with the domain.
  const mixed = await visit("/api/sign-out?read=1", past);
  assertRemovals(mixed);
  assert.deepEqual(ofSession(mixed).map((line) => line.split("=")[0]).sort(), [name, `${name}.0`, `${name}.1`]);
  for (const line of ofSession(mixed)) assert.match(line, /Domain=\.example\.com/i);

  // `createClient` signs out through `cookies()`, which keeps one cookie per name.
  const jar = await visit("/api/sign-out?jar=1", past + 3660);
  assertRemovals(jar);
  assert.deepEqual(ofSession(jar).map((line) => /Domain=\.example\.com/i.test(line)), [true]);
}
