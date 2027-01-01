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
import { browserJar, makeKey, nameOf, sessionCookie, signToken } from "./helpers.ts";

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

  // The rules a site takes from the package, with nobody signed in. A `proxy.ts` that asks who is visiting sends the
  // visitor of a private page to the sign-in, with the page asked for.
  const site = `http://localhost:${port}`;
  const login = (next: string) => `https://moilolon.com/login?next=${encodeURIComponent(next)}`;
  const gate = await fetch(`${site}/api/gate?x=1`, { redirect: "manual" });
  assert.equal(gate.status, 307, log);
  assert.equal(gate.headers.get("location"), login(`${site}/api/gate?x=1`), log);
  // A route: who is visiting, the options of a cookie of its own, who may read the answer and where the sign-in is.
  for (const [origin, next] of [[site, `${site}/x`], ["https://evil.example", "https://evil.example/x"]] as const) {
    const rules = await fetch(`${site}/api/rules?next=${encodeURIComponent(next)}`, { headers: { origin } });
    assert.equal(rules.status, 200, log);
    assert.deepEqual(await rules.json(), {
      visitor: null,
      unknown: false,
      options: { path: "/", secure: true, sameSite: "lax", maxAge: 400 * 24 * 60 * 60 },
      origin: origin === site ? site : null,
      login: origin === site ? login(next) : "https://moilolon.com/login",
      noAccess: "https://moilolon.com/no-access",
      nobody: [true, false],
    }, log);
    // With no `AUTH_COOKIE_DOMAIN` a cookie of the site has one removal: it is the only one there is.
    assert.deepEqual(rules.headers.getSetCookie().map(attributes), [
      attributes("mark=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; SameSite=lax"),
      attributes("next=; Path=/auth; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; Secure; HttpOnly; SameSite=lax"),
    ], log);
  }

  await Promise.all([unreachable(t), renewalHangs(t), signsOut(t)]);
});

// A `Set-Cookie` line by its parts, whatever their order and case: Next.js writes it again when it merges the
// cookies of the response with those written through `cookies()`. The name keeps its space.
const attributes = (line: string) => {
  const [pair = "", ...rest] = line.split("; ");
  return [pair, ...rest.map((one) => one.toLowerCase()).sort()];
};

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

  // The keys hang. With `proxy.ts`: one call and one time limit, for `requireRole` and
  // `getSession`.
  for (const path of ["/api/session", "/api/who"]) {
    const result = await get(path);
    t.diagnostic(`keys hung, ${path}: ${result.ms} ms, ${result.calls} call(s)`);
    assert.equal(result.calls, 1, log);
    assert.ok(result.ms >= 4_900, `${result.ms} ms`);
    assert.equal(result.response.status, path === "/api/who" ? 200 : 307, log);
    assert.equal(result.body, null);
    assert.deepEqual(result.response.headers.getSetCookie(), []);
  }
  // So it is for a `proxy.ts` that asks who is visiting (`sessionOf`) and for a route that tells nobody from unknown
  // (`getVisitor`): the keys are asked for once for each request, and nothing again. The first is sent to the sign-in,
  // and the second says that Supabase did not say; the session cookie stays in both.
  asked.length = 0;
  const hung = Date.now();
  const [gated, unknown] = await Promise.all(["/api/gate", "/api/rules"].map((path) =>
    fetch(`http://localhost:${port}${path}`, { headers: { cookie }, redirect: "manual" })));
  t.diagnostic(`keys hung, /api/gate and /api/rules at once: ${Date.now() - hung} ms, ${asked.length} call(s)`);
  assert.ok(Date.now() - hung >= 4_900, log);
  assert.equal(asked.length, 2, log);
  assert.equal(gated!.status, 307, log);
  assert.equal(gated!.headers.get("location"), `https://moilolon.com/login?next=${encodeURIComponent(`http://localhost:${port}/api/gate`)}`, log);
  assert.deepEqual(gated!.headers.getSetCookie(), []);
  assert.equal(unknown!.status, 200, log);
  const said = (await unknown!.json()) as { visitor: unknown; unknown: boolean };
  assert.deepEqual([said.visitor, said.unknown], ["unknown", true], log);
  assert.deepEqual(unknown!.headers.getSetCookie().map((line) => line.split("=")[0]), ["mark", "next"], log);
  // The renewal and the keys both hang: the two calls share one time limit, with `proxy.ts` or without
  // it. With it the page adds none, or the sign-out's.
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
    // With a token still good, what verifies it has a time of its own once the renewal has hung.
    ["/api/who", 2, both],
    ["/api/who", 1, expired],
    ["/api/direct", 2, both],
    [signOut, 3, both, "POST"],
    [signOut, 2, expired, "POST"],
  ];
  // A sign-out from three sessions, one of them forged as the renewal of another: every call waits
  // at the same time, so it takes what it takes from one.
  const [, payload] = (await signToken(key, { session_id: "a" })).split(".");
  const three = [
    sessionCookie(`forged.${payload}.signature`, { refresh_token: "forged" }),
    sessionCookie(await signToken(key, { exp: past, session_id: "a" }), { expires_at: past }),
    sessionCookie(await signToken(key, { session_id: "b" }), { refresh_token: "refresh-b" }),
  ].map(({ value }) => `sb-127-auth-token=${value}`).join("; ");
  const fromThree = ([["/api/sign-out", 1], [signOut, 2]] as const).map(async ([path, limits]) => {
    // The first request to a route loads its code, which may take seconds and is not what is measured.
    const loading = Date.now();
    await fetch(`http://localhost:${port}${path}`, { method: "POST", redirect: "manual" });
    t.diagnostic(`${path.split("?")[0]}, the first request: ${Date.now() - loading} ms`);
    const started = Date.now();
    const response = await fetch(`http://localhost:${port}${path}`, { method: "POST", headers: { cookie: three }, redirect: "manual" });
    const ms = Date.now() - started;
    t.diagnostic(`everything hung, sign-out from three sessions, ${path.split("?")[0]}: ${ms} ms`);
    assert.ok(ms >= limits * 5_000 - 100 && ms < (limits + 1) * 5_000, `${path}: ${ms} ms`);
    assert.ok(response.headers.getSetCookie().some((line) => line.startsWith("sb-127-auth-token=;")));
  });
  await Promise.all([...fromThree, ...visits.map(async ([path, limits, visitor, method]) => {
    const result = await get(path, visitor, method);
    const token = visitor === expired ? "expired" : "near expiry";
    t.diagnostic(`renewal and keys hung, ${method ? "sign-out" : path}, ${token}: ${result.ms} ms`);
    assert.ok(result.ms >= limits * 5_000 - 100 && result.ms < (limits + 1) * 5_000, `${path}: ${result.ms} ms`);
    assert.equal(result.body, null);
    const removed = result.response.headers.getSetCookie().some((line) => line.startsWith("sb-127-auth-token=;"));
    assert.equal(removed, method === "POST");
  })]);
  // Five renewals and five times the keys, one sign-out, and the renewal the sign-out with an
  // expired token tries again. Of the three sessions, two sign-outs and a renewal in each route,
  // and the keys in the one with `proxy.ts`: once, also to know which one to read. And the keys once more for each of the
  // three with a token still good, with their own time.
  assert.equal(asked.length, 12 + 7 + 3, asked.join(" "));
  assert.equal(asked.filter((url) => url.includes("/logout")).length, 1 + 4);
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
  // And so do the new ones: the owner enters the private page, and the route knows who it is, with its own client too.
  type Rules = { visitor: { role?: string } | string | null; again?: { role?: string } | string | null; unknown: boolean } | null;
  const roleOf = (visitor: { role?: string } | string | null | undefined) => (typeof visitor === "object" ? visitor?.role : visitor);
  const entered = await get("/api/gate", forged);
  assert.equal(entered.response.status, 200, log);
  assert.equal(roleOf((entered.body as Rules)?.visitor), "owner", log);
  const known = (await get("/api/rules?again=1", forged)).body as Rules;
  assert.deepEqual([roleOf(known?.visitor), roleOf(known?.again), known?.unknown], ["owner", "owner", false], log);
  // Whoever is signed in and is no owner is sent to «no access», not to the sign-in.
  const viewer = { cookie: `sb-127-auth-token=${sessionCookie(await signToken(key, { user_role: "viewer" })).value}` };
  const refused = await get("/api/gate", viewer);
  assert.equal(refused.response.status, 307, log);
  assert.equal(refused.response.headers.get("location"), "https://moilolon.com/no-access", log);
}

// A Supabase whose renewal never answers, while the keys and the data do. The access token has a
// minute left, so every client wants to renew it.
async function renewalHangs(t: TestContext) {
  const key = await makeKey();
  // The renewals asked for and the token of each data query, by the visit they belong to.
  const renewals: string[] = [];
  const queries: (string | undefined)[] = [];
  let renewed: (() => Promise<string>) | undefined;
  let isRefused = false;
  let keysGiven = 0;
  const supabase = createHttpServer(async (request, response) => {
    const answer = (body: unknown) => response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(body));
    const url = request.url ?? "";
    if (url.endsWith("/jwks.json")) return void answer({ keys: [key.jwk] }).on("finish", () => keysGiven++);
    if (url.startsWith("/rest/v1/messages")) {
      queries.push(request.headers.authorization);
      return void answer([{ id: 1 }]);
    }
    let body = "";
    for await (const chunk of request) body += chunk;
    renewals.push(JSON.parse(body).refresh_token);
    if (isRefused) {
      await sleep(1_000);
      return void response.writeHead(403, { "content-type": "application/json" }).end('{"code":"unknown","message":"This account may not sign in"}');
    }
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
    const token = await signToken(signer, { user_role: "owner", exp, session_id: `s${visits}` }, key.kid);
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
  const withExpired = async (path: string) => {
    const result = await (await visitor(-60)).get(path);
    t.diagnostic(`renewal of an expired token hung, ${path}: ${result.ms} ms, ${result.renewals} renewal(s)`);
    assert.equal(result.body, null);
    assert.equal(result.renewals, 1, log);
    assert.ok(result.ms >= 4_900, `${path}: ${result.ms} ms`);
    assert.deepEqual(result.cookies, []);
  };
  // The one without `proxy.ts` goes first, and the rest when the server has the keys that one asked for: their
  // renewals do not ask for them again, and the package has to verify a token with those.
  const first = withExpired("/api/direct");
  for (let i = 0; i < 500 && !(keysGiven && renewals.length); i++) await sleep(20);
  assert.ok(keysGiven && renewals.length, log);
  await sleep(500);
  await Promise.all([first, withExpired("/api/who"), ...cases.map(async ([path, limits]) => {
    const { get, asked } = await visitor();
    const result = await get(path);
    t.diagnostic(`renewal hung, ${path}: ${result.ms} ms, ${result.renewals} renewal(s)`);
    assert.equal(result.status, 200, log);
    assert.equal(result.body?.role, "owner", log);
    assert.equal(result.renewals, limits, log);
    assert.ok(result.ms >= limits * 5_000 - 100 && result.ms < (limits + 1) * 5_000, `${path}: ${result.ms} ms`);
    // The data is asked for with the token the visitor came with, and the cookie stays.
    if (path.endsWith("data")) {
      assert.deepEqual(result.body?.rows, [{ id: 1 }]);
      assert.equal(asked(), 1);
    }
    assert.deepEqual(result.cookies, []);
    // The next request tries the renewal again: the signal lasts one request.
    if (path === "/api/data") assert.equal((await get(path)).renewals, 1);
  })]);

  // A forged header without `proxy.ts`: a valid token is used without being renewed, and nothing
  // else.
  const valid = await (await visitor()).get("/api/direct-data", forged);
  assert.equal(valid.body?.role, "owner", log);
  assert.equal(valid.renewals, 0);
  assert.deepEqual(valid.cookies, []);
  for (const [lifetime, signer] of [[-60, key], [60, await makeKey()]] as const) {
    const denied = await (await visitor(lifetime, signer)).get("/api/direct", forged);
    assert.equal(denied.body, null);
    assert.equal(denied.renewals, 0);
  }

  // With `proxy.ts` it is removed: the token is renewed, and one signed by another key is no
  // session.
  renewed = () => signToken(key, { user_role: "owner" });
  const again = await (await visitor()).get("/api/who", forged);
  assert.equal(again.body?.role, "owner", log);
  assert.equal(again.renewals, 1);
  assert.ok(again.cookies.some((line) => line.startsWith("sb-127-auth-token=base64-")));
  assert.equal((await (await visitor(3600, await makeKey())).get("/api/who", forged)).body, null);

  // Refused, not hung: with `proxy.ts` and a token still good it is asked for once, whatever the page creates; without it,
  // once per client. With a token that has run out the page asks again.
  isRefused = true;
  const refusals: [string, number, number][] = [["/api/who", 60, 1], ["/api/data", 60, 1], ["/api/direct-data", 60, 2], ["/api/who", -60, 2], ["/api/direct", -60, 1]];
  await Promise.all(refusals.map(async ([path, lifetime, times]) => {
    const result = await (await visitor(lifetime)).get(path);
    t.diagnostic(`renewal refused after 1 s, ${path}, ${lifetime} s left: ${result.ms} ms, ${result.renewals} renewal(s)`);
    assert.equal(result.renewals, times, log);
    assert.equal(result.body?.role, lifetime > 0 ? "owner" : undefined, log);
    assert.deepEqual(result.cookies, []);
  }));
  // Nobody can send that answer through `proxy.ts`.
  isRefused = false;
  const told = await (await visitor()).get("/api/who", { "x-moilolon-auth-refused": "1" });
  assert.equal(told.renewals, 1);
  assert.ok(told.cookies.some((line) => line.startsWith("sb-127-auth-token=base64-")));
}

// A sign-out with a domain, in routes that also write on the response or through `cookies()`: what
// Next.js sends, and what is revoked at Supabase.
async function signsOut(t: TestContext) {
  const key = await makeKey();
  // The renewed session needs chunks, and the one the visitor brings is one cookie.
  const user = { id: "11111111-1111-4111-8111-111111111111", user_metadata: { text: "x".repeat(4000) } };
  // The refresh tokens that are good, each once, and the `session_id` of the tokens revoked.
  const good = new Map<string, string>();
  const revoked: string[] = [];
  const over = new Set<string>(); // The sessions that never were good.
  const supabase = createHttpServer(async (request, response) => {
    const url = request.url ?? "";
    const claims = () => JSON.parse(Buffer.from(request.headers.authorization?.split(".")[1] ?? "", "base64url").toString());
    const answer = (body: unknown) => response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(body));
    if (url.endsWith("/jwks.json")) return void answer({ keys: [key.jwk] });
    if (url.includes("/logout")) {
      const { session_id, renewed } = claims();
      revoked.push(`${session_id}${renewed ? " renewed" : ""}`);
      return void response.writeHead(204).end();
    }
    if (url.endsWith("/user")) {
      const { session_id: id } = claims();
      if (over.has(id) || revoked.some((one) => one.split(" ")[0] === id)) return void response.writeHead(403).end('{"error_code":"session_not_found"}');
      return void answer({ id });
    }
    let body = "";
    for await (const chunk of request) body += chunk;
    const { refresh_token } = JSON.parse(body);
    const session_id = good.get(refresh_token);
    good.delete(refresh_token);
    if (!session_id) return void response.writeHead(400).end('{"code":"refresh_token_already_used"}');
    const expires_at = Math.floor(Date.now() / 1000) + 3600;
    const access_token = await signToken(key, { user_role: "owner", session_id, renewed: true });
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
  let sessions = 0;
  // The `Set-Cookie` line of a session that is valid at Supabase, or of one that is not.
  const session = async (lifetime: number, valid = true, domain = "", user = {}) => {
    const id = `session-${++sessions}`;
    const expires_at = Math.floor(Date.now() / 1000) + lifetime;
    if (valid) good.set(`refresh-${id}`, id);
    else over.add(id);
    const token = await signToken(key, { exp: expires_at, session_id: id });
    const { value } = sessionCookie(token, { expires_at, refresh_token: `refresh-${id}`, user });
    const chunks = value.length > 3180 ? (value.match(/.{1,3180}/g) ?? []) : [];
    return {
      id,
      line: `${name}=${value}; Path=/${domain}`,
      chunks: chunks.map((chunk, i) => `${name}.${i}=${chunk}; Path=/${domain}`),
    };
  };
  // The session cookies the browser still has after the last visit.
  let left: string[] = [];
  const visit = async (t: TestContext, path: string, brought: string[]) => {
    revoked.length = 0;
    const jar = browserJar("www.example.com");
    jar.receive(brought);
    const response = await fetch(`http://localhost:${port}${path}`, { method: "POST", headers: { cookie: jar.header() }, redirect: "manual" });
    assert.ok(response.status < 400, log);
    const lines = response.headers.getSetCookie();
    for (const line of lines) t.diagnostic(line.length > 200 ? `${line.slice(0, 40)}...` : line);
    jar.receive(lines);
    left = jar.names().filter((one) => one.startsWith(name));
    return lines;
  };
  // For each name, one removal of the cookie of the host alone and one of the cookie of the domain. A renewal on
  // the way may have kept a copy: none is left either.
  const assertBoth = (lines: string[], names: string[]) => {
    assert.deepEqual(left, []);
    const ofSession = lines.filter((line) => line.startsWith(name) && !/^[^=]+-(signed-out|kept-\w+) ?=/.test(line));
    assert.deepEqual([...new Set(ofSession.map(nameOf))].sort(), names);
    for (const one of names) {
      const removals = ofSession.filter((line) => nameOf(line) === one);
      for (const line of removals) assert.match(line, /^[^=]+=;.*Expires=Thu, 01 Jan 1970/i);
      assert.deepEqual(removals.map((line) => /Domain=\.example\.com/i.test(line)).sort(), [false, true], one);
    }
  };
  const chunks = [`${name}.0`, `${name}.1`];

  const domain = "; Domain=.example.com";
  const next = encodeURIComponent(`http://localhost:${port}/`);

  // One after the other: they share the Supabase.
  await t.test("a sign-out with nothing else on the response removes both cookies", async (t) => {
    const { id, line } = await session(3600);
    const lines = await visit(t, "/api/sign-out", [line]);
    assertBoth(lines, [name]);
    assert.ok(lines.some((one) => one.startsWith("marker=1")));
    assert.deepEqual(revoked, [id]);
  });

  await t.test("a sign-out in a route that writes through cookies() removes both cookies", async (t) => {
    // Next.js merges what is on the response and what was written there, by name.
    assertBoth(await visit(t, "/api/sign-out?write=1", [(await session(3600)).line]), [name]);
  });

  await t.test("a sign-out removes both cookies of a name already on the response", async (t) => {
    // Another client of the route renews onto the response first.
    const { id, line } = await session(-60);
    assertBoth(await visit(t, "/api/sign-out?twice=1", [line]), [name, ...chunks]);
    assert.deepEqual(revoked, [`${id} renewed`]);
  });

  await t.test("a sign-out through cookies() removes both cookies", async (t) => {
    assertBoth(await visit(t, "/api/sign-out?jar=1", [(await session(3600)).line]), [name]);
  });

  await t.test("a sign-out revokes the session getSession renewed through cookies()", async (t) => {
    // Into chunks that the response does not have. The refresh token the visitor brought is spent.
    const { id, line } = await session(-60);
    const lines = await visit(t, "/api/sign-out?read=1", [line]);
    assert.deepEqual(revoked, [`${id} renewed`]);
    assertBoth(lines, [name, ...chunks]);
  });

  // `/api/session` has `proxy.ts`, which only reads the last session: it renews that one, or
  // removes it when Supabase refuses it.
  for (const path of ["/api/sign-out", "/api/sign-out?jar=1", `/api/session?next=${next}`]) {
    for (const [first, second] of [[true, true], [true, false], [false, true]] as const) {
      const what = `${first ? "live" : "dead"} and ${second ? "live" : "dead"}, ${path.split("?next")[0]}`;
      await t.test(`a sign-out revokes every live session of two: ${what}`, async (t) => {
        const a = await session(first ? 3600 : -60, first);
        const b = await session(-60, second, domain);
        await visit(t, path, [a.line, b.line]);
        const live = [...(first ? [a.id] : []), ...(second ? [`${b.id} renewed`] : [])];
        assert.deepEqual([...revoked].sort(), live.sort());
        assert.deepEqual(left, []);
      });
    }
    // One whole and one in chunks: no name comes twice, and `proxy.ts` reads the whole one.
    for (const first of [true, false]) {
      const what = `${first ? "expired" : "dead"} in one cookie and live in chunks, ${path.split("?next")[0]}`;
      await t.test(`a sign-out revokes every live session of two: ${what}`, async (t) => {
        const a = await session(-60, first);
        const b = await session(3600, true, domain, user);
        assert.equal(b.chunks.length, 2);
        await visit(t, path, [a.line, ...b.chunks]);
        // Sessions, not calls: this Supabase answers the same to one that is over.
        assert.deepEqual([...new Set(revoked)].sort(), [...(first ? [`${a.id} renewed`] : []), b.id].sort());
        assert.deepEqual(left, []);
      });
    }
  }
  // A cookie of the site's own, shared as the session is (`sharedCookieOptions`, `removeCookie`).
  for (const query of ["", "?write=1"]) {
    const what = query ? "in a route that also writes through cookies()" : "with nothing else on the response";
    await t.test(`a site removes a cookie of its own, of the host alone and of the domain, ${what}`, async () => {
      const jar = browserJar("www.example.com");
      jar.receive(["mark=old; Path=/", `mark=1; Path=/${domain}`, "next=/x; Path=/auth", `next=/x; Path=/auth${domain}`, "other=0; Path=/"]);
      const lines = (await fetch(`http://localhost:${port}/api/rules${query}`)).headers.getSetCookie();
      // Next.js drops a `Max-Age` of 0 when it merges with `cookies()`: the removal then stands by its `Expires`.
      const age = query ? "" : "Max-Age=0; ";
      const gone = (name: string, path: string, rest: string) => attributes(`${name}=; Path=${path}; Expires=Thu, 01 Jan 1970 00:00:00 GMT; ${age}${rest}SameSite=lax`);
      assert.deepEqual(lines.filter((line) => /^(mark|next) ?=/.test(line)).map(attributes).sort(), [
        gone("mark ", "/", "Secure; "),
        gone("mark", "/", "Domain=.example.com; Secure; "),
        gone("next ", "/auth", "Secure; HttpOnly; "),
        gone("next", "/auth", "Domain=.example.com; Secure; HttpOnly; "),
      ].sort(), log);
      assert.equal(lines.some((line) => line.startsWith("other=1")), query !== "", log);
      jar.receive(lines);
      assert.deepEqual(jar.entries().map(([name, value]) => `${name}=${value}`), [`other www.example.com /=${query ? 1 : 0}`]);
    });
  }
  await t.test("a site writes a cookie of its own for the domain, as the session cookie but for httpOnly", async () => {
    const lines = (await fetch(`http://localhost:${port}/api/rules?set=1`)).headers.getSetCookie();
    const written = lines.filter((line) => line.startsWith("mark=")).map((line) => attributes(line.replace(/Expires=[^;]+; /, "")));
    assert.deepEqual(written, [attributes(`mark=1; Path=/; Max-Age=${400 * 24 * 60 * 60}; Domain=.example.com; Secure; SameSite=lax`)], log);
  });

  // `/api/who` has `proxy.ts` and `/api/direct` writes through `cookies()`: the two only read.
  for (const page of ["/api/who", "/api/direct"]) {
    for (const renews of [true, false]) {
      const what = renews ? "ends the other session when it renews one, and keeps a copy of that one" : "goes on with the other session of that person when the one it reads is over";
      await t.test(`${page} ${what}`, async (t) => {
        const a = await session(3600, true, domain, user);
        const b = await session(-60, renews, domain);
        revoked.length = 0;
        const jar = browserJar("www.example.com");
        jar.receive([...a.chunks, b.line]);
        const headers = () => ({ headers: { cookie: jar.header() } });
        const response = await fetch(`http://localhost:${port}${page}`, headers());
        jar.receive(response.headers.getSetCookie());
        assert.equal(jar.names().filter((one) => /-kept-[0-9a-f]{16} /.test(one)).length, renews ? 1 : 2);
        assert.deepEqual(revoked.splice(0), renews ? [a.id] : []);
        const answer = await fetch(`http://localhost:${port}/api/sign-out`, { method: "POST", ...headers() });
        jar.receive(answer.headers.getSetCookie());
        assert.deepEqual(revoked, [renews ? `${b.id} renewed` : a.id]);
        assert.deepEqual(jar.names().filter((one) => one.startsWith(name)), []);
      });
    }
  }
}
