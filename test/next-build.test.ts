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

async function freePort(): Promise<number> {
  const probe = createServer().listen(0, "localhost");
  await once(probe, "listening");
  const { port } = probe.address() as AddressInfo;
  probe.close();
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

  await unreachable(t);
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

  async function get(path: string, headers: Record<string, string> = {}) {
    asked.length = 0;
    const started = Date.now();
    const response = await fetch(`http://localhost:${port}${path}`, { headers: { cookie, ...headers }, redirect: "manual" });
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
  // Without `proxy.ts` the page asks for itself, as before.
  const direct = await get("/api/direct");
  assert.equal(direct.calls, 1, log);
  assert.equal(direct.body, null);
  // A forged header there only denies, and costs Supabase nothing.
  const denied = await get("/api/direct", forged);
  assert.equal(denied.calls, 0, log);
  assert.equal(denied.body, null);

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
