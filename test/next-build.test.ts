// Builds and starts a small Next.js app that imports the package as a site does: what Node
// accepts is not always what Turbopack does. `npm test` builds `dist/` before this runs.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createServer, type AddressInfo } from "node:net";
import { join } from "node:path";
import { after, it } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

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

let server: ReturnType<typeof spawn> | undefined;
after(async () => {
  if (server && server.exitCode === null && server.signalCode === null) {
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

it("a Next.js app that imports the package builds and runs", { timeout: 300_000 }, async () => {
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
  const port = await freePort();
  server = spawn(process.execPath, [next, "start", "-H", "localhost", "-p", String(port)], {
    cwd: app,
    env: { ...env, AUTH_ALLOWED_HOSTS: `localhost:${port}` },
  });
  let log = "";
  server.stdout?.on("data", (chunk) => (log += chunk));
  server.stderr?.on("data", (chunk) => (log += chunk));
  let response: Response | undefined;
  for (let attempt = 0; attempt < 100 && !response && server.exitCode === null; attempt++) {
    response = await fetch(`http://localhost:${port}/api/session`, { redirect: "manual" }).catch(() => undefined);
    if (!response) await sleep(200);
  }
  assert.ok(response, `the server did not answer\n${log}`);
  assert.equal(response.status, 307, log);
  const location = new URL(response.headers.get("location") ?? "");
  assert.equal(location.origin + location.pathname, "https://moilolon.com/login", log);
  // `?next=` comes from the header the proxy sets.
  assert.equal(location.searchParams.get("next"), `http://localhost:${port}/api/session`, log);
});
