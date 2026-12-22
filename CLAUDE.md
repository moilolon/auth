# Auth

The npm package `@moilolon/auth`: the session the Next.js sites under `moilolon.com` share
(home, dashboard and the ones that come later). It is a library with no interface and no site of
its own; the sign-in pages live in `moilolon/home`, and the tables, the list of who may sign in
and the Supabase settings, in its `supabase/` folder.

`README.md` is the cover for visitors, laid out like every moilolon repo: *What this is*, *What
it includes*, *How it works*, *Configuration*, *Getting started* and the shared footer; any other
section is the repo's own. The details below are for Claude. `docs/plan.md` is the build plan:
ground rules, environment, shape, how a phase is proven and merged, spikes, phases and task
graph (`.claude/rules/orchestration.md` has the roles and the process).

## Structure

- `src/` is the package and `test/` its tests. What each piece does and the variables a site sets
  are in the README (*What it includes*, *Configuration*): that table is the contract, and a
  change to it changes every site that installs the package.
- The package holds no key and knows no table. It never clears a session because a renewal
  failed on a rate limit (429) or on the network: only a token Supabase calls invalid does.
- **Compiled, not sources.** It publishes `dist/` (JavaScript as ES modules, with `.d.ts`),
  built by `tsc` in `prepack`. Sources would make every site list it in `transpilePackages` and
  compile TypeScript from `node_modules`, and Node refuses to type-strip files there. Source
  imports end in `.ts` (`rewriteRelativeImportExtensions` turns them into `.js`), and imports of
  `next/...` end in `.js` because `next` has no `exports` map (except `next/navigation`: Turbopack
  cannot build it with the extension, so it is the subpath import `#next/navigation` of
  `package.json`, which drops it under `react-server`; `test/next-build.test.ts` builds and starts
  `test/fixtures/next-app`). TypeScript is limited to syntax
  Node can strip (`erasableSyntaxOnly`), so the tests run the sources directly.
- **`npm test`** is the whole check: `tsc` on `src/` and `test/`, the build, and `node --test`
  (`node:test`, tests in TypeScript). No network: Supabase is a fake `fetch` that serves the
  signing keys and answers the token endpoint, and the tokens are signed in the test with a key
  made there. `checks.yml` is the workbench template, unchanged: it runs `npm ci` and `npm test`.
- **Layout.** The logic takes what it needs as arguments and does not import `next`:
  `config.ts` (the environment), `cookies.ts` (cookie options), `client.ts` (the Supabase client
  and the refresh guard), `session.ts` (`getClaims`, `requireRoleWith`, the redirects),
  `safe-next.ts`, `matcher.ts`. Only `next.ts` imports Next.js (`cookies()`, `headers()`,
  `redirect`, `NextResponse`) and binds the rest to a request.
- **The refresh guard** (`client.ts`): `@supabase/ssr` clears the cookie when supabase-js drops
  the session, and supabase-js drops it after a 429 (spike S2). The client wraps `fetch`: a
  refresh that answers 429 or 5xx, or throws, is recorded, and from then on its cookie removals
  are not written. A network error or 5xx is also turned into a final 429, because supabase-js
  would otherwise retry for up to 30 s. A refresh Supabase rejects (400/401,
  `refresh_token_not_found`…) still clears. **A sign-out always clears:** `createSessionClient`
  wraps `client.auth.signOut`, so that whatever the sign-out did (with an expired token it
  refreshes first, and that refresh may get a 429, a 5xx or the network, with scope `global` or
  `local`), the session cookies (`sb-<ref>-auth-token` and its chunks, only of the project of
  `SUPABASE_URL`) are removed afterwards, written past the guard: the ones the request brought and
  the ones this client wrote, since a session renewed on the way may go from one cookie to chunks
  or back. Sites keep calling `client.auth.signOut()`; there is no separate helper. It removes the
  PKCE verifier cookies too (not with scope `others`); a sign-in callback removes them with
  `clearVerifiers`. Both remove only the verifiers of the project of `SUPABASE_URL`. When Supabase
  rejects a session, supabase-js removes them in several writes (each `-flow-<id>-code-verifier`,
  their index `-flows-code-verifier`, then the rest with the session): `updateSession` builds the
  response again on each one, so it carries over what the earlier ones wrote. The same wrapper
  cuts `provider_token` and `provider_refresh_token` from the token endpoint's answers, so the
  GitHub token never reaches the cookie.
- **Time limit** (`client.ts`, `AUTH_TIMEOUT_MS`, 5 s): the signing keys, the refresh, `GET
  /auth/v1/user` and the sign-out fail after it, body included (a sign-out that fails still clears
  the cookies: see above; but without an answer the refresh token may stay valid at Supabase until
  it expires). A refresh that times out is a network error to the guard, so the cookie stays. The
  rest (code exchange, data queries) has no limit.
  `ClientDeps.timeoutMs` overrides it, for the tests. When a call of the proxy
  runs out of time (not on an instant network error, a 429 or a 5xx: the page tries again) and it
  verifies nobody, it forwards `UNREACHABLE_HEADER` (`next.ts`, `x-moilolon-auth-unreachable`), and
  `getSession` and `requireRole` answer no session without calling Supabase: the page costs
  about 5 s at worst, because `updateSession` asks for the keys together with a renewal
  (`ClientDeps.keysWithRenewal`: `guardFetch` starts that call and hands its answer to supabase-js,
  which verifies as always). That is one more call for the keys when supabase-js had them cached.
  The header only denies; never put a session, user or role in one.
- **A renewal that hangs on a still-valid token** forwards `SKIP_RENEWAL_HEADER` instead
  (`next.ts`, `x-moilolon-auth-skip-renewal`). `createClient` and `createRouteClient` read it and
  pass `ClientDeps.skipRenewal`, with which `guardFetch` answers the refresh itself, as one that
  failed, without sending it. supabase-js then keeps the stored session while it has not expired
  (it does so after any failed refresh inside its 90 s margin; nothing of its internals is
  touched) and the guard keeps the cookie. Under
  `UNREACHABLE_HEADER` they skip it only while the token has not expired (`"unexpired"`, by the
  `expires_at` of the cookie), for the sign-out: with an expired token it renews first, or nothing
  would be revoked when Supabase answers again. With everything hung that is 5 s in the proxy and
  5 s in the sign-out, whatever the token. So the request waits one time limit however many
  clients the page creates. The header only skips a renewal, never a verification: `getClaims`
  still checks the signature and the expiry, and an expired token is no session, at once.
  `updateSession` deletes both headers on every request before setting one. A route without
  `proxy.ts` has no header: each of its clients waits for its own renewal.
- **The cookie.** `httpOnly`, `sameSite=lax`, `path=/`, set explicitly; `domain` is
  `AUTH_COOKIE_DOMAIN` or none; `secure` always, except under `NODE_ENV=development` with no
  domain (plain `http://localhost`, which Safari refuses a `Secure` cookie on). Its name is
  `@supabase/ssr`'s default, `sb-<project ref>-auth-token`, the same on every site.
- **Removing a cookie** (`cookieRemoval`, `hostOnlyRemovals`, and `writeCookies` in `next.ts`). A
  removal carries `Expires` as well as `Max-Age=0`: when a route also writes through `cookies()`,
  Next.js merges both into one cookie per name and drops a `Max-Age` of 0. With
  `AUTH_COOKIE_DOMAIN` there are two per name, the one of the host alone (the browser may keep one
  from before the domain was set) and then the one with the domain. `response.cookies` is a map
  and rewrites every `Set-Cookie` on each write, so the first goes under a key of its own
  (`<name>!host-only`, the real name in the options; `headers.append` would be lost on the next
  write), always before the other, because in that merge the last one of a name is the one that
  stays. For the same reason it is left out when the name is already on the response, and that merge
  drops it whenever the route writes through `cookies()`: the cookie of the host alone then stays.
  `cookies()` cannot send the two, so `createClient` sends only the one with the domain. A
  sign-out writes the ones of the host alone first, and at the end the rest: what the request
  brought, what the client wrote, what `response` holds from another client (`createRouteClient`
  reads it over the request's cookies) and what `cookies()` holds (`CookieStore.alsoWritten`).
  `test/sign-out.test.ts` has the cases, and `test/next-build.test.ts` what a real Next.js sends.
- **`next` and «no access».** `updateSession` copies the URL asked for into the request header
  `x-moilolon-next` (overwritten on every route the proxy runs on; outside its matcher it is
  whatever the visitor sent, which is why `requireRole` still passes it through `safeNext`), and
  `requireRole` sends it as `?next=`, after `safeNext`; without the proxy on that route,
  `requireRole(role, { next })`, where `next` must be an absolute URL (`https://site/page`): the
  sign-in is on another host, so a relative one would resolve there, and `requireRole` throws on
  it. `safeNext` also checks the normalised result, so dot segments (`/.//evil.com`) cannot
  rebuild `//host`. The «no access» page is `/no-access` next to `AUTH_LOGIN_URL`: home's phase 5
  has to serve that path.
- Next.js reads `config.matcher` statically, so a site writes its matcher as a literal in
  `proxy.ts`; `authMatcher` returns the same list to test it against, it cannot be called there.
  `updateSession` skips a last path segment with a dot (`/messages/a.b`, taken for a file), so a
  private dynamic route whose last segment has a dot is never refreshed there.
- `next`, `@supabase/ssr` and `@supabase/supabase-js` are peer dependencies: the site owns
  their versions, and `@supabase/ssr` returns its client typed against the other.
- `.github/workflows/checks.yml` (job `checks`, the status the `main` ruleset requires) runs the
  tests on every pull request.
- It is published to npm by `.github/workflows/publish.yml` when a release is published (or by
  hand on a tag, `gh workflow run publish.yml --ref vX.Y.Z`, for a tag whose copy of the workflow
  has that trigger), from
  the `npm` environment (which has to admit the tags `v*`), with provenance and no stored token:
  npm trusts the workflow (trusted publishing, OIDC; npm 11.5.1 and Node 22.14 at least). The
  trusted publisher on npmjs.com names `moilolon/auth`, `publish.yml` and the environment `npm`,
  and has to allow `npm publish` (a publisher made after 2026-09-03 allows only `npm stage
  publish` until told otherwise). The release is made by the release app, whose token does
  start workflows (`GITHUB_TOKEN`'s would not). A version reaches the sites as a Dependabot pull
  request in each one.
- `assets/draw-images.ps1` (`powershell -NoProfile -File assets/draw-images.ps1`) draws, from
  shapes, the README cover (`cover.png`), the icon (`icon.png`, also the project's icon in Orca)
  and the GitHub social preview (`social-preview.png`, uploaded by hand in Settings). The base is
  shared by every repo (the one in `moilolon/workbench`); only the repo's own part changes here.
  It is saved as UTF-8 with BOM, or PowerShell 5.1 breaks the accents; redraw it when what it
  shows changes.

## Git

The full workflow (commits, branches and pull requests) is in `.claude/rules/git-workflow.md`.

- **`gh`:** always as `GH_TOKEN=$(gh auth token --user moilolon) gh …`, command by command. gh's
  active account is the work one, which must not act on this repo; do not switch it. `git`
  already uses `moilolon` through the `includeIf` of `C:/Developer/PERSONAL/`.
