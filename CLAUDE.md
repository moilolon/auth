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
  failed on a rate limit (429), on the network or on a refusal of something else (a hook, a
  gateway): only Supabase saying, by its code, that the session is over does.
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
  `stored-session.ts` (the sessions some cookies hold), `safe-next.ts`, `matcher.ts`. Only
  `next.ts` imports Next.js (`cookies()`, `headers()`, `redirect`, `NextResponse`) and binds the
  rest to a request.
- **The refresh guard** (`client.ts`): `@supabase/ssr` clears the cookie when supabase-js drops
  the session, and supabase-js drops it after a 429 (spike S2) and after any other refusal. The
  client wraps `fetch`: a refresh that fails is recorded, and from then on its cookie removals are
  not written, unless Supabase says that the session is over, by the code of its answer (`OVER`:
  `refresh_token_not_found`…; never by the status). A 401, a 404, a 408, a 422 `hook_timeout`, the
  403 of a hook or a ban, or a 200 with no session, keep the cookie as a 429 does: the visitor is
  unknown, not nobody. No header says it, so the page tries again. A network error, a 5xx or a 200
  with no session is also turned into a final 429, because supabase-js would otherwise retry for up
  to 30 s; the other refusals reach it as they came, for the error of `signOut`.
  **A sign-out always clears:** `createSessionClient`
  wraps `client.auth.signOut`, so that whatever the sign-out did (with an expired token it
  refreshes first, and that refresh may get a 429, a 5xx or the network, with scope `global` or
  `local`), the session cookies (`sb-<ref>-auth-token` and its chunks, only of the project of
  `SUPABASE_URL`) are removed afterwards, written past the guard: the ones the request brought and
  the ones this client wrote (`CookieStore.getAll` gives them back), since a session renewed on the
  way may go from one cookie to chunks or back, and whatever else the request has seen
  (`CookieStore.seen`). Sites keep calling
  `client.auth.signOut()`; there is no separate helper. It removes the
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
- **Removing a cookie** (`cookieRemoval`, `hostOnlyRemovals`). A removal carries `Expires` as well
  as `Max-Age=0`: when a route also writes through `cookies()`, Next.js merges both into one cookie
  per name and drops a `Max-Age` of 0. With `AUTH_COOKIE_DOMAIN` there are two per name, the one of
  the host alone (the browser may keep one from before the domain was set) and the one with the
  domain. Next.js keeps one cookie per name everywhere (`response.cookies`, `cookies()`, and the
  merge of both, which parses the `Set-Cookie` lines again, so a key of its own in
  `response.cookies` does not survive it). So the one of the host alone is written with a space
  after the name (`hostOnlyName`): another name for Next.js, the same one for the browser, which
  trims it (RFC 6265, 5.2). @supabase/ssr writes host-only removals too, and `createSessionClient`
  renames them. Never write a value under that name.
- **A sign-out revokes every session** the request has seen (`CookieStore.seen`: the raw `Cookie`
  header and `cookies()`; `getAll` of `createRouteClient` has the `response`), not only the one
  supabase-js reads. `storedSessions` (`stored-session.ts`) is the one place that says which they
  are: a name may come twice, or one session be whole and another in chunks, and the header does not
  say which chunks go together, so it tries them. Each of the others is signed out by a client of
  its own, at the same time, with a cookie made of its two tokens. **Nothing read from a token
  nobody verified may decide that a session need not be revoked:** any host of the domain can plant
  a cookie with the real `session_id` and a later `exp`. So one that another seems the renewal of is
  asked for as well (one more call after a renewal), and only a pair of tokens already in the list
  is left out. The one supabase-js reads is asked for apart when the `expires_at` of its cookie is
  not the `exp` of its token, as in a mix of chunks: supabase-js goes by the first. The client that
  revokes another session has `onlyItsSession`: it looks for no others, or a forged claim could make
  it ask for its own again and again.
- **A planted cookie may hold anything.** supabase-js throws on some JSON that is no session it
  wrote (a `user` that is not an object, an `expires_at` that is not a number…), also when the
  client is made, where no `catch` reaches it, and removes the cookies on some other (`{}`):
  `readableCookies` (`stored-session.ts`) gives it instead a text that is no JSON, which it leaves
  alone. A client reads the cookies through it, and a sign-out looks for sessions in the ones as
  they came. What a sign-out throws all the same is one more error (`settled`), so it waits for the
  others. The search for chunks has a bound for each list (`MAX_TRIED`), and only a chunk of
  `MAX_CHUNK_SIZE` is followed by another, as @supabase/ssr writes them: that is what keeps many
  short ones from using it up. A sign-out writes each removal once (`signingOut`), because Next.js
  writes every line again for each cookie and hundreds took seconds.
- **A visit is not a sign-out.** A request that only reads who is visiting may write what the answer
  to a renewal makes it write, and nothing else. A mix of chunks that is no JSON is no reason to
  remove them. Through `cookies()` it does not remove those of the host alone either
  (`CookieStore.keepsHostOnly`), as they may be of another session.
- **A visit leaves the browser with one session, and may end the others** (`settling` in
  `client.ts`). Writing a renewed session, or removing one that is over, takes the cookies of the
  others: those of the same names, and all their chunks when the one read is a single cookie. So
  once that is written, the visit writes again: every chunk of the renewed session (@supabase/ssr
  writes only those that change, and the same chunk may be the one of the host alone) and the
  removals of the host alone. **It may end a session this browser has just lost the cookies of**,
  and nobody asked to sign out of it. What becomes of each of the others:
    - **Ended** (scope `local`), when the one read was renewed and the other says it is of the same
      person (`sub`).
    - **Asked about** (`GET /auth/v1/user`), and never ended, when it is of somebody else or the one
      read is over: whoever can plant a cookie may have planted the one read, and the other be the
      visitor's own. When Supabase says it is over, nothing of it stays; if not, it is kept.
    - **Kept with no call** when its two tokens may not go together: they are not in one cookie or
      chunk (`isOfOnePiece`; an access token of more than some 2,260 characters never is), or its
      `expires_at` is not its `exp`, or it has the refresh token of the one read. Its refresh token
      may be an old one of the session the visitor goes on with, and Supabase ends a session when an
      old one comes back: a planted first chunk did that in the tests. For the same reason, of
      several versions of one session it asks only about the newest.
    - **Not kept nor asked about:** the one read, when the answer was about it; any that says it is
      of the session just renewed (it is that one, or has none); and a mix of chunks that two
      sessions explain (`isMix`).
  The token a session is ended with has to be of that same session (`ClientDeps.mayEnd`), whatever
  its renewal gives. A sign-in (`RefreshState.signedIn`) ends and keeps nothing.
- **What that costs a visit.** With one session, also in two versions, or when it drops none: the
  calls and the lines of before. If not, one call for each of the others, or two when its token has
  expired (its renewal first), for `MAX_OTHER_SESSIONS` (eight) at most: sixteen calls, all at once.
  They have what is left of the time limit of the renewal, all together, so a visit waits for no
  more than one; what has no answer by then, fails or throws is kept, and the visitor is the same.
  Without `proxy.ts` each client of the route that writes may do it again. Where nothing can be
  written (a server component: `setAll` returns `false`) it does none of it, as the browser keeps
  its cookies.
- **The kept cookies.** `sb-<ref>-auth-token-kept-<id>` (whole or in chunks, `keptCookieName`), with
  `<access token>.<refresh token>`; the `<id>` is a hash of both, so whoever keeps the same one
  writes the same cookie. The attributes are those of the session cookie, and so is the lifetime,
  400 days: a refresh token has no expiry, so with a shorter one a session could be valid and
  nothing find it. Only a sign-out reads them (`keptSessions`), revokes them after the current ones
  and removes them; a visit removes one when its session is the one renewed, or is ended. All the
  kept cookies of a browser take `MAX_KEPT_LENGTH` (4,000 characters of the header, names included)
  at most, whatever the visits: three or four sessions, or one with a long token. The newest go
  first; when one does not fit, `…-kept-more` makes the next sign-out return an error, and the
  cookies of the host alone stay, as they may have it. Two visits at the same time do not see what
  the other keeps: only then may they pass it, by what one of them keeps. Of what the browser sent,
  only the first client that writes in a response (`written`, by `CookieStore.target`) deals with
  anything.
    - **One with dead tokens may stay** until the next sign-out or its expiry, inside that limit:
      when the call about it failed or it was kept with no call, and when its session ends later.
    - **A session may be kept and in the session cookies too** in three cases, until one of them is
      written again: through `cookies()` with no `proxy.ts` when the one read is over, as the one of
      the host alone is left there and the visitor may go on with it; in a site under the domain
      with no `AUTH_COOKIE_DOMAIN`, which cannot write the one of the domain; and when one did not
      fit. In the first two the visit asks about none.
- **Which one is read.** When the browser sends two session cookies of one name, every client,
  `proxy.ts` and the pages read the last one. So in a route that only reads through
  `createRouteClient`, without `proxy.ts`, a good session sent first and one that is over sent last
  are both removed (the good one is kept for the sign-out, but the visitor has none), as when
  `proxy.ts` reads the one that is over; in the opposite order the good one stays.
- **The error of a sign-out.** A failed call is an error unless Supabase says the session is over,
  by `error.code` (`OVER`; never by the status, which a hook, a ban or a gateway share), or another
  call ended it. What a call ended comes from the token Supabase accepted (`RefreshState.ended`):
  its `session_id` or, with the scope `global`, its `sub`, as that ends every session of the user.
  The session of a failed sign-out is the one of the token it was asked with (`RefreshState.asked`),
  not of the cookie: a mix may hold the refresh token of another session. supabase-js itself takes
  for done any 401, 403 or 404 to the sign-out: `guardFetch` records it (`RefreshState.refused`) and
  `signOut` returns it, with any scope, unless its code is one of `OVER` or `bad_jwt`. A sign-out
  revokes the session it reads and `MAX_OTHER_SESSIONS` (eight) more, the first found, all at once:
  when there were others it returns an error, unless what it did revoke ended them too. A mix of
  chunks counts as any other: two sessions of two chunks make two at most, and of three chunks six,
  so the two of one browser do not reach the bound by themselves.
- **The limits of a sign-out that stay.** The README lists none; keep them here, exact:
    - **A `bad_jwt` to the sign-out is no error.** A forged cookie and a mix of chunks get it, and
      have no session; but so does a good session whose access token Supabase no longer takes: it
      ran out on the way (it can only when its renewal had just failed or was skipped, since one
      with less than 90 seconds left is renewed first), or the clock of the site is behind by more
      than that, or its signing key was revoked. Nothing in the answer tells them apart. That
      session stays valid, and nothing says so.
    - **`refresh_token_already_used` counts as over,** and the session itself may stay. By the
      source of supabase/auth, an old refresh token that comes back ends the refresh tokens of the
      session, but its last access token is good until it runs out (an hour by default), and with
      rotation turned off it ends nothing. A sign-out that gets it returns no error, and a visit
      removes the cookies. As in 0.1.7; read in that source, not reproduced.
    - **An error although every session was revoked:** when the call for a mix of chunks fails (a
      429, a 5xx, the network, a refusal), which only two sessions with an access token of more than
      some 2,362 characters have (what a first chunk of 3,180 holds); when a visit had no room to
      keep what was over by then, or a mix whose two sessions run out in the same second, also with
      tokens that long; and, in a route without `proxy.ts`, when the call fails for a session that
      another client of the route had just ended.
    - **More than nine sessions:** the rest stay valid, and the cookies are removed all the same;
      the error says it. Whoever can plant cookies on the domain can take the nine places, or plant
      a `…-kept-more`, and so cause the error.
    - **A sign-in over a session** (`exchangeCodeForSession` with the browser signed in) writes over
      its cookies, and a later sign-out here does not find it, unless its scope is `global` and it
      is of the same person. It is not a visit.
    - **A visit still running when the sign-out ends** may write its cookies after it, renewed or
      kept. What they hold was revoked.
    - **A visit in one host while another host of the domain renews another session** may end the
      one the other has just read, whose cookies it writes over: that request then has nobody.
    - **A site with a version before this one** neither reads nor removes the kept cookies: its
      sign-out leaves them, and the sessions they hold, until one of this version.
- **`updateSession` and the other sessions.** Renewing or removing the session it reads also takes
  the cookies of another one off the request. When the browser sent a session that is not the one it
  read, it forwards all it sent but the ones the visit ended (`RefreshState.gone`; nine at most,
  which is enough for the error) as kept cookies, and an empty cookie for each name it removes, so
  that a sign-out behind `proxy.ts` finds them and the page has the one renewed or none. It does not
  forward the chunks as they came: they would be tried with those of the renewed session.
- **Tests of a sign-out.** `sign-out-states` goes through every state of two sessions of one person
  in every kind of route, with the scope `local` so that each needs a call of its own;
  `sign-out-scopes` signs out of everywhere (`global`) from sessions of two people;
  `sign-out-failures` fails each call; `sign-out-chunks` cuts the chunks in each place that matters;
  `sign-out-forged` adds forged sessions, up to twelve; `sign-out-malformed` adds cookies that are
  no session, and junk chunks; `sign-out-many` has up to twelve sessions; `sign-out-refused` has the
  renewal refused in a visit, or in `proxy.ts`; and `sign-out-visits` reads who is visiting before
  it signs out, in four ways (`-proxy` and `-routes` from every state of two sessions, `-planted`
  beside forged and broken cookies, planted chunks and long tokens); `watch` says what is wrong of a
  visit. `sign-out-renewals` makes a visit an hour for twenty hours and measures the `Cookie`
  header, and `-kept` the same when the visits have to keep the other session. `kept` has which
  sessions a visit ends, asks about or keeps, its calls, and what happens when they fail or hang.
  They share `sign-out-harness.ts`, which runs the route with Next.js's own `cookies()`, and the
  fake of `helpers.ts` (`sessionsAtSupabase`), which honours the scope and answers with the fields,
  claims and codes of the real one, in its order. `sign-out-errors` has what `signOut()` returns for
  each answer, `sign-out-every-session` and `sign-out` the cases with a name, and `next-build` what
  a real Next.js sends and how long it takes with Supabase hung.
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
