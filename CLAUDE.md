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
- The package holds no key and knows no table and no role by name: each site says which
  roles may enter a page. It never clears a session because a renewal failed on a rate limit (429), on
  the network or on a refusal of something else (a hook, a gateway): only Supabase saying, by its code,
  that the session is over, or that it will never take that refresh token, does.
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
  (`node:test`, tests in TypeScript), first `next-build` by itself, as it measures times. No network:
  Supabase is a fake `fetch` that serves the signing keys and answers the token endpoint, and the
  tokens are signed in the test with a key made there. `checks.yml` is the workbench template, unchanged: it runs
  `npm ci` and `npm test`.
- **Layout.** The logic takes what it needs as arguments and does not import `next`:
  `config.ts` (the environment; `readCookieConfig` and `readAddresses` are the parts that need nothing
  of Supabase), `cookies.ts` (cookie options, and the ones of a site's own cookie: `sharedCookieOptions`,
  `sharedCookieRemovals`), `client.ts` (the Supabase client), `turns.ts` (the time limit all that a call
  of the site asks shares, and the turns of the writes, the sign-ins and the sign-outs of one client: `turnsOf`),
  `state.ts` (what one client knows of its session: what Supabase answered it, and who signed in with it;
  `hasLostSession`; `SharedState`, what the parts of that client share; and the types of what a client is made with
  and of what `createSessionClient` gives, which `client.ts` exports again),
  `guard.ts` (the refresh guard: the `fetch` of that client), `auth-call.ts` (which call of
  Supabase Auth a request is, and the renewal one), `within.ts` (the time limit of a call), `answers.ts` (the codes of
  Supabase, what an answer says, the ones made up for supabase-js, and `saysNobody`),
  `browser.ts` (what one client reads and writes of the browser's cookies: `browserOf`),
  `choose.ts` (which session a client reads, and what it asks Supabase about a token: `chooseOf`),
  `settle.ts` (what settles the cookies once Supabase has answered or a session is over: `settleOf`),
  `sign-out.ts` (what a sign-out asks for, in which order, and what it returns and removes: `signOutOf`),
  `rank.ts` (which of the copies of a session goes first, and how many sessions are looked at),
  `session.ts` (`getClaims` read as a session or as a visitor, `requireRoleWith`, the redirects, `loginUrl`,
  `noAccessUrl`), `stored-session.ts` (the sessions some cookies hold), `keep.ts` (the cookies that keep the
  other sessions), `keys.ts` (whether Supabase signed a token), `refusal.ts` (what `proxy.ts` tells of a
  renewal refused), `safe-next.ts` (`safeNext`, `allowedOrigin`), `matcher.ts`. Only
  `next.ts` imports Next.js (`cookies()`, `headers()`, `redirect`, `NextResponse`) and binds the
  rest to a request. `index.ts` is what the package exports.
- **The parts of one client.** `createSessionClient` makes one object for each client (`shared`, a `SharedState`) and
  calls each maker once, in this order, as a maker takes what it uses of the ones made before it: `turnsOf(shared)`,
  `browserOf(shared)`, `chooseOf(shared, turns, browser)`, and `settleOf` and `signOutOf`, which take those four. Each
  one holds its functions, and what changes of a client is in `shared`, never in one of these makers or its module (but
  `written` in `browser.ts`, which goes by the store the clients write on), as a process has many clients and a sign-out
  makes more. `guardFetch` and `signatureChecker`, made once for each client too, keep to themselves the calls for the
  signing keys and what those keys say of a token. What is made later (`isSigned`, `loadKeys`, the `signOut` and
  `setSession` of supabase-js) and another client (`another`) are reached through `shared`. So no module taken out of
  `client.ts` imports it, also for types: none of those of the makers, nor `auth-call.ts`, `within.ts`, `answers.ts`,
  `rank.ts`, `state.ts` or `guard.ts`.
- **The rules a site takes, and does not write again** (since 0.3.0; home and dashboard had each its own copy).
  Every one reads the environment by itself, and the ones that do not ask who is visiting need nothing of Supabase set:
    - **Nobody or unknown** (`readVisitor`, `getVisitor`, `UNKNOWN`, `saysNobody`). `readSession` and `readVisitor` are
      one reading (`read` in `session.ts`), which differ only in what they answer when Supabase did not say: `null` and
      `UNKNOWN` (the text `"unknown"`). Nobody (`null`) is: no session (but not in a client whose renewal has failed
      with nobody saying that the session is over, `hasLostSession`: supabase-js then answers as if there were none. It
      is never cleared, so that client says `UNKNOWN`, and not `null`, of whatever leaves it with no session later: a
      sign-out, or, from the next call on, Supabase saying that the session is over); claims with no `sub`; an error
      `saysNobody` knows, by its code (`NOBODY_CODES` in `answers.ts`: the ones of `OVER`, `validation_failed` and
      `bad_jwt`) or by the name supabase-js gives it (`AuthInvalidJwtError`; `AuthSessionMissingError`, which is how
      `session_not_found` comes, with no code), never by its status; and what `getClaims` throws for a token whose `alg`
      is not the one of its key (`isWrongAlg`, by the message of supabase-js or of Node.js); and, for that request, a
      session with a token still good, in whichever copy, that a sign-out of this browser left noted as ended, while
      Supabase does not say whether it is (or, when it is over, does not say of another one of the same person with a
      token still good). Any other error, and anything else it throws (signing keys that are no list, a broken key), is
      unknown. `getVisitor` answers `UNKNOWN` under `UNREACHABLE_HEADER` without a call, where `getSession` answers
      `null`. `saysNobody` is for the error of a visit (`getClaims`, `getUser`): to a sign-in `validation_failed` is a
      bad request. `getSession` and `requireRole` do not go through `getVisitor`: their path has the awaits it had.
    - **`saysNobody` is only for the first call of a client that has just been made:** after a renewal that failed,
      supabase-js says to the next one that there is no session. `readVisitor` is not misled by that:
      `readVisitor(client)` is `getVisitor()` for a client the site made.
    - **Unknown is not nobody** for a site either: the visitor may have a session, so nothing that depends on there
      being none is done, as a route that says who is signed in, which answers an error (a 503).
    - **`sessionOf(request, response)`**, for a `proxy.ts` that has to know who is visiting after `updateSession`: it
      makes a `createRouteClient` over the request headers `updateSession` left on its response (Next.js names them
      `x-middleware-request-<name>`: the cookies after the renewal and the three headers), so it reads what the page will
      read and asks for nothing the page would not. `null` under `UNREACHABLE_HEADER`, with no call, and when the site is
      not configured. What it writes goes on that response. A header the visitor sent counts for nothing: `updateSession`
      has deleted it.
    - **A cookie of the site's own** (`sharedCookieOptions`, `removeCookie`): the options of the session cookie but
      `httpOnly`, which the site says (home's marker is read by JavaScript). `removeCookie` writes what
      `sharedCookieRemovals` gives: the removal of the host alone under `hostOnlyName`, then the one of the domain;
      without `AUTH_COOKIE_DOMAIN`, one. Home did the first with a key of its own in `response.cookies`
      (`<name>!host-only`, the real name in the options), which Next.js loses when it merges with `cookies()`, and left
      it out when the response already held the name; the package always writes both, as for its own cookies. A value
      set under the name after `removeCookie` stays beside the removal of the host alone: that is a new sign-in. A
      cookie written with a `path` of its own is removed with that same one (`{ path }`, `/` by default), or the browser
      keeps it.
    - **`allowedOrigin(origin)`**: the origin, when `safeNext` takes it and gives back a URL of that same origin, so
      only `https://host` of a listed host (or `http://localhost:port`, listed) written as a browser writes it; `null`
      for `"null"`, a path, another case or a default port. It is for a route that lets those sites read its answer, or
      takes a form only from them. One that lets them read it always sends `Vary: Origin`, and
      `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials: true` only when there is an origin.
    - **`loginUrl(next?)` and `noAccessUrl()`**: what `requireRole` redirects to (`loginRedirectUrl`), by
      `AUTH_LOGIN_URL` and `AUTH_ALLOWED_HOSTS`. Home's marker cookie (`moilolon-session`) is home's own: nothing of
      it is here.
- **The refresh guard** (`guard.ts` and `client.ts`): `@supabase/ssr` clears the cookie when supabase-js drops
  the session, and supabase-js drops it after a 429 (spike S2) and after any other refusal. The
  client wraps `fetch`: a refresh that fails is recorded, and from then on its cookie removals are
  not written, unless Supabase says that the session is over, by the code of its answer (`OVER`:
  `refresh_token_not_found`…; never by the status), or says to the renewal, by its code too, that it will
  never take that refresh token (`validation_failed`, `isNever` in `askToRenew`: one Supabase did not give, or
  one from after its database was put back). That one goes the way `refresh_token_already_used` goes
  (`RefreshState.spentToken`): the visit removes the session cookie, goes on with another session of the same
  person if there is one, and keeps this one for an hour in a kept cookie. The next visit asks nothing, also when the
  browser still names that session as the one to read (`…-signed-in`, which a sign-in leaves, or `…-person`): the mark
  it left (`…-never`, below) answers for Supabase. Where nothing could be written, or the refresh token was refused as
  used, each client asks once more and gets the same answer, for that hour; a
  sign-out still returns the error, as that session may be there at Supabase. The code is not in `OVER`
  itself, which is the only list of those answers (`saysNobody` adds it for the error of a visit): other endpoints use it for a bad request.
  A 401 (as of a publishable key that is refused), a 404, a 408, a 422 `hook_timeout`, the
  403 of a hook or a ban, or a 200 with no session, keep the cookie as a 429 does: the visitor is
  unknown, not nobody. `REFUSED_HEADER` tells the page that answer, but for a network error, after
  which it tries again. A network error, a 5xx or a 200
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
  `clearVerifiers`. Both remove only the verifiers of the project of `SUPABASE_URL`. The same wrapper
  cuts `provider_token` and `provider_refresh_token` from the token endpoint's answers, so the
  GitHub token never reaches the cookie.
  **Sign out with `createRouteClient`:** it removes the session cookies the visitor sent, the ones already written on
  the response and the ones written through `cookies()`. `createClient` removes the ones the visitor sent and the ones
  written through `cookies()`: a session another client wrote on the response stays, and the visitor is still signed
  in. `signOut()` with no scope is `global`, the default of supabase-js: it signs the person out on every
  device. A cancelled or failed sign-in leaves its PKCE verifiers in the browser, which is why the callback calls
  `clearVerifiers` however it ended.
- **A visit leaves the PKCE verifiers** (`setAll` in `client.ts`; since 0.3.5). supabase-js removes all of them with any
  session it drops (each `-flow-<id>-code-verifier`, their index `-flows-code-verifier` and the current one), so a visit
  that found a session over, as the one of `proxy.ts` on the way back from the provider, broke the sign-in this browser
  had under way: the callback could not exchange the code. Those removals are written only by a client with a sign-in of
  its own (`hasFlow`: it stored a verifier, or asked to exchange a code), so a visit, a renewal and a `refreshSession()`
  write none, and the verifiers stay whole, with their index. supabase-js still removes the one a code was exchanged
  with, and the oldest when a sixth flow starts. A sign-out and `clearVerifiers` write their own removals.
    - **What a verifier kept is good for:** only the code of the flow that made it, as Supabase checks it against the
      challenge that flow sent (PKCE): it signs nobody in by itself, and a code of another flow is refused with it. That
      flow is one this browser started, and could be finished before the visit too.
    - **How long it stays,** when that sign-in is never finished: until `clearVerifiers` at a callback, a sign-out with
      the scope `local` or `global`, a newer flow (which writes over the current one and evicts the oldest of five, but
      for one started on a client whose session was dropped: *The limits that stay*), or the 400 days of its cookie, as
      in a browser that had no session.
- **A response on which `createRouteClient` or `updateSession` sets or removes a session cookie says `no-store`**
  (`setAll` in `client.ts`; what goes through `cookies()` does not: *The limits that stay*). @supabase/ssr gives
  the cache headers (`no-store` and the rest) with its first write only, and that one may write nothing here: every
  removal in it left out, or a renewal of the session before a sign-in. They are then kept (`heldHeaders`, of that client
  alone) and go with whatever it writes next. A response no cookie is written on gets none. A sign-out writes its
  removals with a `Cache-Control: no-store` of its own, over the value there was.
- **A call of Supabase Auth is known by its whole address** (`authCall`, with `authUrlOf` of `config.ts`), never by how it
  ends or by a part of it. supabase-js sends everything through the `fetch` of the client, and a visitor may choose the
  path of a file of Storage: one at `…/files/u1/auth/v1/.well-known/jwks.json` would be the signing keys of the whole
  process, and who wrote it anybody they liked. The same goes for the user, the token endpoint (a file with a session
  would be a sign-in) and the sign-out. `SUPABASE_URL` may have a path or end in a slash.
- **Time limit** (`client.ts`, `turns.ts`, `guard.ts` and `within.ts`, `AUTH_TIMEOUT_MS`, 5 s). All that one call of the site
  to a client asks
  (the signing keys, the refresh, `GET /auth/v1/user`, what a visit asks about other sessions) shares one
  deadline (`sharing`, `left`), from the first thing it does; no call has a limit of its own, and with no
  time left nothing is sent (`askWithin`). The body counts. A refresh that times out is a network error
  to the guard, so the cookie stays. The rest (a sign-in, data queries) has no limit and does not take part in
  the deadline, or it would use up the one of who asks while it runs. Of several calls of the site at once, each new
  one starts it again (`isNew`), as what the first has used is not its own: nothing says to `fetch` which one a call
  is for, so the first then has longer too. Not for the search of another session, which makes one call after another:
  all of them end when the time of the renewal that said that the one read is over does (`nextOf`), and so does what a
  visit asks about the others when it writes (`RefreshState.until`; after `updateUser()`, which has no limit, half of
  one). The `getUser` that `getClaims` calls by itself is no new call (`verifying`); any of the site is, with a token or
  without.
  `ClientDeps.timeoutMs` overrides it, for the tests.
    - **A sign-out has two**, as in 0.1.7: one for the renewal an expired token needs and one, from there,
      for what ends the sessions, or a slow renewal would leave them valid. One that fails still clears the
      cookies (see above), but without an answer the refresh token may stay valid at Supabase.
    - **The keys and a renewal are asked for at once** (`keysWithRenewal`: `guardFetch` starts that call
      and hands its answer to whoever wants the keys): in `proxy.ts` always, which is one more call when
      supabase-js had them cached, and in the other clients when the ones the process has do not serve until the
      renewal ends: it has none (`hasKeys`), they run out inside the limit or in the second after it (`MARGIN_MS`, as its
      timer ends late on a busy machine), or none is the one the token names (`hasKeyOf`). With a usual token that is one
      more call only in the last 6 s of the ten minutes; with one whose key is not published any more, one for each
      renewal. Never to sign out (but when the site awaits something else between making the client and `signOut()`:
      supabase-js renews an expired token by itself, and nobody knows yet what it is for). To choose which
      cookie to read, a renewal waits for the keys a twentieth of the limit (`PATIENCE`, 250 ms) and then goes
      on as if they said nothing; half of it when the browser has a newer copy, or one that says to be, as sending the
      old one could end the session. A token that needs no renewal waits it all, as nothing is known without the keys. A
      sign-out waits the twentieth and takes the newest copy, as it asks for the others too; it waits half
      only to sort more than nine sessions (`bounded`).
    - **When the process has the keys, supabase-js verifies with those** (`knownKeys`), as its own cache may be empty: only
      a token it verified fills it, and a visit with an expired one ends before that. A renewal does not ask for them then,
      and one that hangs leaves no time to. They go in the `jwks` option of `getClaims`, read after the renewal, and not
      as an answer of `fetch`, which it would keep for ten minutes more. They are only ever the ones Supabase gave, for
      ten minutes, and the ones the site passes go first. Those ten minutes count from the answer, which is saved once
      (`onKeys`), and a client hands it to who asks for the keys in two limits from then, no later (`askForKeys`): so in one
      that lives for long a revoked key does not last either, but for those 10 s in the cache of supabase-js. What says
      whether Supabase signed a token (`signatureChecker`) says it for the ten minutes of the keys it went by. Those
      10 s have a price only in a client that lives for long and is asked again and again about a token whose key is not
      published: it asks for the keys once more each time its last answer is older than that.
    - **A token no key can verify is asked about when half the time of its renewal has gone** (`onHalf`): one of a project that
      signs with a secret (HS256), or of a key that is no longer published. supabase-js asks whose it is
      (`GET /auth/v1/user`) once the renewal has failed, with no time left, so the package asks before and it gets that
      answer (`RefreshState.users`), and also a refusal of Supabase, known by its code (`RefreshState.questions`), but not
      once the time of the question is over, as an old refusal may not be so any more. What says nothing of the token (a 5xx,
      a 429, what a gateway answers, an error of the network) is not handed on: supabase-js asks for itself, as somebody may
      know by then. It does so at once too while the question is on its way, which may never be answered, and gets the first
      of the two: its own, whatever it says, or that one, if it says something. Of a token that names a key it is asked once
      the keys come and do not have it: without them supabase-js does not go by the answer. Never to sign out, nor when the
      token has run out.
        - **A refusal that is handed on is asked about once more** (`isHandedOn`), as Supabase may take it back a
          moment later: when it is not one that says the session is over (`GONE`) and there is time. A question already
          on its way is that second one, and is waited for. The refusal stands when the second says nothing of the token.
        - **It is one more call** when the renewal takes more than 2.5 s and then is answered or gets to its limit. When it
          fails in between, only if the question is still on its way by then, or its answer says nothing of the token.
    - So keys and renewal that each come in less than 5 s leave the visitor known, and whatever hangs a
      client is done in 5 s. An older copy may be sent because the keys were late: when that renewal fails
      for no reason of the session and by then the keys came, the visit goes on with the newest copy if
      its token is still good, with no other call (`goOnWithNewest`), but never
      with one issued before the one it sent, when Supabase signed both. Of two timers that run out at once
      either may be the first, so each one says that the time is over (`by`), and a process that was busy
      may find it gone before any timer runs, so the end of the call says it too (`sharing`). A timer may also end a
      little before its time: less than 2 ms is none (`msUntil`), or the keys would be asked for twice. A page
      behind `proxy.ts` costs 5 s at worst too: when a call of the proxy runs out of time (not on an
      instant network error, after which the page tries again, nor when Supabase refuses the renewal, which has
      a header of its own, below) and it verifies nobody, it forwards
      `UNREACHABLE_HEADER` (`next.ts`, `x-moilolon-auth-unreachable`), and `getSession` and `requireRole`
      answer no session without calling Supabase. The header only denies; never put a session, user or
      role in one.
    - **What a page takes when something hangs.** After the limit Supabase counts as unreachable and the cookie stays.
      The request then has no session (`requireRole` sends the visitor to the sign-in, `updateSession` lets the page
      run), except when it was the renewal of a token with less than 90 seconds left: that token is still verified and
      used.

      | What hangs | With `proxy.ts` | Without it |
      | --- | --- | --- |
      | The renewal of an expired token | About 5 s, no session | About 5 s per client, no session |
      | The renewal of a token still valid | About 5 s, with the session | About 5 s per client, with the session |
      | The signing keys, when the server got them in the last ten minutes | With the session, at once. If that renewal hangs too, about 5 s | With the session, at once. If that renewal hangs too, about 5 s per client |
      | The signing keys, when it did not | About 5 s, no session | About 5 s per client, no session |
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
  `updateSession` deletes the three headers (these two and the next one) on every request before
  setting one. A route without `proxy.ts` has no header: each of its clients waits for its own renewal.
- **A renewal that Supabase refuses in `proxy.ts` is not asked for again** by the page. When the answer says nothing of the
  session (what the guard keeps the cookie for: a hook, a ban, a 422, a 429, a 5xx, a 200 with no session)
  `updateSession` forwards it in `REFUSED_HEADER` (`next.ts`, `x-moilolon-auth-refused`; `refusal.ts`): a hash of
  the session and refresh token it is of, when it came, the status, the version of the API and the body. `createClient` and
  `createRouteClient` pass it (`ClientDeps.told`), and `guardFetch` gives it to supabase-js as if it had asked (`toldOf`), so
  what the site gets is what it got when each client asked: the same session or none, the same error with its code, the
  same cookies. With a hook that takes 3 s a page takes 3 s, and not 6 or more.
    - **It is not one of the other two headers** because they say less. With `UNREACHABLE_HEADER` `getSession`
      denies also a token with a minute left, and with either the error of Supabase is lost; and neither says which session
      it is about, when the one of the page may be another one.
    - **Only in a visit** (`isVisit`: `getClaims`, `getUser`, `getSession`, `refreshSession` with no tokens, and a data
      query, which asks for the session). A sign-out always asks again, as only a token Supabase takes ends a
      session, and so does a sign-in, which has to write the newest token of the session it keeps. So what supabase-js
      begins by itself, when the site awaits something else between making the client and using it, is asked for too:
      nobody knows yet what it is for.
    - **For two time limits** (10 s) since Supabase refused, as an old refusal may not be so any more: in a request that
      goes on for longer, as one that is streamed, a client asks again from then on. The time is the one of the host of
      `proxy.ts`, which may be another machine. One more than a second ahead (`MAX_AHEAD_MS`) counts for nothing until the
      clock of the page gets there, and then serves for as much later as that clock is behind: with the page 2 s behind,
      from 1 s to 12 s after Supabase refused. When the clock of `proxy.ts` is the one behind, it only serves for less.
    - **Only of that session and refresh token.** Another session of the browser, another copy, or the one of a sign-in are
      renewed as always. Of two renewals of one visit, as when the first session is over, it has the last one refused. The
      hash (`hashOf`, the one of the names of the kept cookies) is of the `session_id` too: a refresh token of Supabase may
      have some 60 bits (the kind of twelve characters; by its source it issues a longer one too, with a signature, which
      of them the project of moilolon.com gives is not checked), and whoever got the header out of a log could look for it. So of a session whose token has no `session_id`,
      or one that is no id (`isId`), nothing is told, and the page asks again.
    - **What it is not written for,** and the page asks again: an error of the network (nobody has answered, and the
      next try usually works), a renewal that hangs (the other two headers) and an answer that takes more than 1,000
      characters there (`MAX_TOLD_LENGTH`), which is a page of a gateway.
    - **Nor is it used** while the process has no signing keys and the browser has a newer copy of the session:
      they may come while the renewal is asked for, and the visit then goes on with that copy (`goOnWithNewest`).
    - **A visitor who sends it** gets nothing: where `proxy.ts` runs it is deleted. Where it does not, it only counts
      for a refresh token they have, for those 10 s, with a status from 400 to 499, and never ends a session, not
      even with the code of one that is over. No token, user or role is taken from it: an expired token is no session, and one
      still good is verified as always. It is less than `UNREACHABLE_HEADER` does there.
- **The cookie.** `httpOnly`, `sameSite=lax`, `path=/`, set explicitly; `domain` is
  `AUTH_COOKIE_DOMAIN` or none; `secure` always, except under `NODE_ENV=development` with no
  domain (plain `http://localhost`, which Safari refuses a `Secure` cookie on). Its name is
  `@supabase/ssr`'s default, `sb-<project ref>-auth-token`, the same on every site.
- **How long an access token lasts** is what the Supabase project says (`jwt_expiry`): ten minutes in the one of
  moilolon.com, and an hour, Supabase's default, in most tests. The package reads it from each token (`exp` less
  `iat`, `life` in `claimsOf`), and has a figure of its own only for how long two cookies last (`lifeOf`: an hour at
  least and a week at most).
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
    - **Which browsers trim that space:** Chrome, Edge and Brave were tried and remove both cookies. For the others
      there is the web platform test [`cookies/name/name.html`](https://wpt.fyi/results/cookies/name/name.html), which
      sets `test =3` and expects `test=3` (results of December 2026): Firefox 162 passes it. Safari 27.3 fails every
      case of that file, because cookies of other tests are still there, but the cookie it reports for this one is
      `test=3`, without the space. It is not verified on a device with Safari.
- **A sign-out revokes every session** the request has seen (`CookieStore.seen`: the raw `Cookie`
  header and `cookies()`; `getAll` of `createRouteClient` has the `response`), not only the one
  supabase-js reads, or returns an error. Where it can do neither is in *The limits that stay*: a refresh
  token Supabase has deleted, and a cookie that no request of that host sees.
  `storedSessions` (`stored-session.ts`) is the one place that says which they are: a name may come twice,
  or one session be whole and another in chunks, and the header does not
  say which chunks go together, so it tries them. Each of the others is signed out by a client of
  its own, at the same time, with a cookie made of its two tokens. **Nothing read from a token
  nobody verified may decide that a session need not be revoked:** any host of the domain can plant
  a cookie with the real `session_id` and a later `exp`. So one that another seems the renewal of is
  asked for as well (one more call after a renewal), and only a pair of tokens already in the list
  is left out. The one supabase-js reads is asked for apart when the `expires_at` of its cookie is
  not the `exp` of its token, as in a mix of chunks: supabase-js goes by the first. When what is beside
  the refresh token cannot be a token of Supabase, that one alone is used (`refreshTokenIn`). The client that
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
  to a renewal makes it write, or to the question about a session signed out, and nothing else.
  A mix of chunks that is no JSON is no reason to remove them. Through `cookies()` it does not remove those of the
  host alone either (`CookieStore.keepsHostOnly`), as they may be of another session.
- **Which session is read** (`choose` in `choose.ts`). When the browser sends two session cookies of
  one name, every client, `proxy.ts` and the pages read the last one, but for this:
    - **Of two copies of one session, the newest** (session cookies and kept ones), because Supabase
      ends a session when an old refresh token comes back. A renewal marks the session as written for
      the whole domain (`of_domain`, before the tokens: at the end, a mix of chunks would give it to
      another one), and so does a sign-in. Without that mark, and when it is not a kept one,
      which is of the whole domain too, the newer one may be of this host alone, and
      the others have the older: when both need a renewal and, by their times, nothing was issued between
      them, the older one is sent, as 0.1.7 did. Supabase takes the token before the last one and gives
      the last, so every host gets the same session. Not when the browser has a copy Supabase signed that was issued
      between the two: the older one is two behind then, and would end the session. One with the refresh token of either of
      them is not in between: Supabase gives the last one again when the one before comes back. When the process has the
      keys, only copies whose token names one of them count for that.
        - **The newest is the last one issued** (`newestFirst`: `exp` less `life`), and not the one that runs out last: when
          the project shortens the life of its tokens and a copy is renewed long before its time, that copy runs out after
          the ones that follow it. But a copy whose token needs no renewal goes before one that needs it: nothing is sent
          then, and the visitor is known also while Supabase does not answer. When a token does not say when it was
          issued, or says what cannot be (a life of none, or of more than a week), the ones compared with it go by when
          they run out (`issueOf`): Supabase always says it.
        - **Only copies Supabase signed are compared so,** among themselves (`signedOf`, `sorted`). One it did not sign, or
          that nobody can tell, goes by when it runs out, as before 0.2.3: what it says of when it was issued may be a lie,
          and it would go before the real one. To compare them so, the keys are waited for only when the process has none and
          there are copies in doubt (`areInDoubt`): one that says to be the newer and does not run out last. With tokens of
          equal life, as Supabase gives them, there are none. Nor are they waited for when the same one is sent whichever of
          them Supabase signed (`isReadSent`).
        - **`refreshSession()` and `updateUser()` read the last one issued** (`readingLast`), also when an older copy has a
          token still good: the first sends the refresh token of the session read and the second writes that session again,
          whatever its token, and a copy two renewals behind ended the session so, at once or at its next renewal. While
          either is on its way every copy counts as one that needs a renewal (`needs` in `choose`), and the rest is as in a
          visit where all do: only copies Supabase signed are compared by when they were issued, and the older one is
          still the one read where that visit sends it (*The limits that stay*). A visit of the same client reads that
          copy too meanwhile. Not with a refresh token the site gives (`refreshSession({ refresh_token })`), which is the
          one sent whatever is read; nor in a sign-out with the scope `local` or `global`
          (`signingOut`), which asks for every copy. One with `others` called meanwhile reads that copy too, and returns
          the error when its renewal is refused.
            - **What it costs,** only when an older copy has a token still good and the newest has run out: the newest is
              renewed first, which is one more call (`refreshSession()` then makes two renewals, as from any token that has
              run out; `updateUser()` one, where it made none). And when Supabase refuses that renewal for no reason of the
              session, or does not answer in 5 s, both return the error and the cookies stay: until 0.2.5 `updateUser()`
              changed the user then with the older token, and wrote that copy.
              After that refusal the same client knows nobody, as supabase-js drops a session that has run out and was
              not renewed, and its `signOut({ scope: "others" })` returns an error and signs nobody out: until 0.2.5
              the older token still served there. Another client reads the older copy as always, and a sign-out with
              the other scopes ends the session all the same.
            - **Where nothing can be written,** as in a server component, those two renewals of `refreshSession()` leave
              the browser with a copy two behind, and its next renewal ends the session. So it was already from any
              token that has run out; since 0.2.6 also when an older copy, the one before the last, has a good token.
              Call it only where the cookies can be written.
            - **No `await` was added for it.** What says that the call has ended hangs beside its answer (`answer.then`), so
              the site gets it in the turn it did, and a visit and a sign-out take the turns they took.
        - **A copy whose token names a key the process does not have** is waited for only where it was before 0.2.3, as the
          project may have changed its key: when it runs out after all those its keys verify (`isLeftOut`), and the older
          one is not sent anyway. The one read is, when the one that runs out last may be next to it. A copy left out counts
          all the same: when it is not next to the one read, that one is not sent before its signature is looked at. A visit
          waits for that no longer than with 0.2.2.
        - **Between copies of different sessions,** first the session with the copy that runs out last (`sorted`,
          `firstSigned`), and of that one the newest. Which copy needs a renewal does not count there, as that changes
          with the time of the visit: with sessions of two people the visitor would be one and then the other, with no
          sign-in.
    - **The one of the last sign-in,** before all the rest (`latestIn`). A sign-in leaves its `session_id`,
      and no token, in `sb-<ref>-auth-token-signed-in` (`signedInCookieName`), for the whole domain, and every
      host reads that session while the browser has it, in a session cookie or in a kept one: every sign-in keeps
      a copy of its session (below). So nothing brings back the person before: neither a cookie of one host alone,
      nor a visit that ends after the sign-in and writes over the cookie of the domain, or removes it. But for a
      sign-in in a site with a version before 0.1.8, and session cookies so long that there is no room for
      the copy (*The limits that stay*). When the
      copy had no room for its access token, it is renewed to be read (`toRenew`), and until Supabase answers
      the visitor is nobody, never the one of the cookie.
      **No clock is compared, of two hosts nor of one:** which sign-in is the last is which one wrote that
      cookie last in the browser, as with the session cookie. Of two at once, the last answer to get there.
        - A sign-in is any answer of Supabase with a session that is no renewal (`authCall`: `/token`,
          `/signup`, and any `/verify`, of a code, a second factor or a passkey), and `setSession` or
          `refreshSession` with the tokens of another session. A renewal keeps the `session_id`, so the cookie
          goes on being good, and no visit writes it.
        - **A session the site gives** (`enter`, for those two) is asked about first by a client of its own, which
          holds nothing and writes nowhere, with what is left of the time. Only when Supabase takes it is it a
          sign-in, with no call more: supabase-js asks again, and gets that answer (`RefreshState.given`). When it
          does not, nothing has changed: the error is that of supabase-js and the visitor is who it was, also when
          supabase-js would have removed the session, as it does on hearing that the one given is over.
        - It counts for nothing without `AUTH_COOKIE_DOMAIN`: that site could not write its own. A sign-out
          removes it. When its session is over it chooses nothing, and stays until the next sign-in.
        - A planted one only chooses among the sessions the browser has, as the person cookie below. One for the
          domain does it until somebody signs in or out, on any host. One of a host alone does it there, and
          no other host sees it: a sign-in or a sign-out on that host removes it, and so does its next renewal,
          whatever is read. Until that renewal, beside the one of the domain, the session of the last session cookie is
          read when it is one of the two, and if not the one of them whose token runs out last, in its newest copy,
          whenever the visit is. When the one it names is over, the visitor is nobody for one visit.
    - **When the host reads its own cookie and not the one of the domain,** and they are of two people, a
      visit writes over the one of the domain and removes its own, and the next host to renew writes its
      own person there. So it leaves which session it was in `sb-<ref>-auth-token-person`
      (`personCookieName`: `<session_id>.<id of the last sign-in>`, the second empty when there is none,
      no token, of the host alone), and from then on that session is read in its newest copy, also a kept
      one. Each renewal writes it again. Which of the two is its own is known by the mark in what the
      browser sent; until one has it (cookies of 0.1.7) both stay, for one renewal more, and an ended
      session may stay there with them. But not when both would not fit in the header (`isTooLong`): then the
      one read is written for the domain, the one of the host alone goes and the id is left all the same, unless the
      one read has the mark.
        - **It counts for nothing** (`pinnedIn`) when the browser does not have that session, when
          the last sign-in is not the one it names (somebody has signed in since), or without
          `AUTH_COOKIE_DOMAIN`. Another host cannot remove it, so that is what ends it: after a sign-out
          anywhere the session is not there, and after a sign-in anywhere the new one is read. A sign-in, a
          sign-out and a renewal that finds it of no use remove it here, and one for the domain, which this
          package never writes, goes too.
        - **A planted one** only chooses among the sessions the browser has, by an id it has to know. It
          does no more than a planted session cookie: alone it may make a host show another session of the
          browser. After a sign-in it takes a planted `…-signed-in`, which does it in every host. With a
          planted kept cookie of the id it names whose token Supabase did not sign, while nothing says so
          (the keys take more than 250 ms, or its `kid` is not published), or with no access token,
          that one is read, its renewal is refused and the visitor is nobody from then on, until they sign in,
          as with a forged session cookie in 0.1.7.
    - **When the last one is no session,** or Supabase did not sign its token (`isForged`: a `kid` the
      project no longer publishes, or none, or a secret (HS256), proves nothing, so the token is renewed
      or, if still good, asked about; a process with no keys asks for them first, so that the visitor is
      the same in every one), another one that is good: under a forged one, what the browser would show
      without it, so that every visit reads the same. If its chunks are of two people, the host goes on
      with its own, which it knows by the other one having the mark, and writes it for itself alone
      (`isApart`), or with the one of the domain.
    - **When a sign-out left its id** (`…-signed-out`, below) and a token of it is still good, Supabase is asked:
      about the one read, and also about a copy that would take its place, when the one read has run out or is a
      cookie Supabase did not sign. If it is over, the next one of the same person is read, as below, or nobody.
  A copy or another cookie only takes the place of the last one if Supabase signed its token
  (`signatureChecker`, with no call for each token). It is not done with `skipRenewal`, whose time is
  spent: then only the ids of the last sign-in and of the person cookie count. When the project signs with
  a secret (HS256) nothing here can check it, and the last is read.
- **A visit goes on with another session of the same person** (`goOnWithAnother`) when Supabase says
  that the one read is over: another host may have ended it. Never with one of somebody else, as the
  visitor would change accounts and not know. First the one whose token runs out last (`nextOf`), in
  its newest copy: one with a token still good is asked about (`GET /auth/v1/user`), as the person may have
  signed out everywhere from another device, and an expired one is renewed; when it is over too, the next. When
  Supabase does not say, the cookies stay and that request has no session. It is unknown when a renewal failed, the
  one of the next session or the one that said that the one read is over. It is nobody (`null`) when nothing was
  renewed: the one read was asked about because of `…-signed-out`, and so was the next one, whose token is still
  good.
- **A newer copy that answers for a renewal that failed** (`goOnWithNewest`) is asked about first when a sign-out of
  this browser left the id of its session, and does not answer when Supabase says it is over or does not say.
- **An older copy may say who is visiting** (the `getClaims` wrapper of `createSessionClient`) when the renewal of the session
  read fails for no reason of the session, its token has run out and the browser has another copy of it with a token still
  good, which the keys the process has say that Supabase signed. Of several, eight at most, the first one that is signed.
  That access token is verified and its claims are the answer. Nothing of that copy is stored, written or sent, as its
  refresh token may be two behind. Not when Supabase has said that the session is over, nor when a sign-out of this browser
  left its id, nor once the same client signs out. It is for `getClaims` and what reads through it (`getSession`,
  `requireRole`, `getVisitor`, `sessionOf`): `getUser`, `refreshSession` and a data query of that client have no session
  then. In `proxy.ts` such a visitor does not count as verified (`isByOlder`): when the renewal hung the page gets
  `UNREACHABLE_HEADER`, so that a sign-out there renews first, and `getSession` says no session. `getClaims` with no token
  takes one turn more than it did, always.
- **A visit leaves the browser with one session** (`settling`). Writing a renewed session, or removing
  one that is over, takes the cookies of the others: those of the same names, and all their chunks when
  the one read is a single cookie. So once that is written, the visit writes again: every chunk of the
  renewed session (@supabase/ssr writes only those that change, and the same chunk may be the one of
  the host alone) and the removals of the host alone. It does so too when the browser has an older copy
  of the session renewed, which 0.1.7 left there for good. What becomes of each of the others (`ending`):
    - **Ended** (`logout`, scope `local`), when it is of the person who goes on, its access token is
      still good and its `session_id` is the lesser of the two. Only a 204 says that it is done (`isDone`).
      That order is the same in every host,
      so two of them never end each other's session at the same time: of any number, one is left.
    - **Asked about** (`GET /auth/v1/user`), and never ended, when its token is good and it is of
      somebody else, has the greater id or nobody goes on: whoever can plant a cookie may have planted
      the one read. When Supabase says it is over, nothing of it stays; if not, it is kept.
    - **Kept with no call** when its token has run out. **No refresh token is ever sent about a session
      the visit drops:** it may be an old one of the session the visitor goes on with, beside a token
      of somebody else, and nothing in the cookie says so.
    - **Not kept nor asked about:** the one read, when the answer was about it, and older copies of the
      session that goes on.
    - **The ones kept before are asked about too** (`held`), `MAX_OTHER_SESSIONS` at most, when the visit renews or the
      one read is over, and their access token is still good and the keys the process has say that Supabase signed it (no
      call is made nor waited for to tell): one it says is over leaves its
      cookie. With no renewal nothing is asked, and no refresh token is sent about them. With nothing else to ask, that call
      adds its time to the visit: 2 s when it takes 2 s, and 5 s when it hangs. The worst visit asks `GET /auth/v1/user` 16
      times after a renewal, and 24 when the one read is over (8 and 16 without the kept ones).
      In `proxy.ts` a call of these that gets to the limit counts as time over, as one about a session the visit drops
      does: the page is told not to renew (`SKIP_RENEWAL_HEADER`), or that nobody is known (`UNREACHABLE_HEADER`) when
      the one read is over, so for that request `refreshSession()` returns an error and `getVisitor` says `UNKNOWN`.
  A sign-in ends nothing: it keeps the session it writes over. What the same client was doing with that
  one gives way to it: supabase-js may begin a renewal by itself when the client is made, and its answer
  came after the sign-in and wrote the old session over the new one (`RefreshState.signedIn`,
  `isOutdated`). A renewal answered while a sign-in is on its way waits for it (`signingIn`, inside its own
  limit), or supabase-js, which keeps one session, could lose the new one before writing it. When Supabase refuses that
  sign-in, the call returns once what the renewal gave is written (`RefreshState.unwritten`), or the route would answer
  with the token before. And it may save the
  new one twice, for the two of them, as when the keys take longer than `PATIENCE`: the writes of a client go one
  after another (`inTurn`), and the second one leaves the copy too. It may also be the new one that is
  renewed at once, where the clock of the host is ahead by the life of the token or more (ten minutes at
  moilolon.com): then what is left to write of the sign-in is
  only the ones it keeps and its id, and the renewal keeps the copy. Of several sign-ins at once in one client
  supabase-js writes one, and the others are kept (`RefreshState.entered`). It writes the one it saved last, which may
  not be the one Supabase answered last, as with a `setSession` beside a password: that one is then the last sign-in,
  also when its token has run out or is about to. A code written alone, as when a new password is asked for at the
  same time, does not change which one it is.
  One that is answered before supabase-js has read the session it begins with waits for that (`started`): it may be
  removing it, and supabase-js would return before the new one is written. That wait has no limit of its own, or a
  process that was busy for longer than that would write nothing: what the start asks for has one. A renewal that
  ends when somebody has signed in writes nothing, and its session is kept with the others
  (`RefreshState.renewed`): the token its cookies have was used, and a day later nobody could end that session
  with it. **When that renewal is still on its way,** as in a route without `proxy.ts` over a session
  whose token ran out, the new session is written at once, and the call that signs in then waits for the
  renewal (`RefreshState.renewing`), inside the limit that one has, to write what it gave.
  So the call may take until 5 s after the client was made, when it would have been answered before. Behind `proxy.ts`
  too, when the renewal hung there: the client begins it again, and the request takes 10 s. And on a host whose clock
  is that far ahead, that renewal may be the one of the new session, which supabase-js begins as soon as it is
  written over another: the call waits for that one, also when nothing was renewing the one before. A route that gives
  up on it sooner answers with the new session all the same, and the one before is kept with its old token. With no
  renewal on its way it waits for nothing. The call returns once all that the client is writing is written
  (`saving`): supabase-js may save the new session for that renewal, and not for the sign-in. And where the
  browser may not lose the others (`isLosing`: through `cookies()` when the one read is over, or without
  `AUTH_COOKIE_DOMAIN`) the visit ends none and asks about none.
  **A sign-in and a sign-out of one client go one after the other** (`after`), in the order they were called: at
  once, the sign-out removed the cookies of a session it had not seen. The second waits for the first no longer than
  that one may take, from when its turn came, and then has its own time: 5 s for a sign-in, which has no limit but
  is given up on then, and 10 s for a sign-out. So any number of them go in order, and each waits for all before it.
  So a route that gives up on a sign-in after 3 s and signs out waits 2 s more, and none after 5. Nothing says that
  the route no longer wants it: supabase-js takes no `signal` there. A session that comes of it before the sign-out
  removes the cookies is ended too, in a time of its own (up to 5 s more), and what was still to be written of it is
  not (`closed`); one that comes later is written, and the visitor is signed in, as in 0.1.7.
    - Which calls are sign-ins is known by their names (`isSignIn`), and not by what they ask (`authCall`): the
      turn is given when they are called, before they ask anything, and nothing says later which call a request is of.
      The names are a pattern, so that a new `signIn…` or `verify…` is in it, and a test of `sign-ins` calls all that
      supabase-js has and fails when one that asks for a session does not take its turn.
    - `refreshSession()` takes none, nor with the token of the session there is, which the cookies say, also to the
      first call of a client (`isOwnToken`): it gives no other, and a sign-out awaited where supabase-js tells of it, or
      it where that tells of a sign-out, would wait for a limit. So with a sign-out called at once both run at the same
      time, and it may return «Refresh Token Not Found», as the sign-out has ended its session. That one is over in
      any case.
- **`follows`.** A renewal writes in the session cookie the mark (`tagOf`) of the refresh token it was asked with.
  `isNextOf` reads it: a copy that follows another refresh token than the one of the older copy is not the next one,
  whatever their times say, so the older one is not sent.
- **A refresh token Supabase will never take is asked about once.** A visit that hears `validation_failed` leaves its
  mark in `sb-<ref>-auth-token-never` (`neverCookieName`; no token; eight marks at most), with the attributes of the
  kept cookies, and the life of the one that keeps a session refused so (`lifeOf`, an hour at least): another one
  refused in the same visit is kept for longer, and may be asked about again after it. While it is there a visit answers
  that renewal itself, as Supabase did (`isNever`). A sign-out asks, and with the scopes `global` and `local` removes
  the cookie; not one with `others` after a visit of the same client, which returns that the session could not be
  renewed.
- **The copy of the session.** Every sign-in keeps one of the session it writes. So does a visit, of the one it
  renews, when it drops others, when it writes for the domain a session no cookie with the mark had (the first
  renewal of one of 0.1.7, or of one of this host alone), and when it renews one long before its time (`isEarly`: less
  than half a life after the one before), as a host may whose clock is ahead by more than that half, less the 90 s
  supabase-js renews a token before (3.5 minutes at moilolon.com), or a site that calls `refreshSession()`. That is
  known by the times of its two tokens, both of Supabase, and by no clock. Another host asked for at the same time
  may write over the cookie of the domain, or somebody else sign in, and only the copy says that session to the
  hosts and to a sign-out.
    - **It lasts two renewals.** The first one leaves it short (147 characters), and the second one removes it, or
      whoever finds the session over: when Supabase signed the token that says which one it is, and one cookie has
      it with the refresh token (`isOfOneCookie`), as a forged one or a mix of chunks says nothing of the session it
      names. And when it gave that token less than 23 hours ago (`isSurelyOver`): Supabase deletes a refresh token a
      day after it was used, where that is on, and then `refresh_token_not_found` does not say that the session is
      over. The one read may be an older copy, of a host nobody visited or, when the answer of a visit got to the
      browser after a later renewal, in the cookie of the domain. The copy stays then, and the next visit or
      sign-out asks for it. Whoever signs in while the first runs keeps the session they write over,
      which is the one of the copy, in the same cookie: a visit that removed it would leave that session nowhere,
      and valid. So a visit never removes the copy of the very session it read, unless it writes another copy.
    - Of a sign-in it has the first place, also for its access token while the others are eight at most (a sign-out
      asks for as many without looking); of a visit, the last one and no mark.
    - A renewal writes every chunk of its session, also those that have not changed: the browser may have those of a
      sign-in by then, and the two together would read as nothing. The cookie of a session a visit drops is written
      again also when the browser has it: the other host may be removing it at the same time.
- **What that costs a visit.** With one session, also in two copies: the calls of 0.1.7, one more for the
  signing keys when there are two copies, 23 characters more in the cookie (`of_domain`) and, after a
  sign-in, some 110 in the header (`…-signed-in`). Until the next renewal after a sign-in, or after the first one of a
  cookie of 0.1.7, the copy too: some 75 more than its token has, or 147 when there is no room for it. Then 147,
  until the renewal after that one: a sign-out has one call more for it, once the others are done. When the last
  sign-in is not the one of the last cookie, one more call for the keys. With several: one call for the signing keys
  for each server process every ten minutes, and one for each other session with a good token, `MAX_OTHER_SESSIONS`
  (eight) at most. At a renewal, one more for each kept one with a good token, eight at most. A renewal writes `follows`,
  28 characters more of session in the cookie. When the one read is over, one call for each other one of the same person until one is good,
  eight at most. When a sign-out left the id of the one read, or of a copy that would take its place, or the token of
  the one read names no key that is published, one more for each client (in up to the time limit when Supabase does not
  answer), and in the second case another when Supabase refuses it with a code that does not say that the session is
  over (`bad_jwt`). No token is asked about twice (`askAbout`, `RefreshState.users`, `endedTokens`), but for one no key
  can
  verify, as said above, and all of it shares the deadline of the client: what has no answer by then, fails or
  throws about a session the visit drops is kept, and the visitor is the same. Without `proxy.ts` each client that
  writes may do it again. Where nothing can be written (a server component: `setAll` returns `false`) the others are
  neither ended nor kept, as the browser keeps its cookies.
- **How long a session is.** The figures of this file are of two, both made by the tests (`helpers.ts`), as nobody has
  measured a real one:
    - **Like the ones of the sites** (`gitHub`): what Supabase gives after a sign-in with GitHub to a project that
      signs with ES256 and has the hook of home, by its documentation, with a profile of ordinary length. The token has
      some 1,270 characters and the session cookie some 3,900, in two chunks. The `Cookie` header has some 5,300 after
      a sign-in, 4,160 after the next renewal and 4,025 from the one after.
    - **Short,** the ones of most tests, with no identity and hardly any profile: 975 and 1,685. The header has some
      2,840, 1,970 and 1,820.
- **The kept cookies** (`keep.ts`). `sb-<ref>-auth-token-kept-<id>` (whole or in chunks,
  `keptCookieName`), with `<access token>.<refresh token>` or, with no room for that,
  `..<session_id>.<sub>.<refresh token>`; the `<id>` is a hash of the `session_id` and the refresh
  token, so whoever keeps the same one writes the same cookie. The attributes are those of the session
  cookie, and so is the lifetime, 400 days: a refresh token has no expiry, so with a shorter one a
  session could be valid and nothing find it. Only the one read, when Supabase refused its refresh token as used or
  as one it will never take (`validation_failed`),
  lasts what the longest access token of the session cookies does, an hour at least (`lifeOf`); another one refused so
  in the same visit is kept as any other. A sign-out revokes
  them after the current ones and removes them.
  All of them take `MAX_KEPT_LENGTH` (4,000 characters of the header, names included) at most, whatever
  the visits: some twenty-five sessions, of which the first have their access token too (two of the ones of the sites,
  three short). When one does
  not fit even short, `…-kept-more` makes the next sign-out return an error, and the cookies of the
  host alone stay, as they may have it.
    - **The header has 16 KB in Node.js** for everything (32 for the cookies in Vercel). A server that refuses it
      runs nothing that could shorten it, so that host would be lost until somebody removes the cookies. So what
      the kept ones take depends on the other cookies the browser sent: with them, 12,000 characters at most with
      whole ones and 14,000 with short ones. The session cookies count twice, as another host may have its own
      beside the one of the domain, and no other sees it. So there is no less room for the kept ones up to 4,000
      characters of session cookie, which is what the one of the sites has, and from 6,000 on they are all short.
    - Beyond that they have 1,000 (six short ones) while all together, with the session cookies as they are, takes
      15,000 at most (`MAX_LENGTH`); from there, none. A renewal that finds more than 15,000 takes off kept ones.
      What does not fit whole is kept short, and what does not fit short is left out with `…-kept-more`: that session
      may stay valid, and the next sign-out says it with an error.
    - The most a header has, where every host has the same session cookies, is then 14,500, or what 0.1.7 sent and
      1,300 more when that is longer. Where one has a longer one of its own, *The limits that stay*.
- **What a sign-out leaves.** `sb-<ref>-auth-token-signed-out`: the `session_id` of each session it signed
  out (32 at most, 1,184 characters; no token), with the attributes of the session cookie, for the life
  of the longest access token it found, an hour at least and a week at most (`lifeOf`). A visit still running may
  write its cookies after the sign-out, and its access token would be good until it ran out. So when the session read
  is one of those, or a copy of it that would take the place of the one read, and that token is still good, the visit
  asks Supabase (not in a client made once `proxy.ts` has run out of time, `skipRenewal`: under `UNREACHABLE_HEADER`
  `getSession`, `requireRole` and `sessionOf` make none and say no session, and `getVisitor` unknown; under
  `SKIP_RENEWAL_HEADER` they make one, which may answer with that session, also when `proxy.ts` was told that it is over):
  if it is over, the visitor is nobody and the cookies are removed; if not, everything goes on as before.
  **A planted one signs nobody out:** it makes each client of a visit
  ask once more, makes the visit not fall back to a session it names and, while Supabase does not
  answer that call, makes the visitor nobody for that request, with the cookies left as they were.
  Whoever can plant it can plant a session cookie, which does more.
- **The error of a sign-out.** A failed call is an error unless Supabase says the session is over, by
  `error.code` (`GONE`; never by the status, which a hook, a ban or a gateway share), or another call
  ended it. What a call ended comes from the token Supabase accepted (`RefreshState.ended`): its
  `session_id` or, with the scope `global`, its `sub`, as that ends every session of the user. The session
  of a failed sign-out is the one of the token it was asked with (`RefreshState.asked`), not of the
  cookie: a mix may hold the refresh token of another session. A mix that the other cookies explain
  (`isMix`) is no session, so it does not keep an error of the one that has its refresh token. supabase-js
  itself takes for done any 401, 403 or 404 to the sign-out, and any 2xx: `guardFetch` records it unless
  it is a 204 (`RefreshState.refused`) and `signOut` returns it.
    - **`bad_jwt`** is what a forged cookie gets, and also a good session whose token ran out on the way
      or whose key was revoked. So the token is renewed and the sign-out asked for once more, inside the
      same time limit; only a refresh token Supabase does not know makes it no error.
    - **`refresh_token_already_used`** is an error, unless another call ended that session or the token
      beside it is none of Supabase's: its last access token may still be good.
    - **`validation_failed`** to the renewal (a refresh token Supabase will never take) is an error too, unless another
      call ended that session or, with the scope `global`, signed its person out of everywhere; and the renewal is asked
      for once: no second try is made with a token that cannot be taken.
    - **When a renewal of the same client has just failed** (in `getUser()`, or one supabase-js began by itself), for no
      reason of the session, supabase-js no longer holds it: its sign-out asks for nothing and returns no error. So that
      session is asked for apart, by a client of its own, which renews it again: it is ended, or the error says that it
      could not be. Not when it is asked for apart already (a cookie with another expiry than its token), or its refresh
      token would go twice. With the scope `others` that would use the token the cookie keeps, so nothing more is
      asked for, and the error says that the others were not signed out.
    - **So it is when the renewal is refused while the sign-out waits for it** (`isPassedOver`): all that a client does shares
      one renewal, so the sign-out gets the refusal of the one a visit had begun, and supabase-js then asks for nothing.
      Nothing says whose renewal it was, so one that only the sign-out wanted is asked for again too. Once, when all the other
      sessions and copies the sign-out asks for have been answered, and none of them ended that session or signed its person
      out of everywhere: once it has renewed, the refresh token of another copy is two behind, and sent then it ends the
      session before the second try signs out. So not while another sign-out of the same client is on its way either
      (`leavingNow`), as that one has copies of its own to send. In what is left of its time: one more call
      when Supabase refuses, and a sign-out that would have failed at once takes as long as the second try. Not when the time
      ran out, as none is left, nor when Supabase says that the refresh token was used, nor with the scope `others`.
    - **The other sessions and copies are asked for once more too,** each by a client of its own as the first time: the ones
      whose renewal failed for no reason of the session (a refusal, a 5xx, a 200 with no session, the network), so that
      nothing was asked with a token of theirs, when none of those first calls ended that session or signed its person out
      of everywhere. At the same time as the second try of the one read, in what is left of the time, and not while another
      sign-out of the same client is on its way. Of the copies of one session refused so, only the one asked for first:
      once it has renewed, the refresh token of another is two behind. One whose token does not say which session it is of
      is asked for in any case, at the same time as the one read: a planted one with an old refresh token may end the session
      before it signs out, and then with `global` the other sessions of the person stay valid, and the error says it. The one
      read is not asked for again once it was asked for apart (see above).
    - **A call that fails after its renewal is made once more,** with the tokens that renewal gave: the one of a session asked
      for one by one, the one the client reads or another, unless another call ended it (with the second tries, and not with
      the scope `others`); the call that signs a person out of everywhere (`endAll`), also when it failed before any
      renewal; and the sign-out of a session somebody signed in with meanwhile. One more call for each one that fails, in
      what is left of the time. Until 0.3.1 each of them had one try.
    - **Of the session read, a newer copy goes in its place:** one issued after it, by what their tokens say, or any copy of it when
      the keys the process has say that Supabase did not sign the one read, whose renewal
      was refused so too. The refresh token read may be two behind it by then, and sent again it ends the session before
      the newer copy signs out. Only a copy Supabase signed, by the keys the process has: one nobody signed may say to be
      the newer, and would take the try of the real one. When the process has no keys, the first such copy is taken at its
      word, and when it goes in the place of the one read the keys are asked for, which is one more call: if they come and
      say that Supabase did not sign it, the one read is asked for then, beside it. And the one read is asked for after
      that try in any case, in the time left, when it did not end the session and no other sign-out of the client is on its
      way. But for that, no older copy of the session read is asked for again, nor one kept with no room for its access token, which
      does not say when it was issued. A copy that names a key the process does not have, as just after the project changes it,
      has the keys asked for, and waited for 250 ms at most (`PATIENCE`).
    - **When somebody signs in with the same client meanwhile,** supabase-js signs out the new session, and the one read
      is asked for apart: at once, whatever comes of the sign-out of the new one, as the rest may take all the time.
    - **With the scope `global`** a call that failed is excused only when another one signed that person out of everywhere, and
      not when another one just ended that session: an older copy may have ended it before the newest one signed out, and then
      the other sessions of the person go on. What Supabase itself says is over, by a code of `GONE`, is still no error with
      any scope: nothing can be asked with a session that is over, so a sign-out of everywhere from one ends no other session
      of that person and says nothing (*The limits that stay*).
    - **The older copies of a session wait** for the newest to be signed out, half the time left at
      most: their refresh token would end it as «used» first, and that says less.
- **How many a sign-out revokes.** The session it reads and `MAX_SESSIONS` (32) more at most. Up to
  `MAX_OTHER_SESSIONS` (eight) it does not wait for the keys. When there are more, the ones Supabase signed go first, and
  after them those it did not or that nothing can tell (short kept ones), as many as fit in the 32. What is left
  out is an error, unless what it did revoke ended it too. A mix of chunks counts as any other. Until 0.3.1 eight at
  most of those that nothing can tell were asked for.
    - **Of a session with several copies** (`signedFirst`), the ones Supabase signed go before the others, and of them the
      newest first, or the real one would wait for a forged one. With eight sessions or fewer that is known only when the
      process has keys: with none nothing waits for them, and when a whole copy waits for another one, they are asked for beside
      the sign-out (`release`). When it has some, and a copy names another key and would go before
      all those they verify, the project may have changed its key: they are asked for again, and waited for 250 ms from the
      start of the sign-out at most (`PATIENCE`). What the keys it had said of a copy holds when the ones that come do not
      have its key any more, or a forged copy would go before it. The others go after them in the order they came: the
      session cookies before the kept ones, and of each the ones that run out last first. No copy waits for the one read
      when those keys say that Supabase did not sign it. The copies that wait for the same one go at the same moment, so
      the newest first is no better there: they go in the order the keys the process had gave them (`asBefore`), as until
      0.2.3.
    - **Beyond those 32 signed ones** (`endAll`), the people the rest are of are signed out of everywhere
      (`global`), whatever the scope: one call for each person, with a token of theirs that Supabase signed,
      at the same time as the others. **That ends their sessions in other devices too,** which the owner
      accepted for this case only. It is never done when the signed ones fit, counted by `session_id` (a
      copy or a mix is no other session), nor of a person whose sessions were all asked for one by one.
      The people with the fewest sessions go one by one first, and with as many the visitor.
    - **Bounds:** none but the header and the time: one call for each person (until 0.3.1, eight people at most). When
      the session asked with was over already, the next one of that person is. A renewal on the way may
      give a session of somebody else (a planted refresh token): then the call goes out as `local`
      (`onlyOf`). Only a 204 is done, and what it did counts only for the sessions Supabase signed; a call
      that fails twice, has no answer or no time is an error.
    - **The calls,** then: the one read, 32 sessions and one for each person beyond them, which only the header bounds (some
      25 signed tokens fit in the 16 KB of Node.js), one more for each of those that fails or whose renewal is refused, and
      one more for each session that somebody signs in with in the same client meanwhile, or two. Each is one call, two
      with an expired token, and two more after a `bad_jwt`; and one for the keys. A made-up header can
      cause it. One with a session cookie and 32 kept ones takes, without the call for the keys: short ones whose refresh
      tokens nobody gave, 33 calls (9 until 0.3.1), and 41 when Supabase refuses each renewal once (17); short ones with
      good refresh tokens, 49 when each renewal is refused once (25), and 73 when each sign-out is (17); forged ones that
      say they have not run out, 65 (17), and 97 beside good refresh tokens (25), as each is refused its sign-out, renewed
      and signed out, all in one try. The 32, the header and the second tries of eight (below) bound them. The time is that of any sign-out: a
      second try begins inside the first limit and is a sign-out with what is left of it for each of its two, so 10 s in
      all at most.
    - **What planting cookies can cause with it:** only in a browser that ends up with more than 32
      sessions Supabase signed besides the one read, so with real tokens of real accounts. Whose account
      has many of them is signed out of everywhere, which its owner can do anyway. The visitor is too, by
      a sign-out of their own with the scope `local`, only when the accounts with fewer sessions there
      than the visitor fill those 32 before the visitor's do: with two of the visitor's, 31 accounts.
      Forged tokens, copies, short kept ones and junk do not count among them. They do one thing: when the
      cookie read last is one of those, no signed one is the one read, so 33 signed ones in all already make a
      global sign-out, and 32 do not.
- **The limits that stay.** The README lists none; keep them here, exact, each with what would close it:
    - **A client whose session supabase-js has dropped reads the PKCE verifiers as removed:** Supabase said that it is
      over, or its token has run out and its renewal failed for whatever reason. supabase-js keeps that in memory, also
      since 0.3.5, when their cookies stay. Closing it would take changing what supabase-js holds. So:
        - `exchangeCodeForSession` of that same client fails, also behind a `proxy.ts` that Supabase did not answer. A
          callback that exchanges the code before it reads the session, as the one of home, is not affected;
        - a sign-in started on that client leaves an index with its own flow alone: the verifiers of the ones before
          stay, some 200 characters each, and no newer flow evicts them. Until 0.3.4 they were removed when the session
          was over. Start a sign-in on a client that has not read the session;
        - when the session is dropped at the very moment a sign-in starts on that client, the verifier just written may
          go too, as until 0.3.4, and that sign-in fails once.
    - **A session cookie written through `cookies()` goes with no cache header:** by `createClient`, and so by
      `getSession`, `getVisitor` and `requireRole`, which use it. Next.js lets nobody set a header of the response from
      there, and adds none to the answer of a route handler. So a route outside `proxy.ts` that renews a session, or
      finds it over, answers with its `Set-Cookie` and no `Cache-Control`, unless the route sets one. Behind `proxy.ts`
      the renewal is of `updateSession`, with its header, but for one that failed there and is then answered to the
      page. It closes in the site: `Cache-Control: private, no-store` on the answer of every route handler that asks
      who is visiting, or `createRouteClient` there.
    - **A session whose refresh token was used** (`refresh_token_already_used`) may have an access token
      that is good until it runs out: at moilolon.com, ten minutes after it was given. Ending it takes that token
      or an admin key, and the package has neither: `signOut` returns the error. A shorter JWT expiry in Supabase
      shortens it.
    - **A session whose refresh token Supabase will never take** (`validation_failed` to its renewal) is dropped by a
      visit, since 0.2.5, as one whose refresh token was used, and asked about once (*A refresh token Supabase will never
      take*). Where nothing can be written, as in a server component, each visit still asks. So it is with a refresh token
      that was used. The session may still be there at Supabase, as after its database is put back, and nothing the
      browser has can end it: `signOut` returns the error, while the kept cookie lasts, and after that nothing names it.
      Something other than Supabase Auth that answered a renewal with that code for a fault of a moment would make the
      visitor nobody in that browser, until they sign in; none is known. Ending it takes an admin key, which the package
      does not have.
    - **A refresh token Supabase has deleted,** a day after it was used, in a project that does so: the answer
      (`refresh_token_not_found`) is the one for a session that is over. So where that is the only token the browser
      sends of a session that goes on, a sign-out gives no error and the session stays valid. A visit before it does
      the same: it removes the cookie. An error would be false for every session that ended elsewhere more than a day
      before, which is what that answer means nearly always. As in 0.1.7, there are three ways to get there:
        - another host has the session renewed in a cookie of its own alone, which this one does not see. It closes
          with the cookies of one host alone;
        - a renewal wrote nothing to the browser, as in a server component of a route without `proxy.ts` (below), or
          when that route gives up on a sign-in before it is answered. It closes with `proxy.ts` on every route, but
          for a visit whose renewal fails there at once and is then answered to the page, which cannot write it;
        - Supabase renewed the session and its answer never came, or not in time. Nobody has the new token, so nothing
          here closes it.
    - **A planted cookie with an old refresh token of the visitor, when it is the one read** and its
      token has run out: the renewal sends it, and Supabase ends the visitor's session. Nothing in the
      cookie says whose the refresh token is. Whoever has it can send it to Supabase with no cookie.
    - **A cookie of one host alone that no other sees** (from before `AUTH_COOKIE_DOMAIN`, or written
      without it). It closes when no browser has one: a renewal in its host that sees it beside another
      cookie removes it, the third one at the latest, unless their chunks mix and
      are of two people: then each host keeps its own. Until then:
        - a visit may end the session another host reads there; that host goes on with the one left, if it
          is of the same person;
        - two hosts asked for at the same time may send two copies of one session, and if the older gets
          to Supabase when the newer has been used, it ends the session: the visitor goes on with another
          one of theirs or signs in again. As in 0.1.7: neither host sees what the other sends;
        - since 0.2.3 that is so too with tokens of different lives, when the older one runs out last and has the mark or is
          a kept one, and the newer one is of one host alone. That host sends the newer one (but when the older is the last
          cookie and the newer may be next to it). Another host, which has the older one and not the newer, sends the older
          one after: at the same time or, without `AUTH_COOKIE_DOMAIN`, also in a later visit, as the renewal of the first
          host does not reach it. Then Supabase ends the session. Until 0.2.2 both took the older one for the newest and sent
          it, and the session went on if none had been issued in between. With tokens of equal life it ended already. Nothing
          in the cookies says whether one was issued in between, and when it was, sending the older one ends the session.
          It is so too when both hosts have the two copies and one reads a cookie of its own that Supabase did not sign: that
          host still sends the one that runs out last;
        - a sign-out in one host does not see it. With the scope `global` its session ends if it is of a
          person who signed out; one of somebody else stays valid.
    - **Two copies of one session with another issued between them that lasted less than both, and that the browser does not
      have,** when the newer one has no `follows`: a kept one, which has only the tokens, or one written by a version
      before it, or one a visit went on with in the place of a renewal that failed (`goOnWithNewest`). By their times it
      may look
      as if there were none (`isNextOf`), as when the project goes from an hour to
      ten minutes and back, or a copy was renewed before it had 90 s left. When the last cookie is the older copy, both
      need a renewal and the newer one has no mark nor, with `AUTH_COOKIE_DOMAIN`, a copy kept with its access token, the
      older one is sent and Supabase ends the session. It is so too when the browser has that copy, but the process has
      only the signing keys from before a change, for ten minutes at most, or the key that signed it is not published
      any more. It closes with `follows` in the kept cookies too, at some 10
      characters for each.
    - **An older copy that runs out after a newer one, when nothing says that Supabase signed them:** the signing keys take
      more than half the time limit, or the project signs with a secret (HS256), or the project has just changed its signing
      key and the process has only the old ones, for ten minutes at most, or the key that signed one of them is not published
      any more, for as long as the browser has that copy. The older one then counts as the newest, as until 0.2.2: when both
      need a renewal it is sent, and Supabase ends the session. In a sign-out it is enough that the keys take 250 ms, or,
      with eight sessions or fewer, that the process has none: then it may return an error for a session it has ended. Going
      by what the copies say would close it, and a forged one would go before the real one.
    - **A sign-out from eight sessions or fewer, one with a forged copy, when the process has no signing keys and they do
      not come in time, or the real copy has to be renewed:** with two copies of one session the keys are asked for beside
      the sign-out, and when they say that Supabase signed none of the copies the others wait for, the newest of the ones it
      signed goes at once (`release`), if its token is still good. At their usual time the others go as always, and that one
      again when it has not ended its session by then, which is one more call. One that has to be renewed first waits as
      always: once it has renewed, the copy before it is two behind and would end the session before it signs out.
      The real copy still waits for a forged one half the time left then, when the keys take that long or fail, when the
      project signs with a secret, or when the forged one names a key nobody publishes; and when Supabase then takes longer
      than the other half, that session stays valid, and the error says it. Sending the older copies sooner would close it,
      and may end the session before the newest one signs out.
    - **A sign-out just after the project changes its signing key,** from eight sessions or fewer, in a process that has
      only the old ones (ten minutes at most), when the new ones take more than 250 ms: of two copies of one session the older
      one, which its keys verify, is asked for before the newer one, which they do not. When the session cookie is not of that
      session, or a copy Supabase did not sign is asked for in its place, both need a renewal and another was issued between
      the two, Supabase ends the session for the old refresh token and the sign-out returns an error. With the scope `global`
      it ends no other session of that person then. Waiting longer would close it, and leave less time for what ends the
      sessions. What it costs when they come: one more call, and up to 250 ms, also for the other sessions. A cookie Supabase
      did not sign that names another key can cause that too, in the sign-outs of that browser. With calls of some 2.4 s or
      more those 250 ms may be what the sign-out of a session lacked: it stays valid, and the error says it.
      As the copies then go in another order and at other times, when Supabase refuses only some of the calls (a rate limit, a
      failure of a moment) another one may get the refusal, also a real copy that is now asked for before a forged one: the
      session it was for stays valid, and the error says it. A visit of the same client beside that sign-out may get the
      refusal too, or be answered up to 2.6 s later, where 0.2.3 knew the visitor; the sign-out removes the cookies in any case.
      When the cookie
      read says to be of that session and nothing says that Supabase did not sign it, as one that names a key nobody
      publishes, every real copy waits for it and they then go at the same moment, in the order the keys the process had
      gave them, as in 0.2.3: it ends well when the one that goes first is the one before the last, and not when it is older.
    - **A sign-out from two copies of one session when the older one is sent before the newest has signed out:** when each
      call takes some 2.4 s or more (1.2 s after a `bad_jwt`, as the newest then signs out twice), when a visit of the same
      client sent the older one before, or when two sign-outs of one client run at once. With slow calls the older one waits
      for half the time and is then sent. When another was issued between the two, or the other sign-out or visit has renewed the newest by then, its refresh token ends the session before
      the newest one has signed out. With the scope `global` the other sessions of that person then stay valid, and the error
      says it (until 0.2.3 it might not), but when the client that sent the older copy, or a visit of the same one, was then
      told that the session is over. Waiting for longer would close it, and leave the older one with no time when the newest
      is not good. Since 0.3.2 so it is too with more than eight sessions nobody can tell, when the older copy is beyond the first
      eight, which until 0.3.1 was not asked for; and also when Supabase refuses the renewal or the sign-out of the newest,
      as the older one goes once the newest has been answered.
    - **A sign-out whose renewal Supabase refuses twice,** or for the first time when no time is left or while another
      sign-out of the same client is on its way, leaves the session valid, and the error says it. Two sign-outs of one client that end at the same moment make no second try, neither of them. Only a token Supabase takes
      ends a session. That is so of every session the sign-out asks for one by one, the one the client reads and the others,
      which until 0.3.0 were asked for once. The second tries come after everything else the sign-out asks for, with the time
      that leaves: when a slow session takes it all, also one of somebody else, none is made, as until 0.2.3.
        - **What still has one try:** a copy of a session that is not the first one refused so, so the real one when the
          process has no signing keys and a copy nobody signed is asked for before it. One refusal leaves it valid, with the
          error. A second try for it would close that, at one more call. One try too have a call
          to sign out that fails with a token that was still good, or after the renewal that follows a `bad_jwt`; and, of
          the sessions whose token Supabase did not sign or nothing can tell, those beyond the first `MAX_OTHER_SESSIONS`
          (eight) asked for, when there are more than eight sessions, so that a made-up header does not double its calls. Of another session, the copy asked for again may be two behind a
          newer one kept with no access token: it then ends the session, with an error, and with `global` no other one of
          the person.
        - **A sign-out that begins once a second try is on its way** is not waited for, and sends what it reads. When the
          browser has a newer copy of that session, the second try may have renewed it by then, and the refresh token read is
          two behind: if Supabase takes it before that try has signed out, the session ends for it, and with the scope
          `global` the other sessions of the person stay valid, and the error says it. When the one read is the copy just
          before the newer one, that is so only since 0.3.1: until 0.3.0 both sent the refresh token read, Supabase gave the
          last one again to each, and everything ended.
        - **The one read is still the one asked for again,** though the browser has a newer copy of its session, as until
          0.3.0: when that copy is kept with no room for its access token; when the process has signing keys and not the one
          that signed it, and the new ones take more than 250 ms, or for as long as the browser has that copy when its key
          is not published any more; when the project signs with a secret and the process has asked for its
          keys, which are then an empty list; and when the renewal of that copy was not refused for no reason of the
          session. If the one read is two behind by then, its refresh token ends the session, and with the scope `global`
          no other one of the person, and the error says it. Going by what a copy says would close the first three, and a
          forged one would take the try of the real one.
        - **In a process with no signing keys, a copy nobody signed that says to be the newer** has the second try before
          the one read. When nothing says that it is forged (the keys do not come, their call fails, the project signs with a
          secret, or the key it names is not published) and that try takes what is left of the time, the session read stays
          valid, and the error says it, where 0.3.0 ended it. Asking for the one read at once would close it, and end the
          session before a newer copy that is real signs out.
    - **A sign-out of everywhere (`global`) from a session that is over already** ends no other session of that person and
      returns no error: Supabase takes no token of it, and its answer (`session_not_found`, `refresh_token_not_found`) is the
      one for a session that is over, as until 0.2.3. So it is in a client that has signed out with the scope `local` and then
      signs out with `global`, or does both at once and the local one ends the session first: the other devices of the person
      stay signed in. Since 0.2.4 also when Supabase had refused the renewal of the local one, which until 0.2.3 failed and
      left the session for the one of everywhere to end them all with. An error there would close it, and would be false for
      everybody with no other session. A site that wants the person out of everywhere calls `signOut()` once, with `global`.
    - **A sign-out of the others (`others`) from a session a sign-out of this browser left the id of,** while Supabase does
      not say whether it is over: the client has no session for that request, so nothing is asked for, the other sessions
      stay valid and the error is `null`. Until 0.3.3 only when the copy read first had a token still good; since 0.3.4
      with any copy. Not asking first in a sign-out would close it, as its own call says whether the session is over.
    - **A session a sign-out left the id of, when Supabase does not answer `proxy.ts` about it in time and the page makes
      a client of its own** (`createClient`, `createRouteClient`): that client reads the last cookie as it came
      (`skipRenewal`). If its token has run out it is renewed, and if its refresh token is two behind Supabase ends the
      session, also one that was still valid. It was so already when anything else used up the time of `proxy.ts`; since
      0.3.4 that question may too, where a good copy was read before with no call. Choosing the newest copy under that
      header would close it.
    - **An older copy that still serves, when the process has no key that says Supabase signed it:** the signing keys are
      late or older than the token, or the project signs with a secret. Also for `getUser` and a data query, which have no
      session then: only `getClaims` reads that copy. With the newer one run out and its renewal failed, the visitor
      is unknown for that request, and the cookies stay. Reading it all the same would take the word of a forged one. Behind
      `proxy.ts` with a renewal that hung, `getSession` and `requireRole` say no session, as the page gets
      `UNREACHABLE_HEADER`.
    - **A copy that says to be the newer and runs out first, when the process has no signing keys:** the renewal waits for
      them, up to 2.5 s, before one of the two is sent. Until 0.2.2 it waited so only for one that ran out last, and 250 ms
      for this one. It waits so too for one that says to be issued between the copy read and a newer one, also with tokens
      of equal life. When the renewal then takes longer than what is left of the 5 s, the visitor of an expired token is
      unknown for that request, and `requireRole` sends them to the sign-in. The cookies stay, and the next request asks
      again. A cookie Supabase did not sign can cause it too, in the visits of that browser and no other. When Supabase
      takes that renewal and its answer comes too late, the browser keeps the copy before, and a later visit that sends an
      older one ends the session. Not waiting would close it, and the older one would be sent, which may end the session.
    - **`refreshSession()` and `updateUser()` while a copy two or more renewals behind has a good token,** and the newest
      has run out. Since 0.2.6 they read the last one issued (*Which session is read*). The older one is still read in
      these, and then the first sends its refresh token and the second writes it over the newest, and Supabase ends the
      session, at once or at the next renewal:
        - the newest has no `follows` (a kept one, or one written by a version before 0.3.3), no mark nor, with
          `AUTH_COOKIE_DOMAIN`, a copy kept with its access token, and the browser has no copy Supabase signed that was
          issued between the two. By their times the newest always may be next to the older one there (`isNextOf`), as
          it has run out first, so the older one is sent as in a visit where both need a renewal. So it is in a site
          without `AUTH_COOKIE_DOMAIN`, and in a host that goes on with a cookie of its own (`isApart`), until the next
          renewal writes `follows`;
        - nothing says that Supabase signed both: the project signs with a secret (HS256), the process has only the
          signing keys from before a change, for ten minutes at most, or the key that signed one of them is not published
          any more. Or the process has no keys and they do not come in the 5 s: `updateUser()` then writes the copy read;
          `refreshSession()` sends nothing and returns the error. So it was until 0.2.5 too, but for a newest that is only in
          a kept cookie: nobody waited for the keys then, and the older one was used at once;
        - the site gives the refresh token of the older copy (`refreshSession({ refresh_token })`): that one is sent;
        - a renewal hung in `proxy.ts` (`skipRenewal`): the last cookie is read as it came, whichever copy it is, and
          `updateUser()` may write it; `refreshSession()` sends nothing then.

      When the copy read is the one before the last nothing is lost in any of them: Supabase gives the last one again.
    - **Sessions of two people in one browser** are never ended by a visit, and a host that reads its own
      cookie never changes person but for a sign-in. One that reads the cookie of the domain shows whoever
      wrote it last, as in 0.1.7, or the last one to sign in while the browser has that session. That one
      may be longer than the one it had: 0.1.7 then left it in pieces, and that host with nobody, and now it
      shows that person. When the one of a host has more
      chunks or fewer, it is also read whole before chunks, whatever the order. It closes with the cookies
      of one host alone.
    - **A session kept and ended elsewhere** stays in its cookie until a visit renews or finds the one read over while
      the access token of the kept one is still good, or until the next sign-out. Once that token has run out only its
      refresh token would tell, and sending it would renew a session the visit does not go on with. A visit that asks
      nothing else does not ask about it, and past eight kept ones the rest are not asked about.
    - **An error although every session was revoked:** when a call fails, or is refused by something other
      than Supabase Auth, about a session that was over already or that nobody had (a forged one); with the scope `global`,
      when a call about a copy fails and the session was over already by the time the others were answered; with the scope
      `global`, when two sign-outs of one client run at once and a renewal is refused: the one that did not sign the person
      out returns that refusal; with the scope `local`, when a second sign-out of one client begins during the second try
      of the first and sends a copy before the one that try renewed (since 0.3.1); when
      there are more than 32 and some that nobody can tell (short kept or forged ones) are of sessions that were over, as
      the rest are not asked for; and when somebody planted a `…-kept-more`. It never hides one that is
      valid, but for the next limit. Only an answer of Supabase to that call closes it.
    - **A cookie whose token names one session and whose refresh token is of another real one that no other cookie has,** as
      somebody who has that refresh token may plant: when its renewal is refused and another call ends the session it names, it
      is taken for done, and the other session stays valid with no error. Since 0.3.1 also when it is the second try of a copy
      that ends the one it names. Asking once more for the one read whenever Supabase did not sign it would close most of it, at
      one more call.
    - **More than 32 sessions, some of which nobody can tell** (kept with no room for the access token, or all of them
      when the signing keys do not come): those beyond the 32 stay valid, and the error says it. No global sign-out is
      asked for them, as nothing says whose they are. Signing in and out again does not reach them, as their cookies are
      gone; the scope `global` does, for the people it signs out. Asking for more at once would close it up to that number,
      and let a made-up header send Supabase more calls. With more than nine sessions and the signing keys hung, the
      sign-out takes up to 2.5 s more than 0.1.7, which asked for one. More than 32 signed ones are not within reach of a site on
      Node.js with its own limit of 16 KB for the headers: 33 signed tokens take some 25. Short kept ones are, but the
      package keeps 4,000 characters of them at most, some twenty-five.
    - **The header of a host with a long cookie of its own alone**, which no other host sees, may pass the limit of
      the server while it is not visited. A sign-in or a visit in another host adds up to 4,000 characters of kept
      sessions, 110 of the id of the last sign-in and 24 of the mark, and does not know. On Node.js, with 800
      characters of other headers, the dashboard is refused from a cookie of its own of some
      12,700 characters after one sign-in at home, 11,800 after two, 10,700 after three
      and 10,300 after five: with short sessions, whose cookie has 1,685. With those of the sites both are of the same
      length when they are of one person, and it takes a name, a login and an address some 400 characters longer than
      ordinary, as with 0.1.7. It is back when what is too much goes: the copy at the second renewal at home, and the
      other kept ones at a sign-out there. From 13,700 on the session of home alone is too much beside it, until a
      sign-out at home; with 0.1.7, from 13,900. It closes with the cookies of one host alone: the first renewal in
      that host removes its own. The package cannot: that server runs nothing of it, and no other host sees that
      cookie. **A site can,** with a server that takes longer headers: on a Node.js of its own, by starting it with
      `NODE_OPTIONS=--max-http-header-size=32768`; on Vercel nothing is needed, as its documentation gives 32 KB for the
      headers (not tested).
    - **Session cookies of more than 14,800 characters** leave no room for the copy of a sign-in. Then a visit or a
      sign-in that ends after it may bring back the person before, and leave that session valid with no error, as in
      0.1.7. Shorter sessions would close it.
    - **A renewal that hangs, when what says whose the token is does not come in the same 5 s,** leaves nobody for that
      request, with `proxy.ts` too, and the cookies stay. That is the signing keys, when the process has none that serve by
      then; and for a token no key can verify, what Supabase says of it, which is asked for when 2.5 s have gone, or when
      the keys come if that is later. 0.1.7 asked for both afterwards, with a time of their own, and knew the visitor if
      they came in it. Such a time would close it, and a page would take 5 s more whenever Supabase hangs.
    - **A renewal that Supabase refuses to `proxy.ts` and would take a moment later** leaves the visitor of an expired
      token unknown for that request, and one with a token still good with it not renewed: for 10 s the page does not ask
      again, or from 1 s to 12 s when its clock is 2 s behind the one of `proxy.ts`. The cookies stay, and the next request
      asks. Until 0.2.0 each client of the page asked, and the first one could get it. So after one bad second of Supabase:
        - `requireRole` sends the visitor of an expired token to the sign-in, where 0.2.0 let them in;
        - when what Supabase would say by then is that the session is over, the cookies stay until the next request and the
          error is the first refusal, and not that one: `/api/session` of home answers 503, where it said that there is
          nobody;
        - `signOut({ scope: "others" })` after a visit of the same client returns that the session could not be renewed;
          without that visit, and with the other scopes, it asks again;
        - when the signing keys are late or hang too, the visit takes what one that is refused does, up to 2.5 s more than
          with a renewal that is accepted.

      Asking again in the page would close it, at the price of that call and its time in each visit of whoever Supabase
      refuses.
    - **A host whose clock is ahead by the life of a token or more** (ten minutes at moilolon.com) takes every token for
      expired: it shows nobody, as in 0.1.7, and each of its visits renews the session, and leaves a copy of it when
      the last renewal was less than half a life before. From 90 s less on, each visit renews it already, and shows the
      visitor. The other hosts show who they have to. It closes with the clock right.
    - **A sign-out with no answer** (Supabase down for longer than the limit): the cookies are removed and
      the session stays valid; the error says it. The refresh token is needed to try again, and keeping
      it would leave the visitor signed in. Only a queue on the server, with a store, would close it.
    - **A request that already passed `getClaims`** when the sign-out ends finishes with its token: Supabase
      takes an access token until it runs out for everything but its own `/auth/v1`. A shorter JWT expiry
      shortens it.
    - **A site without `AUTH_COOKIE_DOMAIN`** under the domain cannot write the cookies of the domain:
      its sign-out revokes them and they stay, over. It closes when the site sets it.
    - **A site with a version before 0.1.8** neither reads nor removes the kept cookies nor the
      `…-signed-out`, and its sign-in does not leave its id. After a sign-out there, the session of the last
      sign-in, when it is kept too, is shown again in the sites of a later version until its access token runs out.
      After a **sign-in** there, while the browser keeps the session of the last sign-in of a later version (until
      its next renewal, or for longer when there are more), the sites of a later version go on with that one, and
      after their next renewal both do, for good. Nothing in the browser tells that sign-in from a visit that ended
      late. So update first the site that signs people in (home) and never put it back to a version before 0.1.8
      while the others have a later one; it closes with every site updated.
    - **A renewal that wrote nothing to the browser** (the route answered before it ended, as with one that
      supabase-js began by itself) leaves there the token before, which Supabase still takes: for a day, where it
      deletes them. As in 0.1.7.
    - **A sign-out may take 10 s,** as in 0.1.7, when the token of any of the sessions has expired, not
      only of the one read, and its renewal and its sign-out both come just in time: with one limit for
      the two, a slow renewal would leave the session valid. And up to 5 s more when the same client was signing
      somebody in, from when that began, as it waits for that: also when it is awaited where supabase-js tells of a
      sign-in (`onAuthStateChange`), as each waits for the other then. A sign-in waits up to 10 s for a sign-out, also
      when it is awaited where supabase-js tells of one: that sign-out takes 10 s, and then ends the session of
      the sign-in too, whose cookies it removes. 0.1.7 left that one valid with no error. Of several called at once
      each has those waits, one after another: with a sign-in, a sign-out and both again, the last one begins 20 s
      later at most. With a copy that Supabase did not sign a sign-out may take longer than until 0.2.2, and never more than
      those 10 s: the copy it signed has its time first.
    - **A visit in a client where a sign-in does not answer** takes up to 5 s, when its token has to be renewed: the
      renewal waits for the sign-in, or the new session could be lost. In 0.1.7 it did not wait, and could lose it.
- **`updateSession` and the other sessions.** Renewing or removing the session it reads also takes the
  cookies of another one off the request. And of the ones that were kept, the visit leaves out what no longer fits in
  the browser. So it forwards all the sessions the browser sent, those kept too, but the ones that are over
  (`RefreshState.done`), as kept cookies, and an empty cookie for each name it removes, so that a sign-out behind
  `proxy.ts` finds them and the page has the one renewed or none. It does not forward the chunks as they came: they
  would be tried with those of the renewed session. Beyond 33 it forwards them while they take no more than what the
  browser sent: only planted chunks make more, and then a `…-kept-more` makes the sign-out say so.
- **Tests of a sign-out.** `sign-out-beyond` has the ones with more than 32 sessions, of one person and of
  several, and when they are not signed out of everywhere; `sign-out-states` goes through every state of
  two sessions of one person in every kind of route, with the scope `local` so that each needs a call of
  its own; `sign-out-scopes` signs out of everywhere (`global`) from sessions of two people;
  `sign-out-failures` fails each call; `sign-out-chunks` cuts the chunks in each place that matters;
  `sign-out-forged` adds forged sessions, up to twelve, and has the change of the signing key; `sign-out-malformed` adds cookies that are no
  session, and junk chunks; `sign-out-many` has up to twelve sessions;
  `sign-out-limits` has the limits closed after 0.3.1; `sign-out-refused` has the renewal
  refused in a visit, in `proxy.ts`, or in the client that signs out, also with two sign-outs of it at once, and the
  second try of each session and copy the sign-out asks for; `sign-ins` has what a
  sign-in leaves whatever ends after it, the sessions the site gives and Supabase refuses or takes, and several
  things at once in one client; `header` has how long it
  gets, by the lengths of the session cookies of each host, what fits of the kept ones and what sessions as long as
  those of GitHub take; and `sign-out-visits` reads who is visiting before it
  signs out, in four ways (`-proxy` and `-routes` from every state of two sessions, `-planted` beside forged and
  broken cookies, planted chunks and long tokens); `watch` says what is wrong of a visit.
  `sign-out-renewals` makes a visit an hour for twenty hours, each with the token run out, and measures the
  `Cookie` header, and `-kept` the same when the visits have to keep the other session. `sign-out-hosts` visits two
  hosts in turns, each with cookies of its own, and `-race` both at the same time, from every placement of two sessions
  and their older copies. `kept` has which session a visit reads, which it ends, asks about or keeps, its
  calls, and what happens when they fail, and which copy `refreshSession()` and `updateUser()` send or write. `accounts`
  has who the visitor is with sessions of two people, over ten visits, or that are over. `refused-renewal` runs each
  request twice, with what `proxy.ts` tells of a renewal refused and without it, and compares them; it says for how long
  that serves and of which session, and sends that header as a visitor would. `visit-time` makes each endpoint slow or
  hang, by a clock of the test, and says how long it takes and who is known, also while the same client has other calls
  on their way. That clock (`timed`) goes on only when all is waiting, can end either of two timers that are due at once
  first, and fails when nothing is left to wait for. In the rest the clocks stand still (`standStill`: `Date`, the
  timers and `performance.now`, which the limit goes by) but for the ticks of a test, so a stall of the machine is no
  time over; a call that waited would never end, and the test fails for that. The fake signs in another thread, so no
  count of turns says that it has: a test that needs one answer after another holds it (`gate` in `sign-ins`). Only two
  go by the time of the machine: `next-build`, as its server is another process, and `timeout`, for the one of a real
  socket (its others are on `timed`). A test that depends on the signing keys says at its start which ones the process
  has (`forgetKeys`, `giveKeys`; inside `timed`, where there is one): moving the clock on and back leaves those of an
  earlier test fresh. `withClock` puts one host ahead of Supabase or behind it. They share `visit-harness.ts`. They
  share `sign-out-harness.ts`, which runs the route with Next.js's own `cookies()`, and the fake of `helpers.ts`
  (`sessionsAtSupabase`), which honours the scope and answers with the fields, claims and codes of the real one, in its
  order. `sign-out-errors` has what `signOut()` returns for each answer, `sign-out-every-session` and `sign-out` the
  cases with a name, and `next-build` what a real Next.js sends, and how long it takes with Supabase hung or refusing,
  and its fixture calls every export a site takes (`proxy.js` with `sessionOf`, `/api/gate` and `/api/rules`).
  `require-role` has nobody against unknown for each answer home told apart, `getVisitor`, `sessionOf` and the two
  addresses; `cookies` the options and the removals of a site's own cookie, line by line as home wrote them; `safe-next`
  the origins. `auth-calls` has which calls are of Supabase Auth, with files of Storage at paths like theirs.
  `cache-headers` has the responses whose first write of cookies wrote nothing.
  `visit-limits` has what closes or narrows each limit of a visit since 0.3.3, and what has to stay as it was.
  `older-copy-proxy` has what `proxy.ts` tells the page when only an older copy answers.
- **The simulator** (`test/sim/`). It makes random sign-outs and visits of one client from seeds, runs each on two trees
  of the package and prints the rows that differ. It runs thousands of orders of copies, refusals and times that no
  suite names, so a change to `src/client.ts`, or to a module taken out of it, that is to change nothing is checked
  with it against `main`. It is no test: its files are not `*.test.ts`, so neither `npm test` nor the GitHub checks run
  it, as it takes minutes; `npm test` only checks its types.
    - **To compare two trees:** `npm run sim -- <family> <first seed> <how many> <tree> <other tree>` (`compare.ts`), as
      `npm run sim -- two-any 1 3000 ../main .`. The first tree is the one the other is compared with. It ends with 0
      when no row differs, with 1 when some do and with 2 when it could not run. It prints how many rows differ in each
      kind, the worse in capitals (a run that did not end, on one tree or on both, which always counts as a row that
      differs; a session left valid that the first ended, with an error and with none; no error with a session valid;
      `local` ending another device; `others` leaving other sessions; over the 10 s; a visit that differs) and then the
      rest (slower, faster, an error more or less, other calls), with some rows of each whole (`--show`). It writes no
      file. Each tree runs in a process of its own (`rows.ts`, which by hand gives the rows of one tree), `--batch`
      seeds at a time and one process after another.
    - **A tree** is a checkout with its `src/`, its `test/helpers.ts` and its dependencies, and not a `dist/`: the
      helpers hold the signing keys of the process in the modules of their own tree. `.` is this one; a worktree of
      another branch serves, and for a tag, `git archive v0.2.3 | tar -x -C <folder>` in a folder beside a
      `node_modules` (a link to this one, when the dependencies are the same).
    - **A family** (`sign-outs.ts`) is what the client does in a kind of world, as `one-refused`. What it does: `one`
      sign-out, with a visit before it or on its way in half of them (a third in `kept`); `two` sign-outs, at once or
      the second a little later; a visit `beside` a sign-out that is on its way; `visits` alone. The world: `refused`
      (renewals that Supabase refuses), `turned` (a change of the signing key), `kept` (the session read has run out, or
      is about to, and its copy before is in a kept cookie; there is always a refusal, and the calls that are answered
      are not slow), `never` (Supabase will never take some of the refresh tokens of the browser: `validation_failed`),
      `logout` (some calls to sign out are refused) and `any` (what `refused`, `turned` and `kept` have, with no weight
      on any of it). `never` and `logout` draw what is theirs after everything else, so that they change no seed of the
      other sixteen families. `visits-logout` has no sign-out to refuse. Every one has copies of the sessions of one or
      two people in session cookies and kept ones, copies Supabase did not sign, other devices, a process with the
      signing keys or without them, renewals that are slow or refused on a schedule, calls to sign out that are slow,
      and signing keys that are slow or hang. The draws of a seed are made in the order of that file: a change to it
      changes what every seed is.
    - **What it models of Supabase** (`supabase.ts`), which is not the fake of `helpers.ts`: the family of refresh
      tokens of a session. The last one gives the next; the one before gives the last again, with a new access token; an
      older one ends the session (`refresh_token_already_used`), and one of a session that is over, or that it never
      gave, gets `refresh_token_not_found`. An access token is taken while it has not run out, its key is published and
      its session is valid (`bad_jwt`, `session_not_found`). A sign-out honours its scope and answers 204. The refusals
      are a 429, a 500, a 422 `hook_timeout`, a 403 `user_banned`, an error of the network, a 200 with no session and
      the page of a gateway; in `logout` a call to sign out gets one of them too, and in `never` a renewal gets a 400
      `validation_failed`. It is the simulator's own because each tree brings its own helpers, and both have to be given
      the same Supabase: what changes in how `sessionsAtSupabase` answers (the families of refresh tokens, the codes) is
      changed here too.
    - **What it does not:** nothing of it has run against a real Supabase. What a call does is done at once when it is
      answered, with no deleted refresh tokens and no second factor. Only a renewal and, in `logout`, a call to sign out
      are refused, and only the signing keys hang: a question about a token (`GET /auth/v1/user`) is always answered,
      and quickly, and so is a call to sign out in the other worlds, in up to 2.6 s, so there they fail only when the
      time of the client runs out. A refused sign-out is never a `bad_jwt`, and only `never` answers
      `validation_failed`: #24, which changes what is done with it, changed none of 3,986 rows of the worlds there were
      before. It has one client in a route that writes: no `proxy.ts`, no server component, no two requests at once, no
      sign-in. The time is the clock of `timed`, which goes on only when all is waiting, so nothing is as slow as a busy
      machine makes it. A signature comes back one turn after it is asked for, or as many as `--turns=<n>` says, and
      always in the order asked. In a real process, and in the suites, it may take longer, and not the same each time:
      with two turns 24 of 4,978 rows of one tree are other rows, 3 of them in the error or in what a visit was
      answered, and in the pool of Node.js 58, 16 of them so. So a change that is to change nothing is compared with
      `--turns=2` too; what shows only in the orders of the pool is still not seen.
    - **What it cannot be the check of:** a refused or failed `GET /auth/v1/user`, a deleted refresh token, `proxy.ts`
      and its three headers, a sign-in beside a sign-out, a server component, and any order that no number of turns
      gives; a refused call to sign out only in `logout`, and `validation_failed` only in `never`. For those the suites
      are the check (most of *The error of a sign-out*).
    - **A seed gives the same row on every run,** in a batch and by itself: 15,940 rows of seven families run twice on
      one tree had none that differed, and 160 seeds run by themselves gave the rows of their batch. That is so because
      the signatures are made in the thread of the run, each answered one turn later (`holdCrypto`). In the pool of
      Node.js, as in the suites and in the reviews that ran it before it was kept here, each comes back a turn sooner or
      later as the machine is busy: 6 of 598 rows then differed between two runs of one tree, in the order of calls that
      go at once and, in 2 of them, in what a visit was answered. So the seeds of those reviews make the same sign-outs
      here, and some 1 row in 100 is not the one they report: of 9,969 rows of ten families of the review of #22, 84
      differ, 70 in the order of their calls alone and 14 in the error, in what a visit was answered or in how long the
      sign-out took.
    - **How long:** some 12 to 23 s for 1,000 seeds on one tree, on a busy machine, so twice that to compare two.
    - **Against 0.2.3** (`v0.2.3` first, `main` at #22, `c28ed78`, second), 13,946 sign-outs of six families: 3,372
      differ. 18 leave valid a session that 0.2.3 ended, all with an error; none has no error with a session valid, ends
      another device with `local` or goes over the 10 s. 2,075 are slower (250 ms in the middle, 6.6 s at most) and 717
      end a session 0.2.3 left valid. Of 1,994 rows of `visits-any`, none differs.
- **`next` and «no access».** `updateSession` copies the URL asked for into the request header
  `x-moilolon-next` (overwritten on every route the proxy runs on; outside its matcher it is
  whatever the visitor sent, which is why `requireRole` still passes it through `safeNext`), and
  `requireRole` sends it as `?next=`, after `safeNext`; without the proxy on that route,
  `requireRole(role, { next })`, where `next` must be an absolute URL (`https://site/page`): the
  sign-in is on another host, so a relative one would resolve there, and `requireRole` throws on
  it. `safeNext` also checks the normalised result, so dot segments (`/.//evil.com`) cannot
  rebuild `//host`. The «no access» page is `/no-access` next to `AUTH_LOGIN_URL`, and home
  serves it.
- **Which roles enter** (`requireRoleWith`): what is asked for is made a list before comparing, as
  `"owner".includes("own")` is true and a role called `own` would get in. A session with no role (`null`)
  never enters, whatever is asked for. An empty list lets nobody in. Of a
  list any one role is enough, and `session.role` says which one the visitor has.
- Next.js reads `config.matcher` statically, so a site writes its matcher as a literal in
  `proxy.ts`; `authMatcher` returns a list to test it against (the private routes and, by default, the
  sign-in ones and `/api/session`, which `{ authRoutes: false }` leaves out), it cannot be called there.
  `updateSession` skips a last path segment that ends in a dot and letters or digits (`/p/panel/a.b`,
  taken for a file), so a private dynamic route with such a segment is never refreshed there.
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
