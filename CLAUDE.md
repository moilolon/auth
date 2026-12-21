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

- `src/` is the package and `test/` its tests (`npm test`, `node:test`, no network: Supabase's
  answers are faked). What each piece does and the variables a site sets are in the README
  (*What it includes*, *Configuration*): that table is the contract, and a change to it changes
  every site that installs the package.
- The package holds no key and knows no table. It never clears a session because a renewal
  failed on a rate limit (429) or on the network: only a token Supabase calls invalid does.
- `.github/workflows/checks.yml` (job `checks`, the status the `main` ruleset requires) runs the
  tests on every pull request.
- It is published to npm by its own workflow when a release is published, from the `npm`
  environment, with provenance and no stored token. A version reaches the sites as a Dependabot
  pull request in each one.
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
