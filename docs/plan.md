# Build plan

How this repo gets built when a request is too large for one pull request: what each phase
delivers, what it leaves out, where its files live, how it is proven, and what has to be answered
first. This file describes the current plan only; when the plan changes, the text changes with
it. What is built is what `main` holds; this file is the plan for the rest.

## 1. Ground rules

1. The package holds no key and knows no table and no role by name: each site says which roles may enter a page (`CLAUDE.md`, *Structure*).
2. The README's *Configuration* and *What it includes* tables are the contract with the sites
   that install it. Changing them changes those sites, which are outside this repository: it
   waits for the owner by the common rule (`.claude/rules/orchestration.md`).
3. The browser never talks to Supabase, and the session cookie cannot be read from JavaScript.
4. Everything is in English.
5. Git as `.claude/rules/git-workflow.md` says.

## 2. What the environment allows

A phase that finds one of these facts wrong, or a new one, corrects this list in its pull request.

- The package runs inside Next.js apps deployed on Vercel, in their server code and their
  `proxy.ts`; it has no runtime of its own.
- How it is published and how a version reaches the sites: `CLAUDE.md`, *Structure*.
- What Supabase and Next.js were seen to do with a shared session (one cookie for the domain,
  two sites renewing at once, the rate limit) is in the build plan of `moilolon/workbench`,
  section 5, spike S2.

## 3. Shape

Where everything is: `CLAUDE.md`, *Structure*. A phase that adds a piece adds its file in
`src/`, its test in `test/` and its row in the README's *What it includes*; two such phases
conflict only in that table and in the package's entry point, and both are kept.

## 4. How a phase is proven and merged

The roles, what a phase is and what waits for the owner are in `.claude/rules/orchestration.md`.
In this repo:

- **Checks:** the job `checks` (`npm test`), on every pull request.
- **Proof:** the tests, with Supabase's answers faked; and, for a change to the contract, a
  site that installs the branch and still builds.
- **Waits for the owner:** nothing beyond the common rule and ground rule 2.

## 5. Spikes

A spike delivers yes or no with the proof, and what changes if the answer is no. Spike code is
thrown away; an answered spike moves to the second table with what follows from it.

### Open

| Id | Question | Before | If no |
| --- | --- | --- | --- |

None is open.

### Answered

| Id | Question | Answer | What follows |
| --- | --- | --- | --- |

None yet.

## 6. Phases

No phase is planned. A request too large for one pull request becomes phases here first.

## 7. Task graph

No task is planned. A plan's phases go here as a graph, with the waves that run in parallel and
what each one waits for from the owner.
