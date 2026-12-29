# Orchestration

How a large request gets built in this repo: written down as phases first, then built by a
coordinator and its workers. This file is the same in every moilolon repo and comes from
workbench's templates: change it there, not here. What is particular to this repo is in
`docs/plan.md`, and where the two differ `docs/plan.md` wins.

## When a plan comes first

- A request that fits one pull request needs no plan: it is done as
  `.claude/rules/git-workflow.md` says.
- A larger one does not start as code. The coordinator first writes it in `docs/plan.md` as
  phases (section 6) and a task graph (section 7), a plan reviewer reads it, the owner says yes
  to that change with what the reviewer found in front of them, and only then are the other
  workers sent.
- `docs/plan.md` describes the current plan only: when the plan changes, its text changes with
  it. What is built is what `main` holds.

## Roles

- **Coordinator:** the session the owner talks to. It keeps `docs/plan.md`, sends the workers
  with Orca's `orchestration` skill, reads their results and reports. It does not implement.
- **Workers:** one per task, each in its own child worktree, at most four at a time.
    - *Plan reviewer*: a clean context, given the change to `docs/plan.md` and the ground rules
      but not the coordinator's conversation. It looks for gaps, phases that overlap, acceptance
      criteria that cannot be checked and questions that should be spikes. It does not rewrite
      the plan: the coordinator corrects it, and what stays unresolved reaches the owner with
      the plan.
    - *Spike*: answers one open question with a minimal proof. Its code is thrown away.
    - *Implementer*: a phase, or a part of one, with its tests.
    - *Reviewer*: a clean context, given the diff and the acceptance criteria but not the
      implementer's conclusions. It finds faults and checks the diff against the ground rules.
    - *Fixer*: corrects what the reviewer or a failing check found.
- A worker that finds a problem outside its task reports it and does not fix it; the coordinator
  opens a new task or asks.
- A worker closes only the processes it started itself, by their PID. It never kills a process by
  name (`taskkill /IM`, `Stop-Process -Name`, `pkill`): that would close the owner's programs.

## The brief

Each worker gets a brief that can be understood without the coordinator's conversation. It says:

- the task, and the phase of `docs/plan.md` it belongs to;
- the files it may touch, and what is left out;
- when it is accepted;
- the proof it has to return.

What the brief does not say, the worker asks; it does not assume it.

## Models and effort

Each worker is started with its role's model and effort (`--model`, by its alias, and `--effort`
at launch), so the quota is spent where a mistake costs most:

- **`opus`, `high`:** the plan reviewer and the reviewer. They read little, and what they miss
  is paid for by everything that comes after.
- **`sonnet`, `medium`:** the spike and the implementer.
- **`sonnet`, `low`:** the fixer, which is told what to correct.
- A task the reviewer sends back twice is redone with `opus` and `high`. A phase that needs
  another model or another effort says so in `docs/plan.md`.

The coordinator runs on the model the owner chose for the session.

## A phase

- Each phase, or each numbered part of a phase too large for one review, is one pull request.
- In `docs/plan.md` a phase says its **Scope**, what it leaves **Out**, its **Files** and when it
  is **Accepted**; and, where they apply, its **Contract**, its **Spikes** and its **Risks**.
- A phase adds files and adds lines; it rewrites none of another's. One that has to rewrite a
  shared file says so in its **Files**, and no other phase runs beside it.
- When two phases of the same wave finish, the second brings `main` in and runs the checks again
  before it is merged: worktrees keep two phases off each other's files, not from contradicting
  each other.
- When a phase is merged, the coordinator removes its worktree and its branch.
- **Done** means all of: the repo's checks pass; the proof `docs/plan.md` asks for was looked at
  by whoever produced it; and an independent reviewer approved it.

## What waits for the owner

- Any change to `docs/plan.md`, to a GitHub Actions workflow or to a repository setting.
- Merging a pull request that releases a version (a `feature`, `bugfix` or `hotfix` title, or any
  type with a `!` before the colon, such as `refactor!: …` or `refactor(api)!: …`), and anything
  outside this repository.
- A spike that answers no: its phase stops and the alternative is proposed.

Everything else (a `refactor`, `style`, `test`, `docs` or `chore` pull request with no `!` before
the colon of its title) is merged by squash once the reviewer approved and every check passes.

## The report

At the end of each phase the owner gets: what went in, the proof, what was not verified, the
problems found and what comes next.

What was learned does not stay in the report: a fact about the environment goes to section 2 of
`docs/plan.md`, and a fault in the process to a proposed change to this rule in workbench.
