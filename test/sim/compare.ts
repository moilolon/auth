// Runs a family of the simulator (`sign-outs.ts`) with the same seeds on two trees of the package and prints the rows
// that differ, by kind. It ends with 0 when none does, with 1 when some do and with 2 when it could not run.
//   node test/sim/compare.ts <family> <first seed> <how many> <tree> <other tree> [--batch=500] [--show=2] [--turns=1]
// A tree is a checkout with its `src/`, its `test/helpers.ts` and its dependencies: `.` for this one.
import { spawnSync } from "node:child_process";
import path from "node:path";
import { FAMILIES, familyOf, type Row } from "./sign-outs.ts";

const USAGE = `usage: node test/sim/compare.ts <family> <first seed> <how many> <tree> <other tree> [--batch=500] [--show=2] [--turns=1]
  family   ${FAMILIES.join(" ")}
  tree     a checkout of the package (its src/, its test/helpers.ts and its node_modules); the first is the one the other is compared with
  --batch  how many seeds a process runs (500)
  --show   how many rows of each kind are printed whole (2)
  --turns  how many turns of the event loop a signature or a hash takes (1), on both trees`;

/** The most a sign-out may take, in milliseconds: two time limits. */
const LIMIT_MS = 10_000;
/** A sign-out is slower or faster from this many milliseconds: less is the clock of the run. */
const SAME_MS = 2;

const args = process.argv.slice(2);
const option = (name: string) => args.find((arg) => arg.startsWith(`--${name}`))?.split("=")[1];
const [family, from, count, first, second] = args.filter((arg) => !arg.startsWith("--")) as [string, ...string[]];
const [batch, show, turns] = [Number(option("batch") ?? 500), Number(option("show") ?? 2), Number(option("turns") ?? 1)];
const unknown = args.find((arg) => arg.startsWith("--") && !/^--(batch|show|turns)=\d+$/.test(arg));
if (unknown) fail(`${unknown} is no option of this script\n${USAGE}`);
if (!second || !Number.isInteger(Number(from)) || !(Number(count) > 0) || !(batch > 0) || !(show >= 0) || !(turns > 0)) fail(USAGE);
try {
  familyOf(family);
} catch (thrown) {
  fail(`${(thrown as Error).message}\n${USAGE}`);
}
const isOfVisits = familyOf(family).act === "visits";

function fail(said: string): never {
  console.error(said);
  process.exit(2);
}

/** The rows of so many seeds on a tree, by seed, from a process of its own. */
function rowsOn(tree: string, from: number, count: number): Map<number, Row> {
  const run = spawnSync(process.execPath, [path.join(import.meta.dirname, "rows.ts"), tree, family, String(from), String(count), `--turns=${turns}`], {
    encoding: "utf8",
    maxBuffer: 1 << 30,
    stdio: ["ignore", "pipe", "inherit"],
  });
  if (run.status !== 0) fail(`the seeds ${from} to ${from + count - 1} did not run on ${tree}${run.error ? `: ${run.error.message}` : ""}`);
  return new Map(run.stdout.split("\n").filter(Boolean).map((line) => JSON.parse(line) as Row).map((row) => [row.seed, row]));
}

/** What the run of a seed left, without what it was made of: two rows differ when this does. */
const leftBy = ({ error, valid, reused, calls, log, visit, callsBefore, signOutMs, left, failure }: Row) =>
  JSON.stringify([error, valid, reused, calls, log, visit, callsBefore, signOutMs, left, failure]);

/** The kinds a row of the second tree differs from the one of the first in. The ones in capitals are worse. */
function kindsOf(a: Row, b: Row): string[] {
  const kinds: string[] = [];
  const add = (is: boolean, kind: string) => void (is && kinds.push(kind));
  if (a.failure || b.failure) return [a.failure && b.failure ? "DID NOT END on either tree" : "DID NOT END on one of the two"];
  if (!isOfVisits) {
    // What the sign-out had to end: the sessions with a copy of Supabase's in the browser and, with `global`, every
    // one of their people. With `others` it has to end none of the browser.
    const people = new Set([...a.browser].map((letter) => a.users[letter]));
    const toEnd = a.scope === "others" ? [] : Object.keys(a.users).filter((letter) => (a.scope === "global" ? people.has(a.users[letter]) : a.browser.includes(letter)));
    const [leftA, leftB] = [a, b].map((row) => toEnd.filter((letter) => row.valid.includes(letter))) as [string[], string[]];
    const isWorse = leftB.some((letter) => !leftA.includes(letter));
    add(isWorse && !!b.error, "A SESSION LEFT VALID that the first ended, with an error");
    add(isWorse && !b.error, "A SESSION LEFT VALID that the first ended, WITH NO ERROR");
    add(!!leftB.length && !b.error && (!!a.error || isWorse), "NO ERROR WITH A SESSION VALID, where the first gave one or ended it");
    add(a.scope === "local" && [...a.devices].some((letter) => a.valid.includes(letter) && !b.valid.includes(letter)), "`local` ENDS ANOTHER DEVICE, which the first keeps");
    add(a.scope === "others" && a.valid !== b.valid, "`others`: OTHER SESSIONS are left");
    add(b.signOutMs > LIMIT_MS && a.signOutMs <= LIMIT_MS, "OVER THE LIMIT OF TIME (10 s), and the first is not");
    add(leftA.some((letter) => !leftB.includes(letter)), "ends a session the first left valid");
    add(!a.error && !!b.error, "an error where the first gave none");
    add(!!a.error && !b.error, "no error where the first gave one");
    add(!!a.error && !!b.error && a.error !== b.error, "another error");
    add(b.signOutMs > a.signOutMs + SAME_MS, "slower");
    add(b.signOutMs < a.signOutMs - SAME_MS, "faster");
    add(a.left !== b.left, "other cookies left");
  } else {
    add(a.valid !== b.valid, "OTHER SESSIONS are left");
    add(a.left !== b.left, "other cookies written");
  }
  add(a.visit !== b.visit, isOfVisits || familyOf(family).act !== "two" ? "A VISIT DIFFERS, in its answer or its time" : "the two sign-outs differ in which returns an error");
  add(a.calls !== b.calls, "other calls, or in another order");
  add(a.calls === b.calls && a.log !== b.log, "the same calls, at other times or with other answers");
  return kinds.length ? kinds : ["only the refresh tokens that came back too late, or the calls before the sign-out, differ"];
}

const whole = (row: Row) =>
  `valid ${row.valid || "-"} | error ${row.error} | ${Math.round(row.signOutMs)} ms | visit ${row.visit || "-"} | left ${row.left} | reused ${row.reused || "-"}${row.failure ? ` | ${row.failure}` : ""}\n      ${row.log}`;

function print(a: Row, b: Row): void {
  console.log(
    `\n  ${a.seed}: ${a.scope}, tokens of ${a.life} s, keys ${a.keys}${a.onlyNew ? " (only the new one published)" : ""}, the process has ${a.process}, ${a.domain ? "with" : "no"} domain` +
      `\n    refusal ${a.refusal} ${a.schedule} after ${a.refusalMs} ms | token ${a.tokenMs} ms, logout ${a.logoutMs} ms, keys ${a.keysMs === "hang" ? "hang" : `${a.keysMs} ms`} | visit ${a.visitOf}, then ${a.offset}` +
      (a.never === undefined ? "" : `\n    never taken: ${a.never || "-"}`) +
      (a.logoutRefusal === undefined ? "" : `\n    sign-out refused: ${a.logoutRefusal}`) +
      `\n    browser ${a.browser} (${a.cookies}) | other devices ${a.devices || "-"}\n    first:  ${whole(a)}\n    second: ${whole(b)}`,
  );
}

const began = Date.now();
const [start, total] = [Number(from), Number(count)];
const rows: [Row, Row][] = [];
for (let at = start; at < start + total; at += batch) {
  const many = Math.min(batch, start + total - at);
  const [a, b] = [rowsOn(first!, at, many), rowsOn(second, at, many)];
  if (a.size !== b.size) fail(`the trees gave ${a.size} and ${b.size} rows for the seeds ${at} to ${at + many - 1}: they do not make the same sign-outs`);
  for (const [seed, row] of a) rows.push([row, b.get(seed) ?? fail(`the second tree has no row for the seed ${seed}`)]);
  console.error(`${family}: ${at + many - start} of ${total} seeds, ${Math.round((Date.now() - began) / 1000)} s`);
}

// A run that did not end is never the same as another: two trees that both fail say nothing of each other.
const differing = rows.filter(([a, b]) => a.failure || b.failure || leftBy(a) !== leftBy(b));
console.log(`${family}, seeds ${start} to ${start + total - 1}: ${rows.length} rows, ${differing.length} differ${differing.length ? "" : ": the two trees do the same"}`);

const byKind = new Map<string, [Row, Row][]>();
for (const pair of differing) for (const kind of kindsOf(...pair)) byKind.set(kind, [...(byKind.get(kind) ?? []), pair]);
const kinds = [...byKind].sort(([a], [b]) => (a < b ? -1 : 1));
for (const [kind, pairs] of kinds) {
  const seeds = pairs.map(([{ seed }]) => seed);
  console.log(`${String(pairs.length).padStart(7)}  ${kind}: ${seeds.slice(0, 8).join(" ")}${seeds.length > 8 ? " …" : ""}`);
}
const slower = (byKind.get("slower") ?? []).map(([a, b]) => b.signOutMs - a.signOutMs).sort((a, b) => a - b);
if (slower.length) {
  const at = (part: number) => Math.round(slower[Math.min(slower.length - 1, Math.floor(part * slower.length))]!);
  console.log(`         slower by: median ${at(0.5)} ms, nine in ten under ${at(0.9)} ms, at most ${at(1)} ms`);
}
if (show) for (const [kind, pairs] of kinds) {
  console.log(`\n${kind}`);
  for (const pair of pairs.slice(0, show)) print(...pair);
}
process.exit(differing.length ? 1 : 0);
