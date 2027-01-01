// The rows of one tree, one line of JSON each: what `compare.ts` starts for each of its two trees, as a process holds
// one version of the package, its signing keys and its clock. By hand, to read the rows of one tree:
//   node test/sim/rows.ts <tree> <family> <first seed> <how many> [--turns=1]
import { familyOf, rowsOf } from "./sign-outs.ts";
import { holdClock, holdCrypto, load, makeKeys } from "./supabase.ts";

const [root, family, from, count, option = "--turns=1"] = process.argv.slice(2);
const turns = Number(/^--turns=(\d+)$/.exec(option)?.[1]);
if (!root || !family || !Number.isInteger(Number(from)) || !(Number(count) > 0) || !(turns > 0)) {
  console.error("usage: node test/sim/rows.ts <tree> <family> <first seed> <how many> [--turns=1]");
  process.exit(2);
}
familyOf(family);
// supabase-js says on the console each session it drops: thousands of lines that say nothing here.
console.error = console.warn = () => {};
const tree = await load(root);
const keys = await makeKeys(tree);
holdClock();
holdCrypto(turns);
const lines: string[] = [];
for await (const row of rowsOf(tree, keys, family, Number(from), Number(count))) lines.push(JSON.stringify(row));
// A call that hangs would keep the process: it ends here, once the rows are out.
process.stdout.write(lines.map((line) => line + "\n").join(""), () => process.exit(0));
