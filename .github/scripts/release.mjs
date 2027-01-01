// The version of this repo, kept by its two workflows (version.yml and release.yml). It comes
// from workbench's templates, the same in every moilolon repo: change it there, not here.
//
//   pr       on a pull request: its version and size labels, and whether its branch needs a bump
//   bump     writes that bump on the branch of the pull request, as the release app
//   plan     on a push to main: the tag the merged pull request releases, if any
//   publish  creates that tag and its release, thanks whoever else wrote its commits, and brings
//            the open pull requests up to date. Run again after a failure halfway, it does only
//            what is left
//
// The version lives in package.json, and in its mirrors where they exist. A pull request whose
// title asks for a release carries the next version in its own branch, so the squash commit
// already has it and nothing writes to main after the merge.
import { appendFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

// What a pull request's type does to the version; any other releases nothing, unless it has a "!".
export const BUMPS = { feature: 'minor', bugfix: 'patch', hotfix: 'patch' };
export const INITIAL = '0.1.0';
// What a repo with no release yet has in its files: never a version to tag.
export const UNRELEASED = '0.0.0';
export const VERSION_FILE = 'package.json';
// src/manifest.base.json: where a plugin that generates its orca-plugin.json keeps the version.
export const MIRRORS = ['package-lock.json', 'orca-plugin.json', 'src/manifest.base.json'];
export const LEVELS = ['major', 'minor', 'patch'];
// Lines added plus removed: up to 50 is S, up to 300 is M, anything above is L.
export const SIZES = [
  ['size: S', 50],
  ['size: M', 300],
  ['size: L', Infinity],
];
export const RELEASED = 'release';
export const BREAKING = 'breaking';

// "type(scope)!: Description" → its type and whether it breaks; null if it is not a typed title.
export function parseTitle(title) {
  const m = /^([a-z]+)(\([^)]*\))?(!)?: \S/.exec(title ?? '');
  return m ? { type: m[1], breaking: Boolean(m[3]) } : null;
}

export function levelOf(title) {
  const parsed = parseTitle(title);
  if (!parsed) return null;
  return parsed.breaking ? 'major' : (BUMPS[parsed.type] ?? null);
}

export function parseVersion(text) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(text ?? '');
  return m ? m.slice(1).map(Number) : null;
}

export function compareVersions(a, b) {
  const [x, y] = [parseVersion(a), parseVersion(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
}

// The highest vX.Y.Z among the tags, without its "v"; null when there is none.
export function latestVersion(tags) {
  const versions = tags.filter((t) => /^v\d+\.\d+\.\d+$/.test(t)).map((t) => t.slice(1));
  return versions.sort(compareVersions).at(-1) ?? null;
}

// The first release of a repo is INITIAL, whatever asks for it.
export function nextVersion(last, level) {
  if (!last) return INITIAL;
  const [major, minor, patch] = parseVersion(last);
  if (level === 'major') return `${major + 1}.0.0`;
  if (level === 'minor') return `${major}.${minor + 1}.0`;
  return `${major}.${minor}.${patch + 1}`;
}

// The version a pull request must carry: the next one if its title releases, main's if not.
export function targetVersion(title, tags, baseVersion) {
  const level = levelOf(title);
  return level ? nextVersion(latestVersion(tags), level) : baseVersion;
}

export function sizeOf(lines) {
  return SIZES.find(([, max]) => lines <= max)[0];
}

// The version of a JSON manifest, replaced where it is so the rest of the file stays as written.
export function setVersion(text, version) {
  const before = JSON.parse(text);
  if (typeof before.version !== 'string') throw new Error('no "version" field to update');
  const out = text.replace(/("version"\s*:\s*")[^"]*(")/, `$1${version}$2`);
  if (JSON.stringify(JSON.parse(out)) !== JSON.stringify({ ...before, version })) throw new Error('the first "version" is not the top-level one');
  return out;
}

// package-lock.json repeats it twice, and is always written the way npm writes it.
export function setLockVersion(text, version) {
  const lock = JSON.parse(text);
  const out = { ...lock };
  if ('version' in out || !out.packages?.['']) out.version = version;
  if (out.packages?.['']) out.packages = { ...out.packages, '': withVersion(out.packages[''], version) };
  const json = `${JSON.stringify(out, null, 2)}\n`;
  return text.includes('\r\n') ? json.replace(/\n/g, '\r\n') : json;
}

// "version" right after "name", where npm puts it.
function withVersion(pkg, version) {
  const { name, version: _old, ...rest } = pkg;
  return { ...(name === undefined ? {} : { name }), version, ...rest };
}

export function versionOf(path, text) {
  const json = JSON.parse(text);
  return path === 'package-lock.json' ? (json.packages?.['']?.version ?? json.version ?? null) : (json.version ?? null);
}

export function withNewVersion(path, text, version) {
  return path === 'package-lock.json' ? setLockVersion(text, version) : setVersion(text, version);
}

// A squash merge's first line: "type: Description (#12)" → its title and its pull request.
export function squashTitle(message) {
  const m = /^(.*) \(#(\d+)\)$/.exec((message ?? '').split(/\r?\n/)[0]);
  return m ? { title: m[1], pr: Number(m[2]) } : null;
}

// What a push to main releases: nothing (with the reason), or a tag for a pull request. A
// releasing merge whose version is already tagged is an error: its branch never got the bump.
// Unless the tag is on this commit (`tagged` is `sha`): an earlier run of it put it there, and
// the plan is the same again so that publish finishes what is left.
export function releasePlan(message, version, tags, sha, tagged) {
  const squash = squashTitle(message);
  if (!squash) return { skip: 'not the squash of a pull request' };
  const level = levelOf(squash.title);
  if (!level) return { skip: `"${squash.title}" releases nothing` };
  if (!parseVersion(version)) throw new Error(`${VERSION_FILE} has no valid version (${version})`);
  if (version === UNRELEASED) throw new Error(`#${squash.pr} asks for a ${level} release, but ${VERSION_FILE} is still at ${UNRELEASED}: its branch did not get the bump`);
  if (tags.includes(`v${version}`) && !(tagged && tagged === sha)) throw new Error(`#${squash.pr} asks for a ${level} release, but v${version} is already tagged: its branch did not get the bump`);
  return { tag: `v${version}`, pr: squash.pr, level };
}

// Who wrote a commit of the pull request besides its author, once each and in order. GitHub's
// notes name only the author of each pull request, and the owner opens the one that brings in a
// fork's branch. Bots, and commits GitHub could not tie to an account, are left out.
export function contributors(commits, author) {
  const logins = commits.map((c) => c.author).filter((a) => a?.login && a.type !== 'Bot' && !a.login.endsWith('[bot]') && a.login !== author);
  return [...new Set(logins.map((a) => a.login))];
}

// The line that thanks them at the end of the notes, which also lists them as contributors.
export function thanks(logins) {
  const names = logins.map((login) => `@${login}`);
  if (names.length < 2) return names.length ? `Thanks to ${names[0]} for their work in this release.` : '';
  return `Thanks to ${names.slice(0, -1).join(', ')} and ${names.at(-1)} for their work in this release.`;
}

// The line goes at the end of the notes once: null when they already carry it.
export function withThanks(body, line) {
  const notes = body ?? '';
  return !line || notes.includes(line) ? null : `${notes}\n\n${line}\n`;
}

// What is left to publish, from what a run that failed halfway may have left: the commit the tag
// is on (null when there is no tag) and whether its release is out. A tag on another commit is
// an error, before anything is written: a tag is never moved.
export function publishPlan(tag, sha, tagged, released) {
  if (tagged && tagged !== sha) throw new Error(`${tag} is already on ${tagged}, not on ${sha}: a tag is never moved`);
  return { tag: !tagged, release: !released };
}

// --- GitHub ---------------------------------------------------------------------------------

const API = process.env.GITHUB_API_URL ?? 'https://api.github.com';
const REPO = process.env.GITHUB_REPOSITORY;
// The workflow's own token reads and labels; the release app's writes commits, tags and releases.
const TOKEN = process.env.GITHUB_TOKEN;
const APP_TOKEN = process.env.APP_TOKEN;

async function api(method, path, { body, token = TOKEN, missing = false } = {}) {
  const res = await fetch(`${API}/repos/${REPO}${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 404 && missing) return null;
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${await res.text()}`);
  return res.status === 204 ? null : res.json();
}

async function listAll(path) {
  const out = [];
  for (let page = 1; ; page++) {
    const items = await api('GET', `${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`);
    out.push(...items);
    if (items.length < 100) return out;
  }
}

async function readFile(path, ref) {
  const file = await api('GET', `/contents/${path}?ref=${encodeURIComponent(ref)}`, { missing: true });
  return file ? Buffer.from(file.content, 'base64').toString('utf8') : null;
}

const tagNames = async () => (await listAll('/tags')).map((t) => t.name);

// The commit a tag is on, through its tag object when it is annotated; null when there is none.
async function tagCommit(tag) {
  const ref = await api('GET', `/git/ref/tags/${encodeURIComponent(tag)}`, { missing: true });
  if (!ref) return null;
  let { object } = ref;
  while (object.type === 'tag') ({ object } = await api('GET', `/git/tags/${object.sha}`));
  return object.sha;
}

function output(values) {
  for (const [key, value] of Object.entries(values)) {
    console.log(`${key}=${value}`);
    if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `${key}=${value}\n`);
  }
}

// The files of a pull request's branch whose version is not the one it must carry, rewritten.
async function pendingBump(pr, tags) {
  const base = await readFile(VERSION_FILE, pr.base.ref);
  const head = await readFile(VERSION_FILE, pr.head.sha);
  if (base === null || head === null) return { target: null, files: {} };
  const target = targetVersion(pr.title, tags, versionOf(VERSION_FILE, base));
  const files = {};
  for (const path of [VERSION_FILE, ...MIRRORS]) {
    const text = path === VERSION_FILE ? head : await readFile(path, pr.head.sha);
    if (text !== null && versionOf(path, text) !== target) files[path] = withNewVersion(path, text, target);
  }
  return { target, files };
}

const ours = (pr) => pr.head.repo?.full_name === REPO && pr.user.login !== 'dependabot[bot]';

// One group of labels where a pull request has exactly the wanted one (or none).
async function syncLabels(pr, group, wanted) {
  const have = pr.labels.map((l) => l.name);
  for (const label of group.filter((l) => l !== wanted && have.includes(l))) {
    await api('DELETE', `/issues/${pr.number}/labels/${encodeURIComponent(label)}`, { missing: true });
  }
  if (wanted && !have.includes(wanted)) await api('POST', `/issues/${pr.number}/labels`, { body: { labels: [wanted] } });
}

// The events the labeler workflow runs on too. It writes back the whole set of labels it read
// when it started, so a label put meanwhile is lost: on those events ours are put again until
// the labeler is surely done.
const WITH_LABELER = ['opened', 'reopened', 'synchronize'];
const SETTLE_ROUNDS = 4;
const SETTLE_WAIT_MS = 8000;

async function keepLabels(number, wanted) {
  for (let round = 0; round < SETTLE_ROUNDS; round++) {
    await new Promise((resolve) => setTimeout(resolve, SETTLE_WAIT_MS));
    const have = (await api('GET', `/issues/${number}/labels?per_page=100`)).map((l) => l.name);
    const lost = wanted.filter((l) => !have.includes(l));
    if (lost.length) {
      console.log(`Put again: ${lost.join(', ')}.`);
      await api('POST', `/issues/${number}/labels`, { body: { labels: lost } });
    }
  }
}

async function commandPr() {
  const pr = await api('GET', `/pulls/${process.env.PR}`);
  const wanted = [levelOf(pr.title), sizeOf(pr.additions + pr.deletions)];
  await syncLabels(pr, LEVELS, wanted[0]);
  await syncLabels(pr, SIZES.map(([label]) => label), wanted[1]);
  const { target, files } = await pendingBump(pr, await tagNames());
  if (target === null) console.log(`No ${VERSION_FILE} on both branches: nothing to bump.`);
  output({ bump: Object.keys(files).length > 0, version: target ?? '' });
  if (WITH_LABELER.includes(process.env.ACTION)) await keepLabels(pr.number, wanted.filter(Boolean));
}

// One commit on the branch with every file that needs the version, written through the API so
// that it is the app's (and signed by GitHub).
async function bump(pr, tags) {
  const { target, files } = await pendingBump(pr, tags);
  const paths = Object.keys(files);
  if (!paths.length) return null;
  const parent = await api('GET', `/git/commits/${pr.head.sha}`);
  const tree = await api('POST', '/git/trees', {
    token: APP_TOKEN,
    body: { base_tree: parent.tree.sha, tree: paths.map((path) => ({ path, mode: '100644', type: 'blob', content: files[path] })) },
  });
  const commit = await api('POST', '/git/commits', {
    token: APP_TOKEN,
    body: { message: `chore: bump the version to ${target}`, tree: tree.sha, parents: [pr.head.sha] },
  });
  await api('PATCH', `/git/refs/heads/${pr.head.ref.split('/').map(encodeURIComponent).join('/')}`, { token: APP_TOKEN, body: { sha: commit.sha } });
  return `#${pr.number}: ${target} in ${paths.join(', ')}`;
}

async function commandBump() {
  const pr = await api('GET', `/pulls/${process.env.PR}`);
  console.log((await bump(pr, await tagNames())) ?? `#${pr.number}: already at its version.`);
}

async function commandPlan() {
  const sha = process.env.GITHUB_SHA;
  const text = await readFile(VERSION_FILE, sha);
  const version = text === null ? null : versionOf(VERSION_FILE, text);
  const tags = await tagNames();
  const tagged = tags.includes(`v${version}`) ? await tagCommit(`v${version}`) : null;
  const plan = releasePlan(process.env.MESSAGE, version, tags, sha, tagged);
  if (plan.skip) console.log(`No release: ${plan.skip}.`);
  output({ tag: plan.tag ?? '', pr: plan.pr ?? '', level: plan.level ?? '' });
}

async function commandPublish() {
  const { TAG: tag, PR: pr, LEVEL: level, GITHUB_SHA: sha } = process.env;
  // What an earlier run of this job left, read before anything is written. GitHub does not give
  // drafts by their tag, so a draft made by hand for it is not seen and a release goes beside it.
  const existing = await api('GET', `/releases/tags/${encodeURIComponent(tag)}`, { missing: true });
  const left = publishPlan(tag, sha, await tagCommit(tag), existing !== null);
  // The labels first: the release notes are grouped by them.
  await api('POST', `/issues/${pr}/labels`, { body: { labels: level === 'major' ? [RELEASED, BREAKING] : [RELEASED] } });
  if (left.tag) {
    const object = await api('POST', '/git/tags', { token: APP_TOKEN, body: { tag, message: tag, object: sha, type: 'commit' } });
    await api('POST', '/git/refs', { token: APP_TOKEN, body: { ref: `refs/tags/${tag}`, sha: object.sha } });
  } else {
    console.log(`${tag} is already on this commit: not created again.`);
  }
  const release = left.release ? await api('POST', '/releases', { token: APP_TOKEN, body: { tag_name: tag, name: tag, generate_release_notes: true, make_latest: 'legacy' } }) : existing;
  console.log(`${left.release ? 'Released' : 'Already released'} ${tag}: ${release.html_url}`);
  // The thanks come after: the release is out even if they fail.
  try {
    const merged = await api('GET', `/pulls/${pr}`);
    const line = thanks(contributors(await listAll(`/pulls/${pr}/commits`), merged.user.login));
    const body = withThanks(release.body, line);
    if (body !== null) {
      await api('PATCH', `/releases/${release.id}`, { token: APP_TOKEN, body: { body } });
      console.log(line);
    }
  } catch (error) {
    console.log(`No thanks added: ${error.message}`);
  }
  // The pull requests still open were counting from the previous tag.
  const tags = await tagNames();
  for (const open of (await listAll('/pulls?state=open')).filter(ours)) {
    console.log((await bump(open, tags)) ?? `#${open.number}: already at its version.`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const command = { pr: commandPr, bump: commandBump, plan: commandPlan, publish: commandPublish }[process.argv[2]];
  if (!command) {
    console.error('Usage: release.mjs pr|bump|plan|publish');
    process.exit(1);
  }
  command().catch((error) => {
    console.error(error.message);
    process.exit(1);
  });
}
