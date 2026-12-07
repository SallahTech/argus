import { execFile } from 'child_process';
import { promises as fs } from 'fs';
import { tmpdir } from 'os';
import { join, relative, sep } from 'path';
import { fixPackage, FixOptions, FixResult } from './fix';
import { authArgs } from './remote';
import { FetchFn } from './types';

/** Where a PR goes: the GitHub repo, and the URL to push to (overridable for tests). */
export interface PrTarget {
  owner: string;
  repo: string;
  token: string;
  /** default: https://github.com/<owner>/<repo>.git */
  pushUrl?: string;
  api?: string;
}

export interface PullRequest {
  number: number;
  url: string;
  state: 'open' | 'closed';
  merged: boolean;
  branch: string;
  title: string;
}

export interface PrOutcome {
  fix: FixResult;
  /** set when a PR was opened or updated */
  pr: PullRequest | null;
  created: boolean;
}

/** owner/repo from https://github.com/o/r(.git) or git@github.com:o/r(.git); null for anything else. */
export function githubRepo(url: string | null | undefined): { owner: string; repo: string } | null {
  const m = /^(?:https:\/\/(?:[^@/]+@)?github\.com\/|git@github\.com:|ssh:\/\/git@github\.com\/)([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/.exec(url ?? '');
  return m ? { owner: m[1], repo: m[2] } : null;
}

/** One branch per package, so a newer advisory updates the PR that's already open. */
export function branchFor(name: string): string {
  return `argus/fix-${name.replace(/^@/, '').replace(/[^a-zA-Z0-9._-]+/g, '-')}`;
}

function git(args: string[], cwd: string): Promise<string> {
  return new Promise((resolve, reject) =>
    execFile('git', args, { cwd, maxBuffer: 32 * 1024 * 1024, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } }, (err, out, errOut) =>
      err ? reject(new Error(`git ${args.find((a, i) => !a.startsWith('-') && args[i - 1] !== '-c') ?? ''}: ${(errOut || err.message).trim()}`)) : resolve(out),
    ),
  );
}

async function gh<T>(t: PrTarget, f: FetchFn, method: string, path: string, body?: unknown): Promise<T> {
  const res = await f(`${t.api ?? 'https://api.github.com'}/repos/${t.owner}/${t.repo}${path}`, {
    method,
    headers: {
      authorization: `Bearer ${t.token}`,
      accept: 'application/vnd.github+json',
      'x-github-api-version': '2022-11-28',
      'user-agent': 'argus',
      ...(body ? { 'content-type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    const detail = await res.json().then((j: { message?: string }) => j.message).catch(() => '');
    throw new Error(`GitHub ${method} ${path} -> ${res.status}${detail ? `: ${detail}` : ''}`);
  }
  return (await res.json()) as T;
}

type GhPull = { number: number; html_url: string; state: 'open' | 'closed'; merged_at: string | null; title: string; head: { ref: string } };
const toPull = (p: GhPull): PullRequest => ({ number: p.number, url: p.html_url, state: p.state, merged: !!p.merged_at, branch: p.head.ref, title: p.title });

export async function getPull(t: PrTarget, number: number, f: FetchFn = fetch): Promise<PullRequest> {
  return toPull(await gh<GhPull>(t, f, 'GET', `/pulls/${number}`));
}

export interface OpenPrOptions extends Omit<FixOptions, 'dryRun' | 'before'> {
  /** the local clone to branch from (Argus's own checkout, or your working copy) */
  checkout: string;
  /** the folder inside the clone that holds the lockfile, for monorepos */
  subdir?: string;
  target: PrTarget;
  /** builds the PR description from the proven fix */
  describe: (fix: FixResult) => string;
  author?: { name: string; email: string };
}

/**
 * Admin mode end to end: branch from the default branch in a separate worktree (the checkout
 * Argus scans is never touched), apply and prove the fix there, commit, push, and open the PR,
 * or update the one already open for this package.
 */
export async function openFixPr(pkg: string, o: OpenPrOptions): Promise<PrOutcome> {
  const f = o.fetch ?? fetch;
  const t = o.target;
  const pushUrl = t.pushUrl ?? `https://github.com/${t.owner}/${t.repo}.git`;
  const auth = authArgs(pushUrl, t.token);
  // never <name>@users.noreply.github.com: GitHub credits that to whoever owns the username
  const author = o.author ?? { name: 'Argus', email: 'argus@noreply.invalid' };

  const { default_branch: base } = await gh<{ default_branch: string }>(t, f, 'GET', '');
  const branch = branchFor(pkg.replace(/(.)@.*$/, '$1'));

  const work = await fs.mkdtemp(join(tmpdir(), 'argus-pr-'));
  const tree = join(work, 'tree');
  try {
    await git([...auth, 'fetch', '--quiet', pushUrl, base], o.checkout);
    await git(['worktree', 'add', '--quiet', '--detach', tree, 'FETCH_HEAD'], o.checkout);
    const dir = o.subdir ? join(tree, o.subdir) : tree;

    const fix = await fixPackage(dir, pkg, { ...o, dryRun: false });
    if (fix.status !== 'ready') return { fix, pr: null, created: false };

    const files = Object.keys(fix.files).map((rel) => relative(tree, join(dir, rel)).split(sep).join('/'));
    await git(['add', '--', ...files], tree);
    const id = ['-c', `user.name=${author.name}`, '-c', `user.email=${author.email}`];
    const message = `fix(deps): ${fix.plan.summary.charAt(0).toLowerCase()}${fix.plan.summary.slice(1)}\n\nFixes ${fix.target.vulns.join(', ')}.`;
    await git([...id, 'commit', '--quiet', '-m', message], tree);
    // the branch is Argus's own: force-push so a re-run replaces it cleanly
    await git([...auth, 'push', '--quiet', '--force', pushUrl, `HEAD:refs/heads/${branch}`], tree);

    const title = `Argus: ${fix.plan.summary}`;
    const body = o.describe(fix);
    const open = await gh<GhPull[]>(t, f, 'GET', `/pulls?state=open&head=${encodeURIComponent(`${t.owner}:${branch}`)}`);
    if (open[0]) {
      const pr = await gh<GhPull>(t, f, 'PATCH', `/pulls/${open[0].number}`, { title, body });
      return { fix, pr: toPull(pr), created: false };
    }
    const pr = await gh<GhPull>(t, f, 'POST', '/pulls', { title, body, head: branch, base, maintainer_can_modify: true });
    return { fix, pr: toPull(pr), created: true };
  } finally {
    await git(['worktree', 'remove', '--force', tree], o.checkout).catch(() => undefined);
    await fs.rm(work, { recursive: true, force: true });
  }
}

/** What the PR description says about the case, beyond the fix itself. */
export interface PrContext {
  caseNo: string;
  repo: string;
  path: string[];
  findings: { id: string; summary: string; severity: string; epssPercentile: number | null; kev: boolean }[];
  publicExploit: { url: string; title: string } | null;
  /** link back to the case in the dashboard */
  link: string | null;
}

/** The PR description: why this matters here, what changed, and the proof. Plain words, no hype. */
export function prBody(fix: FixResult, c: PrContext): string {
  const lines: string[] = [];
  const p = fix.proof!;
  lines.push(`Argus found **${fix.target.name}@${fix.target.version}** in ${c.repo} and scored it **${fix.target.score} (${fix.target.level})**.`);
  lines.push('');
  if (c.path.length > 1) lines.push(`Your code reaches it through \`${c.path.join(' > ')}\`.`);
  if (c.publicExploit) lines.push(`Public exploit code exists: [${c.publicExploit.title}](${c.publicExploit.url}). Don't run it.`);
  if (c.path.length > 1 || c.publicExploit) lines.push('');
  lines.push('| Vulnerability | Severity | EPSS | CISA KEV |', '|---|---|---|---|');
  for (const f of c.findings)
    lines.push(`| ${f.id}: ${f.summary.replace(/\|/g, '/')} | ${f.severity} | ${f.epssPercentile === null ? 'n/a' : `top ${Math.max(1, Math.round((1 - f.epssPercentile) * 100))}%`} | ${f.kev ? 'yes' : 'no'} |`);
  lines.push('', '### What changed', '', fix.plan.summary + '.', '', '```diff', fix.manifestDiff.trim(), '```');
  if (fix.lockfileChanges.length) {
    lines.push('', `\`${fix.lockfile}\` was regenerated with install scripts off:`, '');
    for (const ch of fix.lockfileChanges.slice(0, 20)) lines.push(`- \`${ch.name}\` ${ch.from.join(', ') || '(new)'} → ${ch.to.join(', ') || '(removed)'}`);
    if (fix.lockfileChanges.length > 20) lines.push(`- and ${fix.lockfileChanges.length - 20} more`);
  }
  lines.push('', '### Proof', '');
  lines.push(`Argus scanned the patched tree before opening this PR: ${p.fixed.length} of ${p.fixed.length + p.remaining.length} vulnerabilities gone, ${p.introduced.length ? `${p.introduced.length} new low-risk finding${p.introduced.length === 1 ? '' : 's'} (${p.introduced.map((i) => i.id).join(', ')})` : 'nothing new'}, score ${p.before} → ${p.after}.`);
  lines.push('', 'Argus did not run your code or your tests. Let CI decide before merging.');
  lines.push('', `${c.link ? `[${c.caseNo}](${c.link})` : c.caseNo} · opened by [Argus](https://github.com/SallahTech/argus)`);
  return lines.join('\n');
}
