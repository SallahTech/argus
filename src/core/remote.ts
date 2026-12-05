import { execFile } from 'child_process';
import { existsSync, promises as fs } from 'fs';
import { dirname, join } from 'path';

/** A repo Argus keeps its own checkout of, instead of reading a folder you already have. */
export interface RemoteRepo {
  /** https URL (or file:// in tests). Never put a token in it: pass `token` instead. */
  url: string;
  /** default: the remote's default branch */
  branch?: string;
  /** where the checkout lives */
  dir: string;
  /** for private GitHub repos; sent as a header, never written to .git/config */
  token?: string;
}

export interface SyncResult {
  head: string;
  /** true when HEAD moved (or the repo was just cloned) */
  changed: boolean;
  cloned: boolean;
  /** commits pulled in this sync (0 on first clone) */
  commits: number;
  /** files that changed, relative to the repo root (empty on first clone) */
  files: string[];
}

function run(args: string[], cwd?: string): Promise<string> {
  return new Promise((resolve, reject) =>
    execFile('git', args, { cwd, maxBuffer: 16 * 1024 * 1024, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } }, (err, out, errOut) =>
      err ? reject(new Error(`git ${args.find((a) => !a.startsWith('-') && !a.includes('=')) ?? ''}: ${(errOut || err.message).trim()}`)) : resolve(out),
    ),
  );
}

/** Auth for private GitHub repos as a one-off config value, so the token never lands on disk. */
export function authArgs(url: string, token?: string): string[] {
  if (!token || !url.startsWith('https://github.com/')) return [];
  const basic = Buffer.from(`x-access-token:${token}`).toString('base64');
  return ['-c', `http.https://github.com/.extraheader=AUTHORIZATION: basic ${basic}`];
}

/** Only plain https (and file:// for tests). No ssh, no ext::, no options smuggled in as URLs. */
export function checkUrl(url: string): void {
  if (!/^(https:\/\/[^\s@]+|file:\/\/\S+)$/.test(url)) throw new Error(`unsupported repo URL: ${url} (use https://...)`);
}

/** Readable URL for the dashboard: no credentials, no .git suffix. */
export function publicUrl(url: string): string {
  return url.replace(/^(https:\/\/)[^/@]+@/, '$1').replace(/\.git$/, '');
}

/** Clone the repo the first time, then fast-forward it to the remote on every call. Full history: the time machine needs it. */
export async function syncRepo(r: RemoteRepo): Promise<SyncResult> {
  checkUrl(r.url);
  const auth = authArgs(r.url, r.token);
  // a bad or expired token shouldn't stop public repos from syncing: retry once without it
  const withAuth = (args: string[], cwd?: string) =>
    auth.length ? run([...auth, ...args], cwd).catch(() => run(args, cwd)) : run(args, cwd);
  const head = async () => (await run(['rev-parse', 'HEAD'], r.dir)).trim();

  if (!existsSync(join(r.dir, '.git'))) {
    await fs.mkdir(dirname(r.dir), { recursive: true });
    const clone = ['clone', '--quiet', ...(r.branch ? ['--branch', r.branch] : []), '--', r.url, r.dir];
    const fresh = () => fs.rm(r.dir, { recursive: true, force: true }); // a half-finished clone
    await fresh();
    await (auth.length ? run([...auth, ...clone]).catch(async () => (await fresh(), run(clone))) : run(clone));
    return { head: await head(), changed: true, cloned: true, commits: 0, files: [] };
  }

  const before = await head();
  await withAuth(['fetch', '--quiet', 'origin'], r.dir);
  // the checkout is ours: discard anything local and follow the remote exactly
  await run(['reset', '--hard', '--quiet', '@{upstream}'], r.dir);
  const after = await head();
  if (after === before) return { head: after, changed: false, cloned: false, commits: 0, files: [] };
  const commits = Number((await run(['rev-list', '--count', `${before}..${after}`], r.dir).catch(() => '0')).trim()) || 0;
  const files = (await run(['diff', '--name-only', before, after], r.dir).catch(() => '')).split('\n').filter(Boolean);
  return { head: after, changed: true, cloned: false, commits, files };
}
