import { execFile } from 'child_process';
import { existsSync, readFileSync } from 'fs';
import { delimiter, join } from 'path';
import { LockfileFormat } from '../lockfiles';

export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}
export type Runner = (cmd: string, args: string[], cwd: string, env: NodeJS.ProcessEnv) => Promise<RunResult>;

export const execRunner: Runner = (cmd, args, cwd, env) =>
  new Promise((resolve) =>
    execFile(cmd, args, { cwd, env, timeout: 5 * 60_000, maxBuffer: 32 * 1024 * 1024 }, (err, stdout, stderr) =>
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr: stderr || (err?.message ?? '') }),
    ),
  );

/**
 * The command that rewrites only the lockfile. Install scripts never run: the repo's code is
 * untrusted, and nothing here needs it. Yarn 1 has no lockfile-only mode, so it installs into
 * the throwaway copy with scripts off.
 */
export function lockfileCommand(format: LockfileFormat): { pm: string; args: string[] } {
  switch (format) {
    case 'npm':
      return { pm: 'npm', args: ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'] };
    case 'pnpm':
      return { pm: 'pnpm', args: ['install', '--lockfile-only', '--ignore-scripts', '--no-frozen-lockfile'] };
    case 'yarn-berry':
      return { pm: 'yarn', args: ['install', '--mode=update-lockfile'] };
    case 'yarn-classic':
      return { pm: 'yarn', args: ['install', '--ignore-scripts', '--non-interactive', '--no-progress', '--ignore-engines'] };
  }
}

/** Nothing secret goes to a package manager working on someone else's repo. */
export function cleanEnv(env = process.env): NodeJS.ProcessEnv {
  const keep = ['PATH', 'HOME', 'TMPDIR', 'LANG', 'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'https_proxy', 'http_proxy', 'no_proxy', 'NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE'];
  const out: NodeJS.ProcessEnv = {};
  for (const k of keep) if (env[k] !== undefined) out[k] = env[k];
  return {
    ...out,
    CI: 'true',
    COREPACK_ENABLE_DOWNLOAD_PROMPT: '0',
    YARN_ENABLE_IMMUTABLE_INSTALLS: 'false',
    YARN_ENABLE_SCRIPTS: 'false',
    npm_config_ignore_scripts: 'true',
    npm_config_audit: 'false',
    npm_config_fund: 'false',
    npm_config_update_notifier: 'false',
  };
}

/** The repo's own pinned package manager ("packageManager": "pnpm@9.12.0") goes through corepack. */
function pinnedManager(dir: string): string | null {
  try {
    const pm = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')).packageManager;
    return typeof pm === 'string' ? pm : null;
  } catch {
    return null;
  }
}

function onPath(bin: string, env: NodeJS.ProcessEnv): boolean {
  return (env.PATH ?? '').split(delimiter).some((d) => d && existsSync(join(d, bin)));
}

/** Regenerate the lockfile in `dir` (a throwaway copy). Throws with the package manager's own words on failure. */
export async function regenerateLockfile(dir: string, format: LockfileFormat, run: Runner = execRunner): Promise<void> {
  const { pm, args } = lockfileCommand(format);
  const env = cleanEnv();
  const pinned = pinnedManager(dir);
  // the repo's pinned version, or corepack's default when pnpm/yarn aren't installed
  const viaCorepack = pm !== 'npm' && (!!pinned?.startsWith(`${pm}@`) || !onPath(pm, env));
  const [cmd, argv] = viaCorepack ? ['corepack', [pm, ...args]] : [pm, args];
  const res = await run(cmd, argv, dir, env);
  if (res.code !== 0) {
    const tail = (res.stderr || res.stdout).trim().split('\n').slice(-6).join('\n');
    throw new Error(`${pm} could not update the lockfile:\n${tail}`);
  }
  if (format === 'npm' && !existsSync(join(dir, 'package-lock.json')) && !existsSync(join(dir, 'npm-shrinkwrap.json')))
    throw new Error('npm finished but wrote no lockfile');
}
