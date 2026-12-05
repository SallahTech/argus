import { existsSync, readFileSync } from 'fs';
import { homedir } from 'os';
import { join, resolve } from 'path';
import { checkUrl } from '../core/remote';

type Platform = 'linux' | 'windows' | 'macos';

/** One entry in argus.config.json: a local folder (`path`) or a git repo Argus clones (`git`). */
export interface RepoConfig {
  name: string;
  path?: string;
  git?: string;
  branch?: string;
  /** folder inside the clone that holds the lockfile, for monorepos */
  subdir?: string;
  internetFacing?: boolean;
  platform?: Platform;
}

export interface ArgusConfig {
  repos: RepoConfig[];
}

/** Where a configured repo ends up: the folder to scan, plus the remote to keep it in sync with. */
export interface ResolvedRepo {
  name: string;
  path: string;
  internetFacing: boolean;
  platform: Platform | null;
  remote: { url: string; branch: string | null; checkout: string } | null;
}

/**
 * ARGUS_CONFIG_JSON (the JSON itself, handy on hosts without a filesystem you control)
 * wins over ARGUS_CONFIG (a path), which wins over ./argus.config.json.
 */
export function loadConfig(root: string, env = process.env): { config: ArgusConfig; source: string } | null {
  if (env.ARGUS_CONFIG_JSON) return { config: JSON.parse(env.ARGUS_CONFIG_JSON), source: 'ARGUS_CONFIG_JSON' };
  const file = env.ARGUS_CONFIG ? resolve(root, env.ARGUS_CONFIG) : join(root, 'argus.config.json');
  if (!existsSync(file)) return null;
  return { config: JSON.parse(readFileSync(file, 'utf8')), source: file };
}

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^[.-]+/, '') || 'repo';

export function resolveRepo(r: RepoConfig, workdir: string): ResolvedRepo {
  if (!r.name) throw new Error('every repo needs a name');
  if (!r.git && !r.path) throw new Error(`${r.name}: set "path" (a local folder) or "git" (a URL to clone)`);
  const base = { name: r.name, internetFacing: !!r.internetFacing, platform: r.platform ?? null };
  if (!r.git) return { ...base, path: r.path!.replace(/^~(?=$|\/)/, homedir()), remote: null };

  checkUrl(r.git);
  if (r.subdir && (r.subdir.split(/[\\/]/).includes('..') || r.subdir.startsWith('/'))) throw new Error(`${r.name}: subdir must stay inside the repo`);
  const checkout = join(workdir, slug(r.name));
  return { ...base, path: r.subdir ? join(checkout, r.subdir) : checkout, remote: { url: r.git, branch: r.branch ?? null, checkout } };
}
