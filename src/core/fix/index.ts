import { execFile } from 'child_process';
import { promises as fs } from 'fs';
import { tmpdir } from 'os';
import { basename, join, relative, sep } from 'path';
import { groupFindings, LEVEL_RANK, ThreatGroup } from '../group';
import { ChatterLookup, Finding, ProgressFn, scanRepo, ScanResult } from '../pipeline';
import { Dependency, FetchFn, RepoContext, ThreatLevel } from '../types';
import { regenerateLockfile, Runner } from './lockfile';
import { applyEdits } from './manifest';
import { FixPlan, planFix, RootManifest } from './plan';

export * from './plan';
export { applyEdits } from './manifest';
export { cleanEnv, lockfileCommand, regenerateLockfile } from './lockfile';
export type { Runner, RunResult } from './lockfile';

export interface VersionChange {
  name: string;
  from: string[];
  to: string[];
}

export interface Proof {
  /** vulnerabilities of the target the change removes */
  fixed: string[];
  /** ones still there afterwards (each should have been fixed) */
  remaining: string[];
  /** vulnerabilities that only exist after the change */
  introduced: { id: string; name: string; version: string; level: ThreatLevel; score: number }[];
  /** worst score of the target before and after */
  before: number;
  after: number;
}

export interface FixResult {
  /** ready: proven and safe to open as a PR. blocked: a person decides. failed: tried, didn't prove out */
  status: 'ready' | 'blocked' | 'failed';
  reason: string | null;
  target: { name: string; version: string; score: number; level: ThreatLevel; vulns: string[] };
  plan: FixPlan;
  manifestDiff: string;
  lockfile: string;
  lockfileChanges: VersionChange[];
  proof: Proof | null;
  /** new contents, relative to the repo: what a commit would contain */
  files: Record<string, string>;
  /** true when the files were written into the repo (not a dry run) */
  written: boolean;
}

export interface FixOptions {
  repo: RepoContext;
  fetch?: FetchFn;
  run?: Runner;
  dryRun?: boolean;
  onProgress?: ProgressFn;
  /** a scan of the repo as it is now, if you already have one */
  before?: ScanResult;
  /** public exploit and discussion signals, so scores match the dashboard */
  chatter?: ChatterLookup;
}

/** `name` or `name@version`; with several installed versions and no version, the worst one. */
export function pickGroup(groups: ThreatGroup[], target: string): ThreatGroup | undefined {
  const at = target.lastIndexOf('@');
  const [name, version] = at > 0 ? [target.slice(0, at), target.slice(at + 1)] : [target, undefined];
  return groups.filter((g) => g.name === name && (!version || g.version === version)).sort((a, b) => b.score - a.score)[0];
}

function diffFiles(a: string, b: string, label: string): Promise<string> {
  return new Promise((resolve) =>
    execFile('git', ['diff', '--no-index', '--no-color', '--unified=2', a, b], { maxBuffer: 16 * 1024 * 1024 }, (_e, out) =>
      resolve(out.replace(/^diff --git .*\n/m, '').replace(/^index .*\n/m, '').replace(/^--- .*$/m, `--- a/${label}`).replace(/^\+\+\+ .*$/m, `+++ b/${label}`)),
    ),
  );
}

export function versionChanges(before: Dependency[], after: Dependency[]): VersionChange[] {
  const index = (deps: Dependency[]) => {
    const m = new Map<string, Set<string>>();
    for (const d of deps) (m.get(d.name) ?? m.set(d.name, new Set()).get(d.name)!).add(d.version);
    return m;
  };
  const a = index(before);
  const b = index(after);
  const out: VersionChange[] = [];
  for (const name of new Set([...a.keys(), ...b.keys()])) {
    const from = [...(a.get(name) ?? [])].sort();
    const to = [...(b.get(name) ?? [])].sort();
    if (from.join() !== to.join()) out.push({ name, from, to });
  }
  return out.sort((x, y) => x.name.localeCompare(y.name));
}

/** Did the change remove what it was meant to, without bringing anything worse in? */
export function prove(group: ThreatGroup, after: Finding[], before: Finding[], beforeDeps: Dependency[] = []): Proof {
  const key = (f: Finding) => `${f.vulnerability.id}|${f.dependency.name}`;
  const targets = group.findings.filter((f) => f.fixVersion).map((f) => f.vulnerability.id);
  // other copies of the same package (other versions, used elsewhere) are their own cases: a scoped pin leaves them alone
  const others = new Set(beforeDeps.filter((d) => d.name === group.name && d.version !== group.version).map((d) => d.version));
  const ours = (f: Finding) => f.dependency.name === group.name && !others.has(f.dependency.version);
  const stillThere = new Set(after.filter(ours).map((f) => f.vulnerability.id));
  const had = new Set(before.map(key));
  const introduced = after
    .filter((f) => !had.has(key(f)))
    .map((f) => ({ id: f.vulnerability.id, name: f.dependency.name, version: f.dependency.version, level: f.level, score: f.score }));
  const remainingTarget = after.filter(ours);
  return {
    fixed: targets.filter((id) => !stillThere.has(id)),
    remaining: targets.filter((id) => stillThere.has(id)),
    introduced,
    before: group.score,
    after: remainingTarget.reduce((m, f) => Math.max(m, f.score), 0),
  };
}

const SKIP = new Set(['node_modules', '.git']);

/**
 * Fix one vulnerable package: plan the package.json change, apply it to a throwaway copy,
 * regenerate only the lockfile (no install scripts, ever), re-scan the copy, and prove the
 * target's vulnerabilities are gone and nothing relevant appeared. Writes back only when
 * the proof holds and this isn't a dry run.
 */
export async function fixPackage(repoPath: string, target: string, opts: FixOptions): Promise<FixResult> {
  const progress = opts.onProgress ?? (() => {});
  const before = opts.before ?? (await scanRepo(repoPath, opts.repo, opts.fetch, progress, opts.chatter));
  const group = pickGroup(groupFindings(before.findings), target);
  if (!group) throw new Error(`No open vulnerability for ${target} in ${basename(repoPath)}`);
  const head = group.findings[0];

  const lockRel = relative(repoPath, before.lockfile.file).split(sep).join('/');
  const manifestText = await fs.readFile(join(repoPath, 'package.json'), 'utf8');
  const plan = planFix(
    {
      name: group.name,
      version: group.version,
      fixVersion: group.fixVersion,
      path: group.path,
      direct: head.dependency.direct,
      versions: [...new Set(before.dependencies.filter((d) => d.name === group.name).map((d) => d.version))],
    },
    JSON.parse(manifestText) as RootManifest,
    before.lockfile.format,
  );
  if (!plan) throw new Error(`${group.name}@${group.version} has no fixed version yet`);

  const result: FixResult = {
    status: 'blocked',
    reason: plan.blocked,
    target: { name: group.name, version: group.version, score: group.score, level: group.level, vulns: group.findings.map((f) => f.vulnerability.id) },
    plan,
    manifestDiff: '',
    lockfile: lockRel,
    lockfileChanges: [],
    proof: null,
    files: {},
    written: false,
  };
  if (plan.blocked) return result;

  const work = await fs.mkdtemp(join(tmpdir(), 'argus-fix-'));
  try {
    const copy = join(work, 'repo');
    await fs.cp(repoPath, copy, { recursive: true, filter: (src) => !SKIP.has(basename(src)) });

    const patched = applyEdits(manifestText, plan.edits);
    await fs.writeFile(join(copy, 'package.json'), patched);
    result.manifestDiff = await diffFiles(join(repoPath, 'package.json'), join(copy, 'package.json'), 'package.json');

    progress('fix', `${plan.summary} · updating ${lockRel}`);
    try {
      await regenerateLockfile(copy, before.lockfile.format, opts.run);
    } catch (e) {
      return { ...result, status: 'failed', reason: (e as Error).message };
    }

    progress('fix', 'scanning the patched copy');
    const after = await scanRepo(copy, opts.repo, opts.fetch, () => {}, opts.chatter);
    const proof = prove(group, after.findings, before.findings, before.dependencies);
    result.proof = proof;
    result.lockfileChanges = versionChanges(before.dependencies, after.dependencies);
    result.files = { 'package.json': patched, [lockRel]: await fs.readFile(join(copy, lockRel), 'utf8') };

    const worse = proof.introduced.filter((i) => LEVEL_RANK[i.level] >= LEVEL_RANK.RELEVANT);
    if (proof.remaining.length) return { ...result, status: 'failed', reason: `still vulnerable after the change: ${proof.remaining.join(', ')}` };
    if (worse.length) return { ...result, status: 'failed', reason: `the change brings in ${worse.map((i) => `${i.id} (${i.name}@${i.version})`).join(', ')}` };

    result.status = 'ready';
    result.reason = null;
    if (!opts.dryRun) {
      for (const [rel, text] of Object.entries(result.files)) await fs.writeFile(join(repoPath, rel), text);
      result.written = true;
    }
    return result;
  } finally {
    await fs.rm(work, { recursive: true, force: true });
  }
}
