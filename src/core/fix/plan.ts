import * as semver from 'semver';
import { LockfileFormat } from '../lockfiles';

export type Bump = 'patch' | 'minor' | 'major';

/** One change to package.json: set the value at this key path, creating objects on the way. */
export interface ManifestEdit {
  path: string[];
  value: string;
}

export interface FixPlan {
  name: string;
  /** installed version */
  version: string;
  fixVersion: string;
  format: LockfileFormat;
  /** bump: change the range in package.json; override: pin under the dependency that pulls it in */
  kind: 'bump' | 'override';
  bump: Bump;
  edits: ManifestEdit[];
  /** one line for the CLI, the case file and the PR title */
  summary: string;
  /** set when Argus must not apply this on its own: a person decides */
  blocked: string | null;
}

/** What the planner needs to know about the vulnerable package. */
export interface FixTarget {
  name: string;
  version: string;
  fixVersion: string | null;
  /** chain from your code: ['typeorm', 'glob', 'foreground-child', 'cross-spawn'] */
  path: string[];
  direct: boolean;
  /** every installed version of this package (it may be in the tree more than once) */
  versions?: string[];
}

export interface RootManifest {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  overrides?: Record<string, unknown>;
  resolutions?: Record<string, string>;
  pnpm?: { overrides?: Record<string, string> };
}

const SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies'] as const;

/**
 * How big a step this is. For 0.x packages a minor step is breaking by semver's own rules,
 * and for 0.0.x every step is, so those count as major.
 */
export function bumpOf(from: string, to: string): Bump {
  const a = semver.parse(from);
  const b = semver.parse(to);
  if (!a || !b) return 'major';
  if (b.major !== a.major) return 'major';
  if (a.major === 0) {
    if (b.minor !== a.minor) return 'major';
    if (a.minor === 0 && b.patch !== a.patch) return 'major';
    return 'patch';
  }
  return b.minor !== a.minor ? 'minor' : 'patch';
}

/** Keep the author's style: ^1.2.3 stays caret, ~1.2.3 stays tilde, 1.2.3 stays exact. Anything else is not ours to rewrite. */
function respec(current: string, fixVersion: string): string | null {
  const m = /^(\^|~|>=|=)?\s*v?\d+\.\d+\.\d+(-[\w.]+)?$/.exec(current.trim());
  if (!m) return null;
  const prefix = m[1] === '=' ? '' : (m[1] ?? '');
  return prefix === '>=' ? `>=${fixVersion}` : `${prefix}${fixVersion}`;
}

/**
 * Decide the change to package.json that fixes one package, in the project's package manager.
 * The same rules as the countermeasure in the case file, made exact enough to apply.
 */
export function planFix(t: FixTarget, manifest: RootManifest, format: LockfileFormat): FixPlan | null {
  if (!t.fixVersion) return null;
  const bump = bumpOf(t.version, t.fixVersion);
  const base = { name: t.name, version: t.version, fixVersion: t.fixVersion, format, bump };
  const chain = t.path.length ? t.path : [t.name];

  if (t.direct || chain.length === 1) {
    const section = SECTIONS.find((s) => manifest[s]?.[t.name] !== undefined);
    const summary = `Upgrade ${t.name} ${t.version} → ${t.fixVersion}`;
    if (!section) {
      const why = t.direct
        ? `${t.name} is declared in a workspace package, not the root package.json; editing workspace manifests isn't supported yet`
        : `${t.name} only comes in through dev tooling and doesn't ship to production`;
      return { ...base, kind: 'bump', edits: [], summary, blocked: why };
    }
    const current = manifest[section]![t.name];
    const spec = respec(current, t.fixVersion);
    if (!spec) return { ...base, kind: 'bump', edits: [], summary, blocked: `"${t.name}": "${current}" is not a plain version range, so Argus won't rewrite it` };
    const blocked = bump === 'major' ? `${t.version} → ${t.fixVersion} is a major upgrade: check the changelog, a person should make this one` : null;
    return { ...base, kind: 'bump', edits: [{ path: [section, t.name], value: spec }], summary, blocked };
  }

  // transitive. One installed copy is often shared by several dependents (here: typeorm's glob in
  // production and jest's execa in dev), so pinning it under one parent leaves the shared copy behind.
  // Instead, upgrade every copy in the same major line: they all accept the fixed version by semver,
  // and copies on other majors are left alone.
  const root = chain[0];
  const parent = chain[chain.length - 2];
  const pin = `^${t.fixVersion}`;
  const v = semver.parse(t.version);
  const line = v && v.major > 0 ? `${v.major}` : `0.${v?.minor ?? 0}`;
  const lineLabel = v && v.major > 0 ? `${v.major}.x` : `0.${v?.minor ?? 0}.x`;
  const others = (t.versions ?? []).filter((x) => x !== t.version && !semver.satisfies(x, `^${line}`));
  const blocked =
    bump === 'major'
      ? `${t.version} → ${t.fixVersion} is a major version of a package ${parent} depends on; forcing it may break ${parent}. Upgrade ${root} instead`
      : null;

  if (format === 'npm' || format === 'pnpm') {
    const key = `${t.name}@^${line}`;
    const edit: ManifestEdit = format === 'npm' ? { path: ['overrides', key], value: pin } : { path: ['pnpm', 'overrides', key], value: pin };
    return { ...base, kind: 'override', edits: [edit], summary: `Upgrade every ${t.name} ${lineLabel} to ${t.fixVersion}`, blocked };
  }
  // yarn can't select by version range: pin by name when there's only one major line, else under the parent
  if (!others.length) {
    const edit: ManifestEdit = { path: ['resolutions', format === 'yarn-berry' ? t.name : `**/${t.name}`], value: pin };
    return { ...base, kind: 'override', edits: [edit], summary: `Upgrade every ${t.name} to ${t.fixVersion}`, blocked };
  }
  const edit: ManifestEdit = { path: ['resolutions', format === 'yarn-berry' ? `${parent}/${t.name}` : `${root}/**/${t.name}`], value: pin };
  const under = format === 'yarn-classic' ? root : parent;
  return { ...base, kind: 'override', edits: [edit], summary: `Pin ${t.name} ${t.fixVersion} under ${under}`, blocked };
}
