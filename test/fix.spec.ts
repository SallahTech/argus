import { mkdtempSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { applyEdits, bumpOf, cleanEnv, fixPackage, lockfileCommand, planFix, regenerateLockfile, Runner } from '../src/core/fix';
import { ADVISORIES, fakeNpm, feeds, lock, project, repo } from './fix-helpers';

describe('planFix', () => {
  const t = (o: object) => ({ name: 'lodash', version: '4.17.20', fixVersion: '4.17.21', path: ['lodash'], direct: true, ...o });

  it('bumps a direct dependency and keeps the range style', () => {
    expect(planFix(t({}), { dependencies: { lodash: '^4.17.20' } }, 'npm')).toMatchObject({ kind: 'bump', bump: 'patch', blocked: null, edits: [{ path: ['dependencies', 'lodash'], value: '^4.17.21' }] });
    expect(planFix(t({}), { devDependencies: { lodash: '~4.17.20' } }, 'npm')!.edits[0]).toEqual({ path: ['devDependencies', 'lodash'], value: '~4.17.21' });
    expect(planFix(t({}), { dependencies: { lodash: '4.17.20' } }, 'npm')!.edits[0].value).toBe('4.17.21');
  });

  it('leaves majors, odd specs and workspace deps to a person', () => {
    expect(planFix(t({ fixVersion: '5.0.0' }), { dependencies: { lodash: '^4.17.20' } }, 'npm')!.blocked).toMatch(/major/);
    expect(planFix(t({}), { dependencies: { lodash: 'github:lodash/lodash' } }, 'npm')!.blocked).toMatch(/plain version range/);
    expect(planFix(t({}), {}, 'npm')!.blocked).toMatch(/workspace/);
    expect(planFix(t({ direct: false, path: [] }), {}, 'npm')!.blocked).toMatch(/dev tooling/);
    expect(planFix(t({ fixVersion: null }), {}, 'npm')).toBeNull();
  });

  it('upgrades every copy in the same major line of a transitive package', () => {
    const x = { name: 'cross-spawn', version: '7.0.3', fixVersion: '7.0.5', path: ['typeorm', 'glob', 'foreground-child', 'cross-spawn'], direct: false, versions: ['7.0.3', '6.0.5'] };
    expect(planFix(x, {}, 'npm')).toMatchObject({ edits: [{ path: ['overrides', 'cross-spawn@^7'], value: '^7.0.5' }], summary: 'Upgrade every cross-spawn 7.x to 7.0.5' });
    expect(planFix(x, {}, 'pnpm')!.edits[0]).toEqual({ path: ['pnpm', 'overrides', 'cross-spawn@^7'], value: '^7.0.5' });
    expect(planFix({ ...x, version: '0.3.1', fixVersion: '0.3.4', versions: ['0.3.1'] }, {}, 'npm')!.edits[0].path).toEqual(['overrides', 'cross-spawn@^0.3']);
    expect(planFix({ ...x, fixVersion: '8.0.0' }, {}, 'npm')!.blocked).toMatch(/Upgrade typeorm instead/);
  });

  it('yarn: pins by name with one major line, under the parent with several', () => {
    const x = { name: 'cross-spawn', version: '7.0.3', fixVersion: '7.0.5', path: ['typeorm', 'glob', 'foreground-child', 'cross-spawn'], direct: false, versions: ['7.0.3'] };
    expect(planFix(x, {}, 'yarn-classic')!.edits[0]).toEqual({ path: ['resolutions', '**/cross-spawn'], value: '^7.0.5' });
    expect(planFix(x, {}, 'yarn-berry')!.edits[0]).toEqual({ path: ['resolutions', 'cross-spawn'], value: '^7.0.5' });
    const mixed = { ...x, versions: ['7.0.3', '6.0.5'] };
    expect(planFix(mixed, {}, 'yarn-classic')!.edits[0]).toEqual({ path: ['resolutions', 'typeorm/**/cross-spawn'], value: '^7.0.5' });
    expect(planFix(mixed, {}, 'yarn-berry')!.edits[0]).toEqual({ path: ['resolutions', 'foreground-child/cross-spawn'], value: '^7.0.5' });
  });

  it('treats 0.x minor steps as major', () => {
    expect(bumpOf('0.3.1', '0.4.0')).toBe('major');
    expect(bumpOf('0.3.1', '0.3.2')).toBe('patch');
    expect(bumpOf('0.0.1', '0.0.2')).toBe('major');
    expect(bumpOf('1.2.3', '1.3.0')).toBe('minor');
  });
});

describe('applyEdits', () => {
  it('changes only what it must, keeping indentation and the final newline', () => {
    const text = '{\n    "name": "x",\n    "dependencies": {\n        "lodash": "^4.17.20"\n    }\n}\n';
    const out = applyEdits(text, [{ path: ['dependencies', 'lodash'], value: '^4.17.21' }]);
    expect(out).toBe(text.replace('^4.17.20', '^4.17.21'));
  });
  it('keeps an existing npm override of the parent itself under "."', () => {
    const out = JSON.parse(applyEdits('{"overrides":{"typeorm":"0.3.20"}}', [{ path: ['overrides', 'typeorm', 'cross-spawn'], value: '^7.0.5' }]));
    expect(out.overrides).toEqual({ typeorm: { '.': '0.3.20', 'cross-spawn': '^7.0.5' } });
  });
});

describe('lockfile commands', () => {
  it('never runs install scripts and never passes secrets on', () => {
    expect(lockfileCommand('npm').args).toEqual(expect.arrayContaining(['--package-lock-only', '--ignore-scripts']));
    expect(lockfileCommand('pnpm').args).toEqual(expect.arrayContaining(['--lockfile-only', '--ignore-scripts']));
    expect(lockfileCommand('yarn-berry').args).toContain('--mode=update-lockfile');
    expect(lockfileCommand('yarn-classic').args).toContain('--ignore-scripts');
    const env = cleanEnv({ PATH: '/bin', GITHUB_TOKEN: 'x', ANTHROPIC_API_KEY: 'y', DATABASE_URL: 'z', ARGUS_ADMIN_TOKEN: 'w' });
    expect(env).toMatchObject({ PATH: '/bin', npm_config_ignore_scripts: 'true', YARN_ENABLE_SCRIPTS: 'false' });
    expect(Object.keys(env).filter((k) => /TOKEN|KEY|DATABASE/.test(k))).toEqual([]);
  });
});

describe('regenerateLockfile', () => {
  it("uses the repo's pinned package manager through corepack", async () => {
    const dir = mkdtempSync(join(tmpdir(), 'argus-pin-'));
    writeFileSync(join(dir, 'package.json'), JSON.stringify({ packageManager: 'pnpm@9.12.0' }));
    const seen: string[][] = [];
    await regenerateLockfile(dir, 'pnpm', async (cmd, args, _cwd, env) => {
      seen.push([cmd, ...args]);
      expect(env.GITHUB_TOKEN).toBeUndefined();
      return { code: 0, stdout: '', stderr: '' };
    });
    expect(seen[0].slice(0, 3)).toEqual(['corepack', 'pnpm', 'install']);
  });
});

describe('fixPackage', () => {
  it('fixes a direct dependency, proves it, and writes nothing on a dry run', async () => {
    const dir = project();
    const run = fakeNpm((pkg) => [pkg.dependencies.lodash.replace('^', ''), '7.0.3']);
    const r = await fixPackage(dir, 'lodash', { repo, fetch: feeds, run, dryRun: true });
    expect(r.status).toBe('ready');
    expect(r.proof).toMatchObject({ fixed: ['GHSA-lodash'], remaining: [], introduced: [] });
    expect(r.manifestDiff).toContain('-    "lodash": "^4.17.20"');
    expect(r.manifestDiff).toContain('+    "lodash": "^4.17.21"');
    expect(r.lockfileChanges).toEqual([{ name: 'lodash', from: ['4.17.20'], to: ['4.17.21'] }]);
    expect(run.calls[0]).toEqual(['npm', 'install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund']);
    expect(readFileSync(join(dir, 'package.json'), 'utf8')).toContain('^4.17.20'); // untouched
  });

  it('pins a transitive package and writes the result when asked', async () => {
    const dir = project('4.17.21', '7.0.3');
    const run = fakeNpm((pkg) => ['4.17.21', pkg.overrides?.['cross-spawn@^7']?.replace('^', '') ?? '7.0.3']);
    const r = await fixPackage(dir, 'cross-spawn', { repo, fetch: feeds, run });
    expect(r).toMatchObject({ status: 'ready', written: true, plan: { kind: 'override', summary: 'Upgrade every cross-spawn 7.x to 7.0.5' } });
    expect(JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')).overrides).toEqual({ 'cross-spawn@^7': '^7.0.5' });
    expect(readFileSync(join(dir, 'package-lock.json'), 'utf8')).toContain('"version": "7.0.5"');
  });

  it('fixes a copy shared by a production and a dev dependency (the live demo case)', async () => {
    // typeorm (prod) and jest's execa (dev) share one cross-spawn 7.0.3: a pin under typeorm alone would leave it
    const dir = project('4.17.21', '7.0.3');
    const shared = (xspawn: string) => {
      const l = JSON.parse(lock('4.17.21', xspawn));
      l.packages[''].devDependencies = { execa: '^5.0.0' };
      l.packages['node_modules/execa'] = { version: '5.1.1', dev: true, dependencies: { 'cross-spawn': '^7.0.3' } };
      return JSON.stringify(l);
    };
    writeFileSync(join(dir, 'package-lock.json'), shared('7.0.3'));
    const run: Runner = async (_c, _a, cwd) => {
      const pkg = JSON.parse(readFileSync(join(cwd, 'package.json'), 'utf8'));
      writeFileSync(join(cwd, 'package-lock.json'), shared(pkg.overrides['cross-spawn@^7'].replace('^', '')));
      return { code: 0, stdout: '', stderr: '' };
    };
    const r = await fixPackage(dir, 'cross-spawn', { repo, fetch: feeds, run, dryRun: true });
    expect(r).toMatchObject({ status: 'ready', proof: { remaining: [] } });
  });

  it('refuses when the lockfile still has the vulnerable version', async () => {
    const dir = project();
    const r = await fixPackage(dir, 'lodash', { repo, fetch: feeds, run: fakeNpm(() => ['4.17.20', '7.0.3']) });
    expect(r).toMatchObject({ status: 'failed', written: false });
    expect(r.reason).toMatch(/still vulnerable/);
    expect(readFileSync(join(dir, 'package.json'), 'utf8')).toContain('^4.17.20');
  });

  it('refuses when the change brings in something relevant', async () => {
    const dir = project();
    const run = (async (_c: string, _a: string[], cwd: string) => {
      const l = JSON.parse(lock('4.17.21', '7.0.3'));
      l.packages['node_modules/leftpad'] = { version: '1.0.0' };
      l.packages['node_modules/lodash'].dependencies = { leftpad: '^1.0.0' };
      writeFileSync(join(cwd, 'package-lock.json'), JSON.stringify(l));
      return { code: 0, stdout: '', stderr: '' };
    }) as Runner;
    const r = await fixPackage(dir, 'lodash', { repo, fetch: feeds, run });
    expect(r.status).toBe('failed');
    expect(r.reason).toMatch(/brings in GHSA-leftpad/);
  });

  it('reports the package manager error and leaves the repo alone', async () => {
    const dir = project();
    const run = (async () => ({ code: 1, stdout: '', stderr: 'npm ERR! ETARGET No matching version found for lodash@^4.17.21' })) as Runner;
    const r = await fixPackage(dir, 'lodash', { repo, fetch: feeds, run });
    expect(r.status).toBe('failed');
    expect(r.reason).toMatch(/ETARGET/);
  });

  it('stops before touching anything for a major upgrade', async () => {
    const dir = project();
    const run = fakeNpm(() => ['5.0.0', '7.0.3']);
    ADVISORIES.lodash.fixed = '5.0.0';
    try {
      const r = await fixPackage(dir, 'lodash', { repo, fetch: feeds, run });
      expect(r.status).toBe('blocked');
      expect(run.calls).toEqual([]);
    } finally {
      ADVISORIES.lodash.fixed = '4.17.21';
    }
  });
});
