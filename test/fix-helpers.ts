import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import * as semver from 'semver';
import { Runner } from '../src/core/fix';

// ---------- a fake OSV that answers by version, so a fix really makes the vulnerability disappear

export const ADVISORIES: Record<string, { id: string; cve: string; fixed: string; severity: string }> = {
  lodash: { id: 'GHSA-lodash', cve: 'CVE-2021-23337', fixed: '4.17.21', severity: 'HIGH' },
  'cross-spawn': { id: 'GHSA-xspawn', cve: 'CVE-2024-21538', fixed: '7.0.5', severity: 'HIGH' },
  leftpad: { id: 'GHSA-leftpad', cve: 'CVE-2099-0001', fixed: '9.0.0', severity: 'CRITICAL' },
};
export const feeds = (async (url: string, init?: RequestInit) => {
  const ok = (body: unknown) => ({ ok: true, status: 200, json: async () => body }) as Response;
  if (url.endsWith('/querybatch')) {
    const { queries } = JSON.parse(String(init!.body));
    return ok({
      results: queries.map((q: { package: { name: string }; version: string }) => {
        const a = ADVISORIES[q.package.name];
        return a && semver.lt(q.version, a.fixed) ? { vulns: [{ id: a.id }] } : {};
      }),
    });
  }
  const a = Object.entries(ADVISORIES).find(([, v]) => url.includes(`/vulns/${v.id}`));
  if (a)
    return ok({
      id: a[1].id, aliases: [a[1].cve], summary: 'test', database_specific: { severity: a[1].severity },
      affected: [{ package: { name: a[0], ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: a[1].fixed }] }] }],
    });
  if (url.includes('known_exploited')) return ok({ vulnerabilities: [] });
  if (url.includes('epss')) return ok({ data: [] });
  throw new Error('unexpected ' + url);
}) as typeof fetch;

/** An npm project: imports lodash (direct) and typeorm, which pulls in cross-spawn. */
export function project(lodash = '4.17.20', xspawn = '7.0.3') {
  const dir = mkdtempSync(join(tmpdir(), 'argus-fixrepo-'));
  mkdirSync(join(dir, 'src'));
  writeFileSync(join(dir, 'src', 'index.ts'), "import _ from 'lodash';\nimport { DataSource } from 'typeorm';\n");
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', dependencies: { lodash: `^${lodash}`, typeorm: '^0.3.20' } }, null, 2) + '\n');
  writeFileSync(join(dir, 'package-lock.json'), lock(lodash, xspawn));
  return dir;
}
export function lock(lodash: string, xspawn: string) {
  return JSON.stringify({
    name: 'demo', lockfileVersion: 3, requires: true,
    packages: {
      '': { name: 'demo', version: '1.0.0', dependencies: { lodash: `^${lodash}`, typeorm: '^0.3.20' } },
      'node_modules/lodash': { version: lodash },
      'node_modules/typeorm': { version: '0.3.20', dependencies: { 'cross-spawn': '^7.0.0' } },
      'node_modules/cross-spawn': { version: xspawn },
    },
  }, null, 2);
}

/** Stands in for npm: reads the edited package.json and writes the lockfile npm would. */
export const fakeNpm = (result: (pkg: any) => [string, string]): Runner & { calls: string[][] } => {
  const calls: string[][] = [];
  const run: Runner = async (cmd, args, cwd) => {
    calls.push([cmd, ...args]);
    const pkg = JSON.parse(readFileSync(join(cwd, 'package.json'), 'utf8'));
    writeFileSync(join(cwd, 'package-lock.json'), lock(...result(pkg)));
    return { code: 0, stdout: '', stderr: '' };
  };
  return Object.assign(run, { calls });
};
export const repo = { name: 'demo', internetFacing: true };

