import { execFileSync } from 'child_process';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { branchFor, githubRepo, openFixPr, prBody } from '../src/core/pr';
import { fakeNpm, feeds, project, repo } from './fix-helpers';

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'init.defaultBranch=main', ...args], { cwd, encoding: 'utf8' });

/** A "GitHub": a bare repo to push to, plus a fake REST API that remembers PRs. */
function github() {
  const src = project();
  git(src, 'init', '-q');
  git(src, 'add', '.');
  git(src, 'commit', '-qm', 'init');
  const bare = mkdtempSync(join(tmpdir(), 'argus-gh-'));
  git(bare, 'clone', '-q', '--bare', src, '.');
  const checkout = join(mkdtempSync(join(tmpdir(), 'argus-co-')), 'demo');
  git(tmpdir(), 'clone', '-q', bare, checkout);

  const pulls: { number: number; html_url: string; state: string; merged_at: null; title: string; body: string; head: { ref: string }; base: string }[] = [];
  const calls: string[] = [];
  const api = (async (url: string, init?: RequestInit) => {
    if (!url.startsWith('https://api.github.com/')) return feeds(url, init);
    const method = init?.method ?? 'GET';
    calls.push(`${method} ${url.replace('https://api.github.com/repos/me/demo', '')}`);
    expect((init!.headers as Record<string, string>).authorization).toBe('Bearer tok');
    const ok = (b: unknown) => ({ ok: true, status: 200, json: async () => b }) as Response;
    if (url.endsWith('/repos/me/demo')) return ok({ default_branch: 'main' });
    if (url.includes('/pulls?state=open')) return ok(pulls.filter((p) => p.state === 'open'));
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    if (method === 'POST') {
      const pr = { number: pulls.length + 1, html_url: `https://github.com/me/demo/pull/${pulls.length + 1}`, state: 'open', merged_at: null, title: body.title, body: body.body, head: { ref: body.head }, base: body.base };
      pulls.push(pr);
      return ok(pr);
    }
    if (method === 'PATCH') {
      const pr = pulls[Number(url.split('/').pop()) - 1];
      Object.assign(pr, { title: body.title, body: body.body });
      return ok(pr);
    }
    throw new Error('unexpected ' + url);
  }) as typeof fetch;
  return { bare, checkout, api, pulls, calls };
}

const describe_ = () => 'body';
const target = (bare: string) => ({ owner: 'me', repo: 'demo', token: 'tok', pushUrl: `file://${bare}` });

describe('openFixPr', () => {
  it('branches from main, proves the fix, pushes one commit and opens the PR', async () => {
    const gh = github();
    const run = fakeNpm((pkg) => [pkg.dependencies.lodash.replace('^', ''), '7.0.3']);
    const out = await openFixPr('lodash', { repo, fetch: gh.api, run, checkout: gh.checkout, target: target(gh.bare), describe: describe_ });

    expect(out).toMatchObject({ created: true, fix: { status: 'ready' }, pr: { number: 1, branch: 'argus/fix-lodash', title: 'Argus: Upgrade lodash 4.17.20 → 4.17.21', state: 'open' } });
    expect(gh.pulls[0].base).toBe('main');
    expect(git(gh.bare, 'log', '-1', '--format=%an|%ae|%s', 'argus/fix-lodash').trim()).toBe('Argus|argus@noreply.invalid|fix(deps): upgrade lodash 4.17.20 → 4.17.21');
    expect(git(gh.bare, 'diff', '--name-only', 'main', 'argus/fix-lodash').trim().split('\n').sort()).toEqual(['package-lock.json', 'package.json']);
    // the checkout Argus scans is left exactly as it was
    expect(git(gh.checkout, 'status', '--porcelain')).toBe('');
    expect(git(gh.checkout, 'worktree', 'list').trim().split('\n')).toHaveLength(1);
  });

  it('updates the open PR instead of opening a second one', async () => {
    const gh = github();
    const run = fakeNpm((pkg) => [pkg.dependencies.lodash.replace('^', ''), '7.0.3']);
    const opts = { repo, fetch: gh.api, run, checkout: gh.checkout, target: target(gh.bare), describe: describe_ };
    await openFixPr('lodash', opts);
    const again = await openFixPr('lodash@4.17.20', opts);
    expect(again).toMatchObject({ created: false, pr: { number: 1 } });
    expect(gh.pulls).toHaveLength(1);
    expect(gh.calls.filter((c) => c.startsWith('PATCH'))).toEqual(['PATCH /pulls/1']);
  });

  it('pushes nothing when the fix does not prove out', async () => {
    const gh = github();
    const out = await openFixPr('lodash', { repo, fetch: gh.api, run: fakeNpm(() => ['4.17.20', '7.0.3']), checkout: gh.checkout, target: target(gh.bare), describe: describe_ });
    expect(out).toMatchObject({ pr: null, fix: { status: 'failed' } });
    expect(git(gh.bare, 'branch', '--list', 'argus/*').trim()).toBe('');
    expect(gh.calls.some((c) => c.startsWith('POST'))).toBe(false);
  });
});

describe('PR helpers', () => {
  it('reads owner/repo from https and ssh remotes only', () => {
    expect(githubRepo('https://github.com/SallahTech/argus')).toEqual({ owner: 'SallahTech', repo: 'argus' });
    expect(githubRepo('git@github.com:SallahTech/argus.git')).toEqual({ owner: 'SallahTech', repo: 'argus' });
    expect(githubRepo('https://gitlab.com/a/b')).toBeNull();
    expect(branchFor('@nestjs/platform-express')).toBe('argus/fix-nestjs-platform-express');
  });

  it('writes a description with the path, the proof and no em dashes', () => {
    const body = prBody(
      {
        status: 'ready', reason: null, written: true, files: {}, lockfile: 'package-lock.json',
        target: { name: 'cross-spawn', version: '7.0.3', score: 83, level: 'CRITICAL', vulns: ['GHSA-x'] },
        plan: { name: 'cross-spawn', version: '7.0.3', fixVersion: '7.0.5', format: 'npm', kind: 'override', bump: 'patch', edits: [], summary: 'Pin cross-spawn 7.0.5 under typeorm', blocked: null },
        manifestDiff: '+  "overrides": {}', lockfileChanges: [{ name: 'cross-spawn', from: ['7.0.3'], to: ['7.0.5'] }],
        proof: { fixed: ['GHSA-x'], remaining: [], introduced: [], before: 83, after: 0 },
      },
      { caseNo: 'CASE-92709', repo: 'argus', path: ['typeorm', 'glob', 'cross-spawn'], findings: [{ id: 'CVE-2024-21538', summary: 'ReDoS', severity: 'HIGH', epssPercentile: 0.97, kev: false }], publicExploit: null, link: 'https://argus.sallahtech.dev/?case=x' },
    );
    expect(body).toContain('`typeorm > glob > cross-spawn`');
    expect(body).toContain('| CVE-2024-21538: ReDoS | HIGH | top 3% | no |');
    expect(body).toContain('1 of 1 vulnerabilities gone, nothing new, score 83 → 0');
    expect(body).toContain('[CASE-92709](https://argus.sallahtech.dev/?case=x)');
    expect(body).not.toContain('—');
  });
});
