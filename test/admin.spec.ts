import { execFileSync } from 'child_process';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

jest.mock('../src/core/pr', () => ({ ...jest.requireActual('../src/core/pr'), openFixPr: jest.fn(), getPull: jest.fn() }));
import { AdminService, FixCase } from '../src/app/admin.service';
import { FixEntity, RepositoryEntity } from '../src/app/entities';
import { getPull, openFixPr } from '../src/core/pr';

/** Just enough of a TypeORM repository, in memory. */
function table<T extends Record<string, any>>(key: keyof T, rows: T[] = []) {
  return {
    rows,
    findOneBy: async (w: Partial<T>) => rows.find((r) => Object.entries(w).every(([k, v]) => r[k] === v)) ?? null,
    find: async (o?: { where?: Partial<T> | { id: { _value: string[] } } }) =>
      rows.filter((r) => !o?.where || Object.entries(o.where).every(([k, v]) => (v && typeof v === 'object' && '_value' in v ? (v as any)._value.includes(r[k]) : r[k] === v))),
    save: async (r: T) => {
      const i = rows.findIndex((x) => x[key] === r[key]);
      if (i >= 0) rows[i] = { ...rows[i], ...r };
      else rows.push(r);
      return r;
    },
  };
}

const flush = () => new Promise((r) => setTimeout(r, 20));
const caseOf = (o: Partial<FixCase> = {}): FixCase => ({
  id: 'abc', caseNo: 'CASE-1', name: 'lodash', version: '4.17.20', level: 'CRITICAL', path: ['lodash'], publicExploit: null,
  findings: [{ vulnId: 'GHSA-1', cveId: 'CVE-1', summary: 's', severity: 'HIGH', epssPercentile: 0.5, kevDateAdded: null }], ...o,
});

function setup(remote: RepositoryEntity['remote'] = { url: 'https://github.com/me/demo', branch: null, checkout: '/tmp/x' }) {
  const fixes = table<FixEntity>('key');
  const repo = { id: 'r1', name: 'demo', path: '/tmp/x', remote, internetFacing: true, platform: 'linux' } as RepositoryEntity;
  const repos = table<RepositoryEntity>('id', [repo]);
  const events: { type: string; message: string; packageKey?: string | null }[] = [];
  const admin = new AdminService(fixes as any, repos as any, { emit: async (e: any) => (events.push(e), e) } as any, { lookup: async () => () => undefined } as any);
  return { admin, fixes, repo, events };
}

const fixResult = (status: string, reason: string | null = null) => ({
  status, reason, plan: { summary: 'Upgrade lodash 4.17.20 → 4.17.21' },
  proof: status === 'blocked' ? null : { fixed: ['GHSA-1'], remaining: [], introduced: [], before: 80, after: 0 },
});

describe('AdminService', () => {
  const env = process.env.ARGUS_PR_TOKEN;
  beforeEach(() => {
    process.env.ARGUS_PR_TOKEN = 'tok';
    jest.mocked(openFixPr).mockReset();
    jest.mocked(getPull).mockReset();
  });
  afterAll(() => (process.env.ARGUS_PR_TOKEN = env));

  it('opens a PR in the background and records it on the case', async () => {
    const { admin, fixes, repo, events } = setup();
    jest.mocked(openFixPr).mockResolvedValue({ fix: fixResult('ready'), pr: { number: 7, url: 'https://github.com/me/demo/pull/7', state: 'open', merged: false, branch: 'argus/fix-lodash', title: 't' }, created: true } as any);
    expect(await admin.start(repo, caseOf())).toEqual({ started: true });
    await flush();
    const call = jest.mocked(openFixPr).mock.calls[0];
    expect(call[0]).toBe('lodash@4.17.20');
    expect(call[1]).toMatchObject({ checkout: '/tmp/x', target: { owner: 'me', repo: 'demo', token: 'tok' } });
    expect(fixes.rows[0]).toMatchObject({ key: 'r1|lodash', status: 'open', prNumber: 7, by: 'admin' });
    expect(events.map((e) => e.message)).toEqual(['ADMIN CASE-1 · working on lodash@4.17.20', 'ADMIN CASE-1 · opened PR #7: Upgrade lodash 4.17.20 → 4.17.21']);
    expect(events.every((e) => e.packageKey === 'lodash@4.17.20')).toBe(true); // lands in the case timeline
  });

  it('records a fix a person must make, without a PR', async () => {
    const { admin, fixes, repo, events } = setup();
    jest.mocked(openFixPr).mockResolvedValue({ fix: fixResult('blocked', '4 → 5 is a major upgrade'), pr: null, created: false } as any);
    await admin.start(repo, caseOf());
    await flush();
    expect(fixes.rows[0]).toMatchObject({ status: 'blocked', reason: '4 → 5 is a major upgrade', prNumber: null });
    expect(events.at(-1)!.message).toBe('ADMIN CASE-1 · needs a human: 4 → 5 is a major upgrade');
  });

  it('turns a crash into a failed fix the case file can show', async () => {
    const { admin, fixes, repo, events } = setup();
    jest.mocked(openFixPr).mockRejectedValue(new Error('GitHub POST /pulls -> 403: Resource not accessible by personal access token'));
    await admin.start(repo, caseOf());
    await flush();
    expect(fixes.rows[0]).toMatchObject({ status: 'failed', reason: expect.stringContaining('403') });
    expect(events.at(-1)!.message).toMatch(/failed: GitHub POST/);
    expect(admin.isRunning('r1', 'lodash')).toBe(false);
  });

  it('refuses up front without a token, outside GitHub, or while busy', async () => {
    const { admin, repo } = setup();
    delete process.env.ARGUS_PR_TOKEN;
    await expect(admin.start(repo, caseOf())).rejects.toThrow(/ARGUS_PR_TOKEN/);
    process.env.ARGUS_PR_TOKEN = 'tok';
    const gitlab = setup({ url: 'https://gitlab.com/me/demo', branch: null, checkout: '/tmp/x' });
    await expect(gitlab.admin.start(gitlab.repo, caseOf())).rejects.toThrow(/not on GitHub/);

    jest.mocked(openFixPr).mockReturnValue(new Promise(() => {}) as any);
    await admin.start(repo, caseOf());
    await expect(admin.start(repo, caseOf({ name: 'qs' }))).rejects.toThrow(/already working/);
  });

  it("finds a local repo's GitHub origin and its subfolder", async () => {
    const top = mkdtempSync(join(tmpdir(), 'argus-local-'));
    execFileSync('git', ['init', '-q'], { cwd: top });
    execFileSync('git', ['remote', 'add', 'origin', 'git@github.com:me/mono.git'], { cwd: top });
    const sub = join(top, 'apps');
    execFileSync('mkdir', ['-p', sub]);
    writeFileSync(join(sub, 'package.json'), '{}');
    const { admin, repo } = setup(null);
    repo.path = sub;
    jest.mocked(openFixPr).mockResolvedValue({ fix: fixResult('blocked', 'x'), pr: null, created: false } as any);
    await admin.start(repo, caseOf());
    await flush();
    expect(jest.mocked(openFixPr).mock.calls[0][1]).toMatchObject({ subdir: 'apps', target: { owner: 'me', repo: 'mono' } });
  });

  it('notices merged and closed PRs', async () => {
    const { admin, fixes, events } = setup();
    fixes.rows.push(
      { key: 'r1|lodash', repoId: 'r1', name: 'lodash', version: '4.17.20', status: 'open', prNumber: 7, prUrl: 'https://github.com/me/demo/pull/7', summary: 'Upgrade lodash' } as FixEntity,
      { key: 'r1|qs', repoId: 'r1', name: 'qs', version: '6.0.0', status: 'open', prNumber: 8, prUrl: 'https://github.com/me/demo/pull/8', summary: 'Upgrade qs' } as FixEntity,
    );
    jest.mocked(getPull).mockImplementation(async (_t, n) => ({ number: n, merged: n === 7, state: 'closed' }) as any);
    expect(await admin.follow()).toBe(2);
    expect(fixes.rows.map((f) => f.status)).toEqual(['merged', 'closed']);
    expect(events.map((e) => e.message)).toEqual(['ADMIN PR #7 merged: Upgrade lodash', 'ADMIN PR #8 closed without merging']);
  });
});
