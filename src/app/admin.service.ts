import { BadRequestException, Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { execFile } from 'child_process';
import { realpathSync } from 'fs';
import { relative } from 'path';
import { In, Repository } from 'typeorm';
import { branchFor, getPull, githubRepo, openFixPr, prBody, PrTarget } from '../core/pr';
import { ThreatLevel } from '../core/types';
import { FixEntity, RepositoryEntity } from './entities';
import { ChatterService } from './chatter.service';
import { EventsService } from './events.service';
import { repoContext } from './repo-context';

/** The parts of a case (a number) that admin mode needs. */
export interface FixCase {
  id: string;
  caseNo: string;
  name: string;
  version: string;
  level: ThreatLevel;
  path: string[];
  findings: { vulnId: string; cveId: string | null; summary: string; severity: string; epssPercentile: number | null; kevDateAdded: string | null }[];
  publicExploit: { url: string; title: string } | null;
}

const run = (args: string[], cwd: string) =>
  new Promise<string>((resolve, reject) => execFile('git', args, { cwd }, (e, out) => (e ? reject(e) : resolve(out.trim()))));

/**
 * Admin mode: turns a case into a proven fix and a pull request (ARGUS_PR_TOKEN, a fine-grained
 * token with Contents and Pull requests write on the repos it may touch), then follows the PR
 * until it's merged or closed. One fix runs at a time; each takes a minute or so.
 */
@Injectable()
export class AdminService implements OnModuleInit, OnModuleDestroy {
  private readonly log = new Logger('Admin');
  readonly pollMs = (Number(process.env.PR_POLL_MIN) > 0 ? Number(process.env.PR_POLL_MIN) : 10) * 60_000;
  private timer?: NodeJS.Timeout;
  private running = new Set<string>();

  constructor(
    @InjectRepository(FixEntity) private readonly fixes: Repository<FixEntity>,
    @InjectRepository(RepositoryEntity) private readonly repos: Repository<RepositoryEntity>,
    private readonly events: EventsService,
    private readonly chatter: ChatterService,
  ) {}

  get enabled(): boolean {
    return !!process.env.ARGUS_PR_TOKEN;
  }

  onModuleInit() {
    if (process.env.WATCH === 'false') return;
    this.timer = setInterval(() => void this.follow().catch((e) => this.log.warn(`following PRs: ${(e as Error).message}`)), this.pollMs);
  }

  onModuleDestroy() {
    clearInterval(this.timer);
  }

  static key(repoId: string, name: string) {
    return `${repoId}|${name}`;
  }

  get(repoId: string, name: string): Promise<FixEntity | null> {
    return this.fixes.findOneBy({ key: AdminService.key(repoId, name) });
  }

  isRunning(repoId: string, name: string): boolean {
    return this.running.has(AdminService.key(repoId, name));
  }

  /** Where the PR goes and which clone to branch from: Argus's own checkout, or your working copy's origin. */
  private async locate(repo: RepositoryEntity): Promise<{ target: PrTarget; checkout: string; subdir?: string }> {
    const token = process.env.ARGUS_PR_TOKEN;
    if (!token) throw new BadRequestException('Admin mode is off: set ARGUS_PR_TOKEN to a fine-grained GitHub token with Contents and Pull requests write');
    const checkout = repo.remote?.checkout ?? (await run(['rev-parse', '--show-toplevel'], repo.path).catch(() => null));
    if (!checkout) throw new BadRequestException(`${repo.name} is not a git repository`);
    const url = repo.remote?.url ?? (await run(['remote', 'get-url', 'origin'], checkout).catch(() => null));
    const gh = githubRepo(url);
    if (!gh) throw new BadRequestException(`${repo.name} is not on GitHub, so Argus can't open a pull request for it`);
    // git reports real paths (macOS /tmp is /private/tmp), so compare real paths
    const real = (p: string) => {
      try {
        return realpathSync(p);
      } catch {
        return p;
      }
    };
    const subdir = relative(real(checkout), real(repo.path));
    return { target: { ...gh, token }, checkout, subdir: subdir || undefined };
  }

  /**
   * Start fixing a case in the background. Progress and the outcome arrive as ADMIN events;
   * the case file shows the result. Throws right away for anything a person must set up first.
   */
  async start(repo: RepositoryEntity, c: FixCase, by: 'admin' | 'autopilot' = 'admin'): Promise<{ started: boolean }> {
    const key = AdminService.key(repo.id, c.name);
    if (this.running.size) throw new BadRequestException('Argus is already working on a fix; try again in a minute');
    const where = await this.locate(repo);
    this.running.add(key);
    void this.fix(repo, c, by, where)
      .catch((e) => this.log.error(`${repo.name} ${c.name}: ${(e as Error).message}`))
      .finally(() => this.running.delete(key));
    return { started: true };
  }

  private async fix(repo: RepositoryEntity, c: FixCase, by: 'admin' | 'autopilot', where: Awaited<ReturnType<AdminService['locate']>>) {
    const packageKey = `${c.name}@${c.version}`;
    const say = (message: string, level: ThreatLevel | null = null) => this.events.emit({ type: 'ADMIN', repoName: repo.name, packageKey, level, message });
    await say(`ADMIN ${c.caseNo} · working on ${packageKey}`);

    const link = process.env.ARGUS_PUBLIC_URL ? `${process.env.ARGUS_PUBLIC_URL.replace(/\/$/, '')}/?repo=${encodeURIComponent(repo.name)}&case=${c.id}` : null;
    const base = { key: AdminService.key(repo.id, c.name), repoId: repo.id, name: c.name, version: c.version, by };
    try {
      const out = await openFixPr(packageKey, {
        ...where,
        repo: repoContext(repo),
        author: { name: process.env.ARGUS_GIT_NAME ?? 'Argus', email: process.env.ARGUS_GIT_EMAIL ?? 'argus@noreply.invalid' },
        chatter: await this.chatter.lookup(),
        onProgress: (step, detail) => void (step === 'fix' && say(`ADMIN ${c.caseNo} · ${detail}`)),
        describe: (fix) =>
          prBody(fix, {
            caseNo: c.caseNo,
            repo: repo.name,
            path: c.path,
            findings: c.findings.map((f) => ({ id: f.cveId ?? f.vulnId, summary: f.summary, severity: f.severity, epssPercentile: f.epssPercentile, kev: !!f.kevDateAdded })),
            publicExploit: c.publicExploit,
            link,
          }),
      });
      const { fix, pr } = out;
      const proof = fix.proof ? { ...fix.proof, introduced: fix.proof.introduced.map((i) => i.id) } : null;
      if (!pr) {
        await this.fixes.save({ ...base, status: fix.status === 'blocked' ? 'blocked' : 'failed', reason: fix.reason, summary: fix.plan.summary, proof, prNumber: null, prUrl: null, branch: null });
        await say(`ADMIN ${c.caseNo} · ${fix.status === 'blocked' ? 'needs a human' : 'no PR'}: ${fix.reason}`, fix.status === 'blocked' ? null : 'RELEVANT');
        return;
      }
      await this.fixes.save({ ...base, status: 'open', reason: null, summary: fix.plan.summary, proof, prNumber: pr.number, prUrl: pr.url, branch: pr.branch });
      await say(`ADMIN ${c.caseNo} · ${out.created ? 'opened' : 'updated'} PR #${pr.number}: ${fix.plan.summary}`);
    } catch (e) {
      const reason = (e as Error).message.split('\n').slice(0, 4).join(' ');
      await this.fixes.save({ ...base, status: 'failed', reason, summary: `Fix ${c.name}`, proof: null, prNumber: null, prUrl: null, branch: branchFor(c.name) });
      await say(`ADMIN ${c.caseNo} · failed: ${reason}`, 'RELEVANT');
    }
  }

  /** Check every open PR: merged or closed ones are recorded and announced. */
  async follow(): Promise<number> {
    const token = process.env.ARGUS_PR_TOKEN;
    if (!token) return 0;
    const open = await this.fixes.find({ where: { status: 'open' } });
    if (!open.length) return 0;
    const repos = new Map((await this.repos.find({ where: { id: In(open.map((f) => f.repoId)) } })).map((r) => [r.id, r]));
    let changed = 0;
    for (const f of open) {
      const repo = repos.get(f.repoId);
      const gh = githubRepo(f.prUrl?.replace(/\/pull\/\d+$/, ''));
      if (!repo || !gh || !f.prNumber) continue;
      try {
        const pr = await getPull({ ...gh, token }, f.prNumber);
        if (pr.state === 'open') continue;
        f.status = pr.merged ? 'merged' : 'closed';
        await this.fixes.save(f);
        changed++;
        await this.events.emit({
          type: 'ADMIN',
          repoName: repo.name,
          packageKey: `${f.name}@${f.version}`,
          message: pr.merged ? `ADMIN PR #${f.prNumber} merged: ${f.summary}` : `ADMIN PR #${f.prNumber} closed without merging`,
        });
      } catch (e) {
        this.log.warn(`PR #${f.prNumber} in ${repo.name}: ${(e as Error).message}`);
      }
    }
    return changed;
  }
}
