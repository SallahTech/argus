import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { basename, relative } from 'path';
import { IsNull, Not, Repository } from 'typeorm';
import { syncRepo } from '../core/remote';
import { RepositoryEntity } from './entities';
import { EventsService } from './events.service';
import { ScanService } from './scan.service';

const LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock']);

/**
 * Keeps Argus's own clones of remote repos up to date (every REPO_SYNC_MIN, default 15).
 * A pull that touches the lockfile is left to the lockfile watcher; any other pull
 * (code only, so imports and reachability may have moved) triggers a rescan here.
 */
@Injectable()
export class SyncService implements OnModuleInit, OnModuleDestroy {
  private readonly log = new Logger('Sync');
  readonly intervalMs = (Number(process.env.REPO_SYNC_MIN) > 0 ? Number(process.env.REPO_SYNC_MIN) : 15) * 60_000;
  private timer?: NodeJS.Timeout;
  private syncing = false;

  constructor(
    @InjectRepository(RepositoryEntity) private readonly repos: Repository<RepositoryEntity>,
    private readonly scanner: ScanService,
    private readonly events: EventsService,
  ) {}

  onModuleInit() {
    if (process.env.WATCH === 'false') return;
    this.timer = setInterval(() => void this.syncAll(), this.intervalMs);
  }

  onModuleDestroy() {
    clearInterval(this.timer);
  }

  /** Clone or pull every remote repo. With `rescan`, repos whose code moved are re-observed. Returns how many moved. */
  async syncAll(rescan = true): Promise<number> {
    if (this.syncing) return 0;
    this.syncing = true;
    let moved = 0;
    try {
      for (const repo of await this.repos.find({ where: { remote: Not(IsNull()) } })) {
        const remote = repo.remote!;
        try {
          const res = await syncRepo({ url: remote.url, branch: remote.branch ?? undefined, dir: remote.checkout, token: process.env.GITHUB_TOKEN });
          if (res.cloned) {
            this.log.log(`${repo.name}: cloned ${remote.url} at ${res.head.slice(0, 7)}`);
            continue;
          }
          if (!res.changed) continue;
          moved++;
          // only changes inside the scanned folder matter for monorepos
          const sub = relative(remote.checkout, repo.path);
          const ours = sub ? res.files.filter((f) => f.startsWith(`${sub}/`)) : res.files;
          await this.events.emit({
            type: 'SYNC',
            repoName: repo.name,
            message: `PULLED ${repo.name} · ${res.commits} new commit${res.commits === 1 ? '' : 's'} · ${res.head.slice(0, 7)}`,
          });
          const lockfileMoved = ours.some((f) => LOCKFILES.has(basename(f)));
          if (rescan && ours.length && !lockfileMoved) void this.scanner.scanOne(repo);
        } catch (e) {
          this.log.error(`${repo.name}: ${(e as Error).message}`);
        }
      }
    } finally {
      this.syncing = false;
    }
    return moved;
  }
}
