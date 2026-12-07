import './env'; // first: load .env before anything reads process.env
import 'reflect-metadata';
import { Injectable, Logger, Module, OnApplicationBootstrap } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import { ScheduleModule } from '@nestjs/schedule';
import { InjectRepository, TypeOrmModule } from '@nestjs/typeorm';
import { existsSync } from 'fs';
import { join, resolve } from 'path';
import { Repository } from 'typeorm';
import { AlertService } from './app/alert.service';
import { ApiController } from './app/api.controller';
import { ChatterCheckEntity, EventEntity, FindingEntity, FixEntity, HistoryCacheEntity, MentionEntity, RepositoryEntity, USE_POSTGRES } from './app/entities';
import { ChatterService } from './app/chatter.service';
import { EventsService } from './app/events.service';
import { ScanService } from './app/scan.service';
import { WatchService } from './app/watch.service';
import { HistoryService } from './app/history.service';
import { SyncService } from './app/sync.service';
import { AdminService } from './app/admin.service';
import { loadConfig, resolveRepo } from './app/config';
import { READONLY, ReadonlyGuard } from './app/readonly.guard';
import { APP_GUARD } from '@nestjs/core';

const ENTITIES = [RepositoryEntity, FindingEntity, EventEntity, HistoryCacheEntity, MentionEntity, ChatterCheckEntity, FixEntity];
const ROOT = resolve(__dirname, '..');
/** where Argus keeps its own clones of `git` repos */
const WORKDIR = resolve(ROOT, process.env.ARGUS_WORKDIR ?? '.argus-repos');

/** Registers repos from the config, clones the remote ones, and starts the first scan on boot. */
@Injectable()
class Bootstrapper implements OnApplicationBootstrap {
  private readonly log = new Logger('Argus');
  constructor(
    @InjectRepository(RepositoryEntity) private readonly repos: Repository<RepositoryEntity>,
    private readonly scanner: ScanService,
    private readonly history: HistoryService,
    private readonly chatter: ChatterService,
    private readonly watch: WatchService,
    private readonly sync: SyncService,
  ) {}

  async onApplicationBootstrap() {
    const loaded = loadConfig(ROOT);
    if (loaded) {
      const wanted = loaded.config.repos ?? [];
      for (const r of wanted.map((r) => resolveRepo(r, WORKDIR))) {
        const existing = await this.repos.findOneBy({ name: r.name });
        await this.repos.save({ ...(existing ?? {}), ...r });
      }
      // a cloned repo that left the config goes away with its findings; local ones you added by hand stay
      const names = new Set(wanted.map((r) => r.name));
      for (const gone of (await this.repos.find()).filter((r) => r.remote && !names.has(r.name))) {
        await this.repos.remove(gone);
        this.log.log(`stopped watching ${gone.name} (no longer in the config)`);
      }
      this.log.log(`watching ${wanted.length} repos from ${loaded.source}`);
    }
    if (READONLY) this.log.log(`read-only demo mode${process.env.ARGUS_ADMIN_TOKEN ? ' (admin token set)' : ''}`);
    if (process.env.SCAN_ON_BOOT !== 'false')
      setTimeout(async () => {
        // clone or pull first; the scan right after covers whatever moved
        await this.sync.syncAll(false);
        await this.scanner.scanAll();
        // then, in the background: look for public exploits, rescore with them,
        // and prepare the time machine so TIME MACHINE opens instantly
        void (async () => {
          if (await this.chatter.sweep().catch(() => 0)) await this.watch.sweep();
          await this.history.warm(await this.repos.find());
        })().catch((e) => this.log.error(`boot follow-up failed: ${(e as Error).message}`));
      }, 1500);
  }
}

@Module({
  imports: [
    ScheduleModule.forRoot(),
    TypeOrmModule.forRoot(
      USE_POSTGRES
        ? { type: 'postgres', url: process.env.DATABASE_URL, entities: ENTITIES, synchronize: true }
        : // no Docker needed: a local SQLite file (pure JS driver)
          { type: 'sqljs', location: process.env.ARGUS_DB ?? join(ROOT, 'argus.sqlite'), autoSave: true, entities: ENTITIES, synchronize: true },
    ),
    TypeOrmModule.forFeature(ENTITIES),
  ],
  controllers: [ApiController],
  providers: [ScanService, WatchService, HistoryService, ChatterService, SyncService, AdminService, AlertService, EventsService, Bootstrapper, { provide: APP_GUARD, useClass: ReadonlyGuard }],
})
class AppModule {}

// Argus is a long-running watcher: a stray rejected promise should be logged, not take the whole Machine down
process.on('unhandledRejection', (e) => new Logger('Argus').error(`unhandled: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}`));

async function bootstrap() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule);
  const web = join(ROOT, 'web', 'dist');
  if (existsSync(web)) app.useStaticAssets(web);
  const port = Number(process.env.PORT ?? 3000);
  await app.listen(port);
  new Logger('Argus').log(`Machine view at http://localhost:${port}`);
}
bootstrap();
