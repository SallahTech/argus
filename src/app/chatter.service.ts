import { Injectable, Logger } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { In, Repository } from 'typeorm';
import { collectMentions, isCredibleExploit, settle, signalAt, triage, TriagedMention } from '../core/chatter';
import { ChatterLookup } from '../core/pipeline';
import { ChatterCheckEntity, FindingEntity, MentionEntity } from './entities';
import { EventsService } from './events.service';

const HOURS = 3_600_000;

/**
 * The chatter layer: looks for public exploit code and discussion of the
 * vulnerabilities that affect code you actually run, and triages each new
 * mention once (Claude when ANTHROPIC_API_KEY is set, keyword rules otherwise).
 *
 * Mentions are untrusted internet text: they are stored and shown as data,
 * never executed or followed, and their only effect is a bounded score change.
 */
@Injectable()
export class ChatterService {
  private readonly log = new Logger('Chatter');
  private readonly ttlMs = (Number(process.env.CHATTER_TTL_HOURS) > 0 ? Number(process.env.CHATTER_TTL_HOURS) : 6) * HOURS;
  private readonly githubToken = process.env.GITHUB_TOKEN || undefined;
  private readonly apiKey = process.env.ANTHROPIC_API_KEY || undefined;
  private readonly model = process.env.ARGUS_LLM_MODEL || undefined;
  /** GitHub search allows 10 requests/min without a token, 30 with one */
  private readonly delayMs = process.env.CHATTER_DELAY_MS !== undefined ? Number(process.env.CHATTER_DELAY_MS) : this.githubToken ? 2500 : 6500;
  private running = false;

  constructor(
    @InjectRepository(MentionEntity) private readonly mentions: Repository<MentionEntity>,
    @InjectRepository(ChatterCheckEntity) private readonly checks: Repository<ChatterCheckEntity>,
    @InjectRepository(FindingEntity) private readonly findings: Repository<FindingEntity>,
    private readonly events: EventsService,
  ) {}

  get enabled() {
    return process.env.CHATTER !== 'false';
  }

  /** All stored mentions, grouped by vulnerability id. */
  async all(): Promise<Map<string, TriagedMention[]>> {
    const out = new Map<string, TriagedMention[]>();
    for (const m of await this.mentions.find()) {
      const list = out.get(m.query) ?? [];
      list.push(settle({ id: m.id, source: m.source, query: m.query, url: m.url, title: m.title, text: m.text, author: m.author, createdAt: m.createdAt, popularity: m.popularity, triage: m.triage }));
      out.set(m.query, list);
    }
    return out;
  }

  /** A lookup for the scorer: chatter signal for any of a vulnerability's ids, as of now. */
  async lookup(): Promise<ChatterLookup> {
    const byQuery = await this.all();
    return (ids) => {
      const ms = [...new Set(ids)].flatMap((id) => byQuery.get(id) ?? []);
      return ms.length ? signalAt(ms) : undefined;
    };
  }

  /** Triaged mentions for a case file, most relevant first. */
  async forIds(ids: string[]): Promise<TriagedMention[]> {
    const rows = await this.mentions.find({ where: { query: In([...new Set(ids)]) } });
    const rank = { exploit: 0, analysis: 1, news: 2, noise: 3 } as const;
    return rows
      .map((m) => (settle({ id: m.id, source: m.source, query: m.query, url: m.url, title: m.title, text: m.text, author: m.author, createdAt: m.createdAt, popularity: m.popularity, triage: m.triage })))
      .sort((a, b) => rank[a.triage.kind] - rank[b.triage.kind] || b.createdAt.localeCompare(a.createdAt));
  }

  /**
   * Search every source for the vulnerabilities of running code that weren't
   * checked recently. Returns how many new mentions were found.
   */
  async sweep(): Promise<number> {
    if (!this.enabled || this.running) return 0;
    this.running = true;
    try {
      const open = await this.findings.find({ where: { status: 'open' } });
      const targets = new Map<string, FindingEntity>();
      for (const f of open) {
        if (!f.exposure?.reachable || f.exposure.dev) continue; // only code that runs
        const q = f.cveId ?? f.vulnId;
        if (!targets.has(q) || f.score > targets.get(q)!.score) targets.set(q, f);
      }
      const checked = new Map((await this.checks.find()).map((c) => [c.query, new Date(c.checkedAt).getTime()]));
      const due = [...targets.entries()].filter(([q]) => Date.now() - (checked.get(q) ?? 0) > this.ttlMs).sort((a, b) => b[1].score - a[1].score);
      if (!due.length) return 0;

      let added = 0;
      let first = true;
      // a source that refuses us (Reddit blocks most cloud IPs with 403) is skipped for the rest of the sweep
      const blocked = new Set<string>();
      for (const [query, f] of due) {
        if (!first && this.delayMs > 0) await new Promise((r) => setTimeout(r, this.delayMs));
        first = false;
        const before = await this.forIds([query]);
        const hadExploit = before.some(isCredibleExploit);
        const known = new Set(before.map((m) => m.id));

        const found = await collectMentions(query, {
          githubToken: this.githubToken,
          skip: blocked,
          onError: (source, e) => {
            if (/-> (401|403)\b/.test(e.message)) {
              blocked.add(source);
              this.log.warn(`${source} refused access (${e.message}); skipping it until the next sweep`);
            } else this.log.warn(`${query} ${source}: ${e.message}`);
          },
        });
        const fresh = found.filter((m) => !known.has(m.id));
        if (fresh.length) {
          const triaged = await triage(fresh, { id: query, pkg: f.packageName, summary: f.summary }, {
            apiKey: this.apiKey,
            model: this.model,
            onError: (e) => this.log.warn(`triage ${query}: ${e.message} (using rules)`),
          });
          await this.mentions.save(
            triaged.map((m) => this.mentions.create({ key: `${m.id}|${query}`, id: m.id, query, source: m.source, url: m.url, title: m.title, text: m.text, author: m.author, createdAt: m.createdAt, popularity: m.popularity, triage: m.triage })),
          );
          added += triaged.length;

          const exploit = triaged.filter(isCredibleExploit).sort((a, b) => a.createdAt.localeCompare(b.createdAt))[0];
          if (exploit && !hadExploit) {
            await this.events.emit({
              type: 'CHATTER',
              level: 'CRITICAL',
              repoName: f.repository.name,
              packageKey: `${f.packageName}@${f.packageVersion}`,
              vulnId: f.vulnId,
              message: `public exploit for ${query} (${f.packageName}) on ${exploit.source}: ${exploit.title}`,
            });
          } else {
            const real = triaged.filter((m) => m.triage.kind !== 'noise' && !m.triage.suspicious).length;
            if (real) await this.events.emit({ type: 'CHATTER', repoName: f.repository.name, packageKey: `${f.packageName}@${f.packageVersion}`, vulnId: f.vulnId, message: `${real} new mention${real > 1 ? 's' : ''} of ${query} (${f.packageName})` });
          }
        }
        await this.checks.save({ query, checkedAt: new Date() });
      }
      this.log.log(`checked ${due.length} vulnerabilities, ${added} new mentions${this.apiKey ? '' : ' (rule triage: set ANTHROPIC_API_KEY for Claude)'}`);
      return added;
    } finally {
      this.running = false;
    }
  }
}
