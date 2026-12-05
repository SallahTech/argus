import { fetchEpss, fetchKev, osvGetVulns, osvQueryBatch } from '../feeds';
import { buildGraph, ThreatGraph } from '../graph';
import { groupFindings, LEVEL_RANK } from '../group';
import { Finding } from '../pipeline';
import { checkFeature } from '../features';
import { isCredibleExploit, signalAt, TriagedMention } from '../chatter';
import { applyReachability, countImports, indexSources } from '../reachability';
import { assess, THRESHOLDS } from '../scoring';
import { Dependency, FetchFn, RepoContext, ThreatLevel, Vulnerability } from '../types';
import { LockSnapshot, lockfileHistory } from './git';

/** One vulnerability in one installed version, followed through time. */
export interface HistoryFinding {
  name: string;
  version: string;
  vulnId: string;
  cveId: string | null;
  summary: string;
  severity: string;
  /** when the advisory was published */
  published: string | null;
  /** when CISA confirmed exploitation in the wild */
  kevDate: string | null;
  /** when credible public exploit code first appeared (chatter layer) */
  exploitPublished: string | null;
  /** when this version was first / last in your lockfile */
  installedFrom: string;
  /** first day it was gone again (you upgraded), null = still installed */
  removedOn: string | null;
  firstRelevant: string | null;
  firstCritical: string | null;
  maxScore: number;
  /** days between Argus flagging it RELEVANT and CISA's KEV listing (positive = Argus was earlier) */
  leadDays: number | null;
  /** days from first RELEVANT to the upgrade (or until today, if still open) */
  daysOpen: number | null;
  /** score changes only */
  timeline: { date: string; score: number; level: ThreatLevel; why: string }[];
}

/** The Machine view as it would have looked on one day. Only recorded when something changed. */
export interface HistoryFrame {
  date: string;
  graph: ThreatGraph;
  counts: { relevant: number; critical: number; watched: number };
  /** what changed that day, e.g. "multer@2.1.1 became RELEVANT", "lockfile changed" */
  notes: { kind: 'lockfile' | 'relevant' | 'critical' | 'exploited' | 'poc' | 'resolved'; text: string }[];
}

export interface HistoryReport {
  repo: RepoContext;
  from: string;
  to: string;
  snapshots: { date: string; sha: string; packages: number }[];
  findings: HistoryFinding[];
  /** only when requested (frames: true) */
  frames?: HistoryFrame[];
  summary: {
    affected: number;
    everRelevant: number;
    exploited: number;
    flaggedBeforeKev: number;
    medianLeadDays: number | null;
    fixed: number;
    medianDaysToFix: number | null;
    stillOpen: number;
  };
}

const DAY = 86_400_000;
const day = (d: Date | string) => new Date(d).toISOString().slice(0, 10);
const addDays = (d: string, n: number) => day(new Date(new Date(d).getTime() + n * DAY));
const diffDays = (a: string, b: string) => Math.round((new Date(b).getTime() - new Date(a).getTime()) / DAY);
const median = (xs: number[]) => {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  return s.length % 2 ? s[(s.length - 1) / 2] : Math.round((s[s.length / 2 - 1] + s[s.length / 2]) / 2);
};

export interface ReplayOptions {
  since?: string;
  until?: string;
  /** EPSS is sampled once per this many days (default 7) */
  epssEveryDays?: number;
  fetch?: FetchFn;
  onProgress?: (step: string, detail: string) => void;
  /** also record Machine view frames for the timeline scrubber */
  frames?: boolean;
  /** stored chatter mentions by vulnerability id: a public exploit counts from the day it appeared */
  chatter?: Map<string, TriagedMention[]>;
}

/**
 * The time machine: replay the project's lockfile history against what was
 * known on each day (advisories published so far, EPSS as it was, KEV as it
 * was) and record when each vulnerability would have been flagged.
 *
 * Reachability and feature checks use the code as it is today.
 */
export async function replayHistory(repoPath: string, repo: RepoContext, opts: ReplayOptions = {}): Promise<HistoryReport> {
  const f = opts.fetch ?? fetch;
  const progress = opts.onProgress ?? (() => {});
  const to = opts.until ?? day(new Date());
  const from = opts.since ?? addDays(to, -365);

  const snapshots = await lockfileHistory(repoPath, { since: from, until: to, maxSnapshots: 400 });
  if (!snapshots.length) throw new Error('No lockfile history found (is this a git repo with a committed lockfile?)');
  progress('history', `${snapshots.length} lockfile versions between ${snapshots[0].date} and ${to}`);

  // today's code decides reachability and feature use for every snapshot
  const sources = await indexSources(repoPath);
  const imports = countImports(sources);
  const states = snapshots.map((s) => ({ ...s, dependencies: applyReachability(s.dependencies, imports) }));

  // every package version that was ever installed, asked to OSV once
  const unique = new Map<string, Dependency>();
  for (const s of states) for (const d of s.dependencies) unique.set(`${d.name}@${d.version}`, d);
  const hits = await osvQueryBatch([...unique.values()], f);
  const vulns = await osvGetVulns([...hits.values()].flat(), f);
  progress('osv', `${unique.size} package versions ever installed · ${vulns.size} advisories`);

  // KEV gives a date per CVE; EPSS is fetched as it was on sampled days
  const kev = await fetchKev(f);
  const cves = [...new Set([...vulns.values()].flatMap((v) => v.cveIds))];
  const step = opts.epssEveryDays ?? 7;
  const samples: string[] = [];
  for (let d = from; d <= to; d = addDays(d, step)) samples.push(d);
  if (samples.at(-1) !== to) samples.push(to);
  const epssAt = new Map<string, Map<string, { score: number; percentile: number }>>();
  if (cves.length) {
    const queue = [...samples];
    const worker = async () => {
      for (let s = queue.shift(); s; s = queue.shift()) {
        try {
          epssAt.set(s, await fetchEpss(cves, f, s));
        } catch {
          epssAt.set(s, new Map()); // missing day: treated as no EPSS data
        }
      }
    };
    await Promise.all(Array.from({ length: 4 }, worker));
  }
  progress('intel', `KEV ${kev.size} entries · EPSS sampled on ${samples.length} days for ${cves.length} CVEs`);

  // days on which anything could have changed
  const events = new Set<string>([from, to, ...samples, ...states.map((s) => s.date)]);
  for (const v of vulns.values()) if (v.published) events.add(day(v.published));
  const mentionsFor = (v: Vulnerability) => [...v.cveIds, v.id].flatMap((id) => opts.chatter?.get(id) ?? []);
  const exploitDay = new Map<string, string>(); // vuln id -> first credible exploit day
  for (const v of vulns.values()) {
    const first = mentionsFor(v).filter(isCredibleExploit).map((m) => day(m.createdAt)).sort()[0];
    if (first) {
      exploitDay.set(v.id, first);
      events.add(first);
    }
  }
  for (const c of cves) {
    const k = kev.get(c);
    if (k) events.add(k.dateAdded);
  }
  const dates = [...events].filter((d) => d >= from && d <= to).sort();

  const tracked = new Map<string, HistoryFinding>();
  const frames: HistoryFrame[] = [];
  let lastSig = '';
  let prevLevels = new Map<string, ThreatLevel>(); // package@version -> level, previous frame day
  let prevState: (typeof states)[number] | undefined;
  const presentOn = new Map<string, string>(); // key -> last date seen installed
  for (const date of dates) {
    const state = [...states].reverse().find((s) => s.date <= date);
    if (!state) continue;
    const epssSample = [...samples].reverse().find((s) => s <= date);
    const epssToday = epssSample ? epssAt.get(epssSample) : undefined;
    const seenToday = new Set<string>();
    const todays: Finding[] = [];

    for (const dep of state.dependencies) {
      for (const id of hits.get(`${dep.name}@${dep.version}`) ?? []) {
        const base = vulns.get(id)!;
        if (base.published && day(base.published) > date) continue; // not disclosed yet
        const v: Vulnerability = { ...base, kev: undefined, epss: undefined, chatter: undefined };
        const ms = mentionsFor(base);
        if (ms.length) v.chatter = signalAt(ms, `${date}T23:59:59Z`); // only what was posted by the end of that day
        for (const c of base.cveIds) {
          const k = kev.get(c);
          if (k && k.dateAdded <= date && !v.kev) v.kev = k;
          const e = epssToday?.get(c);
          if (e && (!v.epss || e.percentile > v.epss.percentile)) v.epss = e;
        }
        const check = checkFeature(dep, v, sources, repo);
        const a = assess(dep, v, repo, check);
        if (opts.frames) todays.push({ ...a, dependency: dep, vulnerability: v, check });
        const key = `${dep.name}@${dep.version}|${id}`;
        seenToday.add(key);
        presentOn.set(key, date);

        let t = tracked.get(key);
        if (!t) {
          const kevDate =
            base.cveIds
              .map((c) => kev.get(c)?.dateAdded)
              .filter((x): x is string => !!x && x <= to) // not known yet at the end of the replay
              .sort()[0] ?? null;
          t = {
            name: dep.name,
            version: dep.version,
            vulnId: id,
            cveId: base.cveIds[0] ?? null,
            summary: base.summary,
            severity: base.severity,
            published: base.published ? day(base.published) : null,
            kevDate,
            exploitPublished: (exploitDay.get(id) ?? null) && exploitDay.get(id)! <= to ? exploitDay.get(id)! : null,
            installedFrom: date,
            removedOn: null,
            firstRelevant: null,
            firstCritical: null,
            maxScore: 0,
            leadDays: null,
            daysOpen: null,
            timeline: [],
          };
          tracked.set(key, t);
        }
        t.removedOn = null; // installed again (or still)
        if (a.score >= THRESHOLDS.relevant && !t.firstRelevant) t.firstRelevant = date;
        if (a.score >= THRESHOLDS.critical && !t.firstCritical) t.firstCritical = date;
        t.maxScore = Math.max(t.maxScore, a.score);
        const last = t.timeline.at(-1);
        if (!last || last.score !== a.score) t.timeline.push({ date, score: a.score, level: a.level, why: a.reasons.slice(0, 3).join(' · ') });
      }
    }
    // anything tracked but not installed today was upgraded or removed
    for (const [key, t] of tracked) if (!seenToday.has(key) && !t.removedOn && presentOn.get(key)! < date) t.removedOn = date;

    if (opts.frames) {
      const groups = groupFindings(todays);
      const graph = buildGraph(state.dependencies, groups);
      const levels = new Map(groups.filter((g) => g.level !== 'IRRELEVANT').map((g) => [g.key, g.level] as const));
      const notes: HistoryFrame['notes'] = [];
      if (prevState && state !== prevState) notes.push({ kind: 'lockfile', text: `lockfile changed (${state.sha === 'working-copy' ? 'uncommitted' : state.sha.slice(0, 7)})` });
      for (const [k, lvl] of levels) {
        const before = prevLevels.get(k);
        if (!before) notes.push({ kind: lvl === 'CRITICAL' ? 'critical' : 'relevant', text: `${k} became ${lvl}` });
        else if (LEVEL_RANK[lvl] > LEVEL_RANK[before]) notes.push({ kind: 'critical', text: `${k} escalated to ${lvl}` });
      }
      for (const [k] of prevLevels) if (!levels.has(k)) notes.push({ kind: 'resolved', text: `${k} no longer relevant` });
      for (const f of todays) {
        const ref = f.vulnerability.cveIds[0] ?? f.vulnerability.id;
        if (f.vulnerability.kev?.dateAdded === date) notes.push({ kind: 'exploited', text: `${ref} confirmed exploited (CISA KEV)` });
        if (exploitDay.get(f.vulnerability.id) === date && !notes.some((n) => n.kind === 'poc' && n.text.startsWith(ref)))
          notes.push({ kind: 'poc', text: `${ref} public exploit code appeared (${f.vulnerability.chatter?.publicExploit?.source ?? 'chatter'})` });
      }

      const sig = JSON.stringify([graph.nodes.map((n) => [n.id, n.level, n.score]), graph.edges.map((e) => [e.from, e.to, e.level])]);
      if (sig !== lastSig || notes.length || date === to) {
        frames.push({
          date,
          graph,
          counts: {
            relevant: groups.filter((g) => g.level === 'RELEVANT').length,
            critical: groups.filter((g) => g.level === 'CRITICAL').length,
            watched: groups.filter((g) => g.level === 'IRRELEVANT').length,
          },
          notes,
        });
        lastSig = sig;
      }
      prevLevels = levels;
      prevState = state;
    }
  }

  const findings = [...tracked.values()];
  for (const t of findings) {
    if (t.firstRelevant && t.kevDate && t.kevDate >= t.installedFrom) t.leadDays = diffDays(t.firstRelevant, t.kevDate);
    if (t.firstRelevant) t.daysOpen = diffDays(t.firstRelevant, t.removedOn ?? to);
  }
  findings.sort((a, b) => b.maxScore - a.maxScore || a.name.localeCompare(b.name));

  const relevant = findings.filter((t) => t.firstRelevant);
  const lead = relevant.filter((t) => t.leadDays !== null && t.leadDays > 0).map((t) => t.leadDays!);
  const fixed = relevant.filter((t) => t.removedOn);
  return {
    repo,
    from,
    to,
    snapshots: states.map((s) => ({ date: s.date, sha: s.sha, packages: s.dependencies.length })),
    findings,
    ...(opts.frames ? { frames } : {}),
    summary: {
      affected: findings.length,
      everRelevant: relevant.length,
      exploited: findings.filter((t) => t.kevDate).length,
      flaggedBeforeKev: lead.length,
      medianLeadDays: median(lead),
      fixed: fixed.length,
      medianDaysToFix: median(fixed.map((t) => t.daysOpen!)),
      stillOpen: relevant.filter((t) => !t.removedOn).length,
    },
  };
}

export type { LockSnapshot };
