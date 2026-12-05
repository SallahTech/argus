import { ChatterSignal, TriagedMention } from './types';

const DAY = 86_400_000;
export const CREDIBLE = 0.6;

/** A mention counts as a public exploit when triage is confident and nothing looks fake. */
export const isCredibleExploit = (m: TriagedMention) => m.triage.kind === 'exploit' && !m.triage.suspicious && m.triage.confidence >= CREDIBLE;

/**
 * Chatter as it stood at `asOf` (default now). Only mentions created by then
 * count, so the time machine never sees the future.
 */
export function signalAt(mentions: TriagedMention[], asOf: Date | string = new Date()): ChatterSignal {
  const t = new Date(asOf).getTime();
  const known = mentions.filter((m) => new Date(m.createdAt).getTime() <= t);
  const exploits = known.filter(isCredibleExploit).sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  const real = known.filter((m) => m.triage.kind !== 'noise' && !m.triage.suspicious); // fake PoCs are bait, not discussion
  const first = exploits[0];
  return {
    publicExploit: first ? { since: first.createdAt, url: first.url, title: first.title, source: first.source } : null,
    recent: real.filter((m) => t - new Date(m.createdAt).getTime() <= 14 * DAY).length,
    total: real.length,
  };
}
