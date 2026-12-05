/** A public mention of a vulnerability somewhere on the internet. Untrusted input. */
export interface Mention {
  /** source:native-id, stable across fetches */
  id: string;
  source: 'github' | 'hackernews' | 'reddit' | 'mastodon';
  /** the CVE / GHSA id this mention was found for */
  query: string;
  url: string;
  title: string;
  /** short excerpt, capped */
  text: string;
  author: string | null;
  createdAt: string; // ISO
  /** stars / points / upvotes, whatever the source has */
  popularity: number;
}

export type MentionKind = 'exploit' | 'analysis' | 'news' | 'noise';

export interface Triage {
  kind: MentionKind;
  /** 0..1 */
  confidence: number;
  /** looks like a fake proof of concept or malware bait */
  suspicious: boolean;
  /** one short sentence */
  reason: string;
  by: 'claude' | 'rules';
}

export type TriagedMention = Mention & { triage: Triage };

/** What the chatter says about one vulnerability, as of a given moment. */
export interface ChatterSignal {
  /** earliest credible public exploit, if any */
  publicExploit: { since: string; url: string; title: string; source: Mention['source'] } | null;
  /** non-noise mentions in the last 14 days */
  recent: number;
  /** non-noise mentions ever */
  total: number;
}
