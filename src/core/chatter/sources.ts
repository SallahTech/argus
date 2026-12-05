import { FetchFn } from '../types';
import { Mention } from './types';

const MAX_TEXT = 400;
const clip = (s: string | null | undefined, n = MAX_TEXT) => (s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const stripHtml = (s: string) => s.replace(/<br\s*\/?>/gi, ' ').replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");
const UA = 'argus-threat-intel (+https://github.com/SallahTech/argus)';

async function getJson<T>(f: FetchFn, url: string, headers: Record<string, string> = {}): Promise<T> {
  const res = await f(url, { headers: { 'user-agent': UA, accept: 'application/json', ...headers } });
  if (!res.ok) throw new Error(`GET ${new URL(url).host} -> ${res.status}`);
  return (await res.json()) as T;
}

/** Repositories that mention the id (PoCs and exploits usually live in their own repo). */
export async function searchGithub(query: string, f: FetchFn = fetch, token?: string): Promise<Mention[]> {
  const res = await getJson<{
    items: { id: number; full_name: string; html_url: string; description: string | null; created_at: string; stargazers_count: number; owner?: { login: string }; fork: boolean; topics?: string[] }[];
  }>(f, `https://api.github.com/search/repositories?q=${encodeURIComponent(`"${query}"`)}&sort=updated&per_page=20`, {
    accept: 'application/vnd.github+json',
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  });
  return res.items
    .filter((r) => !r.fork)
    .map((r) => ({
      id: `github:${r.id}`,
      source: 'github' as const,
      query,
      url: r.html_url,
      title: r.full_name,
      text: clip([r.description, ...(r.topics ?? [])].filter(Boolean).join(' · ')),
      author: r.owner?.login ?? null,
      createdAt: r.created_at,
      popularity: r.stargazers_count,
    }));
}

/** Hacker News stories and comments, via the public Algolia API. */
export async function searchHackerNews(query: string, f: FetchFn = fetch): Promise<Mention[]> {
  const res = await getJson<{
    hits: { objectID: string; title?: string | null; story_title?: string | null; url?: string | null; comment_text?: string | null; created_at: string; points?: number | null; author?: string }[];
  }>(f, `https://hn.algolia.com/api/v1/search_by_date?query=${encodeURIComponent(`"${query}"`)}&tags=(story,comment)&hitsPerPage=20`);
  return res.hits.map((h) => ({
    id: `hackernews:${h.objectID}`,
    source: 'hackernews' as const,
    query,
    url: `https://news.ycombinator.com/item?id=${h.objectID}`,
    title: clip(h.title ?? h.story_title ?? 'comment', 200),
    text: clip(stripHtml(h.comment_text ?? h.url ?? '')),
    author: h.author ?? null,
    createdAt: h.created_at,
    popularity: h.points ?? 0,
  }));
}

/** r/netsec and r/cybersecurity posts. */
export async function searchReddit(query: string, f: FetchFn = fetch): Promise<Mention[]> {
  const res = await getJson<{
    data: { children: { data: { id: string; title: string; permalink: string; selftext?: string; url?: string; created_utc: number; score: number; author: string } }[] };
  }>(f, `https://www.reddit.com/r/netsec+cybersecurity/search.json?q=${encodeURIComponent(`"${query}"`)}&restrict_sr=1&sort=new&limit=25`);
  return res.data.children.map(({ data: p }) => ({
    id: `reddit:${p.id}`,
    source: 'reddit' as const,
    query,
    url: `https://www.reddit.com${p.permalink}`,
    title: clip(p.title, 200),
    text: clip(p.selftext || p.url),
    author: p.author,
    createdAt: new Date(p.created_utc * 1000).toISOString(),
    popularity: p.score,
  }));
}

/** infosec.exchange hashtag timeline (#CVE202612345: hashtags can't contain dashes). */
export async function searchMastodon(query: string, f: FetchFn = fetch, instance = 'infosec.exchange'): Promise<Mention[]> {
  const tag = query.replace(/[^A-Za-z0-9]/g, '');
  const res = await getJson<{ id: string; url: string; content: string; created_at: string; account: { acct: string }; reblogs_count: number; favourites_count: number }[]>(
    f,
    `https://${instance}/api/v1/timelines/tag/${tag}?limit=20`,
  );
  return res
    .filter((s) => stripHtml(s.content).toUpperCase().includes(query.toUpperCase()) || stripHtml(s.content).toUpperCase().includes(`#${tag.toUpperCase()}`))
    .map((s) => ({
      id: `mastodon:${s.id}`,
      source: 'mastodon' as const,
      query,
      url: s.url,
      title: clip(stripHtml(s.content), 120),
      text: clip(stripHtml(s.content)),
      author: s.account.acct,
      createdAt: s.created_at,
      popularity: s.reblogs_count + s.favourites_count,
    }));
}

/**
 * All sources for one id. A source that fails (rate limit, outage) is skipped:
 * chatter is a bonus signal, never a reason for a scan to fail.
 */
export async function collectMentions(
  query: string,
  opts: { fetch?: FetchFn; githubToken?: string; onError?: (source: string, e: Error) => void; skip?: ReadonlySet<string> } = {},
): Promise<Mention[]> {
  const f = opts.fetch ?? fetch;
  const names = ['github', 'hackernews', 'reddit', 'mastodon'];
  const off = (name: string, run: () => Promise<Mention[]>) => (opts.skip?.has(name) ? Promise.resolve([]) : run());
  // allSettled, not one await after another: a source that fails while an earlier one is
  // still pending would otherwise be an unhandled rejection, and Node exits on those
  const results = await Promise.allSettled([
    off('github', () => searchGithub(query, f, opts.githubToken)),
    off('hackernews', () => searchHackerNews(query, f)),
    off('reddit', () => searchReddit(query, f)),
    off('mastodon', () => searchMastodon(query, f)),
  ]);
  const out: Mention[] = [];
  results.forEach((r, i) => (r.status === 'fulfilled' ? out.push(...r.value) : opts.onError?.(names[i], r.reason as Error)));
  return out;
}
