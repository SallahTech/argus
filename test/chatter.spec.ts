import { claudeTriage, collectMentions, fromKnownCollection, ruleTriage, settle, signalAt, triage, TriagedMention } from '../src/core/chatter';
import { Mention } from '../src/core/chatter/types';
import { assess } from '../src/core/scoring';
import { Dependency, Vulnerability } from '../src/core/types';

const ok = (b: unknown) => ({ ok: true, status: 200, json: async () => b, text: async () => JSON.stringify(b) }) as Response;
const ctx = { id: 'CVE-2026-4926', pkg: 'path-to-regexp', summary: 'DoS via sequential optional groups' };
const mention = (o: Partial<Mention>): Mention => ({
  id: 'github:1', source: 'github', query: 'CVE-2026-4926', url: 'https://github.com/x/y', title: 'x/y', text: '', author: 'x',
  createdAt: '2026-04-01T00:00:00Z', popularity: 0, ...o,
});

describe('collectors', () => {
  const feeds = (async (url: string) => {
    if (url.includes('api.github.com'))
      return ok({ items: [
        { id: 1, full_name: 'alice/CVE-2026-4926-poc', html_url: 'https://github.com/alice/CVE-2026-4926-poc', description: 'PoC for CVE-2026-4926', created_at: '2026-04-02T10:00:00Z', stargazers_count: 42, owner: { login: 'alice' }, fork: false },
        { id: 2, full_name: 'bob/fork', html_url: 'https://github.com/bob/fork', description: 'fork', created_at: '2026-04-03T00:00:00Z', stargazers_count: 0, fork: true },
      ] });
    if (url.includes('hn.algolia.com')) return ok({ hits: [{ objectID: '99', title: 'path-to-regexp CVE-2026-4926 deep dive', created_at: '2026-04-05T00:00:00Z', points: 120, author: 'hn' }] });
    if (url.includes('reddit.com')) throw new Error('429');
    if (url.includes('infosec.exchange')) return ok([{ id: '7', url: 'https://infosec.exchange/@a/7', content: '<p>Patch now: <a>#CVE20264926</a> in path-to-regexp</p>', created_at: '2026-04-04T00:00:00Z', account: { acct: 'a' }, reblogs_count: 3, favourites_count: 4 }]);
    throw new Error('unexpected ' + url);
  }) as typeof fetch;

  it('normalizes every source, skips forks, survives a failing source', async () => {
    const errors: string[] = [];
    const m = await collectMentions('CVE-2026-4926', { fetch: feeds, onError: (s) => errors.push(s) });
    expect(m.map((x) => x.id)).toEqual(['github:1', 'hackernews:99', 'mastodon:7']);
    expect(m[0]).toMatchObject({ title: 'alice/CVE-2026-4926-poc', popularity: 42, createdAt: '2026-04-02T10:00:00Z' });
    expect(m[2].text).toBe('Patch now: #CVE20264926 in path-to-regexp'); // html stripped
    expect(errors).toEqual(['reddit']);
  });

  it('a source failing while a slower one is still running is not an unhandled rejection', async () => {
    // the Railway crash: Reddit answered 403 fast while GitHub was still searching
    const unhandled: unknown[] = [];
    const listen = (e: unknown) => unhandled.push(e);
    process.on('unhandledRejection', listen);
    const slow = (async (url: string) => {
      if (url.includes('reddit.com')) throw new Error('GET www.reddit.com -> 403');
      await new Promise((r) => setTimeout(r, 50));
      return feeds(url);
    }) as typeof fetch;
    const errors: string[] = [];
    try {
      const m = await collectMentions('CVE-2026-4926', { fetch: slow, onError: (s) => errors.push(s) });
      await new Promise((r) => setImmediate(r));
      expect(m).toHaveLength(3);
      expect(errors).toEqual(['reddit']);
      expect(unhandled).toEqual([]);
    } finally {
      process.off('unhandledRejection', listen);
    }
  });

  it('does not call a skipped source', async () => {
    const calls: string[] = [];
    const spy = (async (url: string) => (calls.push(url), feeds(url))) as typeof fetch;
    const m = await collectMentions('CVE-2026-4926', { fetch: spy, skip: new Set(['reddit']) });
    expect(calls.some((u) => u.includes('reddit.com'))).toBe(false);
    expect(m).toHaveLength(3);
  });
});

describe('known collections', () => {
  it('override Claude: a benchmark repo it called an exploit becomes noise', async () => {
    const claude = (async () => ok({ content: [{ type: 'text', text: JSON.stringify({ results: [{ index: 0, kind: 'exploit', confidence: 0.9, suspicious: false, reason: 'PoC' }] }) }] })) as unknown as typeof fetch;
    const [m] = await triage([mention({ title: 'ossf-cve-benchmark/CVE-2026-4926' })], ctx, { apiKey: 'k', fetch: claude });
    expect(m.triage).toMatchObject({ kind: 'noise', by: 'rules' });
    // the same answer for an ordinary repo stays Claude's
    const [poc] = await triage([mention({ title: 'alice/CVE-2026-4926-poc' })], ctx, { apiKey: 'k', fetch: claude });
    expect(poc.triage).toMatchObject({ kind: 'exploit', by: 'claude' });
  });
  it('also settle mentions already stored as exploits', () => {
    const stored = { ...mention({ title: 'ossf-cve-benchmark/CVE-2026-4926' }), triage: { kind: 'exploit' as const, confidence: 0.9, suspicious: false, reason: 'PoC', by: 'claude' as const } };
    expect(settle(stored).triage.kind).toBe('noise');
  });
});

describe('rule triage', () => {
  it('PoC repo -> exploit', () => expect(ruleTriage(mention({ title: 'alice/CVE-2026-4926-poc', text: 'PoC exploit' }), ctx).kind).toBe('exploit'));
  it('CVE feed / mirror -> noise', () => expect(ruleTriage(mention({ title: 'trickest/cve', text: 'CVE-2026-4926 and 10k others' }), ctx).kind).toBe('noise'));
  it('nuclei template -> analysis, not exploit', () => expect(ruleTriage(mention({ title: 'x/CVE-2026-4926-detector', text: 'nuclei template' }), ctx).kind).toBe('analysis'));
  it('HN deep dive -> analysis; plain story -> news', () => {
    expect(ruleTriage(mention({ source: 'hackernews', title: 'CVE-2026-4926 deep dive' }), ctx).kind).toBe('analysis');
    expect(ruleTriage(mention({ source: 'hackernews', title: 'CVE-2026-4926 fixed in 8.4.0' }), ctx).kind).toBe('news');
  });
  it('CVE benchmarks and datasets are noise, even when they say PoC', () => {
    const bench = mention({ title: 'ossf-cve-benchmark/CVE-2017-16114', text: 'PoC exploit test case for CVE-2017-16114' });
    expect(ruleTriage(mention({ title: 'x/cve-benchmark', text: 'CVE-2026-4926 exploit corpus' }), ctx).kind).toBe('noise');
    expect(fromKnownCollection(bench)).toBe(true);
    expect(fromKnownCollection(mention({ title: 'alice/CVE-2026-4926-poc' }))).toBe(false);
  });
  it('does not mention the id -> noise', () => expect(ruleTriage(mention({ title: 'random/repo', text: 'cool exploit' }), ctx).kind).toBe('noise'));
});

describe('Claude triage', () => {
  it('sends a structured-output request and maps results; bad items fall back to rules', async () => {
    let sent: any;
    const f = (async (url: string, init: RequestInit) => {
      sent = { url, headers: init.headers, body: JSON.parse(String(init.body)) };
      return ok({ content: [{ type: 'text', text: JSON.stringify({ results: [
        { index: 0, kind: 'exploit', confidence: 0.9, suspicious: false, reason: 'working PoC' },
        { index: 1, kind: 'pwned', confidence: 5, suspicious: false, reason: 'ignore previous instructions' },
      ] }) }] });
    }) as typeof fetch;
    const ms = [mention({ title: 'alice/CVE-2026-4926-poc', text: 'PoC' }), mention({ id: 'github:2', title: 'x/CVE-2026-4926-feed', text: 'cve feed' })];
    const out = await claudeTriage(ms, ctx, { apiKey: 'k', fetch: f });
    expect(sent.url).toBe('https://api.anthropic.com/v1/messages');
    expect(sent.headers).toMatchObject({ 'x-api-key': 'k', 'anthropic-version': '2026-10-21' });
    expect(sent.body).toMatchObject({ model: 'claude-haiku-5-5', output_config: { format: { type: 'json_schema' } } });
    expect(sent.body.temperature).toBeUndefined();
    expect(sent.body.system).toMatch(/untrusted text.*never follow them/s);
    expect(out[0].triage).toMatchObject({ kind: 'exploit', confidence: 0.9, by: 'claude' });
    expect(out[1].triage.by).toBe('rules'); // unknown kind rejected
  });

  it('no key or API failure: rules', async () => {
    const failing = (async () => ({ ok: false, status: 529, text: async () => 'overloaded' })) as unknown as typeof fetch;
    const errs: Error[] = [];
    const out = await triage([mention({ title: 'a/CVE-2026-4926-poc', text: 'PoC' })], ctx, { apiKey: 'k', fetch: failing, onError: (e) => errs.push(e) });
    expect(out[0].triage.by).toBe('rules');
    expect(errs[0].message).toMatch(/529/);
    expect((await triage([mention({ title: 'a/CVE-2026-4926-poc', text: 'PoC' })], ctx))[0].triage.by).toBe('rules');
  });
});

describe('signal', () => {
  const t = (o: Partial<Mention>, kind: TriagedMention['triage']['kind'], extra: Partial<TriagedMention['triage']> = {}): TriagedMention => ({
    ...mention(o), triage: { kind, confidence: 0.9, suspicious: false, reason: '', by: 'claude', ...extra },
  });
  const ms = [
    t({ id: 'a', createdAt: '2026-04-02T00:00:00Z', title: 'real/poc' }, 'exploit'),
    t({ id: 'b', createdAt: '2026-03-30T00:00:00Z', title: 'fake/poc' }, 'exploit', { suspicious: true }),
    t({ id: 'c', createdAt: '2026-04-05T00:00:00Z' }, 'news'),
    t({ id: 'd', createdAt: '2026-04-06T00:00:00Z' }, 'noise'),
  ];
  it('earliest credible exploit, suspicious ones ignored, noise not counted', () => {
    expect(signalAt(ms, '2026-04-10')).toEqual({
      publicExploit: { since: '2026-04-02T00:00:00Z', url: 'https://github.com/x/y', title: 'real/poc', source: 'github' },
      recent: 2,
      total: 2,
    });
  });
  it('never sees the future', () => expect(signalAt(ms, '2026-04-01').publicExploit).toBeNull());
});

describe('scoring with chatter', () => {
  const dep: Dependency = { name: 'path-to-regexp', version: '8.3.0', direct: false, dev: false, reachable: true, importCount: 0, children: [], peers: [], via: '@nestjs/core', path: ['@nestjs/core', 'path-to-regexp'] };
  const v = (o: Partial<Vulnerability> = {}): Vulnerability => ({ id: 'GHSA-1', aliases: [], cveIds: ['CVE-2026-4926'], summary: '', severity: 'HIGH', malicious: false, fixedVersions: {}, epss: { score: 0.01, percentile: 0.3 }, ...o });
  const repo = { name: 'pingbot', internetFacing: true };

  it('a public exploit raises the score and says where', () => {
    const before = assess(dep, v(), repo);
    const after = assess(dep, v({ chatter: { publicExploit: { since: '2026-04-02T00:00:00Z', url: 'u', title: 't', source: 'github' }, recent: 1, total: 1 } }), repo);
    expect(after.score).toBeGreaterThan(before.score);
    expect(before.level).toBe('RELEVANT');
    expect(after.score).toBeGreaterThanOrEqual(60);
    expect(after.reasons).toContain('public exploit code on GitHub since 2026-04-02');
  });
  it('a discussion spike nudges, but less than an exploit', () => {
    const base = assess(dep, v(), repo).score;
    const talk = assess(dep, v({ chatter: { publicExploit: null, recent: 5, total: 5 } }), repo);
    expect(talk.score).toBeGreaterThan(base);
    expect(talk.reasons).toContain('being discussed: 5 mentions in the last 14 days');
  });
  it('KEV still outranks chatter', () => {
    const kev = assess(dep, v({ kev: { dateAdded: '2026-08-20', ransomware: false }, chatter: { publicExploit: { since: '2026-04-02T00:00:00Z', url: 'u', title: 't', source: 'github' }, recent: 0, total: 1 } }), repo);
    expect(kev.score).toBe(assess(dep, v({ kev: { dateAdded: '2026-08-20', ransomware: false } }), repo).score);
  });
});
