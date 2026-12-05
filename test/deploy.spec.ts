import { execFileSync } from 'child_process';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { loadConfig, resolveRepo } from '../src/app/config';
import { canWrite, isAdmin } from '../src/app/readonly.guard';
import { authArgs, checkUrl, publicUrl, syncRepo } from '../src/core/remote';

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'init.defaultBranch=main', ...args], { cwd, encoding: 'utf8' });

function upstream() {
  const dir = mkdtempSync(join(tmpdir(), 'argus-up-'));
  git(dir, 'init', '-q');
  writeFileSync(join(dir, 'package-lock.json'), '{"lockfileVersion":3,"packages":{}}');
  writeFileSync(join(dir, 'index.js'), '');
  git(dir, 'add', '.');
  git(dir, 'commit', '-qm', 'first');
  return dir;
}

describe('syncRepo', () => {
  it('clones once, then pulls only what changed', async () => {
    const up = upstream();
    const dir = join(mkdtempSync(join(tmpdir(), 'argus-work-')), 'demo');
    const url = `file://${up}`;

    const first = await syncRepo({ url, dir });
    expect(first).toMatchObject({ cloned: true, changed: true });

    expect(await syncRepo({ url, dir })).toMatchObject({ cloned: false, changed: false, commits: 0, files: [] });

    writeFileSync(join(up, 'index.js'), 'require("x")');
    git(up, 'commit', '-qam', 'code');
    writeFileSync(join(up, 'package-lock.json'), '{"lockfileVersion":3,"packages":{"":{}}}');
    git(up, 'commit', '-qam', 'deps');

    const pulled = await syncRepo({ url, dir });
    expect(pulled).toMatchObject({ cloned: false, changed: true, commits: 2 });
    expect(pulled.files.sort()).toEqual(['index.js', 'package-lock.json']);
    expect(pulled.head).toBe(git(up, 'rev-parse', 'HEAD').trim());
  });

  it('throws away local edits in its own checkout', async () => {
    const up = upstream();
    const dir = join(mkdtempSync(join(tmpdir(), 'argus-work-')), 'demo');
    await syncRepo({ url: `file://${up}`, dir });
    writeFileSync(join(dir, 'index.js'), 'tampered');
    await syncRepo({ url: `file://${up}`, dir });
    expect(git(dir, 'status', '--porcelain')).toBe('');
  });

  it('refuses ssh, ext:: and option-looking URLs', () => {
    for (const bad of ['git@github.com:a/b.git', 'ext::sh -c id', '--upload-pack=id', 'http://example.com/x', 'https://a b'])
      expect(() => checkUrl(bad)).toThrow(/unsupported/);
    expect(() => checkUrl('https://github.com/OWASP/NodeGoat')).not.toThrow();
  });

  it('sends a token as a header for GitHub only', () => {
    expect(authArgs('https://github.com/a/b', 'tok')[1]).toMatch(/^http\.https:\/\/github\.com\/\.extraheader=AUTHORIZATION: basic /);
    expect(authArgs('https://gitlab.com/a/b', 'tok')).toEqual([]);
    expect(authArgs('https://github.com/a/b')).toEqual([]);
    expect(publicUrl('https://user:pw@github.com/a/b.git')).toBe('https://github.com/a/b');
  });
});

describe('config', () => {
  it('reads ARGUS_CONFIG_JSON before any file', () => {
    const got = loadConfig('/nowhere', { ARGUS_CONFIG_JSON: '{"repos":[{"name":"x","git":"https://github.com/a/b"}]}' });
    expect(got?.source).toBe('ARGUS_CONFIG_JSON');
    expect(loadConfig('/nowhere', {})).toBeNull();
  });

  it('puts a git repo in the workdir and a subdir inside the clone', () => {
    const r = resolveRepo({ name: 'Juice Shop', git: 'https://github.com/juice-shop/juice-shop', subdir: 'frontend', internetFacing: true }, '/w');
    expect(r).toMatchObject({ path: '/w/juice-shop/frontend', internetFacing: true, remote: { url: 'https://github.com/juice-shop/juice-shop', branch: null, checkout: '/w/juice-shop' } });
    expect(resolveRepo({ name: 'local', path: '/code/app' }, '/w')).toMatchObject({ path: '/code/app', remote: null });
  });

  it('rejects entries that would escape the clone or have nothing to scan', () => {
    expect(() => resolveRepo({ name: 'x', git: 'https://github.com/a/b', subdir: '../../etc' }, '/w')).toThrow(/inside/);
    expect(() => resolveRepo({ name: 'x' }, '/w')).toThrow(/path.*git/);
    expect(() => resolveRepo({ name: 'x', git: 'git@github.com:a/b' }, '/w')).toThrow(/unsupported/);
  });
});

describe('read-only demo', () => {
  const req = (authorization?: string) => ({ headers: { authorization } });
  it('lets everyone write when not read-only', () => expect(canWrite(req(), false)).toBe(true));
  it('blocks writes in read-only mode unless the admin token matches', () => {
    expect(canWrite(req(), true)).toBe(false);
    expect(isAdmin(req('Bearer secret'), 'secret')).toBe(true);
    expect(isAdmin(req('Bearer secreT'), 'secret')).toBe(false);
    expect(isAdmin(req('Bearer secret'), undefined)).toBe(false);
  });
});
