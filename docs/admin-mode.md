# Admin mode: the plan

Argus turns a case into an upgrade PR. It never runs the repo's code: it edits `package.json`, regenerates only the lockfile with install scripts off, re-scans to prove the CVE is gone, and leaves the tests to the repo's own CI.

Board: https://claude.ai/artifact/3DDCbZuadisJMAezino644

## Decided

- **Auth:** fine-grained personal token now (Contents + Pull requests: write, only the chosen repos). A GitHub App (`argus[bot]`) later.
- **Levels, per repo:** Suggest (default, the case file shows the diff) → On demand (admin-only OPEN PR button) → Autopilot (CRITICAL only, patch and minor bumps only, capped open PRs).
- **Demo:** autopilot on for Argus's own repo, max 1 open PR. First real job: the `cross-spawn` CVE in Argus itself.

## One case, end to end

1. **Pick the fix** from the countermeasure: a version bump, or for a transitive package an override of every copy in the same major line (`"cross-spawn@^7": "^7.1.1"`). A pin under one parent isn't enough when the copy is shared, which the first real run proved. A major bump of a direct dependency means *needs a human*: no PR.
2. **Patch a clean checkout:** `package.json` + lockfile only, `--ignore-scripts`, lockfile-only mode of the repo's own package manager.
3. **Prove it:** re-scan the patched tree. Only continue if the targeted CVEs are gone and nothing new appeared. If the proof fails: no PR, and the case file says why.
4. **Open the PR** on `argus/fix-<package>`, body from the case file (score, attack path, KEV/EPSS, public exploit, before/after scan).
5. **Track it:** one PR per case; update it when a new advisory lands; follow open / merged / closed; timeline entry and feed event.

## Build order

### 4a · Patch engine (done)
- [x] Apply the countermeasure to `package.json` (npm `overrides`, `pnpm.overrides`, yarn `resolutions`, or a direct bump)
- [x] Regenerate the lockfile (npm / pnpm / yarn, lockfile-only, `--ignore-scripts`)
- [x] Re-scan the patched tree, before/after diff
- [x] Major bump of a direct dependency → needs a human
- [x] CLI: `argus fix <repo> <package> --dry-run` (the server will take case numbers in 4b/4c; they come from the database)
- [x] Tests for npm, pnpm, yarn (npm, pnpm and yarn 1 checked against the real registry; yarn 4 only unit-tested so far)

### 4b · GitHub (done)
- [x] Branch `argus/fix-<package>` in a separate worktree, commit, push with the token (header auth, never on disk)
- [x] Open the PR via the GitHub API, body from the case file
- [x] One PR per case: update it when a new advisory lands
- [x] Follow PR state: open, merged, closed
- [x] Store it; timeline entry + feed event
- [x] First real PR: Argus fixed its own cross-spawn CVE on Railway ([#14](https://github.com/SallahTech/argus/pull/14)). The first attempt was refused by the proof (shared copy), which led to the major-line override
- [x] CI on every PR (`.github/workflows/ci.yml`), so bot PRs get checked before merging

### 4c · Dashboard + autopilot
- [ ] OPEN PR button in the case file (admin only)
- [ ] PR status in the case file and the feed
- [ ] Per-repo level: suggest / on demand / autopilot
- [ ] Autopilot caps: max open PRs, patch + minor only
- [ ] Demo: autopilot on for Argus, max 1 open PR

### Later
- [ ] GitHub App `argus[bot]` instead of the personal token
