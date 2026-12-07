import { FixResult } from './index';

const c = { reset: '\x1b[0m', dim: '\x1b[2m', bold: '\x1b[1m', red: '\x1b[31m', yellow: '\x1b[33m', green: '\x1b[32m' };

function colorDiff(diff: string): string {
  return diff
    .split('\n')
    .filter((l) => l && !l.startsWith('---') && !l.startsWith('+++'))
    .map((l) => (l.startsWith('+') ? `${c.green}${l}${c.reset}` : l.startsWith('-') ? `${c.red}${l}${c.reset}` : `${c.dim}${l}${c.reset}`))
    .map((l) => `    ${l}`)
    .join('\n');
}

export function renderFix(r: FixResult): string {
  const { plan, target, proof } = r;
  const out: string[] = [];
  out.push(`${c.yellow}┌──────────────────────────────────────────────────────────┐${c.reset}`);
  out.push(`${c.yellow}│${c.reset} ${c.bold}ARGUS // ADMIN${c.reset}  ${target.name}@${target.version} · ${target.level} ${target.score}`);
  out.push(`${c.yellow}│${c.reset} ${plan.summary} ${c.dim}(${plan.bump}${plan.kind === 'override' ? ', scoped override' : ''})${c.reset}`);
  out.push(`${c.yellow}└──────────────────────────────────────────────────────────┘${c.reset}`);

  if (r.status === 'blocked') {
    out.push(`\n  ${c.yellow}${c.bold}NEEDS A HUMAN${c.reset}  ${r.reason}`);
    return out.join('\n');
  }
  if (r.manifestDiff) out.push(`\n  ${c.bold}package.json${c.reset}\n${colorDiff(r.manifestDiff)}`);
  if (r.lockfileChanges.length) {
    out.push(`\n  ${c.bold}${r.lockfile}${c.reset} ${c.dim}· ${r.lockfileChanges.length} package${r.lockfileChanges.length === 1 ? '' : 's'} changed${c.reset}`);
    for (const ch of r.lockfileChanges.slice(0, 12))
      out.push(`    ${ch.name.padEnd(28)} ${ch.from.join(', ') || c.dim + '(new)' + c.reset} → ${ch.to.join(', ') || c.dim + '(removed)' + c.reset}`);
    if (r.lockfileChanges.length > 12) out.push(`    ${c.dim}+${r.lockfileChanges.length - 12} more${c.reset}`);
  }
  if (proof) {
    const fixed = `${proof.fixed.length}/${proof.fixed.length + proof.remaining.length} vulnerabilities gone`;
    const fresh = proof.introduced.length ? `${proof.introduced.length} new (${proof.introduced.map((i) => i.id).join(', ')})` : 'nothing new';
    out.push(`\n  ${c.bold}proof${c.reset}  ${fixed} · ${fresh} · score ${proof.before} → ${proof.after}`);
  }
  if (r.status === 'failed') out.push(`\n  ${c.red}${c.bold}NOT APPLIED${c.reset}  ${r.reason}`);
  else out.push(`\n  ${c.green}${c.bold}✓ READY${c.reset}  ${r.written ? `written to package.json and ${r.lockfile}` : 'dry run: nothing written'}`);
  return out.join('\n');
}
