import { ManifestEdit } from './plan';

/**
 * Apply edits to package.json text, keeping its indentation, key order and final newline,
 * so the PR diff shows only the lines that changed.
 */
export function applyEdits(text: string, edits: ManifestEdit[]): string {
  const json = JSON.parse(text) as Record<string, unknown>;
  for (const { path, value } of edits) {
    let node = json;
    for (let i = 0; i < path.length - 1; i++) {
      const key = path[i];
      const next = node[key];
      if (typeof next === 'string') {
        // npm: "overrides": { "typeorm": "0.3.20" } overrides typeorm itself; to nest, "." keeps that pin
        node[key] = { '.': next };
      } else if (next === undefined || next === null || typeof next !== 'object' || Array.isArray(next)) {
        node[key] = {};
      }
      node = node[key] as Record<string, unknown>;
    }
    node[path[path.length - 1]] = value;
  }
  const indent = /^[ \t]+(?=")/m.exec(text)?.[0] ?? '  ';
  return JSON.stringify(json, null, indent) + (text.endsWith('\n') ? '\n' : '');
}
