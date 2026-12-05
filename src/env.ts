import { existsSync } from 'fs';
import { join, resolve } from 'path';

/**
 * Load .env for local runs (npm start). Docker passes env vars itself.
 * Imported first in main.ts: services read process.env when their modules load.
 * Variables already set in the environment win.
 */
const file = join(resolve(__dirname, '..'), '.env');
if (existsSync(file)) {
  try {
    process.loadEnvFile(file);
  } catch (e) {
    console.warn(`could not read .env: ${(e as Error).message}`);
  }
}
