// Retired name (2026-12-09): "cleanup" did not say that this DELETES accounts and all their access.
// The script is now scripts/delete-seed-accounts.ts (npm run data:delete-seed-accounts[:mirror|:prod]).
// This file only refuses, so an old runbook line fails loudly instead of acting.
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const r = spawnSync(process.execPath, [
  path.join(here, 'lib', 'renamed-stub.cjs'),
  'scripts/cleanup-seed-data.ts',
  'scripts/delete-seed-accounts.ts (npm run data:delete-seed-accounts:prod)',
  'it deletes seed and named accounts together with their sessions, sign-in history and role grants',
], { stdio: 'inherit' });
process.exit(r.status ?? 2);
