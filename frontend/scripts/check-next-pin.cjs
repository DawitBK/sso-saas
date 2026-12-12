// Refuses a frontend whose Next.js is not the exact, known-safe version.
//
// Why: Next 16.0.0 to 16.4.0 carry critical advisories (remote code execution, denial of service) and 16.4.0 also refuses
// to finish a build. A caret range ("^16.4.6") lets a fresh install drift, and a stale node_modules or lockfile can keep
// the old version while `npm ls` says otherwise, so three things must agree: package.json (exact), package-lock.json,
// and the installed node_modules/next/package.json (the file's own version, not `npm ls`).
//
// Usage: node scripts/check-next-pin.cjs            (exit 1 on any problem)
// Raise MINIMUM_SAFE only together with package.json, the lockfile and the server runbook.
'use strict';
const fs = require('fs');
const path = require('path');

const MINIMUM_SAFE = '16.4.6';
const EXACT = /^\d+\.\d+\.\d+$/;

function cmp(a, b) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i += 1) if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  return 0;
}

// `installed` may be null (no node_modules yet): only the two files are then compared.
function evaluate({ declared, locked, installed }) {
  const problems = [];
  if (typeof declared !== 'string' || !EXACT.test(declared)) {
    problems.push(`package.json "next" must be an exact version such as "${MINIMUM_SAFE}" (no ^, ~, range or tag); found ${JSON.stringify(declared)}`);
  } else if (cmp(declared, MINIMUM_SAFE) < 0) {
    problems.push(`package.json "next" ${declared} is older than the minimum safe ${MINIMUM_SAFE}`);
  }
  if (typeof locked !== 'string') problems.push('package-lock.json has no node_modules/next entry');
  else if (declared && EXACT.test(declared) && locked !== declared) problems.push(`package-lock.json has next ${locked} but package.json says ${declared}`);
  if (installed != null && declared && EXACT.test(declared) && installed !== declared) {
    problems.push(`node_modules/next is ${installed} but package.json says ${declared}: run "npm ci" (read the file's own version, not "npm ls")`);
  }
  return problems;
}

function readJson(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; }
}

function main() {
  const dir = path.resolve(__dirname, '..');
  const pkg = readJson(path.join(dir, 'package.json'));
  const lock = readJson(path.join(dir, 'package-lock.json'));
  const inst = readJson(path.join(dir, 'node_modules', 'next', 'package.json'));
  const problems = evaluate({
    declared: pkg && pkg.dependencies ? pkg.dependencies.next : undefined,
    locked: lock && lock.packages && lock.packages['node_modules/next'] ? lock.packages['node_modules/next'].version : undefined,
    installed: inst ? inst.version : null,
  });
  if (problems.length) {
    for (const p of problems) console.error(`[check-next-pin] ${p}`);
    process.exit(1);
  }
  console.log(`[check-next-pin] next ${pkg.dependencies.next} is pinned exactly and agrees in package.json, the lockfile and node_modules`);
}

if (require.main === module) main();
module.exports = { evaluate, MINIMUM_SAFE };
