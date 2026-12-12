// A refusing stub for a script or npm command whose name hid what it does (2026-12-09).
// Usage: node scripts/lib/renamed-stub.cjs <old name> <new name> <what it really does>
// It never runs anything: it says where the operation went and exits 2, so an old runbook line fails loudly instead of acting.
'use strict';
const [oldName, newName, what] = process.argv.slice(2);
console.error(`\n  "${oldName}" is retired because its name did not say what it does: ${what || 'it changes or deletes data'}.`);
console.error(`  Use "${newName}" instead. It runs as a dry run unless you pass --execute, and in production it also needs`);
console.error('  I_UNDERSTAND_THIS_DESTROYS=<database name> and a verified backup (or --dump-first). Nothing was run.\n');
process.exit(2);
