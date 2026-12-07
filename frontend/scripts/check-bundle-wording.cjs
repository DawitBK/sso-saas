// Fails a build whose browser-delivered files (.next/static) name the platform administrator.
//
// To every other administrator that account does not exist (SSO/CLAUDE.md, "the platform administrator is invisible"). The words, or a name for
// the account in a variable, in a file every browser downloads are a way to find out that it does, so a build that carries them is refused.
// What the owner needs to read is sent by the server, to the owner only (actorForViewer, backend/src/auth/platform-admin.ts); a screen prints
// what it is given and never knows the stored name. Comments do not reach the bundle, so they are free to explain it.
//   node scripts/check-bundle-wording.cjs
'use strict';
const fs = require('fs');
const path = require('path');

// The same folder the build wrote (build-mirror.cjs sets NEXT_DIST_DIR=.next-mirror before it runs Next, and this script after it).
const root = path.join(__dirname, '..', process.env.NEXT_DIST_DIR || '.next', 'static');
const TELL = /platform[ _-]?admin/i;

function* walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) yield* walk(p);
    else if (/\.(js|css|html|json|map)$/.test(e.name)) yield p;
  }
}

if (!fs.existsSync(root)) {
  console.error(`check-bundle-wording: ${root} does not exist (run it after the build that wrote it)`);
  process.exit(1);
}
const found = [];
let scanned = 0;
for (const file of walk(root)) {
  scanned += 1;
  const text = fs.readFileSync(file, 'utf8');
  const m = TELL.exec(text);
  if (m) found.push(`${path.relative(root, file)}: ...${text.slice(Math.max(0, m.index - 40), m.index + 60).replace(/\s+/g, ' ')}...`);
}
if (found.length) {
  console.error('check-bundle-wording: the browser-delivered files name the platform administrator, which every other administrator must never be able to tell exists:');
  for (const f of found) console.error('  ' + f);
  process.exit(1);
}
console.log(`check-bundle-wording: ${scanned} browser-delivered files scanned in ${path.relative(path.join(__dirname, '..'), root)}, none names the platform administrator`);
