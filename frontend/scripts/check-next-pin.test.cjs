'use strict';
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const { spawnSync } = require('child_process');
const { evaluate, MINIMUM_SAFE } = require('./check-next-pin.cjs');

const ok = { declared: MINIMUM_SAFE, locked: MINIMUM_SAFE, installed: MINIMUM_SAFE };

test('the pinned, agreeing state passes', () => assert.deepStrictEqual(evaluate(ok), []));
test('no node_modules yet is allowed (files only)', () => assert.deepStrictEqual(evaluate({ ...ok, installed: null }), []));
test('a caret, tilde, range or tag is refused', () => {
  for (const declared of ['^16.4.6', '~16.4.6', '>=16.4.6', 'latest', '16.4']) {
    assert.ok(evaluate({ ...ok, declared }).length > 0, declared);
  }
});
test('the vulnerable 16.4.0 is refused even when everything agrees', () => {
  const v = { declared: '16.4.0', locked: '16.4.0', installed: '16.4.0' };
  assert.match(evaluate(v).join('\n'), /older than the minimum safe/);
});
test('a lockfile or installed copy that disagrees is refused', () => {
  assert.match(evaluate({ ...ok, locked: '16.4.0' }).join('\n'), /package-lock\.json has next 16\.4\.0/);
  assert.match(evaluate({ ...ok, installed: '16.4.0' }).join('\n'), /node_modules\/next is 16\.4\.0/);
  assert.match(evaluate({ ...ok, locked: undefined }).join('\n'), /no node_modules\/next entry/);
});
test('the real folder passes when run as a command', () => {
  const r = spawnSync(process.execPath, [path.join(__dirname, 'check-next-pin.cjs')], { encoding: 'utf8' });
  assert.strictEqual(r.status, 0, r.stderr);
});
