/**
 * The audit list must not show a row whose DETAIL names a platform administrator, under any key (owner requirement: invisible, undetectable).
 * Found 2026-12-05 on the owner's mirror: a security-incident row written under the actor "system" carried the platform administrator's id as
 * `actorUserId`; the older predicate only looked at `detail.userId`, so an ordinary administrator could read the id.
 *
 * This runs the REAL predicate (AUDIT_DETAIL_NAMES_NO_PA_SQL) in the real database against throw-away TEMP tables that shadow `idp_users`, so no
 * platform administrator is ever created and nothing persists. Mutation-checked: replace the predicate with the old `detail->>'userId'` test and
 * the `actorUserId`, `email` and nested cases fail.
 */
import type { PoolClient } from 'pg';
import { pool } from '../src/db/pool.js';
import { AUDIT_DETAIL_NAMES_NO_PA_SQL } from '../src/auth/platform-admin.js';

const PA_ID = '56b48c6b-8912-4e25-9bed-2eaeeb22441a';
const PA_EMAIL = 'Owner.Person@example.test';
let client: PoolClient;

beforeAll(async () => {
  client = await pool.connect();
  await client.query('CREATE TEMP TABLE idp_users (id uuid, email text, is_platform_admin boolean)');
  await client.query('INSERT INTO idp_users VALUES ($1, $2, true), (gen_random_uuid(), $3, false)', [PA_ID, PA_EMAIL, 'ordinary@example.test']);
  await client.query('CREATE TEMP TABLE audit_t (n int, detail jsonb)');
});
afterAll(async () => {
  client.release();
});

const visible = async (detail: unknown): Promise<boolean> => {
  await client.query('TRUNCATE audit_t');
  await client.query('INSERT INTO audit_t VALUES (1, $1::jsonb)', [detail === null ? null : JSON.stringify(detail)]);
  const { rows } = await client.query(`SELECT n FROM audit_t WHERE ${AUDIT_DETAIL_NAMES_NO_PA_SQL}`);
  return rows.length === 1;
};

describe('AUDIT_DETAIL_NAMES_NO_PA_SQL', () => {
  it('hides a row that names the platform administrator\'s id under any key', async () => {
    expect(await visible({ userId: PA_ID })).toBe(false);
    expect(await visible({ operation: 'license.save', actorUserId: PA_ID })).toBe(false);
    expect(await visible({ outer: { deeper: [{ who: PA_ID }] } })).toBe(false);
  });

  it('hides a row that names its address, whatever the case', async () => {
    expect(await visible({ email: PA_EMAIL })).toBe(false);
    expect(await visible({ note: `sent to ${PA_EMAIL.toLowerCase()} today` })).toBe(false);
  });

  it('keeps every other row, including one with no detail at all', async () => {
    expect(await visible({ userId: '00000000-0000-4000-8000-000000000001', email: 'ordinary@example.test' })).toBe(true);
    expect(await visible({})).toBe(true);
    expect(await visible(null)).toBe(true);
  });
});
