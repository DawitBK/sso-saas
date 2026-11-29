/**
 * The identity event feed: GET /api/v1/events (KUP event contract v1). Scope `idp:events.read` for the events every consumer may see; the personal
 * scope `idp:events.personal.read` is reserved for events that carry personal data (the IdP writes none today: a person is named by `sub`).
 * What the events are, and why they cannot miss one, is in migrations/032_identity_events.sql and kup/sdk/src/events.
 */
import type { Router } from 'express';
import { idpServiceVerifier } from '../../auth/service-tokens.js';
import { pool } from '../../db/pool.js';
import { eventFeedRouter } from '../../sdk/index.js';

export function identityEventsRouter(): Router {
  return eventFeedRouter({ db: pool, producer: 'idp', verifier: idpServiceVerifier() });
}
