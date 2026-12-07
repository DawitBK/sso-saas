-- KUP event consumer tables (EVENT-CONTRACT v1): where a system that READS another system's feed keeps its place, its idempotency record and the
-- events it could not process.

CREATE TABLE IF NOT EXISTS feed_cursor (
  producer   TEXT        PRIMARY KEY,
  cursor     BIGINT      NOT NULL DEFAULT 0 CHECK (cursor >= 0),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS processed_events (
  event_id     UUID        PRIMARY KEY,
  producer     TEXT        NOT NULL,
  processed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Parked events: one poison event never blocks the feed. An operator replays them (replayDead in the SDK) once the cause is fixed.
CREATE TABLE IF NOT EXISTS dead_events (
  event_id  UUID        PRIMARY KEY,
  producer  TEXT        NOT NULL,
  error     TEXT        NOT NULL,
  attempts  INT         NOT NULL,
  parked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  payload   JSONB       NOT NULL
);
