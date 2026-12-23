-- CAB phase 1 schema. No tokens, no personal data.
-- settings: owner_id (claimed once via setup code), language (fa/en).
-- audit_log: action + result + time only.
-- rate_limits: per-user fixed-window counters, pruned when expired.

CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  action     TEXT NOT NULL,
  result     TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_created_at
  ON audit_log (created_at);

CREATE TABLE IF NOT EXISTS rate_limits (
  user_id      TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count        INTEGER NOT NULL
);

-- The opportunistic prune deletes by window_start; without this index
-- every prune is a full table scan.
CREATE INDEX IF NOT EXISTS idx_rate_limits_window_start
  ON rate_limits (window_start);
