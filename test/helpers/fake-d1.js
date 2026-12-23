// In-memory fake of the D1 binding, implementing exactly the statements
// src/store.js issues. Unknown SQL throws, so a new query in the store
// fails tests loudly instead of silently passing against a stub.
//
// Atomicity: each statement's read-modify-write happens synchronously
// inside the async method, before any await, so concurrent calls are
// serialized the way real D1 serializes single statements. That is
// what makes the concurrency rate-limit test meaningful: if the store
// ever goes back to a separate SELECT + UPDATE, the fake will expose
// the race exactly like production would.
//
// `stats.writes` counts mutating statements so tests can assert that
// stranger / over-limit paths perform no D1 writes.

export class FakeD1 {
  constructor() {
    this.settings = new Map();
    this.auditRows = [];
    this.rateRows = new Map();
    this.stats = { writes: 0 };
  }

  prepare(sql) {
    const normalized = sql.replace(/\s+/g, " ").trim();
    const db = this;
    let params = [];
    const stmt = {
      bind(...args) {
        params = args;
        return stmt;
      },
      async first() {
        if (normalized === "SELECT value FROM settings WHERE key = ?") {
          const value = db.settings.get(params[0]);
          return value === undefined ? null : { value };
        }
        if (
          normalized ===
          "INSERT INTO rate_limits (user_id, window_start, count) VALUES (?, ?, 1) " +
            "ON CONFLICT(user_id) DO UPDATE SET " +
            "count = CASE WHEN rate_limits.window_start = excluded.window_start " +
            "THEN rate_limits.count + 1 ELSE 1 END, " +
            "window_start = excluded.window_start " +
            "WHERE rate_limits.window_start <> excluded.window_start " +
            "OR rate_limits.count < ? " +
            "RETURNING count"
        ) {
          const [userId, windowStart, limit] = params;
          const row = db.rateRows.get(userId);
          if (!row) {
            db.rateRows.set(userId, { window_start: windowStart, count: 1 });
            db.stats.writes++;
            return { count: 1 };
          }
          if (row.window_start !== windowStart) {
            row.window_start = windowStart;
            row.count = 1;
            db.stats.writes++;
            return { count: 1 };
          }
          if (row.count >= limit) {
            // WHERE clause fails: no update, no RETURNING row, no write.
            return null;
          }
          row.count += 1;
          db.stats.writes++;
          return { count: row.count };
        }
        throw new Error(`FakeD1: unhandled first() SQL: ${normalized}`);
      },
      async all() {
        // Settings bundle prefetch: key IN (?,...) [OR key LIKE ? ...]
        const m = normalized.match(
          /^SELECT key, value FROM settings WHERE key IN \(([\?, ]+)\)((?: OR \(key >= \? AND key < \?\))*)$/,
        );
        if (m) {
          const inCount = m[1].split(",").length;
          const keys = params.slice(0, inCount);
          const prefixes = params.slice(inCount).filter((_, i) => i % 2 === 0);
          const results = [];
          for (const [key, value] of db.settings) {
            if (keys.includes(key) || prefixes.some((p) => key.startsWith(p))) {
              results.push({ key, value });
            }
          }
          return { results };
        }
        if (
          normalized ===
          "SELECT action, result, created_at FROM audit_log WHERE created_at >= ? ORDER BY created_at DESC LIMIT 500"
        ) {
          return {
            results: db.auditRows
              .filter((r) => r.created_at >= params[0])
              .slice(-500)
              .reverse(),
          };
        }
        if (
          normalized ===
          "SELECT action, result, created_at FROM audit_log ORDER BY created_at DESC, rowid DESC LIMIT ?"
        ) {
          return { results: db.auditRows.slice(-params[0]).reverse() };
        }
        throw new Error(`FakeD1: unhandled all() SQL: ${normalized}`);
      },
      async run() {
        if (
          normalized ===
          "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
        ) {
          db.settings.set(params[0], params[1]);
          db.stats.writes++;
          return { meta: { changes: 1 } };
        }
        if (
          normalized ===
          "INSERT INTO settings (key, value) VALUES ('owner_id', ?) ON CONFLICT(key) DO NOTHING"
        ) {
          if (db.settings.has("owner_id")) return { meta: { changes: 0 } };
          db.settings.set("owner_id", params[0]);
          db.stats.writes++;
          return { meta: { changes: 1 } };
        }
        if (
          normalized ===
          "INSERT INTO audit_log (action, result, created_at) VALUES (?, ?, ?)"
        ) {
          db.auditRows.push({
            action: params[0],
            result: params[1],
            created_at: params[2],
          });
          db.stats.writes++;
          return { meta: { changes: 1 } };
        }
        if (
          normalized ===
          "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING"
        ) {
          if (db.settings.has(params[0])) return { meta: { changes: 0 } };
          db.settings.set(params[0], params[1]);
          db.stats.writes++;
          return { meta: { changes: 1 } };
        }
        if (
          normalized ===
          "DELETE FROM settings WHERE key LIKE 'upd:%' AND CAST(value AS INTEGER) < ?"
        ) {
          let changes = 0;
          for (const [k, v] of db.settings) {
            if (k.startsWith("upd:") && Number(v) < params[0]) {
              db.settings.delete(k);
              changes++;
            }
          }
          db.stats.writes++;
          return { meta: { changes } };
        }
        if (normalized === "DELETE FROM settings WHERE key >= ? AND key < ?") {
          let changes = 0;
          for (const k of [...db.settings.keys()]) {
            if (k >= params[0] && k < params[1]) { db.settings.delete(k); changes++; }
          }
          db.stats.writes++;
          return { meta: { changes } };
        }
        if (normalized === "DELETE FROM settings WHERE key LIKE ?") {
          const prefix = String(params[0]).replace(/%$/, "");
          let changes = 0;
          for (const k of [...db.settings.keys()]) {
            if (k.startsWith(prefix)) { db.settings.delete(k); changes++; }
          }
          db.stats.writes++;
          return { meta: { changes } };
        }
        if (normalized === "DELETE FROM settings WHERE key = ? AND value = ?") {
          const had = db.settings.get(params[0]) === params[1];
          if (had) db.settings.delete(params[0]);
          db.stats.writes++;
          return { meta: { changes: had ? 1 : 0 } };
        }
        if (/^DELETE FROM settings WHERE key IN \([\?, ]+\)$/.test(normalized)) {
          let changes = 0;
          for (const key of params) if (db.settings.delete(key)) changes++;
          db.stats.writes++;
          return { meta: { changes } };
        }
        if (normalized === "DELETE FROM settings WHERE key = ?") {
          const had = db.settings.delete(params[0]);
          db.stats.writes++;
          return { meta: { changes: had ? 1 : 0 } };
        }
        if (normalized === "DELETE FROM audit_log WHERE created_at < ?") {
          const before = db.auditRows.length;
          db.auditRows = db.auditRows.filter((r) => r.created_at >= params[0]);
          db.stats.writes++;
          return { meta: { changes: before - db.auditRows.length } };
        }
        if (normalized === "DELETE FROM rate_limits WHERE window_start < ?") {
          let changes = 0;
          for (const [userId, row] of db.rateRows) {
            if (row.window_start < params[0]) {
              db.rateRows.delete(userId);
              changes++;
            }
          }
          db.stats.writes++;
          return { meta: { changes } };
        }
        throw new Error(`FakeD1: unhandled run() SQL: ${normalized}`);
      },
    };
    return stmt;
  }
}
