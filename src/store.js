// D1-backed store: settings (owner, language), audit log, rate limits.
//
// Rate limiting lives in D1 rather than in-memory because a Worker isolate
// is ephemeral and many isolates may serve requests concurrently; an
// in-memory counter would reset unpredictably and could be bypassed by
// spreading requests. D1 gives one shared counter, and the increment
// is a single atomic upsert statement, so concurrent requests cannot
// slip past the limit by all reading the same stale count. Once a user
// is over the limit the upsert's WHERE clause skips the write entirely,
// so a flood costs reads, not writes.
//
// No plaintext tokens and no personal data are stored. A Cloudflare
// token entered in the bot is stored only AES-GCM-encrypted (settings
// key cf_token_enc); the encryption key never touches D1. The audit log records only
// action + result + time. Rate-limit rows key on the numeric Telegram
// user id (operational necessity) and are pruned when their window ends.

const AUDIT_RETENTION_MS = 90 * 24 * 60 * 60 * 1000;
// Per-isolate throttle for the opportunistic audit prune. Module state
// is fine here: a fresh isolate simply prunes once more.
let lastAuditPruneMs = 0;

export class Store {
  constructor(db) {
    this.db = db;
    // Per-request settings cache. One Store exists per webhook
    // request, so this never serves stale data across requests;
    // every write through this instance updates the cache, and the
    // only writers of these keys are this bot's own requests.
    this.cache = new Map();
    this.prefetchedPrefixes = [];
  }

  /**
   * Read the whole per-request settings bundle in ONE D1 query
   * (owner, language, flow, selection, accounts, search terms,
   * subdomain cache...) instead of a sequential read per key.
   * Strangers cost the same single read as before.
   */
  async prefetchSettings(keys, prefixes = []) {
    const placeholders = keys.map(() => "?").join(", ");
    // Prefix ranges (not LIKE) so SQLite uses the primary-key index
    // instead of scanning the whole settings table every tap.
    const ranges = prefixes.map(() => "(key >= ? AND key < ?)").join(" OR ");
    const sql =
      `SELECT key, value FROM settings WHERE key IN (${placeholders})` +
      (ranges ? ` OR ${ranges}` : "");
    const bounds = prefixes.flatMap((p) => [p, `${p.slice(0, -1)}${String.fromCharCode(p.charCodeAt(p.length - 1) + 1)}`]);
    const { results } = await this.db
      .prepare(sql)
      .bind(...keys, ...bounds)
      .all();
    for (const key of keys) if (!this.cache.has(key)) this.cache.set(key, null);
    for (const row of results ?? []) this.cache.set(row.key, row.value);
    this.prefetchedPrefixes = prefixes;
  }

  async getSetting(key) {
    if (this.cache.has(key)) return this.cache.get(key);
    if (this.prefetchedPrefixes.some((p) => key.startsWith(p))) return null;
    const row = await this.db
      .prepare("SELECT value FROM settings WHERE key = ?")
      .bind(key)
      .first();
    const value = row?.value ?? null;
    this.cache.set(key, value);
    return value;
  }

  async setSetting(key, value) {
    await this.db
      .prepare(
        "INSERT INTO settings (key, value) VALUES (?, ?) " +
          "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      )
      .bind(key, String(value))
      .run();
    this.cache.set(key, String(value));
  }

  /** Atomic claim: delete only if value still equals expected. */
  async claimSetting(key, expected) {
    const res = await this.db
      .prepare("DELETE FROM settings WHERE key = ? AND value = ?")
      .bind(key, String(expected))
      .run();
    const won = (res?.meta?.changes ?? 0) > 0;
    if (won) this.cache.set(key, null);
    else this.cache.delete(key); // value changed elsewhere: re-read fresh
    return won;
  }

  /** Fresh read bypassing the per-request cache (revocation checks). */
  async getSettingFresh(key) {
    const row = await this.db
      .prepare("SELECT value FROM settings WHERE key = ?")
      .bind(key)
      .first();
    const value = row?.value ?? null;
    this.cache.set(key, value);
    return value;
  }

  /** Insert only if absent: true when this caller won the claim. */
  async insertSettingIfAbsent(key, value) {
    const res = await this.db
      .prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING")
      .bind(key, String(value))
      .run();
    const won = (res?.meta?.changes ?? 0) > 0;
    if (won) this.cache.set(key, String(value));
    else this.cache.delete(key);
    return won;
  }

  /** Delete only if value still equals expected. */
  async deleteSettingIf(key, expected) {
    return this.claimSetting(key, expected);
  }

  /** Drop dated claim keys older than the given ISO date prefix. */
  async pruneDatedKeys(prefix, beforeDate) {
    await this.db
      .prepare("DELETE FROM settings WHERE key >= ? AND key < ?")
      .bind(prefix, `${prefix}${beforeDate}`)
      .run();
  }

  async deleteSettingsLike(prefix) {
    await this.db
      .prepare("DELETE FROM settings WHERE key LIKE ?")
      .bind(`${prefix}%`)
      .run();
    for (const k of [...this.cache.keys()]) {
      if (k.startsWith(prefix)) this.cache.set(k, null);
    }
  }

  async deleteSetting(key) {
    await this.db
      .prepare("DELETE FROM settings WHERE key = ?")
      .bind(key)
      .run();
    this.cache.set(key, null);
  }

  /** Delete several settings in one statement (menu/account resets). */
  async deleteSettings(keys) {
    if (!keys.length) return;
    const placeholders = keys.map(() => "?").join(", ");
    await this.db
      .prepare(`DELETE FROM settings WHERE key IN (${placeholders})`)
      .bind(...keys)
      .run();
    for (const key of keys) this.cache.set(key, null);
  }

  async getOwnerId() {
    return this.getSetting("owner_id");
  }

  /**
   * Atomic update_id dedupe: true only for the first delivery.
   * Telegram delivers at-least-once; without this a retry replays
   * destructive callbacks and flow messages. Rows prune after a day.
   */
  async markUpdateSeen(updateId, nowMs) {
    const res = await this.db
      .prepare(
        "INSERT INTO settings (key, value) VALUES (?, ?) " +
          "ON CONFLICT(key) DO NOTHING",
      )
      .bind(`upd:${updateId}`, String(nowMs))
      .run();
    if (nowMs - lastAuditPruneMs >= 60 * 60 * 1000) {
      lastAuditPruneMs = nowMs;
      await this.db
        .prepare(
          "DELETE FROM settings WHERE key LIKE 'upd:%' AND CAST(value AS INTEGER) < ?",
        )
        .bind(nowMs - 24 * 60 * 60 * 1000)
        .run();
    }
    return (res?.meta?.changes ?? 0) > 0;
  }

  /**
   * Atomically claim ownership. INSERT ... DO NOTHING means exactly one
   * concurrent claim can win; everyone after that changes 0 rows. This is
   * what burns the setup code.
   */
  async claimOwner(userId) {
    const res = await this.db
      .prepare(
        "INSERT INTO settings (key, value) VALUES ('owner_id', ?) " +
          "ON CONFLICT(key) DO NOTHING",
      )
      .bind(String(userId))
      .run();
    const won = (res?.meta?.changes ?? 0) > 0;
    if (won) this.cache.set("owner_id", String(userId));
    else this.cache.delete("owner_id");
    return won;
  }

  async getLanguage() {
    const lang = await this.getSetting("language");
    return lang === "en" ? "en" : "fa";
  }

  async setLanguage(lang) {
    await this.setSetting("language", lang === "en" ? "en" : "fa");
  }

  async audit(action, result, nowMs) {
    await this.db
      .prepare("INSERT INTO audit_log (action, result, created_at) VALUES (?, ?, ?)")
      .bind(String(action), String(result), Math.floor(nowMs / 1000))
      .run();
    // Retention: keep 90 days. Pruned opportunistically, at most once
    // an hour per isolate, so the common path stays one write.
    if (nowMs - lastAuditPruneMs >= 60 * 60 * 1000) {
      lastAuditPruneMs = nowMs;
      await this.db
        .prepare("DELETE FROM audit_log WHERE created_at < ?")
        .bind(Math.floor((nowMs - AUDIT_RETENTION_MS) / 1000))
        .run();
    }
  }

  /**
   * Fixed-window rate limit. Returns true when the request may proceed.
   *
   * One atomic statement: insert count=1, or on conflict either reset
   * (new window) or increment (same window). The WHERE clause makes
   * the update a no-op once the limit is already reached, so requests
   * past the limit perform no write at all; RETURNING then yields no
   * row and we report "not allowed". Because the whole decision is a
   * single statement, concurrent requests are serialized by D1 and
   * cannot all pass on a stale count.
   */
  /** Audit rows since a unix-seconds timestamp (daily report). */
  async auditSince(sinceSec) {
    const { results } = await this.db
      .prepare("SELECT action, result, created_at FROM audit_log WHERE created_at >= ? ORDER BY created_at DESC LIMIT 500")
      .bind(Math.floor(sinceSec))
      .all();
    return results ?? [];
  }

  /** Latest audit rows, newest first (history screen). */
  async auditRecent(limit = 30) {
    const n = Math.min(100, Math.max(1, Math.floor(limit) || 30));
    const { results } = await this.db
      .prepare("SELECT action, result, created_at FROM audit_log ORDER BY created_at DESC, rowid DESC LIMIT ?")
      .bind(n)
      .all();
    return results ?? [];
  }

  async allowRequest(userId, nowMs, { limit = 30, windowMs = 60_000 } = {}) {
    const windowStart = Math.floor(nowMs / windowMs) * windowMs;
    const row = await this.db
      .prepare(
        "INSERT INTO rate_limits (user_id, window_start, count) VALUES (?, ?, 1) " +
          "ON CONFLICT(user_id) DO UPDATE SET " +
          "count = CASE WHEN rate_limits.window_start = excluded.window_start " +
          "THEN rate_limits.count + 1 ELSE 1 END, " +
          "window_start = excluded.window_start " +
          "WHERE rate_limits.window_start <> excluded.window_start " +
          "OR rate_limits.count < ? " +
          "RETURNING count",
      )
      .bind(String(userId), windowStart, limit)
      .first();

    if (!row) return false; // already over the limit; no write happened
    if (row.count === 1) {
      // First request of a window for this key: opportunistic prune of
      // expired windows (indexed on window_start), keeps table tiny.
      await this.db
        .prepare("DELETE FROM rate_limits WHERE window_start < ?")
        .bind(windowStart)
        .run();
    }
    return row.count <= limit;
  }

  /**
   * Global brake on setup-code guessing before an owner exists.
   * Per-user limits alone let an attacker rotate user ids and mint a
   * fresh rate-limit row each time; this single shared counter caps
   * total wrong guesses per minute across everyone, and a flood past
   * the cap performs no further D1 writes at all. Only wrong guesses
   * reach this brake: the worker checks the exact setup code first,
   * so a flood can never lock the real owner out of claiming.
   * The reserved key can never collide with a numeric Telegram id.
   */
  async allowClaimAttempt(nowMs) {
    return this.allowRequest("__claim__", nowMs, { limit: 10, windowMs: 60_000 });
  }
}
