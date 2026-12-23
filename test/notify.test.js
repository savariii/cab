// Automatic notifications must render as rich tables, never one
// plain line in a blockquote (daily-report screenshot).
// All data invented; Telegram + Cloudflare mocked at fetch boundary.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleScheduled } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const ZONE = "0123456789abcdef0123456789abcdef";
const ACCT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

function jr(status, body) {
  return {
    ok: status >= 200 && status < 300, status,
    clone() { return this; },
    async json() { return body; },
    async text() { return typeof body === "string" ? body : JSON.stringify(body); },
  };
}

function makeFetch() {
  const tg = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      tg.push({ method: u.split("/").pop(), payload: JSON.parse(init.body ?? "{}") });
      return jr(200, { ok: true, result: {} });
    }
    if (u.includes(".workers.dev")) return jr(503, "down");
    if (u === "https://example.invalid/version.json") {
      return jr(200, { version: "9.9.9" });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      const p = new URL(u).pathname;
      const R = (result, extra = {}) => jr(200, { success: true, result, ...extra });
      if (p.endsWith("/graphql")) {
        return jr(200, { data: { viewer: { accounts: [
          { workersInvocationsAdaptive: [{ sum: { requests: 85000 } }] },
        ] } } });
      }
      if (/\/workers\/scripts$/.test(p)) return R([{ id: "fake-worker" }]);
      if (/\/workers\/scripts\/[^/]+\/subdomain$/.test(p)) return R({ enabled: true });
      if (p.endsWith("/workers/subdomain")) return R({ subdomain: "fake-sub" });
      if (/\/zones$/.test(p)) {
        return R([{ id: ZONE, name: "example.invalid", status: "active" }],
          { result_info: { total_count: 3 } });
      }
      if (/\/dns_records$/.test(p)) {
        return R([{ id: "rec1", type: "A", name: "example.invalid",
          content: "192.0.2.10", proxied: true, ttl: 1 }],
          { result_info: { total_count: 1 } });
      }
      return jr(404, { success: false, errors: [{ message: "fake" }] });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, tg };
}

async function runCron(lang) {
  const db = new FakeD1();
  db.settings.set("owner_id", String(OWNER));
  db.settings.set("language", lang);
  for (const k of ["feat_usage_alert", "feat_health", "feat_daily", "feat_dns_watch"]) {
    db.settings.set(k, "on");
  }
  db.settings.set("daily_hour", "8");
  // Health baseline says up; the worker now answers 503 -> down alert.
  db.settings.set("health_state", JSON.stringify({ [`${ACCT}:fake-worker`]: "up" }));
  // DNS baseline differs from current records -> change alert.
  db.settings.set("dns_snapshot", JSON.stringify({ [ZONE]: "old-hash" }));
  db.auditRows.push(
    { action: "dns_create", result: "ok", created_at: Date.UTC(2026, 0, 1, 3, 0) / 1000 },
    { action: "worker_delete", result: "ok", created_at: Date.UTC(2026, 0, 1, 2, 0) / 1000 },
  );
  const env = {
    DB: db,
    BOT_TOKEN: "fake-bot-token",
    WEBHOOK_SECRET: "fake-webhook-secret-1234567890",
    SETUP_CODE: "fake-setup-code-1234567890",
    CF_API_TOKEN: "fake-cf-token",
    CF_ACCOUNT_ID: ACCT,
    UPDATE_CHECK_URL: "https://example.invalid/version.json",
  };
  const { fetchImpl, tg } = makeFetch();
  // 2026-01-01 04:30 UTC = 08:00 Tehran.
  await handleScheduled(env, { fetchImpl, now: () => Date.UTC(2026, 0, 1, 4, 30) });
  return tg.filter((c) => c.method === "sendRichMessage")
    .map((c) => c.payload.rich_message.html);
}

for (const [lang, titles] of [
  ["fa", ["هشدار مصرف", "خرابی ورکر", "گزارش روزانه", "تغییر رکوردهای DNS", "نسخه و به‌روزرسانی"]],
  ["en", ["Usage alert", "Worker down", "Daily report", "DNS records changed", "Version &amp; update"]],
]) {
  test(`cron notifications are rich tables (${lang})`, async () => {
    const htmls = await runCron(lang);
    assert.equal(htmls.length, 5, `five notifications sent: ${htmls.length}`);
    for (const title of titles) {
      const html = htmls.find((h) => h.includes(title));
      assert.ok(html, `${title} sent`);
      assert.match(html, /<h1>/, `${title}: heading`);
      assert.match(html, /<table bordered striped>/, `${title}: table`);
      assert.match(html, /<th>/, `${title}: table header`);
      assert.match(html, /<footer>/, `${title}: footer`);
      // The old shape was heading + one blockquote line, no table.
      assert.ok(!/^<h1>[^<]*<\/h1>\n<blockquote>[^<]*<\/blockquote>$/.test(html.trim()),
        `${title}: not the old one-line blockquote`);
    }
    const daily = htmls.find((h) => h.includes(titles[2]));
    const rows = daily.match(/<tr>/g) ?? [];
    assert.ok(rows.length >= 4, `daily: header + one row per number (${rows.length})`);
    assert.match(daily, /<h3>/, "daily: recent-changes section");
    assert.match(daily, /<ul>/, "daily: recent-changes list");
    if (lang === "fa") {
      // No Persian paragraph/cell starts with an English word.
      for (const m of daily.matchAll(/<(?:p|td|li|h1|h3)>([^<]*)/g)) {
        assert.ok(!/^[A-Za-z]/.test(m[1].trim()), `fa line starts Persian: ${m[1]}`);
      }
    }
  });
}
