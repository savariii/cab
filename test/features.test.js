// Feature tests: bot settings (usage alert, health, daily report),
// backup/restore, read-only lock, fixed commands, setup page.
// All data invented; Telegram + Cloudflare mocked at fetch boundary.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest, handleScheduled } from "../src/worker.js";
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
    async arrayBuffer() {
      return new TextEncoder().encode(typeof body === "string" ? body : JSON.stringify(body)).buffer;
    },
  };
}

function makeEnv(db, overrides = {}) {
  return {
    DB: db,
    BOT_TOKEN: "123456:fake-bot-token-abcdefghij",
    WEBHOOK_SECRET: "fake-webhook-secret-123456",
    SETUP_CODE: "fake-setup-code-1234567890",
    CF_API_TOKEN: "fake-cf-token",
    CF_ACCOUNT_ID: ACCT,
    ...overrides,
  };
}

function makeFetch(state = {}) {
  const tg = [];
  const cf = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    const method = init.method ?? "GET";
    if (u.startsWith("https://api.telegram.org/file/")) {
      return jr(200, state.restoreFile ?? "{}");
    }
    if (u.startsWith("https://api.telegram.org/")) {
      const name = u.split("/").pop();
      let payload = {};
      if (init.body instanceof FormData) {
        payload = { caption: init.body.get("caption") };
        const doc = init.body.get("document");
        payload.filename = doc?.name;
        payload.content = doc ? await doc.text() : "";
      } else if (init.body) {
        payload = JSON.parse(init.body);
      }
      tg.push({ method: name, payload });
      if (name === "getFile") return jr(200, { ok: true, result: { file_path: "docs/backup.json" } });
      return jr(200, { ok: true, result: {} });
    }
    if (u.includes(".workers.dev")) {
      return jr(state.healthStatus ?? 200, "ok");
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      cf.push({ url: u, method, body: init.body });
      const p = new URL(u).pathname;
      const R = (result, extra = {}) => jr(200, { success: true, result, ...extra });
      if (p.endsWith("/graphql")) {
        return jr(200, { data: { viewer: { accounts: [
          { workersInvocationsAdaptive: [{ sum: { requests: state.requests ?? 85000 } }] },
        ] } } });
      }
      if (/\/workers\/scripts$/.test(p)) return R([{ id: "fake-worker" }, { id: "cab" }]);
      if (/\/workers\/scripts\/[^/]+\/settings$/.test(p)) {
        if (method === "PATCH") return R({});
        return R({ compatibility_date: "2025-01-01", bindings: [
          { type: "plain_text", name: "MODE", text: "prod" },
          { type: "secret_text", name: "MY_SECRET" },
        ] });
      }
      if (/\/workers\/scripts\/[^/]+\/subdomain$/.test(p)) return R({ enabled: true });
      if (p.endsWith("/workers/subdomain")) return R({ subdomain: "fake-sub" });
      if (/\/zones$/.test(p)) {
        return R([{ id: ZONE, name: "example.invalid", status: "active" }],
          { result_info: { total_count: 1 } });
      }
      if (/\/dns_records$/.test(p)) {
        if (method === "POST") return R({ id: "rec-new" });
        return R(state.dns ?? [
          { id: "rec1", type: "A", name: "example.invalid", content: "192.0.2.10", proxied: true, ttl: 1 },
        ], { result_info: { total_count: 1 } });
      }
      if (new RegExp(`/accounts/${ACCT}$`).test(p)) return R({ name: "Fake", type: "standard" });
      return jr(404, { success: false, errors: [{ message: "fake" }] });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, tg, cf };
}

let upd = 5000;
function msg(text, extra = {}) {
  return {
    update_id: ++upd,
    message: {
      message_id: 10, from: { id: OWNER },
      chat: { id: OWNER, type: "private" }, text, ...extra,
    },
  };
}
function cb(data) {
  return {
    update_id: ++upd,
    callback_query: {
      id: "cb1", from: { id: OWNER }, data,
      message: { message_id: 20, chat: { id: OWNER, type: "private" } },
    },
  };
}
async function post(env, fetchImpl, update, nowMs) {
  return handleRequest(new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-telegram-bot-api-secret-token": env.WEBHOOK_SECRET,
    },
    body: JSON.stringify(update),
  }), env, { fetchImpl, now: () => nowMs ?? Date.now() });
}
function claimedDb() {
  const db = new FakeD1();
  db.settings.set("owner_id", String(OWNER));
  return db;
}
const tgText = (tg) => tg.map((c) => JSON.stringify(c.payload)).join("\n");

test("fixed commands register once on /start, fa and en", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, msg("/start"));
  const regs = tg.filter((c) => c.method === "setMyCommands");
  assert.equal(regs.length, 3);
  assert.ok(regs.some((c) => c.payload.language_code === "fa" &&
    c.payload.commands.some((x) => x.command === "lock")));
  assert.ok(regs.some((c) => c.payload.language_code === "en" &&
    c.payload.commands.some((x) => x.command === "backup")));
  await post(env, fetchImpl, msg("/start"));
  assert.equal(tg.filter((c) => c.method === "setMyCommands").length, 3);
});

test("read-only lock blocks writes and raw API, unlock needs confirm", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg, cf } = makeFetch();
  await post(env, fetchImpl, msg("/lock"));
  assert.equal(db.settings.get("readonly_lock"), "on");
  // A write callback (worker subdomain toggle) must not reach CF.
  db.settings.set("sel", JSON.stringify({ worker: "fake-worker" }));
  await post(env, fetchImpl, cb("v1:wsub"));
  assert.ok(!cf.some((c) => c.method === "POST" && c.url.includes("/subdomain")));
  assert.match(tgText(tg), /قفل فقط‌خواندنی روشن است/);
  // Raw API write is blocked too.
  db.settings.set("raw_api", "on");
  await post(env, fetchImpl, cb("v1:rawgo"));
  await post(env, fetchImpl, msg(`DELETE /accounts/${ACCT}/workers/scripts/fake-worker`));
  assert.ok(!cf.some((c) => c.method === "DELETE"));
  // Unlock: ask, then confirm button.
  await post(env, fetchImpl, msg("/unlock"));
  assert.equal(db.settings.get("readonly_lock"), "on");
  await post(env, fetchImpl, cb("v1:lockoffok"));
  assert.equal(db.settings.get("readonly_lock"), undefined);
});

test("backup file has vars and DNS, never tokens or secrets", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, cb("v1:backupgo"));
  const doc = tg.find((c) => c.method === "sendDocument");
  assert.ok(doc, "backup document sent");
  assert.match(doc.payload.filename, /^cab-backup-.*\.json$/);
  const data = JSON.parse(doc.payload.content);
  assert.equal(data.app, "cab-backup");
  assert.equal(data.workers[0].vars.MODE, "prod");
  assert.equal(data.zones[0].records[0].content, "192.0.2.10");
  assert.ok(!doc.payload.content.includes("fake-cf-token"));
  assert.ok(!doc.payload.content.includes("MY_SECRET"));
  assert.ok(!doc.payload.content.includes("tokenEnc"));
});

test("restore confirms first, creates missing DNS, skips duplicates", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const backup = {
    app: "cab-backup", version: 1,
    settings: { language: "fa", dailyHour: 9 },
    workers: [{ name: "fake-worker", vars: { MODE: "restored" } },
              { name: "cab", vars: { EVIL: "x" } }],
    zones: [{ id: ZONE, name: "example.invalid", records: [
      { type: "A", name: "example.invalid", content: "192.0.2.10", proxied: true, ttl: 1 },
      { type: "TXT", name: "example.invalid", content: "hello", proxied: false, ttl: 1 },
    ] }],
  };
  const { fetchImpl, tg, cf } = makeFetch({ restoreFile: JSON.stringify(backup) });
  await post(env, fetchImpl, cb("v1:restore"));
  await post(env, fetchImpl, msg("", {
    document: { file_id: "f1", file_name: "cab-backup.json", file_size: 500 },
  }));
  assert.match(tgText(tg), /بازگردانی انجام شود/);
  assert.ok(!cf.some((c) => c.method === "POST" && c.url.includes("dns_records")),
    "nothing written before confirm");
  await post(env, fetchImpl, cb("v1:restoreok"));
  const posts = cf.filter((c) => c.method === "POST" && c.url.includes("dns_records"));
  assert.equal(posts.length, 1, "only the missing record is created");
  assert.ok(cf.some((c) => c.method === "PATCH" && c.url.includes("fake-worker/settings")));
  assert.ok(!cf.some((c) => c.url.includes("scripts/cab/settings")),
    "CAB itself is never restored into");
  assert.match(tgText(tg), /بازگردانی تمام شد/);
});

test("settings page toggles alerts and cycles the report hour", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, msg("/settings"));
  assert.match(tgText(tg), /تنظیمات ربات/);
  await post(env, fetchImpl, cb("v1:featusage"));
  assert.equal(db.settings.get("feat_usage_alert"), "on");
  await post(env, fetchImpl, cb("v1:feathour"));
  assert.equal(db.settings.get("daily_hour"), "9");
});

test("cron: usage alert once per threshold, health transition, daily once", async () => {
  const db = claimedDb();
  db.settings.set("feat_usage_alert", "on");
  db.settings.set("feat_health", "on");
  db.settings.set("feat_daily", "on");
  db.settings.set("daily_hour", "8");
  const env = makeEnv(db);
  // 2026-01-01 04:30 UTC = 08:00 Tehran.
  const nowMs = Date.UTC(2026, 0, 1, 4, 30);
  const state = { requests: 85000, healthStatus: 200 };
  const first = makeFetch(state);
  await handleScheduled(env, { fetchImpl: first.fetchImpl, now: () => nowMs });
  assert.match(tgText(first.tg), /هشدار مصرف/);
  assert.match(tgText(first.tg), /گزارش روزانه/);
  assert.ok(!tgText(first.tg).includes("خرابی ورکر"), "first sight is baseline");
  // Same hour again: no repeats.
  const second = makeFetch(state);
  await handleScheduled(env, { fetchImpl: second.fetchImpl, now: () => nowMs });
  assert.ok(!tgText(second.tg).includes("هشدار مصرف"));
  assert.ok(!tgText(second.tg).includes("گزارش روزانه"));
  // Worker goes down: one transition alert.
  state.healthStatus = 503;
  const third = makeFetch(state);
  await handleScheduled(env, { fetchImpl: third.fetchImpl, now: () => nowMs + 3600000 });
  assert.match(tgText(third.tg), /خرابی ورکر/);
});

test("setup page: wrong code rejected, right code locks and hooks", async () => {
  const db = new FakeD1();
  const env = makeEnv(db, { BOT_TOKEN: "" });
  const { fetchImpl, tg } = makeFetch();
  const get = await handleRequest(
    new Request("https://cab.example.invalid/setup"), env, { fetchImpl });
  assert.equal(get.status, 200);
  assert.match(await get.text(), /CAB setup/);
  const form = (code) => new Request("https://cab.example.invalid/setup", {
    method: "POST",
    body: new URLSearchParams({
      bot_token: "123456:fake-bot-token-abcdefghij", setup_code: code,
    }),
  });
  const wrong = await handleRequest(form("wrong-code-wrong-code"), env, { fetchImpl });
  assert.equal(wrong.status, 403);
  assert.equal(db.settings.get("setup_done"), undefined);
  const right = await handleRequest(form(env.SETUP_CODE), env, { fetchImpl });
  assert.equal(right.status, 200);
  assert.equal(db.settings.get("setup_done"), "1");
  assert.ok(tg.some((c) => c.method === "setWebhook" &&
    c.payload.url === "https://cab.example.invalid/webhook"));
  const stored = db.settings.get("setup_bot_token_enc");
  assert.ok(stored && !stored.includes("fake-bot-token"), "token stored encrypted");
  const after = await handleRequest(
    new Request("https://cab.example.invalid/setup"), env, { fetchImpl });
  assert.equal(after.status, 404, "setup page locks forever");
});

test("setup page: already-claimed instance keeps no live setup door", async () => {
  const db = new FakeD1();
  db.settings.set("owner_id", String(OWNER));
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  const get = await handleRequest(
    new Request("https://cab.example.invalid/setup"), env, { fetchImpl });
  assert.equal(get.status, 404, "claimed instance: setup page is gone");
  const post = await handleRequest(new Request(
    "https://cab.example.invalid/setup", {
      method: "POST",
      body: new URLSearchParams({
        bot_token: "123456:fake-bot-token-abcdefghij",
        setup_code: env.SETUP_CODE,
      }),
    }), env, { fetchImpl });
  assert.equal(post.status, 404, "even the right code cannot reopen setup");
  assert.equal(db.settings.get("setup_done"), undefined);
  assert.equal(db.settings.get("setup_bot_token_enc"), undefined);
  assert.ok(!tg.some((c) => c.method === "setWebhook"),
    "no webhook is touched on a claimed instance");
});
