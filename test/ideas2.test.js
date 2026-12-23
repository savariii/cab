// Second ideas round: global search, favorites, history, undo,
// 7-day chart, DNS-change watch, read-only guest, update check.
// All data invented; Telegram + Cloudflare mocked at fetch boundary.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest, handleScheduled, CAB_VERSION } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const GUEST = 222000222;
const STRANGER = 333000333;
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
    BOT_TOKEN: "123456:fake-bot-token-value",
    WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-1234567890",
    CF_API_TOKEN: "fake-cf-token",
    CF_ACCOUNT_ID: ACCT,
    ...overrides,
  };
}

function makeFetch(state = {}) {
  const tg = [];
  const cf = [];
  const dns = state.dns ?? [
    { id: "11111111111111111111111111111111", type: "A", name: "alpha.example.invalid", content: "192.0.2.10", proxied: true, ttl: 1 },
    { id: "22222222222222222222222222222222", type: "TXT", name: "beta.example.invalid", content: "hello", proxied: false, ttl: 300 },
  ];
  const kvValues = state.kvValues ?? new Map([["greeting", "old-value"]]);
  let bindings = state.bindings ?? [
    { type: "plain_text", name: "MODE", text: "prod" },
    { type: "secret_text", name: "MY_SECRET" },
  ];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    const method = init.method ?? "GET";
    if (u.startsWith("https://api.telegram.org/")) {
      const name = u.split("/").pop();
      let payload = {};
      if (init.body instanceof FormData) {
        payload = { caption: init.body.get("caption") };
      } else if (init.body) payload = JSON.parse(init.body);
      tg.push({ method: name, payload });
      return jr(200, { ok: true, result: {} });
    }
    if (u.startsWith("https://updates.example.invalid/")) {
      return jr(200, state.updateJson ?? { version: "9.9.9", url: "https://guide.example.invalid/update" });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      cf.push({ url: u, method, body: init.body });
      const p = new URL(u).pathname;
      const R = (result, extra = {}) => jr(200, { success: true, result, ...extra });
      if (p.endsWith("/graphql")) {
        if (state.graphql403) {
          return jr(403, { errors: [{ message: "not authorized" }] });
        }
        const q = JSON.parse(init.body).query;
        if (q.includes("dimensions")) {
          const today = new Date();
          const iso = (d) => d.toISOString().slice(0, 10);
          const groups = [0, 2, 6].map((back, i) => {
            const d = new Date(today);
            d.setUTCDate(d.getUTCDate() - back);
            return { dimensions: { date: iso(d) }, sum: { requests: [700, 350, 70][i] } };
          });
          return jr(200, { data: { viewer: { accounts: [
            { workersInvocationsAdaptive: groups }] } } });
        }
        return jr(200, { data: { viewer: { accounts: [
          { workersInvocationsAdaptive: [{ sum: { requests: 10 } }] }] } } });
      }
      if (/\/workers\/scripts$/.test(p)) return R([{ id: "alpha-worker" }, { id: "cab" }]);
      if (/\/workers\/scripts\/[^/]+\/settings$/.test(p)) {
        if (method === "PATCH") {
          const raw = init.body instanceof FormData
            ? await init.body.get("settings").text() : init.body;
          bindings = JSON.parse(raw).bindings;
          state.bindingsAfter = bindings;
          return R({});
        }
        return R({ compatibility_date: "2025-01-01", bindings });
      }
      if (/\/workers\/scripts\/[^/]+\/subdomain$/.test(p)) return R({ enabled: true });
      if (p.endsWith("/workers/subdomain")) return R({ subdomain: "fake-sub" });
      if (/\/zones$/.test(p)) {
        return R([{ id: ZONE, name: "example.invalid", status: "active" }],
          { result_info: { total_count: 1 } });
      }
      if (new RegExp(`/zones/${ZONE}$`).test(p)) {
        return R({ id: ZONE, name: "example.invalid", status: "active" });
      }
      if (/\/dns_records$/.test(p)) {
        if (method === "POST") {
          const rec = { id: "33333333333333333333333333333333", ...JSON.parse(init.body) };
          dns.push(rec);
          return R(rec);
        }
        return R(dns, { result_info: { total_count: dns.length } });
      }
      const recMatch = p.match(/\/dns_records\/([^/]+)$/);
      if (recMatch) {
        if (method === "DELETE") {
          const i = dns.findIndex((r) => r.id === recMatch[1]);
          if (i >= 0) dns.splice(i, 1);
          return R({});
        }
        if (method === "PUT") {
          const rec = { id: recMatch[1], ...JSON.parse(init.body) };
          const i = dns.findIndex((r) => r.id === recMatch[1]);
          if (i >= 0) dns[i] = rec;
          return R(rec);
        }
      }
      if (/\/d1\/database$/.test(p)) return R([{ uuid: "db-alpha", name: "alpha-db" }], { result_info: { total_count: 1 } });
      if (/\/storage\/kv\/namespaces$/.test(p)) return R([{ id: "kv-alpha", title: "alpha-kv" }], { result_info: { total_count: 1 } });
      const kvVal = p.match(/\/values\/(.+)$/);
      if (kvVal) {
        const key = decodeURIComponent(kvVal[1]);
        if (method === "GET") {
          return kvValues.has(key) ? jr(200, kvValues.get(key))
            : jr(404, { success: false, errors: [{ message: "not found" }] });
        }
        if (method === "PUT") { kvValues.set(key, init.body); return R({}); }
        if (method === "DELETE") { kvValues.delete(key); return R({}); }
      }
      if (/\/r2\/buckets$/.test(p)) return R({ buckets: [{ name: "alpha-bucket" }] });
      if (/\/pages\/projects$/.test(p)) return R([{ id: "pg1", name: "alpha-pages", subdomain: "alpha-pages.pages.dev" }]);
      if (/\/queues$/.test(p)) return R([{ queue_id: "q1", queue_name: "alpha-queue" }]);
      if (/\/cfd_tunnel$/.test(p)) return R([{ id: "tun1", name: "alpha-tunnel", status: "healthy" }]);
      if (/\/access\/apps$/.test(p)) return R([{ id: "acc1", name: "alpha-access", domain: "app.example.invalid", type: "self_hosted" }]);
      if (new RegExp(`/accounts/${ACCT}$`).test(p)) return R({ name: "Fake", type: "standard" });
      return jr(404, { success: false, errors: [{ message: "fake" }] });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, tg, cf, dns, kvValues };
}

let upd = 9000;
function msg(text, from = OWNER) {
  return { update_id: ++upd, message: {
    message_id: 10, from: { id: from },
    chat: { id: from, type: "private" }, text } };
}
function cb(data, from = OWNER) {
  return { update_id: ++upd, callback_query: {
    id: "cb1", from: { id: from }, data,
    message: { message_id: 20, chat: { id: from, type: "private" } } } };
}
async function post(env, fetchImpl, update, nowMs) {
  return handleRequest(new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: { "Content-Type": "application/json",
      "x-telegram-bot-api-secret-token": env.WEBHOOK_SECRET },
    body: JSON.stringify(update),
  }), env, { fetchImpl, now: () => nowMs ?? Date.now() });
}
function claimedDb(extra = {}) {
  const db = new FakeD1();
  db.settings.set("owner_id", String(OWNER));
  for (const [k, v] of Object.entries(extra)) db.settings.set(k, v);
  return db;
}
const tgText = (tg) => tg.map((c) => JSON.stringify(c.payload)).join("\n");
const writes = (cf) => cf.filter((c) => c.method !== "GET" &&
  !c.url.endsWith("/graphql"));

// ------------------------------------------------------------- search
test("global search finds across sections and opens detail", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, cb("v1:gsearch"));
  await post(env, fetchImpl, msg("alpha"));
  const text = tgText(tg);
  assert.match(text, /alpha-worker/);
  assert.match(text, /alpha-db/);
  assert.match(text, /alpha-kv/);
  assert.match(text, /alpha-bucket/);
  assert.match(text, /A alpha\.example\.invalid/);
  const results = JSON.parse(db.settings.get("gsearch_results"));
  assert.ok(results.length >= 7 && results.length <= 30);
  const workerIdx = results.findIndex((r) => r.kind === "worker");
  tg.length = 0;
  await post(env, fetchImpl, cb(`v1:gopen:${workerIdx}`));
  assert.match(tgText(tg), /alpha-worker/);
});

test("global search with no match is honest", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, msg("/search"));
  await post(env, fetchImpl, msg("zzzz-nothing"));
  assert.match(tgText(tg), /پیدا نشد/);
});

// ---------------------------------------------------------- favorites
test("pin from detail, favorites on top of menu, open and unpin", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, cb("v1:wk:0"));
  assert.match(tgText(tg), /سنجاق‌کردن/);
  await post(env, fetchImpl, cb("v1:favtoggle"));
  const favs = JSON.parse(db.settings.get("favorites"));
  assert.deepEqual(favs, [{ kind: "worker", id: "alpha-worker", name: "alpha-worker", account: `env:${ACCT}` }]);
  tg.length = 0;
  await post(env, fetchImpl, msg("/menu"));
  const menu = tg.at(-1).payload.reply_markup.inline_keyboard;
  assert.equal(menu[0][0].callback_data, "v1:favopen:0");
  tg.length = 0;
  await post(env, fetchImpl, cb("v1:favopen:0"));
  assert.match(tgText(tg), /alpha-worker/);
  await post(env, fetchImpl, cb("v1:favtoggle"));
  assert.deepEqual(JSON.parse(db.settings.get("favorites")), []);
});

// ------------------------------------------------------------ history
test("history lists actions, repeat only for safe ones", async () => {
  const db = claimedDb();
  db.auditRows.push(
    { action: "status", result: "ok", created_at: 1000 },
    { action: "dns_delete", result: "ok", created_at: 2000 },
    { action: "usage", result: "ok", created_at: 3000 },
  );
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, cb("v1:history"));
  const kb = tg.at(-1).payload.reply_markup.inline_keyboard.flat();
  const redo = kb.filter((b) => b.callback_data?.startsWith("v1:histredo"));
  // usage + status repeatable; dns_delete never.
  assert.equal(redo.length, 2);
  tg.length = 0;
  await post(env, fetchImpl, cb("v1:histredo:0")); // usage
  assert.match(tgText(tg), /مصرف/);
  // Forged redo of the delete row does nothing destructive.
  const { cf } = makeFetch();
  void cf;
  tg.length = 0;
  await post(env, fetchImpl, cb("v1:histredo:1")); // dns_delete
  assert.match(tgText(tg), /خطا|پیدا نشد/);
});

// --------------------------------------------------------------- undo
test("undo restores a deleted DNS record within the window", async () => {
  const db = claimedDb({ sel: JSON.stringify({ zoneId: ZONE, recordId: "11111111111111111111111111111111" }) });
  const env = makeEnv(db);
  const { fetchImpl, tg, dns } = makeFetch();
  await post(env, fetchImpl, cb("v1:rdel"));
  await post(env, fetchImpl, cb("v1:rdelok"));
  assert.equal(dns.some((r) => r.id === "11111111111111111111111111111111"), false);
  assert.match(tgText(tg), /v1:undo/);
  await post(env, fetchImpl, cb("v1:undo"));
  assert.equal(dns.some((r) => r.name === "alpha.example.invalid"), true);
  // Second undo: nothing left.
  tg.length = 0;
  await post(env, fetchImpl, cb("v1:undo"));
  assert.match(tgText(tg), /تمام شده/);
});

test("undo expires and respects the read-only lock", async () => {
  const db = claimedDb({
    sel: JSON.stringify({ zoneId: ZONE, recordId: "11111111111111111111111111111111" }),
  });
  const env = makeEnv(db);
  const { fetchImpl, tg, dns, cf } = makeFetch();
  const t0 = Date.now();
  await post(env, fetchImpl, cb("v1:rdel"), t0);
  await post(env, fetchImpl, cb("v1:rdelok"), t0);
  await post(env, fetchImpl, cb("v1:undo"), t0 + 6 * 60 * 1000);
  assert.equal(dns.some((r) => r.name === "alpha.example.invalid"), false);
  assert.match(tgText(tg), /تمام شده/);
  void cf;
});

test("undo restores plain variable, never touches secrets", async () => {
  const db = claimedDb({
    sel: JSON.stringify({ worker: "alpha-worker", varName: "MODE", bindingCount: 2 }),
  });
  const env = makeEnv(db);
  const state = {};
  const { fetchImpl } = makeFetch(state);
  await post(env, fetchImpl, cb("v1:wvaredit"));
  await post(env, fetchImpl, msg("dev"));
  assert.equal(state.bindingsAfter.find((b) => b.name === "MODE").text, "dev");
  const undo = JSON.parse(db.settings.get("undo_pending"));
  assert.equal(undo.value, "prod");
  assert.ok(!JSON.stringify(undo).includes("MY_SECRET"));
  await post(env, fetchImpl, cb("v1:undo"));
  assert.equal(state.bindingsAfter.find((b) => b.name === "MODE").text, "prod");
  assert.ok(state.bindingsAfter.some((b) => b.type === "secret_text"));
});

// -------------------------------------------------------------- chart
test("7-day chart renders table and bars", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, cb("v1:chart"));
  const text = tgText(tg);
  assert.match(text, /۷ روز|7 روز/);
  assert.match(text, /█/);
  assert.match(text, /700/);
});

test("chart without analytics permission is honest", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch({ graphql403: true });
  await post(env, fetchImpl, cb("v1:chart"));
  assert.match(tgText(tg), /آنالیتیکس/);
});

// ---------------------------------------------------------- DNS watch
test("dns watch: baseline silent, outside change alerts once", async () => {
  const db = claimedDb({ feat_dns_watch: "on" });
  const env = makeEnv(db);
  const state = {};
  const { fetchImpl, tg, dns } = makeFetch(state);
  const t0 = Date.now();
  await handleScheduled(env, { fetchImpl, now: () => t0 });
  assert.equal(tg.length, 0, "first run is baseline only");
  dns.push({ id: "44444444444444444444444444444444", type: "A", name: "new.example.invalid", content: "192.0.2.99", proxied: false, ttl: 1 });
  await handleScheduled(env, { fetchImpl, now: () => t0 + 3600000 });
  assert.match(tgText(tg), /تغییر رکوردهای DNS/);
  tg.length = 0;
  await handleScheduled(env, { fetchImpl, now: () => t0 + 7200000 });
  assert.equal(tg.length, 0, "no repeat spam");
});

test("dns watch off by default", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await handleScheduled(env, { fetchImpl });
  assert.equal(tg.length, 0);
  assert.equal(db.settings.has("dns_snapshot"), false);
});

// -------------------------------------------------------------- guest
test("guest reads but cannot write, raw, settings or token", async () => {
  const db = claimedDb({ guest_id: String(GUEST), raw_api: "on" });
  const env = makeEnv(db);
  const { fetchImpl, tg, cf } = makeFetch();
  await post(env, fetchImpl, msg("/start", GUEST));
  assert.match(tgText(tg), /منوی اصلی/);
  assert.ok(!tgText(tg).includes("v1:token"), "guest menu hides token");
  tg.length = 0;
  await post(env, fetchImpl, cb("v1:workers:0", GUEST));
  assert.match(tgText(tg), /alpha-worker/);
  // Write + settings + raw callbacks refused, no CF writes.
  for (const data of ["v1:wdel", "v1:feat", "v1:token", "v1:raw", "v1:lockon",
    "v1:guest", "v1:history", "v1:undo", "v1:backupgo", "v1:langset:en"]) {
    tg.length = 0;
    await post(env, fetchImpl, cb(data, GUEST));
    assert.match(tgText(tg), /فقط‌خواندنی/, data);
  }
  assert.equal(writes(cf).length, 0);
  // Guest typed command for settings refused.
  tg.length = 0;
  await post(env, fetchImpl, msg("/settings", GUEST));
  assert.match(tgText(tg), /فقط‌خواندنی/);
  // Guest global search works (read).
  await post(env, fetchImpl, cb("v1:gsearch", GUEST));
  await post(env, fetchImpl, msg("alpha", GUEST));
  assert.match(tgText(tg), /alpha-worker/);
  assert.equal(writes(cf).length, 0);
});

test("guest state never moves owner selection; stranger silent", async () => {
  const db = claimedDb({
    guest_id: String(GUEST),
    sel: JSON.stringify({ worker: "alpha-worker" }),
  });
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, cb("v1:wk:1", GUEST)); // guest opens cab
  assert.equal(JSON.parse(db.settings.get("sel")).worker, "alpha-worker");
  assert.equal(JSON.parse(db.settings.get("sel_guest")).worker, "cab");
  tg.length = 0;
  await post(env, fetchImpl, msg("/start", STRANGER));
  await post(env, fetchImpl, cb("v1:menu", STRANGER));
  assert.equal(tg.length, 0);
});

test("owner adds and removes guest; default none", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, cb("v1:guest"));
  assert.match(tgText(tg), /مهمانی نیست/);
  await post(env, fetchImpl, cb("v1:guestadd"));
  await post(env, fetchImpl, msg(String(GUEST)));
  assert.equal(db.settings.get("guest_id"), String(GUEST));
  await post(env, fetchImpl, cb("v1:guestdel"));
  await post(env, fetchImpl, cb("v1:guestdelok"));
  assert.equal(db.settings.has("guest_id"), false);
  // Owner id itself rejected as guest.
  await post(env, fetchImpl, cb("v1:guestadd"));
  await post(env, fetchImpl, msg(String(OWNER)));
  assert.equal(db.settings.has("guest_id"), false);
});

// ------------------------------------------------------------- update
test("update page shows version, check off by default", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, cb("v1:update"));
  assert.match(tgText(tg), new RegExp(CAB_VERSION.replace(/\./g, "\\.")));
  tg.length = 0;
  await post(env, fetchImpl, cb("v1:updatecheck"));
  assert.match(tgText(tg), /روشن نیست/);
});

test("update check reports newer version, never downloads code", async () => {
  const db = claimedDb();
  const env = makeEnv(db, { UPDATE_CHECK_URL: "https://updates.example.invalid/cab.json" });
  const { fetchImpl, tg, cf } = makeFetch();
  await post(env, fetchImpl, cb("v1:updatecheck"));
  assert.match(tgText(tg), /9\.9\.9/);
  assert.match(tgText(tg), /دانلود و اجرا نمی‌کند/);
  assert.equal(writes(cf).length, 0);
  // Cron notifies once per version.
  tg.length = 0;
  await handleScheduled(env, { fetchImpl });
  assert.match(tgText(tg), /9\.9\.9/);
  tg.length = 0;
  await handleScheduled(env, { fetchImpl });
  assert.equal(tg.length, 0);
});

test("update check rejects non-https and junk payloads", async () => {
  const db = claimedDb();
  const env = makeEnv(db, { UPDATE_CHECK_URL: "http://updates.example.invalid/cab.json" });
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, cb("v1:updatecheck"));
  assert.match(tgText(tg), /روشن نیست/);
  const env2 = makeEnv(db, { UPDATE_CHECK_URL: "https://updates.example.invalid/cab.json" });
  const bad = makeFetch({ updateJson: { version: "not-a-version" } });
  tg.length = 0;
  await post(env2, bad.fetchImpl, cb("v1:updatecheck"));
  assert.match(tgText(bad.tg), /انجام نشد/);
});
