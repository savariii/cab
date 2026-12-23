// Regression tests for attack rounds 6-10 (worker edit, injection,
// concurrency, API errors, user path). Invented data only.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest } from "../src/worker.js";
import { TelegramClient } from "../src/telegram.js";
import { escapeHtml } from "../src/security.js";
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
    DB: db, BOT_TOKEN: "123456:fake-bot-token-value",
    WEBHOOK_SECRET: "fake-webhook-secret-123456",
    SETUP_CODE: "fake-setup-code-1234567890",
    CF_API_TOKEN: "fake-cf-token", CF_ACCOUNT_ID: ACCT, ...overrides,
  };
}
function makeFetch(state = {}) {
  const tg = [], cf = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url), method = init.method ?? "GET";
    if (u.startsWith("https://api.telegram.org/")) {
      const name = u.split("/").pop();
      let payload = {};
      if (init.body && !(init.body instanceof FormData)) payload = JSON.parse(init.body);
      tg.push({ method: name, payload });
      return jr(200, { ok: true, result: {} });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      cf.push({ url: u, method, body: init.body });
      const p = new URL(u).pathname;
      const R = (result, extra = {}) => jr(200, { success: true, result, ...extra });
      if (/\/workers\/scripts$/.test(p)) return R([{ id: "alpha-worker" }, { id: "cab" }]);
      if (/\/workers\/scripts\/[^/]+\/settings$/.test(p)) {
        if (state.emptySettings) return R({ compatibility_date: "2025-01-01", bindings: [] });
        return R({ compatibility_date: "2025-01-01", bindings: [
          { type: "plain_text", name: "MODE", text: "prod" },
          { type: "secret_text", name: "MY_SECRET" }] });
      }
      if (/\/workers\/scripts\/[^/]+\/secrets$/.test(p)) return R({});
      if (/\/workers\/scripts\/[^/]+\/subdomain$/.test(p)) return R({ enabled: true });
      if (p.endsWith("/workers/subdomain")) return R({ subdomain: "fake-sub" });
      if (/\/zones$/.test(p)) return R([{ id: ZONE, name: "example.invalid", status: "active" }], { result_info: { total_count: 1 } });
      if (/\/dns_records$/.test(p) && method === "GET") return R([], { result_info: { total_count: 0 } });
      if (/\/dns_records$/.test(p)) return R({ id: "22222222222222222222222222222222" });
      if (new RegExp(`/accounts/${ACCT}$`).test(p)) return R({ name: "Fake", type: "standard" });
      return jr(404, { success: false, errors: [{ message: "fake" }] });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, tg, cf };
}
let upd = 40000;
const msg = (text, from = OWNER, id = ++upd) => ({ update_id: id, message: {
  message_id: 10, from: { id: from }, chat: { id: from, type: "private" }, text } });
const cb = (data, from = OWNER, id = ++upd) => ({ update_id: id, callback_query: {
  id: "cb1", from: { id: from }, data,
  message: { message_id: 20, chat: { id: from, type: "private" } } } });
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

// R7-4: a token-shaped SECRET value inside its own flow is accepted.
test("r7: secret value shaped like a token reaches Cloudflare", async () => {
  const db = claimedDb({ sel: JSON.stringify({ worker: "alpha-worker" }) });
  const env = makeEnv(db);
  const { fetchImpl, cf } = makeFetch();
  await post(env, fetchImpl, cb("v1:wsecadd"));
  await post(env, fetchImpl, msg("NEW_SECRET"));
  await post(env, fetchImpl, msg("sk_live_1234567890abcdefghij"));
  assert.ok(cf.some((c) => c.method === "PUT" && c.url.includes("/secrets")),
    "secret PUT must happen");
});

// R10-3: /menu inside a flow cancels instead of being stored.
test("r10: escape command inside flow is not stored as value", async () => {
  const db = claimedDb({ sel: JSON.stringify({ worker: "alpha-worker", varName: "MODE" }) });
  const env = makeEnv(db);
  const { fetchImpl, tg, cf } = makeFetch();
  await post(env, fetchImpl, cb("v1:wvaredit"));
  await post(env, fetchImpl, msg("/menu"));
  assert.ok(!cf.some((c) => c.method === "PATCH"));
  assert.match(tgText(tg), /منوی اصلی/);
  assert.equal(db.settings.has("flow"), false);
});

// R10-1: expired confirm tap shows a screen, executes nothing.
test("r10: stale confirm tap gets a visible screen", async () => {
  const db = claimedDb({ sel: JSON.stringify({ worker: "alpha-worker", varName: "MODE" }) });
  const env = makeEnv(db);
  const { fetchImpl, tg, cf } = makeFetch();
  await post(env, fetchImpl, cb("v1:wvardelok"));
  assert.ok(tg.length > 0);
  assert.match(tgText(tg), /فرصت تأیید/);
  assert.ok(!cf.some((c) => c.method === "PATCH"));
});

// R9-1: Telegram 200 with broken body is not success.
test("r9: malformed telegram 200 returns false", async () => {
  const bad = new TelegramClient({ token: "123456:fake",
    fetchImpl: async () => ({ ok: true, status: 200, clone() { return this; },
      async json() { return {}; } }) });
  assert.equal(await bad.deleteMessage(1, 2), false);
  const badDoc = new TelegramClient({ token: "123456:fake",
    fetchImpl: async () => ({ ok: true, status: 200, clone() { return this; },
      async json() { return { ok: false }; } }) });
  assert.equal(await badDoc.sendDocument(1, "f.txt", "x"), false);
});

// R7-3: bidi/control stripped from escaped display values.
test("r7: escapeHtml strips bidi overrides and controls", () => {
  const out = escapeHtml("safe\u202Eevil\n✅\u0007x");
  assert.ok(!out.includes("\u202E") && !out.includes("\u0007"));
});

// R6-1: empty settings read refuses var mutation (binding-loss guard).
test("r6: empty bindings read refuses PATCH", async () => {
  const db = claimedDb({ sel: JSON.stringify({ worker: "alpha-worker", varName: "MODE" }) });
  const env = makeEnv(db);
  const { fetchImpl, cf } = makeFetch({ emptySettings: true });
  await post(env, fetchImpl, cb("v1:wvaredit"));
  await post(env, fetchImpl, msg("staging"));
  assert.ok(!cf.some((c) => c.method === "PATCH"));
});
