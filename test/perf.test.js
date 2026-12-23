// Performance regression tests: settings bundle in one D1 query,
// parallel dedupe/rate/answer gate, account-subdomain cache, audit
// via waitUntil. All data invented, APIs mocked.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;

function jsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300, status,
    async json() { return body; },
    async text() { return JSON.stringify(body); },
    clone() { return this; },
  };
}

function makeFetch() {
  const telegramCalls = [];
  const cfCalls = [];
  const routes = [
    [/\/workers\/subdomain$/, { result: { subdomain: "fakeacct" } }],
    [/\/workers\/scripts$/, { result: [
      { id: "alpha-worker", created_on: "2026-01-01", modified_on: "2026-01-02" },
    ] }],
    [/\/workers\/scripts\/[^/]+\/settings$/, { result: { compatibility_date: "2025-01-01", bindings: [] } }],
    [/\/workers\/scripts\/[^/]+\/subdomain$/, { result: { enabled: true } }],
    [/\/workers\/routes$/, { result: [] }],
    [/\/accounts\/[a-f0-9]+$/, { result: { name: "Fake", type: "standard" } }],
  ];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      telegramCalls.push({ method: u.split("/").pop(), payload: JSON.parse(init.body) });
      return jsonResponse(200, { ok: true, result: {} });
    }
    cfCalls.push(u);
    for (const [pattern, body] of routes) {
      if (pattern.test(u)) return jsonResponse(200, { success: true, ...body });
    }
    return jsonResponse(404, { success: false, errors: [{ message: "fake" }] });
  };
  return { fetchImpl, telegramCalls, cfCalls };
}

// Wrap FakeD1 counting statements by shape.
function countingDb(db, counts) {
  return {
    prepare(sql) {
      const normalized = sql.replace(/\s+/g, " ").trim();
      counts.push(normalized);
      const stmt = db.prepare(sql);
      const wrapped = {
        bind(...a) { stmt.bind(...a); return wrapped; },
        first: () => stmt.first(),
        all: () => stmt.all(),
        run: () => stmt.run(),
      };
      return wrapped;
    },
  };
}

let upd = 7000;
const msg = (text) => ({ update_id: ++upd, message: {
  message_id: 10, from: { id: OWNER }, chat: { id: OWNER, type: "private" }, text } });
const cb = (data) => ({ update_id: ++upd, callback_query: {
  id: "cb", from: { id: OWNER }, data,
  message: { message_id: 20, chat: { id: OWNER, type: "private" } } } });

async function setup() {
  const rawDb = new FakeD1();
  const counts = [];
  const env = {
    DB: countingDb(rawDb, counts),
    BOT_TOKEN: "fake-bot-token", WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456",
    CF_API_TOKEN: "fake-cf-token", CF_ACCOUNT_ID: "c".repeat(32),
  };
  const mock = makeFetch();
  let nowMs = 1_700_000_000_000;
  const post = (update, deps = {}) => handleRequest(
    new Request("https://cab.example.invalid/webhook", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-telegram-bot-api-secret-token": "fake-webhook-secret" },
      body: JSON.stringify(update),
    }), env, { fetchImpl: mock.fetchImpl, now: () => nowMs, ...deps });
  await post(msg(env.SETUP_CODE));
  mock.telegramCalls.length = 0;
  mock.cfCalls.length = 0;
  counts.length = 0;
  return { env, rawDb, counts, post, advance: (ms) => { nowMs += ms; }, ...mock };
}

test("menu callback reads settings in one bundle query, no per-key reads", async () => {
  const { counts, post } = await setup();
  await post(cb("v1:menu"));
  const bundle = counts.filter((s) => s.startsWith("SELECT key, value FROM settings"));
  const single = counts.filter((s) => s === "SELECT value FROM settings WHERE key = ?");
  assert.equal(bundle.length, 1);
  assert.equal(single.length, 0);
  // bundle + dedupe + rate + one multi-delete + audit
  assert.ok(counts.length <= 6, `expected <=6 D1 statements, got ${counts.length}: ${counts}`);
});

test("account subdomain is cached: second worker detail skips the CF call", async () => {
  const { cfCalls, post, advance, rawDb } = await setup();
  await post(cb("v1:wk:0"));
  const subdomainCalls = () =>
    cfCalls.filter((u) => /\/workers\/subdomain$/.test(u)).length;
  assert.equal(subdomainCalls(), 1);
  assert.ok([...rawDb.settings.keys()].some((k) => k.startsWith("acct_subdomain:")));
  await post(cb("v1:wk:0"));
  assert.equal(subdomainCalls(), 1, "cached within the hour");
  advance(61 * 60 * 1000);
  await post(cb("v1:wk:0"));
  assert.equal(subdomainCalls(), 2, "refetched after TTL");
});

test("audit runs via waitUntil when available, still recorded", async () => {
  const { rawDb, post } = await setup();
  const pending = [];
  const before = rawDb.auditRows.length;
  await post(cb("v1:status"), { waitUntil: (p) => pending.push(p) });
  assert.equal(pending.length, 1);
  await Promise.all(pending);
  assert.equal(rawDb.auditRows.length, before + 1);
  assert.equal(rawDb.auditRows.at(-1).action, "status");
});

test("answer, dedupe and rate run in parallel on callbacks", async () => {
  const { env, fetchImpl } = await setup();
  // Delay the rate-limit statement; the Telegram answer must still
  // fire before it completes (previously strictly sequential).
  const order = [];
  const slowDb = {
    prepare(sql) {
      const stmt = env.DB.prepare(sql);
      const isRate = sql.includes("rate_limits");
      const wrapped = {
        bind(...a) { stmt.bind(...a); return wrapped; },
        first: async () => {
          if (isRate) {
            order.push("rate-start");
            await new Promise((r) => setTimeout(r, 30));
            order.push("rate-end");
          }
          return stmt.first();
        },
        all: () => stmt.all(),
        run: () => stmt.run(),
      };
      return wrapped;
    },
  };
  const slowFetch = async (url, init) => {
    if (String(url).includes("answerCallbackQuery")) order.push("answer");
    return fetchImpl(url, init);
  };
  await handleRequest(new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-telegram-bot-api-secret-token": "fake-webhook-secret" },
    body: JSON.stringify(cb("v1:menu")),
  }), { ...env, DB: slowDb }, { fetchImpl: slowFetch, now: () => 1_700_000_000_000 });
  assert.ok(order.indexOf("answer") < order.indexOf("rate-end"),
    `answer must not wait for rate limit: ${order}`);
});
