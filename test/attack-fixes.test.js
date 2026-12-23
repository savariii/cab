// Regression tests for the phase-1 adversarial attack round.
// Each test names the finding it pins; every one fails on the
// pre-fix behavior. All data invented, no network.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest } from "../src/worker.js";
import { CloudflareClient } from "../src/cloudflare.js";
import { Store } from "../src/store.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const STRANGER = 222000222;
const NOW = 1_700_000_000_000;
const FAKE_ZONE_ID = "0123456789abcdef0123456789abcdef";

function makeEnv(db, overrides = {}) {
  return {
    DB: db,
    BOT_TOKEN: "fake-bot-token",
    WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456",
    CF_API_TOKEN: "fake-cf-token-xyz",
    CF_ACCOUNT_ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ...overrides,
  };
}

function jsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    clone() { return this; },
    async json() {
      return body;
    },
  };
}

function makeFetch(cfOverrides = {}, { telegramStatus = 200 } = {}) {
  const telegramCalls = [];
  const routes = [
    [/\/accounts\/[a-f0-9]+$/, { result: { name: "Fake Account", type: "standard" } }],
    [/\/zones\?/, {
      result: [{ id: FAKE_ZONE_ID, name: "example.invalid", status: "active" }],
      result_info: { total_count: 1 },
    }],
    [/\/storage\/kv\/namespaces/, {
      result: [{ title: "fake-kv-one" }],
      result_info: { total_count: 1 },
    }],
  ];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      telegramCalls.push({ method: u.split("/").pop(), payload: JSON.parse(init.body) });
      return jsonResponse(telegramStatus, { ok: telegramStatus === 200, result: {} });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      for (const [pattern, override] of Object.entries(cfOverrides)) {
        if (u.includes(pattern)) return jsonResponse(override.status, override.body);
      }
      for (const [pattern, body] of routes) {
        if (pattern.test(u)) return jsonResponse(200, { success: true, ...body });
      }
      return jsonResponse(404, { success: false, errors: [{ message: "fake not found" }] });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, telegramCalls };
}

function messageUpdate(userId, text, extra = {}) {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1),
    message: {
      message_id: 10,
      from: { id: userId, ...(extra.from ?? {}) },
      chat: { id: extra.chatId ?? userId, type: extra.chatType ?? "private" },
      text,
    },
  };
}

function callbackUpdate(userId, data, extra = {}) {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1),
    callback_query: {
      id: "fake-callback-id",
      from: { id: userId, ...(extra.from ?? {}) },
      data,
      message: {
        message_id: 20,
        chat: { id: extra.chatId ?? userId, type: extra.chatType ?? "private" },
      },
    },
  };
}

async function post(env, fetchImpl, update, { rawBody, now = NOW } = {}) {
  const request = new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-telegram-bot-api-secret-token": "fake-webhook-secret",
    },
    body: rawBody ?? JSON.stringify(update),
  });
  return handleRequest(request, env, { fetchImpl, now: () => now });
}

async function claimedSetup(cfOverrides, fetchOpts) {
  const db = new FakeD1();
  const env = makeEnv(db);
  const mock = makeFetch(cfOverrides, fetchOpts);
  await post(env, mock.fetchImpl, messageUpdate(OWNER, env.SETUP_CODE));
  mock.telegramCalls.length = 0;
  return { db, env, ...mock };
}

function lastText(telegramCalls) {
  const sends = telegramCalls.filter(
    (c) =>
      c.method === "sendMessage" ||
      c.method === "sendRichMessage" ||
      c.method === "editMessageText",
  );
  if (!sends.length) return "";
  const payload = sends[sends.length - 1].payload;
  return payload.rich_message?.html ?? payload.text ?? "";
}

function lastKeyboard(telegramCalls) {
  const sends = telegramCalls.filter(
    (c) =>
      c.method === "sendMessage" ||
      c.method === "sendRichMessage" ||
      c.method === "editMessageText",
  );
  if (!sends.length) return [];
  const payload = sends[sends.length - 1].payload;
  if (payload.reply_markup?.inline_keyboard) return payload.reply_markup.inline_keyboard;
  const html = payload.rich_message?.html ?? "";
  return [...html.matchAll(/<tg-button-row[^>]*>(.*?)<\/tg-button-row>/g)].map((row) =>
    [...row[1].matchAll(/<tg-button[^>]*data="([^"]*)"[^>]*>([^<]*)<\/tg-button>/g)].map(
      (b) => ({ callback_data: b[1], text: b[2] }),
    ),
  );
}

// ------------------------------------------------------------------- M1

test("M1: concurrent requests cannot bypass the rate limit", async () => {
  const store = new Store(new FakeD1());
  const results = await Promise.all(
    Array.from({ length: 60 }, () => store.allowRequest(OWNER, NOW)),
  );
  assert.equal(results.filter(Boolean).length, 30);
  // Next window resets cleanly.
  assert.equal(await store.allowRequest(OWNER, NOW + 60_000), true);
});

// ------------------------------------------------------------------- M2

test("M2: strangers cost no D1 writes once an owner exists", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  const writesBefore = db.stats.writes;
  await post(env, fetchImpl, messageUpdate(STRANGER, "/start"));
  await post(env, fetchImpl, callbackUpdate(STRANGER, "v1:status"));
  await post(env, fetchImpl, messageUpdate(STRANGER, env.SETUP_CODE));
  assert.equal(telegramCalls.length, 0);
  assert.equal(db.stats.writes, writesBefore);
  assert.equal(db.rateRows.has(String(STRANGER)), false);
});

test("M2: global claim brake caps guessing across rotating user ids", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl, telegramCalls } = makeFetch();
  for (let i = 0; i < 10; i++) {
    await post(env, fetchImpl, messageUpdate(300000000 + i, "wrong-code-guess-000"));
  }
  const writesAfterFlood = db.stats.writes;
  // Further wrong guesses perform no D1 writes at all and stay silent.
  for (let i = 0; i < 20; i++) {
    await post(env, fetchImpl, messageUpdate(400000000 + i, "wrong-code-guess-000"));
  }
  assert.equal(db.stats.writes, writesAfterFlood);
  assert.equal(db.settings.has("owner_id"), false);
  assert.equal(telegramCalls.length, 0);
  // But the correct code is checked before the brake: the owner claims
  // immediately, flood or not (round-2 MAJOR fix).
  await post(env, fetchImpl, messageUpdate(OWNER, env.SETUP_CODE));
  assert.equal(db.settings.get("owner_id"), String(OWNER));
});

test("M2: requests past the limit perform no D1 write and are not burned", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  // Claim bypasses the rate limit (correct code checked first), so the
  // full budget of 30 is available after claiming.
  for (let i = 0; i < 30; i++) {
    await post(env, fetchImpl, messageUpdate(OWNER, "/menu"));
  }
  const writesBefore = db.stats.writes;
  const callsBefore = telegramCalls.length;
  await post(env, fetchImpl, messageUpdate(OWNER, "/menu"));
  await post(env, fetchImpl, messageUpdate(OWNER, "/menu"));
  assert.equal(telegramCalls.length, callsBefore);
  // Over-limit updates are not burned into dedupe either, so a
  // Telegram retry after the window can still deliver them.
  assert.equal(db.stats.writes, writesBefore);
});

// ------------------------------------------------------------------- M3

test("M3: 600-char KV titles cannot exceed Telegram's message limit", async () => {
  const items = Array.from({ length: 10 }, (_, i) => ({
    title: `kv-${i}-${"x".repeat(600)}`,
  }));
  const { env, fetchImpl, telegramCalls } = await claimedSetup({
    "/storage/kv/namespaces": {
      status: 200,
      body: { success: true, result: items, result_info: { total_count: 10 } },
    },
  });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:kv:0"));
  const text = lastText(telegramCalls);
  assert.ok(text.length <= 4096, `text was ${text.length} chars`);
  for (const line of text.split("\n")) {
    assert.ok(line.length <= 300, `line was ${line.length} chars`);
  }
  const flat = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(flat.includes("v1:storage")); // Back still works
});

test("M3: 5000-char account name is capped on the status screen", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup({
    "/accounts/": {
      status: 200,
      body: { success: true, result: { name: "y".repeat(5000), type: "standard" } },
    },
  });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  const text = lastText(telegramCalls);
  assert.ok(text.length <= 4096, `text was ${text.length} chars`);
  const flat = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(flat.includes("v1:menu"));
});

// ------------------------------------------------------------- m1/m2/m13

test("m1/m2/m13: malformed actors get silence and cannot claim", async () => {
  const badActors = [
    messageUpdate(111000111.5, "CODE"), // float id
    messageUpdate("111000111", "CODE"), // string id
    messageUpdate(-111000111, "CODE"), // negative id
    messageUpdate(0, "CODE"), // zero id
    messageUpdate(9007199254740993, "CODE"), // unsafe integer
    messageUpdate(OWNER, "CODE", { from: { is_bot: true } }), // bot sender
    messageUpdate(OWNER, "CODE", { chatId: STRANGER }), // chat/from mismatch
  ];
  for (const update of badActors) {
    const db = new FakeD1();
    const env = makeEnv(db);
    update.message.text = env.SETUP_CODE;
    const { fetchImpl, telegramCalls } = makeFetch();
    await post(env, fetchImpl, update);
    assert.equal(telegramCalls.length, 0);
    assert.equal(db.settings.has("owner_id"), false);
  }
});

test("m1/m2/m13: malformed owner callbacks get silence", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status", { from: { is_bot: true } }));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status", { chatId: STRANGER }));
  await post(env, fetchImpl, callbackUpdate("111000111", "v1:status"));
  assert.equal(telegramCalls.length, 0);
});

// ---------------------------------------------------------------- m3/m4

test("m3: setup code with surrounding whitespace still claims", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl } = makeFetch();
  await post(env, fetchImpl, messageUpdate(OWNER, `  ${env.SETUP_CODE}\n`));
  assert.equal(db.settings.get("owner_id"), String(OWNER));
});

test("m4: setup codes under 16 chars disable claiming; 16 works", async () => {
  const db15 = new FakeD1();
  const env15 = makeEnv(db15, { SETUP_CODE: "123456789012345" }); // 15 chars
  const mock15 = makeFetch();
  await post(env15, mock15.fetchImpl, messageUpdate(OWNER, env15.SETUP_CODE));
  assert.equal(db15.settings.has("owner_id"), false);
  assert.equal(mock15.telegramCalls.length, 0);

  const db16 = new FakeD1();
  const env16 = makeEnv(db16, { SETUP_CODE: "1234567890123456" }); // 16 chars
  const mock16 = makeFetch();
  await post(env16, mock16.fetchImpl, messageUpdate(OWNER, env16.SETUP_CODE));
  assert.equal(db16.settings.get("owner_id"), String(OWNER));
});

// ------------------------------------------------------------------- m5

test("m5: body cap counts bytes, not characters", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl, telegramCalls } = makeFetch();
  // 40k two-byte chars = 80k bytes: under the char count, over the cap.
  const rawBody = JSON.stringify(messageUpdate(OWNER, "é".repeat(40_000)));
  assert.ok(rawBody.length < 64 * 1024);
  const res = await post(env, fetchImpl, null, { rawBody });
  assert.equal(res.status, 413);
  assert.equal(telegramCalls.length, 0);
});

// ------------------------------------------------------------------- m8

test("m8: audit records send_failed, not ok, when BOT_TOKEN is missing", async () => {
  const { db, env, fetchImpl } = await claimedSetup();
  env.BOT_TOKEN = "";
  await post(env, fetchImpl, messageUpdate(OWNER, "/menu"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  const results = db.auditRows.map((r) => `${r.action}:${r.result}`);
  assert.ok(results.some((r) => r.startsWith("menu:send_failed")));
  assert.ok(results.some((r) => r.startsWith("status:send_failed")));
  assert.ok(!results.includes("menu:ok"));
});

test("m8: audit records send_failed when Telegram rejects the send", async () => {
  const { db, env, fetchImpl } = await claimedSetup(null, { telegramStatus: 500 });
  await post(env, fetchImpl, messageUpdate(OWNER, "/menu"));
  const results = db.auditRows.map((r) => `${r.action}:${r.result}`);
  assert.ok(results.some((r) => r.startsWith("menu:send_failed")));
});

test("m8: audit rows older than 90 days are pruned opportunistically", async () => {
  const db = new FakeD1();
  const store = new Store(db);
  const later = NOW + 2 * 60 * 60 * 1000; // past the hourly prune throttle
  db.auditRows.push({
    action: "old",
    result: "ok",
    created_at: Math.floor((later - 100 * 24 * 60 * 60 * 1000) / 1000),
  });
  db.auditRows.push({
    action: "recent",
    result: "ok",
    created_at: Math.floor((later - 10 * 24 * 60 * 60 * 1000) / 1000),
  });
  await store.audit("status", "ok", later);
  const actions = db.auditRows.map((r) => r.action);
  assert.ok(!actions.includes("old"));
  assert.ok(actions.includes("recent"));
  assert.ok(actions.includes("status"));
});

// ------------------------------------------------------------------ m10

test("m10: /start@BotName and /status@BotName work as commands", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, messageUpdate(OWNER, "/start@FakeCabBot"));
  assert.match(lastText(telegramCalls), /منوی اصلی/);
  await post(env, fetchImpl, messageUpdate(OWNER, "/status@FakeCabBot"));
  assert.match(lastText(telegramCalls), /Fake Account/);
});

// ------------------------------------------------------------------ m11

test("m11: Cloudflare fetch refuses redirects (manual + 3xx is an error)", async () => {
  // Workers rejects redirect:"error" without a compat flag, so the
  // client uses "manual" and treats any 3xx as an error: the
  // Authorization header is never forwarded to a redirect target.
  let seenInit = null;
  let calls = 0;
  const client = new CloudflareClient({
    token: "fake-token",
    accountId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    fetchImpl: async (url, init) => {
      calls += 1;
      seenInit = init;
      return jsonResponse(302, { success: true, result: {} });
    },
  });
  await assert.rejects(() => client.request("GET", "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
  assert.equal(seenInit.redirect, "manual");
  assert.equal(calls, 1); // redirect target never fetched with the token
});

// ------------------------------------------------------------------ m12

test("m12: non-conforming zone ids get no button, keyboard stays valid", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup({
    "/zones?": {
      status: 200,
      body: {
        success: true,
        result: [
          { id: "not-a-zone-id", name: "bad.invalid", status: "active" },
          { id: FAKE_ZONE_ID, name: "good.invalid", status: "active" },
        ],
        result_info: { total_count: 2 },
      },
    },
  });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zones:0"));
  const text = lastText(telegramCalls);
  assert.match(text, /bad\.invalid/); // still visible as text
  assert.match(text, /good\.invalid/);
  const flat = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(!flat.some((d) => d.includes("not-a-zone-id")));
  assert.ok(flat.includes(`v1:zone:${FAKE_ZONE_ID}`));
  assert.ok(flat.includes("v1:menu")); // Back still works
});

// ------------------------------------------------------------------ m14

test("m14: welcome tells the owner to delete the setup-code message", async () => {
  const dbFa = new FakeD1();
  const envFa = makeEnv(dbFa);
  const mockFa = makeFetch();
  await post(envFa, mockFa.fetchImpl, messageUpdate(OWNER, envFa.SETUP_CODE));
  assert.match(lastText(mockFa.telegramCalls), /حذف کن/);

  const dbEn = new FakeD1();
  dbEn.settings.set("language", "en");
  const envEn = makeEnv(dbEn);
  const mockEn = makeFetch();
  await post(envEn, mockEn.fetchImpl, messageUpdate(OWNER, envEn.SETUP_CODE));
  assert.match(lastText(mockEn.telegramCalls), /delete the message/i);
});

// ---------------------------------------------------------- round 2

test("R2-1: full claim brake cannot lock out the owner's correct code", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl, telegramCalls } = makeFetch();
  // Fill the global brake with wrong guesses from rotating ids.
  for (let i = 0; i < 10; i++) {
    await post(env, fetchImpl, messageUpdate(300000000 + i, "wrong-code-guess-000"));
  }
  const writesAfterFlood = db.stats.writes;
  // Wrong guesses during the flood: silent, no D1 writes, no owner.
  for (let i = 0; i < 20; i++) {
    await post(env, fetchImpl, messageUpdate(400000000 + i, "wrong-code-guess-000"));
  }
  assert.equal(db.stats.writes, writesAfterFlood);
  assert.equal(db.settings.has("owner_id"), false);
  assert.equal(telegramCalls.length, 0);
  // Correct code (trimmed) claims immediately despite the full brake.
  await post(env, fetchImpl, messageUpdate(OWNER, `  ${env.SETUP_CODE}\n`));
  assert.equal(db.settings.get("owner_id"), String(OWNER));
  assert.ok(telegramCalls.some((c) => c.method === "sendRichMessage"));
});

test("R2-2: emoji-heavy titles never split a surrogate pair", async () => {
  const loneSurrogate = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
  const { env, fetchImpl, telegramCalls } = await claimedSetup({
    "/storage/kv/namespaces": {
      status: 200,
      body: {
        success: true,
        result: [{ title: "😀".repeat(300) }],
        result_info: { total_count: 1 },
      },
    },
    "/accounts/": {
      status: 200,
      body: { success: true, result: { name: "🚕".repeat(200), type: "standard" } },
    },
  });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:kv:0"));
  assert.ok(!loneSurrogate.test(lastText(telegramCalls)), "KV title split a surrogate pair");
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  assert.ok(!loneSurrogate.test(lastText(telegramCalls)), "account name split a surrogate pair");
});

test("R2-3: DNS proxied/direct flag survives maxed fields", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup({
    "/dns_records": {
      status: 200,
      body: {
        success: true,
        result: [
          { type: "T".repeat(50), name: "&".repeat(200), content: "&".repeat(200), proxied: true },
          { type: "T".repeat(50), name: "&".repeat(200), content: "&".repeat(200), proxied: false },
        ],
        result_info: { total_count: 2 },
      },
    },
  });
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:dns:${FAKE_ZONE_ID}:0`));
  const text = lastText(telegramCalls);
  assert.match(text, /پروکسی روشن/);
  assert.match(text, /مستقیم/);
});

test("R2-3: zone status survives a maxed zone name", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup({
    "/zones?": {
      status: 200,
      body: {
        success: true,
        result: [{ id: FAKE_ZONE_ID, name: "&".repeat(200), status: "active-pending" }],
        result_info: { total_count: 1 },
      },
    },
  });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zones:0"));
  assert.match(lastText(telegramCalls), /active-pending/);
});

test("R2-5: tampered owner callbacks are answered and cost no budget", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  for (let i = 0; i < 30; i++) {
    await post(env, fetchImpl, callbackUpdate(OWNER, "v1:delete:all"));
  }
  const answers = telegramCalls.filter((c) => c.method === "answerCallbackQuery");
  assert.equal(answers.length, 30);
  assert.equal(
    telegramCalls.filter((c) => ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method)).length,
    0,
  );
  // Owner is not locked out: a valid callback still renders.
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:menu"));
  assert.match(lastText(telegramCalls), /منوی اصلی/);
});
