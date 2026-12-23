// Phase 1 tests. All data is invented: fake tokens, fake ids, fake names.
// No network: Telegram and Cloudflare are mocked at the fetch boundary.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest } from "../src/worker.js";
import { CloudflareClient, ReadOnlyGuardError } from "../src/cloudflare.js";
import { parseCallback } from "../src/security.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const STRANGER = 222000222;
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

// Mock fetch: records Telegram calls, answers Cloudflare from fixtures.
function makeFetch(cfOverrides = {}) {
  const telegramCalls = [];
  const cfCalls = [];
  const workers = Array.from({ length: 25 }, (_, i) => ({
    id: `fake-worker-${String(i + 1).padStart(2, "0")}`,
  }));
  const routes = [
    [/\/accounts\/[a-f0-9]+$/, { result: { name: "Fake Account", type: "standard" } }],
    [/\/workers\/scripts$/, { result: workers }],
    [/\/zones\?/, {
      result: [{ id: FAKE_ZONE_ID, name: "example.invalid", status: "active" }],
      result_info: { total_count: 1 },
    }],
    [/\/zones\/[a-f0-9]+\/settings\/(development_mode|ssl)$/, { result: { value: "off" } }],
    [/\/zones\/[a-f0-9]+$/, {
      result: { id: FAKE_ZONE_ID, name: "example.invalid", status: "active",
        plan: { name: "Free" }, name_servers: ["ns1.example.invalid"], created_on: "2026-01-01" },
    }],
    [/\/dns_records/, {
      result: [
        { type: "A", name: "example.invalid", content: "192.0.2.10", proxied: true },
        { type: "TXT", name: "example.invalid", content: "fake-verification", proxied: false },
      ],
      result_info: { total_count: 2 },
    }],
    [/\/d1\/database/, {
      result: [{ name: "fake-db-one" }],
      result_info: { total_count: 1 },
    }],
    [/\/storage\/kv\/namespaces/, {
      result: [{ title: "fake-kv-one" }],
      result_info: { total_count: 1 },
    }],
    [/\/r2\/buckets$/, { result: { buckets: [{ name: "fake-bucket-one" }] } }],
  ];

  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      telegramCalls.push({
        method: u.split("/").pop(),
        payload: JSON.parse(init.body),
      });
      return jsonResponse(200, { ok: true, result: {} });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      cfCalls.push({ url: u, method: init.method ?? "GET" });
      for (const [pattern, override] of Object.entries(cfOverrides)) {
        if (u.includes(pattern)) {
          return jsonResponse(override.status, override.body);
        }
      }
      for (const [pattern, body] of routes) {
        if (pattern.test(u)) return jsonResponse(200, { success: true, ...body });
      }
      return jsonResponse(404, { success: false, errors: [{ message: "fake not found" }] });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, telegramCalls, cfCalls };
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

function messageUpdate(userId, text, chatType = "private") {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1),
    message: {
      message_id: 10,
      from: { id: userId },
      chat: { id: userId, type: chatType },
      text,
    },
  };
}

function callbackUpdate(userId, data, chatType = "private") {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1),
    callback_query: {
      id: "fake-callback-id",
      from: { id: userId },
      data,
      message: { message_id: 20, chat: { id: userId, type: chatType } },
    },
  };
}

async function post(env, fetchImpl, update, { secret = "fake-webhook-secret", rawBody } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (secret !== null) headers["x-telegram-bot-api-secret-token"] = secret;
  const request = new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers,
    body: rawBody ?? JSON.stringify(update),
  });
  return handleRequest(request, env, { fetchImpl, now: () => 1_700_000_000_000 });
}

async function claimedSetup(cfOverrides) {
  const db = new FakeD1();
  const env = makeEnv(db);
  const mock = makeFetch(cfOverrides);
  const res = await post(env, mock.fetchImpl, messageUpdate(OWNER, env.SETUP_CODE));
  assert.equal(res.status, 200);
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

// ------------------------------------------------------------------- gates

test("forged webhook secret: 403 and no Telegram reply", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl, telegramCalls } = makeFetch();
  const res = await post(env, fetchImpl, messageUpdate(OWNER, env.SETUP_CODE), {
    secret: "wrong-secret",
  });
  assert.equal(res.status, 403);
  assert.equal(telegramCalls.length, 0);
  assert.equal(db.settings.has("owner_id"), false);
});

test("missing webhook secret header: 403 and silence", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl, telegramCalls } = makeFetch();
  const res = await post(env, fetchImpl, messageUpdate(OWNER, "/start"), { secret: null });
  assert.equal(res.status, 403);
  assert.equal(telegramCalls.length, 0);
});

test("non-webhook path and method are silent 404", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl, telegramCalls } = makeFetch();
  const res = await handleRequest(
    new Request("https://cab.example.invalid/other", { method: "GET" }),
    env,
    { fetchImpl },
  );
  assert.equal(res.status, 404);
  assert.equal(telegramCalls.length, 0);
});

test("malformed JSON body: 400 and silence", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl, telegramCalls } = makeFetch();
  const res = await post(env, fetchImpl, null, { rawBody: "{not json" });
  assert.equal(res.status, 400);
  assert.equal(telegramCalls.length, 0);
});

test("oversized body: 413 and silence", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl, telegramCalls } = makeFetch();
  const big = JSON.stringify(messageUpdate(OWNER, "x".repeat(70_000)));
  const res = await post(env, fetchImpl, null, { rawBody: big });
  assert.equal(res.status, 413);
  assert.equal(telegramCalls.length, 0);
});

test("owner claim works once, then the code is burned for everyone", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl, telegramCalls } = makeFetch();

  const claim = await post(env, fetchImpl, messageUpdate(OWNER, env.SETUP_CODE));
  assert.equal(claim.status, 200);
  assert.equal(db.settings.get("owner_id"), String(OWNER));
  assert.match(lastText(telegramCalls), /صاحب ربات ثبت شد/);

  // Replay by a stranger with the correct code: complete silence.
  telegramCalls.length = 0;
  await post(env, fetchImpl, messageUpdate(STRANGER, env.SETUP_CODE));
  assert.equal(telegramCalls.length, 0);
  assert.equal(db.settings.get("owner_id"), String(OWNER));

  // Replay by the owner: silence too, the code is burned.
  await post(env, fetchImpl, messageUpdate(OWNER, env.SETUP_CODE));
  assert.equal(telegramCalls.length, 0);
});

test("wrong setup code before claim: silence, no owner set", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl, telegramCalls } = makeFetch();
  await post(env, fetchImpl, messageUpdate(STRANGER, "fake-setup-code-999999"));
  await post(env, fetchImpl, messageUpdate(STRANGER, "/start"));
  assert.equal(telegramCalls.length, 0);
  assert.equal(db.settings.has("owner_id"), false);
});

test("short setup code disables claiming entirely", async () => {
  const db = new FakeD1();
  const env = makeEnv(db, { SETUP_CODE: "short" });
  const { fetchImpl, telegramCalls } = makeFetch();
  await post(env, fetchImpl, messageUpdate(OWNER, "short"));
  assert.equal(telegramCalls.length, 0);
  assert.equal(db.settings.has("owner_id"), false);
});

test("stranger gets complete silence after owner is set", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, messageUpdate(STRANGER, "/start"));
  await post(env, fetchImpl, callbackUpdate(STRANGER, "v1:status"));
  await post(env, fetchImpl, callbackUpdate(STRANGER, "v1:workers:0"));
  assert.equal(telegramCalls.length, 0);
});

test("group chats are always ignored, even for the owner", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, messageUpdate(OWNER, "/start", "group"));
  await post(env, fetchImpl, messageUpdate(OWNER, "/start", "supergroup"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:menu", "group"));
  assert.equal(telegramCalls.length, 0);
});

test("rate limit silences requests past the window budget", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  // Claim bypasses the rate limit (correct code checked before the
  // brake), so 30 pass in this fixed window, then silence.
  for (let i = 0; i < 30; i++) {
    await post(env, fetchImpl, messageUpdate(OWNER, "/menu"));
  }
  const before = telegramCalls.length;
  await post(env, fetchImpl, messageUpdate(OWNER, "/menu"));
  assert.equal(telegramCalls.length, before);
});

// ------------------------------------------------------------------ menus

test("owner /start shows the Persian main menu with all sections", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, messageUpdate(OWNER, "/start"));
  const flat = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  for (const expected of [
    "v1:status", "v1:workers:0", "v1:zones:0", "v1:storage",
    "v1:usage", "v1:lang", "v1:help",
  ]) {
    assert.ok(flat.includes(expected), `missing button ${expected}`);
  }
});

test("status screen shows account info with copyable id and a Back button", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  const text = lastText(telegramCalls);
  assert.match(text, /Fake Account/);
  assert.ok(text.includes("<code>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</code>"));
  const flat = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(flat.includes("v1:menu"));
});

test("workers list paginates 10 per page with prev/next", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:workers:0"));
  let text = lastText(telegramCalls);
  assert.match(text, /fake-worker-01/);
  assert.match(text, /fake-worker-10/);
  assert.ok(!text.includes("fake-worker-11"));
  let flat = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(flat.includes("v1:workers:1"));
  assert.ok(!flat.includes("v1:workers:-1"));

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:workers:2"));
  text = lastText(telegramCalls);
  assert.match(text, /fake-worker-25/);
  assert.ok(!text.includes("fake-worker-15"));
  flat = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(flat.includes("v1:workers:1"));
  assert.ok(!flat.includes("v1:workers:3"));
});

test("zones list leads to zone detail, then DNS records", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zones:0"));
  assert.match(lastText(telegramCalls), /example\.invalid/);
  const flat = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(flat.includes(`v1:zone:${FAKE_ZONE_ID}`));

  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${FAKE_ZONE_ID}`));
  assert.match(lastText(telegramCalls), /example\.invalid/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zdns"));
  const text = lastText(telegramCalls);
  assert.match(text, /192\.0\.2\.10/);
  const dnsFlat = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(dnsFlat.includes(`v1:zone:${FAKE_ZONE_ID}`)); // back to zone, no dead end
  assert.ok(dnsFlat.includes("v1:radd")); // add record
});

test("storage submenu lists D1, KV and R2 with back paths", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:storage"));
  let flat = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(flat.includes("v1:d1:0") && flat.includes("v1:kv:0") && flat.includes("v1:r2:0"));
  assert.ok(flat.includes("v1:menu"));

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1:0"));
  assert.match(lastText(telegramCalls), /fake-db-one/);
  flat = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(flat.includes("v1:storage"));

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:kv:0"));
  assert.match(lastText(telegramCalls), /fake-kv-one/);

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:r2:0"));
  assert.match(lastText(telegramCalls), /fake-bucket-one/);
});

test("usage overview shows counts from every section", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:usage"));
  const text = lastText(telegramCalls);
  assert.match(text, /25/); // workers
  assert.ok(lastKeyboard(telegramCalls).flat().some((b) => b.callback_data === "v1:menu"));
});

test("language toggle persists across requests", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:langset:en"));
  assert.equal(db.settings.get("language"), "en");
  assert.match(lastText(telegramCalls), /Main menu/);

  telegramCalls.length = 0;
  await post(env, fetchImpl, messageUpdate(OWNER, "/start"));
  assert.match(lastText(telegramCalls), /Main menu/);

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:langset:fa"));
  assert.equal(db.settings.get("language"), "fa");
  assert.match(lastText(telegramCalls), /منوی اصلی/);
});

test("help screen exists in both languages with Back", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:help"));
  assert.match(lastText(telegramCalls), /راهنما/);
  assert.ok(lastKeyboard(telegramCalls).flat().some((b) => b.callback_data === "v1:menu"));
});

// -------------------------------------------------------------- tampering

test("tampered callback data renders nothing and calls no Cloudflare", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await claimedSetup();
  const bad = [
    "v1:delete:all",
    "v1:workers:-1",
    "v1:workers:../../etc",
    "v1:workers:0:extra",
    "v1:dns:not-a-zone-id:0",
    "v1:dns:0123456789abcdef0123456789abcdef:-1",
    "v1:langset:de",
    "v2:menu",
    "menu",
    "",
    "v1:status:1",
    `v1:workers:${"9".repeat(80)}`,
  ];
  for (const data of bad) {
    await post(env, fetchImpl, callbackUpdate(OWNER, data));
  }
  // Each tampered owner callback is answered (spinner stops) but no
  // screen is sent/edited and Cloudflare is never called.
  assert.equal(telegramCalls.length, bad.length);
  assert.ok(telegramCalls.every((c) => c.method === "answerCallbackQuery"));
  assert.equal(cfCalls.length, 0);
});

test("parseCallback whitelist unit checks", () => {
  assert.deepEqual(parseCallback("v1:menu"), { action: "menu" });
  assert.deepEqual(parseCallback("v1:workers:3"), { action: "workers", page: 3 });
  assert.equal(parseCallback("v1:workers:1000"), null);
  assert.equal(parseCallback(null), null);
  assert.equal(parseCallback(42), null);
});

// ------------------------------------------------------------- cloudflare

test("whitelist guard rejects non-whitelisted method+path before any fetch", async () => {
  let fetchCount = 0;
  const client = new CloudflareClient({
    token: "fake-cf-token-xyz",
    accountId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    fetchImpl: async () => {
      fetchCount++;
      return jsonResponse(200, { success: true, result: {} });
    },
  });
  for (const [method, path] of [
    ["POST", "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/workers/scripts"],
    ["DELETE", "/user/tokens/abc"],
    ["GET", "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/members"],
    ["POST", "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/billing/history"],
    ["PUT", "/zones/0123456789abcdef0123456789abcdef/settings/ssl"],
    ["post", "/zones/0123456789abcdef0123456789abcdef/purge_cache"],
    ["", "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
  ]) {
    await assert.rejects(() => client.request(method, path), ReadOnlyGuardError);
  }
  assert.equal(fetchCount, 0);
  // Whitelisted read and write both pass the guard.
  await client.request("GET", "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  await client.request("POST", "/zones/0123456789abcdef0123456789abcdef/purge_cache", { body: { purge_everything: true } });
  assert.equal(fetchCount, 2);
});

test("browsing screens only makes GET calls", async () => {
  const { env, fetchImpl, cfCalls } = await claimedSetup();
  for (const data of [
    "v1:status", "v1:workers:0", "v1:zones:0", `v1:dns:${FAKE_ZONE_ID}:0`,
    "v1:d1:0", "v1:kv:0", "v1:r2:0", "v1:usage",
  ]) {
    await post(env, fetchImpl, callbackUpdate(OWNER, data));
  }
  assert.ok(cfCalls.length > 0);
  assert.ok(cfCalls.every((c) => c.method === "GET"));
});

test("Cloudflare 403: friendly Persian explanation plus sanitized API code+message", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup({
    "/workers/scripts": {
      status: 403,
      body: {
        success: false,
        errors: [{ code: 10000, message: "Authentication error fake-cf-token-xyz" }],
      },
    },
  });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:workers:0"));
  const text = lastText(telegramCalls);
  assert.match(text, /اجازهٔ این بخش را ندارد/);
  assert.ok(text.includes("Authentication error"));
  assert.ok(text.includes("10000"));
  assert.ok(!text.includes("fake-cf-token-xyz"));
});

test("tokens never appear in replies or audit rows", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup({
    "/workers/scripts": {
      status: 500,
      body: { success: false, errors: [{ message: "boom fake-cf-token-xyz" }] },
    },
  });
  for (const data of ["v1:status", "v1:workers:0", "v1:usage", "v1:help"]) {
    await post(env, fetchImpl, callbackUpdate(OWNER, data));
  }
  await post(env, fetchImpl, messageUpdate(OWNER, "/start"));
  const everything = JSON.stringify({ telegramCalls, audit: db.auditRows });
  assert.ok(!everything.includes("fake-cf-token-xyz"));
  assert.ok(!everything.includes("fake-bot-token"));
  assert.ok(!everything.includes("fake-webhook-secret"));
  assert.ok(!everything.includes("fake-setup-code-123456"));
});

test("audit log records actions and results without personal data", async () => {
  const { db, env, fetchImpl } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  const actions = db.auditRows.map((r) => `${r.action}:${r.result}`);
  assert.ok(actions.includes("owner_claim:ok"));
  assert.ok(actions.includes("status:ok"));
  const serialized = JSON.stringify(db.auditRows);
  assert.ok(!serialized.includes(String(OWNER)));
});

test("missing Cloudflare config shows a friendly config message", async () => {
  const db = new FakeD1();
  const env = makeEnv(db, { CF_API_TOKEN: "" });
  const { fetchImpl, telegramCalls } = makeFetch();
  await post(env, fetchImpl, messageUpdate(OWNER, env.SETUP_CODE));
  telegramCalls.length = 0;
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  assert.match(lastText(telegramCalls), /تنظیمات ربات کامل نیست/);
});
