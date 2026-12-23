// Token-guide tests: every token-ask screen carries the step-by-step
// guide plus a prefilled template link with ALL permissions the bot
// needs. All data invented; Telegram/Cloudflare mocked.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest, TOKEN_PERMISSIONS, tokenTemplateUrl } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const GOOD_TOKEN = "fake-good-token-1234567890";
const DEFAULT_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND_ID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const T0 = 1_700_000_000_000;

// Every section the bot exposes -> the template key it needs.
const REQUIRED = {
  account_settings: "read",
  workers_scripts: "edit",
  workers_routes: "edit",
  d1: "edit",
  workers_kv_storage: "edit",
  workers_r2: "edit",
  queues: "edit",
  page: "edit",
  argotunnel: "edit",
  access: "edit",
  account_analytics: "read",
  zone: "edit",
  zone_settings: "edit",
  dns: "edit",
  firewall_services: "edit",
  page_rules: "edit",
  cache: "purge",
  analytics: "read",
};

function makeEnv(db, overrides = {}) {
  return {
    DB: db,
    BOT_TOKEN: "fake-bot-token",
    WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456",
    CF_ACCOUNT_ID: DEFAULT_ID,
    ...overrides,
  };
}

function jsonResponse(status, body) {
  return { ok: status >= 200 && status < 300, status, clone() { return this; },
    async json() { return body; } };
}

function makeFetch() {
  const telegramCalls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      telegramCalls.push({ method: u.split("/").pop(), payload: JSON.parse(init.body) });
      return jsonResponse(200, { ok: true, result: {} });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      if (u.endsWith("/accounts?per_page=50"))
        return jsonResponse(200, { success: true, result: [{ id: SECOND_ID, name: "Second Fake" }] });
      return jsonResponse(200, { success: true, result: { name: "Fake Account", type: "standard" } });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, telegramCalls };
}

function messageUpdate(text, messageId = 10) {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 5000) + 1),
    message: { message_id: messageId, from: { id: OWNER }, chat: { id: OWNER, type: "private" }, text },
  };
}

function callbackUpdate(data) {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 5000) + 1),
    callback_query: {
      id: "fake-callback-id",
      from: { id: OWNER },
      data,
      message: { message_id: 20, chat: { id: OWNER, type: "private" } },
    },
  };
}

async function post(env, fetchImpl, update) {
  const request = new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-telegram-bot-api-secret-token": "fake-webhook-secret" },
    body: JSON.stringify(update),
  });
  return handleRequest(request, env, { fetchImpl, now: () => T0 });
}

function lastSend(telegramCalls) {
  const sends = telegramCalls.filter((c) =>
    ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method));
  return sends[sends.length - 1]?.payload ?? {};
}

function lastText(telegramCalls) {
  const payload = lastSend(telegramCalls);
  return payload.rich_message?.html ?? payload.text ?? "";
}

function lastButtons(telegramCalls) {
  return (lastSend(telegramCalls).reply_markup?.inline_keyboard ?? []).flat();
}

function templateButton(telegramCalls) {
  return lastButtons(telegramCalls).find((b) => String(b.url ?? "").includes("dash.cloudflare.com/profile/api-tokens"));
}

function parseTemplate(url) {
  const u = new URL(url);
  return {
    accountId: u.searchParams.get("accountId"),
    zoneId: u.searchParams.get("zoneId"),
    permissions: JSON.parse(u.searchParams.get("permissionGroupKeys")),
  };
}

function assertFullTemplate(url, expectedAccountId) {
  assert.ok(url, "template link button exists");
  const parsed = parseTemplate(url);
  assert.equal(parsed.accountId, expectedAccountId);
  assert.equal(parsed.zoneId, "all");
  const got = Object.fromEntries(parsed.permissions.map((p) => [p.key, p.type]));
  assert.deepEqual(got, REQUIRED);
  // Ownership permissions are never requested.
  for (const banned of ["account_api_tokens", "billing", "memberships"]) {
    assert.ok(!(banned in got), `${banned} must not be requested`);
  }
}

function assertGuide(text) {
  assert.match(text, /توکن نداری؟/);
  assert.match(text, /۱\) دکمهٔ «ساخت توکن آماده»/);
  assert.match(text, /۳\) توکن را کپی کن/);
  assert.match(text, /دسترسی‌ها آماده‌اند/);
  assert.ok(text.length < 650, "guide screen stays short, not a wall of text");
  // Persian direction: no visible line starts with an English word.
  const visible = text.replace(/<[^>]+>/g, "\n");
  for (const line of visible.split("\n")) {
    assert.ok(!/^\s*[A-Za-z]/.test(line), `line starts with English: ${line}`);
  }
}

async function claimedSetup(envOverrides) {
  const db = new FakeD1();
  const env = makeEnv(db, envOverrides);
  const mock = makeFetch();
  await post(env, mock.fetchImpl, messageUpdate(env.SETUP_CODE));
  const claimText = lastText(mock.telegramCalls);
  const claimUrl = templateButton(mock.telegramCalls)?.url;
  mock.telegramCalls.length = 0;
  return { db, env, claimText, claimUrl, ...mock };
}

test("template carries every required permission, locked or unlocked", () => {
  assert.deepEqual(
    Object.fromEntries(TOKEN_PERMISSIONS.map((p) => [p.key, p.type])),
    REQUIRED,
  );
  assertFullTemplate(tokenTemplateUrl(DEFAULT_ID), DEFAULT_ID);
  assertFullTemplate(tokenTemplateUrl(""), "*");
  assertFullTemplate(tokenTemplateUrl(undefined), "*");
});

test("first claim and first /start show guide + template link", async () => {
  const { env, fetchImpl, telegramCalls, claimText, claimUrl } = await claimedSetup();
  assertGuide(claimText);
  assertFullTemplate(claimUrl, DEFAULT_ID); // env account known: locked

  await post(env, fetchImpl, messageUpdate("/start"));
  assertGuide(lastText(telegramCalls));
  assertFullTemplate(templateButton(telegramCalls)?.url, DEFAULT_ID);
});

test("replace-token screen shows guide + link locked to active account", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate("v1:tokenset"));
  await post(env, fetchImpl, messageUpdate(GOOD_TOKEN, 42));
  telegramCalls.length = 0;

  await post(env, fetchImpl, callbackUpdate("v1:tokenset"));
  assertGuide(lastText(telegramCalls));
  assertFullTemplate(templateButton(telegramCalls)?.url, DEFAULT_ID);
});

test("add account: token only, account discovered from the token", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate("v1:tokenset"));
  await post(env, fetchImpl, messageUpdate(GOOD_TOKEN, 42));
  telegramCalls.length = 0;

  await post(env, fetchImpl, callbackUpdate("v1:acctadd"));
  assertGuide(lastText(telegramCalls));
  assert.match(lastText(telegramCalls), /فقط توکن اکانت تازه را بفرست/);
  assert.match(lastText(telegramCalls), /شناسه لازم نیست/);
  assertFullTemplate(templateButton(telegramCalls)?.url, "*");
  assert.ok(lastButtons(telegramCalls).some((b) => b.callback_data === "v1:acctmanual"));

  // Sending an ID here is explained, window stays open.
  await post(env, fetchImpl, messageUpdate(SECOND_ID, 60));
  assert.match(lastText(telegramCalls), /این شناسه بود، نه توکن/);
  assert.ok(db.settings.get("acct_wait"));

  await post(env, fetchImpl, messageUpdate(GOOD_TOKEN, 61));
  assert.match(lastText(telegramCalls), /اکانت تازه تست و ذخیره شد/);
  assert.equal(db.settings.get("cf_active_account"), SECOND_ID);
});

test("add account: manual id path still works, token-at-id explained", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate("v1:acctadd"));
  await post(env, fetchImpl, callbackUpdate("v1:acctmanual"));
  assert.match(lastText(telegramCalls), /قدم ۱ از ۲/);
  assert.match(lastText(telegramCalls), /توکن را الان نفرست/);
  assert.ok(!templateButton(telegramCalls), "no token guide on the id step");

  await post(env, fetchImpl, messageUpdate(GOOD_TOKEN, 62));
  assert.match(lastText(telegramCalls), /این توکن بود، نه شناسه/);
  assert.ok(db.settings.get("acct_wait"));

  await post(env, fetchImpl, messageUpdate(SECOND_ID, 63));
  assert.match(lastText(telegramCalls), /قدم ۲ از ۲/);
  assertFullTemplate(templateButton(telegramCalls)?.url, SECOND_ID);
});

test("english guide and link on the add-account path", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  await db.setSetting?.("language", "en").catch(() => {});
  await post(env, fetchImpl, callbackUpdate("v1:langset:en"));
  telegramCalls.length = 0;

  await post(env, fetchImpl, callbackUpdate("v1:acctadd"));
  assert.match(lastText(telegramCalls), /Send only the new account/);
  assert.match(lastText(telegramCalls), /No ID needed/);
  assertFullTemplate(templateButton(telegramCalls)?.url, "*");
});

test("token with several accounts: pick buttons, choice is stored", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  const multi = async (url, init = {}) => {
    if (String(url).endsWith("/accounts?per_page=50")) {
      return jsonResponse(200, { success: true, result: [
        { id: DEFAULT_ID, name: "Fake Account" },
        { id: SECOND_ID, name: "Second Fake" },
      ] });
    }
    return fetchImpl(url, init);
  };
  await post(env, multi, callbackUpdate("v1:acctadd"));
  await post(env, multi, messageUpdate(GOOD_TOKEN, 70));
  assert.match(lastText(telegramCalls), /چند اکانت/);
  assert.ok(lastButtons(telegramCalls).some((b) => b.callback_data === `v1:acctpick:${SECOND_ID}`));
  assert.ok(!db.settings.get("acct_pending").includes(GOOD_TOKEN)); // encrypted at rest
  await post(env, multi, callbackUpdate(`v1:acctpick:${SECOND_ID}`));
  assert.match(lastText(telegramCalls), /اکانت تازه تست و ذخیره شد/);
  assert.equal(db.settings.get("cf_active_account"), SECOND_ID);
  assert.equal(db.settings.get("acct_pending"), undefined);
});

test("discovery fails: token kept, ID asked as fallback, then stored", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  const noList = async (url, init = {}) => {
    if (String(url).endsWith("/accounts?per_page=50")) {
      return jsonResponse(403, { success: false, errors: [{ message: "fake forbidden" }] });
    }
    return fetchImpl(url, init);
  };
  await post(env, noList, callbackUpdate("v1:acctadd"));
  await post(env, noList, messageUpdate(GOOD_TOKEN, 71));
  assert.match(lastText(telegramCalls), /اکانت از روی توکن پیدا نشد/);
  assert.ok(!db.settings.get("acct_wait").includes(GOOD_TOKEN));
  await post(env, noList, messageUpdate(SECOND_ID, 72));
  assert.match(lastText(telegramCalls), /اکانت تازه تست و ذخیره شد/);
  assert.equal(db.settings.get("cf_active_account"), SECOND_ID);
});

test("add-account guide is short, numbered, Persian-first", async () => {
  const { strings } = await import("../src/i18n.js");
  for (const lang of ["fa", "en"]) {
    const t = strings(lang);
    const body = `${t.accountAskTokenOnly}\n\n${t.tokenGuide}\n${t.tokenGuideChooseAccount}\n\n${t.tokenFooter}`;
    const lines = body.split("\n").filter((l) => l.trim());
    assert.ok(lines.length <= 8, `${lang}: at most 8 lines`);
    assert.ok(body.length <= 420, `${lang}: short (${body.length})`);
    assert.ok(lines.every((l) => l.length <= 90), `${lang}: no wall lines`);
  }
  const fa = strings("fa");
  const body = `${fa.accountAskTokenOnly}\n${fa.tokenGuide}\n${fa.tokenGuideChooseAccount}\n${fa.tokenFooter}`;
  for (const line of body.split("\n")) {
    assert.ok(!/^[A-Za-z]/.test(line.trim()), `fa line must not start with English: ${line}`);
  }
  assert.match(body, /۱\)/); assert.match(body, /۲\)/); assert.match(body, /۳\)/);
});
