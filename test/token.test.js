// Token-entry tests. All data invented; Telegram/Cloudflare mocked.
// The mock Cloudflare accepts only GOOD_TOKEN, so a wrong token fails
// the bot's read-only probe exactly like production would.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const STRANGER = 222000222;
const GOOD_TOKEN = "fake-good-token-0123456789abcdef";
const BAD_TOKEN = "fake-bad-token-0123456789abcdef0";
const T0 = 1_700_000_000_000;

function makeEnv(db, overrides = {}) {
  return {
    DB: db,
    BOT_TOKEN: "fake-bot-token",
    WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456",
    CF_ACCOUNT_ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ...overrides,
  };
}

function makeFetch({ failDelete = false } = {}) {
  const telegramCalls = [];
  const cfCalls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      const method = u.split("/").pop();
      telegramCalls.push({ method, payload: JSON.parse(init.body) });
      if (method === "deleteMessage" && failDelete) {
        return jsonResponse(400, { ok: false, error_code: 400, description: "Bad Request: message can't be deleted" });
      }
      return jsonResponse(200, { ok: true, result: {} });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      const auth = init.headers?.Authorization ?? "";
      cfCalls.push({ url: u, method: init.method ?? "GET", auth });
      if (auth !== `Bearer ${GOOD_TOKEN}` && auth !== "Bearer fake-env-token-xyz") {
        return jsonResponse(403, { success: false, errors: [{ message: "fake forbidden" }] });
      }
      return jsonResponse(200, {
        success: true,
        result: { name: "Fake Account", type: "standard" },
      });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, telegramCalls, cfCalls };
}

function jsonResponse(status, body) {
  return { ok: status >= 200 && status < 300, status, clone() { return this; },
    async json() { return body; } };
}

function messageUpdate(userId, text, messageId = 10) {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1),
    message: { message_id: messageId, from: { id: userId }, chat: { id: userId, type: "private" }, text },
  };
}

function callbackUpdate(userId, data) {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1),
    callback_query: {
      id: "fake-callback-id",
      from: { id: userId },
      data,
      message: { message_id: 20, chat: { id: userId, type: "private" } },
    },
  };
}

async function post(env, fetchImpl, update, now = T0) {
  const request = new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-telegram-bot-api-secret-token": "fake-webhook-secret" },
    body: JSON.stringify(update),
  });
  return handleRequest(request, env, { fetchImpl, now: () => now });
}

async function claimedSetup(envOverrides, fetchOpts) {
  const db = new FakeD1();
  const env = makeEnv(db, envOverrides);
  const mock = makeFetch(fetchOpts);
  await post(env, mock.fetchImpl, messageUpdate(OWNER, env.SETUP_CODE));
  mock.telegramCalls.length = 0;
  mock.cfCalls.length = 0;
  return { db, env, ...mock };
}

function lastText(telegramCalls) {
  const sends = telegramCalls.filter((c) =>
    ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method));
  if (!sends.length) return "";
  const payload = sends[sends.length - 1].payload;
  return payload.rich_message?.html ?? payload.text ?? "";
}

function lastKeyboardData(telegramCalls) {
  const sends = telegramCalls.filter((c) =>
    ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method));
  const kb = sends[sends.length - 1]?.payload.reply_markup?.inline_keyboard ?? [];
  return kb.flat().map((b) => b.callback_data);
}

async function startTokenEntry(env, fetchImpl, now = T0) {
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:token"), now);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:tokenset"), now);
}

test("menu always shows the accounts/token button", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  // /start with no token asks for the token first; Later -> menu.
  await post(env, fetchImpl, messageUpdate(OWNER, "/start"));
  assert.match(lastText(telegramCalls), /برای شروع، فقط توکن را بفرست/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:menu"));
  assert.ok(lastKeyboardData(telegramCalls).includes("v1:token"));

  const withEnv = await claimedSetup({ CF_API_TOKEN: "fake-env-token-xyz" });
  await post(withEnv.env, withEnv.fetchImpl, messageUpdate(OWNER, "/start"));
  assert.ok(lastKeyboardData(withEnv.telegramCalls).includes("v1:token"));
});

test("owner sends token: message deleted first, tested, stored encrypted, status works", async () => {
  const { db, env, fetchImpl, telegramCalls, cfCalls } = await claimedSetup();
  await startTokenEntry(env, fetchImpl);
  telegramCalls.length = 0;
  cfCalls.length = 0;

  await post(env, fetchImpl, messageUpdate(OWNER, GOOD_TOKEN, 42));

  // Delete is the very first Telegram call for the token message.
  assert.equal(telegramCalls[0].method, "deleteMessage");
  assert.equal(telegramCalls[0].payload.message_id, 42);
  // Probe was read-only against the account.
  assert.equal(cfCalls.length, 1);
  assert.equal(cfCalls[0].method, "GET");
  // Stored encrypted: raw token nowhere in D1 settings or audit.
  const stored = db.settings.get("cf_accounts");
  assert.ok(stored?.includes('"tokenEnc":"v1:'));
  assert.ok(!stored.includes(GOOD_TOKEN));
  for (const value of db.settings.values()) assert.ok(!String(value).includes(GOOD_TOKEN));
  assert.ok(db.auditRows.some((r) => r.action === "token_set" && r.result === "ok"));
  for (const row of db.auditRows) assert.ok(!JSON.stringify(row).includes(GOOD_TOKEN));
  assert.match(lastText(telegramCalls), /ذخیره شد/);
  assert.ok(!lastText(telegramCalls).includes(GOOD_TOKEN));
  // Wait window consumed.
  assert.equal(db.settings.get("token_wait_until"), undefined);

  // Status screen now works with the stored token.
  cfCalls.length = 0;
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  assert.match(lastText(telegramCalls), /Fake Account/);
  assert.equal(cfCalls[0].auth, `Bearer ${GOOD_TOKEN}`);
});

test("wrong token is deleted, rejected by the probe, and never stored", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  await startTokenEntry(env, fetchImpl);
  telegramCalls.length = 0;
  await post(env, fetchImpl, messageUpdate(OWNER, BAD_TOKEN, 43));
  assert.equal(telegramCalls[0].method, "deleteMessage");
  assert.equal(db.settings.get("cf_accounts"), undefined);
  assert.ok(db.auditRows.some((r) => r.action === "token_set" && r.result.startsWith("fail:")));
  assert.match(lastText(telegramCalls), /برای این اکانت نیست/);
  assert.ok(!lastText(telegramCalls).includes(BAD_TOKEN));
});

test("malformed token text is deleted and rejected without a Cloudflare call", async () => {
  const { db, env, fetchImpl, telegramCalls, cfCalls } = await claimedSetup();
  await startTokenEntry(env, fetchImpl);
  telegramCalls.length = 0;
  cfCalls.length = 0;
  await post(env, fetchImpl, messageUpdate(OWNER, "hello world this is not a token", 44));
  assert.equal(telegramCalls[0].method, "deleteMessage");
  assert.equal(cfCalls.length, 0);
  assert.equal(db.settings.get("cf_accounts"), undefined);
  assert.match(lastText(telegramCalls), /شبیه توکن/);
});

test("stranger during token wait gets silence and cannot consume the window", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  await startTokenEntry(env, fetchImpl);
  telegramCalls.length = 0;
  await post(env, fetchImpl, messageUpdate(STRANGER, GOOD_TOKEN, 45));
  assert.equal(telegramCalls.length, 0);
  assert.equal(db.settings.get("cf_accounts"), undefined);
  assert.ok(db.settings.get("token_wait_until")); // window still open for owner
});

test("expired window: token-shaped message is deleted, nothing stored", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  await startTokenEntry(env, fetchImpl, T0);
  telegramCalls.length = 0;
  await post(env, fetchImpl, messageUpdate(OWNER, GOOD_TOKEN, 46), T0 + 16 * 60 * 1000);
  assert.equal(telegramCalls[0].method, "deleteMessage");
  assert.equal(db.settings.get("cf_accounts"), undefined);
  assert.match(lastText(telegramCalls), /تمام شده/);
});

test("command during token wait cancels the window", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  await startTokenEntry(env, fetchImpl);
  await post(env, fetchImpl, messageUpdate(OWNER, "/cancel", 47));
  assert.equal(db.settings.get("token_wait_until"), undefined);
  assert.match(lastText(telegramCalls), /منوی اصلی/);
});

test("delete stored token needs the two-step confirmation", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  await startTokenEntry(env, fetchImpl);
  await post(env, fetchImpl, messageUpdate(OWNER, GOOD_TOKEN, 48));
  assert.ok(db.settings.get("cf_accounts"));

  const acctDel = `v1:acctdel:${env.CF_ACCOUNT_ID}`;
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:token"));
  assert.ok(lastKeyboardData(telegramCalls).includes(acctDel));
  await post(env, fetchImpl, callbackUpdate(OWNER, acctDel));
  assert.match(lastText(telegramCalls), /حذف شود/);
  assert.ok(db.settings.get("cf_accounts")); // not yet deleted
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:acctdelok:${env.CF_ACCOUNT_ID}`));
  assert.equal(db.settings.get("cf_accounts"), undefined);
  assert.match(lastText(telegramCalls), /حذف شد/);
});

test("env CF_API_TOKEN takes priority over the stored token", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await claimedSetup();
  await startTokenEntry(env, fetchImpl);
  await post(env, fetchImpl, messageUpdate(OWNER, GOOD_TOKEN, 49));
  const envWithToken = { ...env, CF_API_TOKEN: "fake-env-token-xyz" };
  cfCalls.length = 0;
  await post(envWithToken, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  assert.equal(cfCalls[0].auth, "Bearer fake-env-token-xyz");
});

test("if deleting the token message fails, the reply honestly says so", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup({}, { failDelete: true });
  await startTokenEntry(env, fetchImpl);
  await post(env, fetchImpl, messageUpdate(OWNER, GOOD_TOKEN, 50));
  assert.ok(db.settings.get("cf_accounts"));
  assert.match(lastText(telegramCalls), /خودت همین حالا آن پیام را/);
});
