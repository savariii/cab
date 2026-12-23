// First-start token ask + multi-account tests. All data invented;
// Telegram/Cloudflare mocked. The mock Cloudflare accepts GOOD_TOKEN
// for the default account and SECOND_TOKEN for the second account.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest } from "../src/worker.js";
import { encryptToken } from "../src/security.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const STRANGER = 222000222;
const GOOD_TOKEN = "fake-good-token-0123456789abcdef";
const SECOND_TOKEN = "fake-second-token-0123456789abcde";
const DEFAULT_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND_ID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const T0 = 1_700_000_000_000;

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
  const cfCalls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      telegramCalls.push({ method: u.split("/").pop(), payload: JSON.parse(init.body) });
      return jsonResponse(200, { ok: true, result: {} });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      const auth = init.headers?.Authorization ?? "";
      cfCalls.push({ url: u, method: init.method ?? "GET", auth });
      if (u.endsWith("/accounts?per_page=50")) {
        if (auth === `Bearer ${SECOND_TOKEN}`)
          return jsonResponse(200, { success: true, result: [{ id: SECOND_ID, name: "Second Fake" }] });
        if (auth === `Bearer ${GOOD_TOKEN}`)
          return jsonResponse(200, { success: true, result: [{ id: DEFAULT_ID, name: "Fake Account" }] });
        return jsonResponse(403, { success: false, errors: [{ message: "fake forbidden" }] });
      }
      const ok =
        (u.includes(DEFAULT_ID) && (auth === `Bearer ${GOOD_TOKEN}` || auth === "Bearer fake-env-token-xyz")) ||
        (u.includes(SECOND_ID) && auth === `Bearer ${SECOND_TOKEN}`);
      if (!ok) return jsonResponse(403, { success: false, errors: [{ message: "fake forbidden" }] });
      return jsonResponse(200, {
        success: true,
        result: { name: u.includes(SECOND_ID) ? "Second Fake" : "Fake Account", type: "standard" },
      });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, telegramCalls, cfCalls };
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

function lastText(telegramCalls) {
  const sends = telegramCalls.filter((c) =>
    ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method));
  if (!sends.length) return "";
  const payload = sends[sends.length - 1].payload;
  return payload.rich_message?.html ?? payload.text ?? "";
}

function lastKeyboard(telegramCalls) {
  const sends = telegramCalls.filter((c) =>
    ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method));
  return sends[sends.length - 1]?.payload.reply_markup?.inline_keyboard ?? [];
}

async function claimedSetup(envOverrides) {
  const db = new FakeD1();
  const env = makeEnv(db, envOverrides);
  const mock = makeFetch();
  await post(env, mock.fetchImpl, messageUpdate(OWNER, env.SETUP_CODE));
  const claimText = lastText(mock.telegramCalls);
  const claimKeyboard = lastKeyboard(mock.telegramCalls);
  mock.telegramCalls.length = 0;
  mock.cfCalls.length = 0;
  return { db, env, claimText, claimKeyboard, ...mock };
}

async function addSecondAccount(env, fetchImpl) {
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:acctadd"));
  await post(env, fetchImpl, messageUpdate(OWNER, SECOND_TOKEN, 61));
}

test("claim with no token: welcome + token ask, paste works immediately", async () => {
  const { db, env, fetchImpl, telegramCalls, claimText, claimKeyboard } = await claimedSetup();
  assert.match(claimText, /صاحب ربات ثبت شد/);
  assert.match(claimText, /برای شروع، فقط توکن را بفرست/);
  assert.ok(claimKeyboard.flat().some((b) => /بعداً/.test(b.text)));
  assert.ok(db.settings.get("token_wait_until")); // window already open

  await post(env, fetchImpl, messageUpdate(OWNER, GOOD_TOKEN, 42));
  assert.equal(telegramCalls[0].method, "deleteMessage");
  assert.ok(db.settings.get("cf_accounts"));
  assert.match(lastText(telegramCalls), /ذخیره شد/);
});

test("first /start asks for token; Later goes to menu; with token /start is menu", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, messageUpdate(OWNER, "/start"));
  assert.match(lastText(telegramCalls), /برای شروع، فقط توکن را بفرست/);
  assert.ok(db.settings.get("token_wait_until"));

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:menu")); // Later
  assert.match(lastText(telegramCalls), /منوی اصلی/);
  assert.equal(db.settings.get("token_wait_until"), undefined);

  // Enter the token, then /start shows the menu directly.
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:tokenset"));
  await post(env, fetchImpl, messageUpdate(OWNER, GOOD_TOKEN, 43));
  await post(env, fetchImpl, messageUpdate(OWNER, "/start"));
  assert.match(lastText(telegramCalls), /منوی اصلی/);
  assert.equal(db.settings.get("token_wait_until"), undefined);
});

test("add account: id and token messages deleted, tested, stored encrypted, becomes active", async () => {
  const { db, env, fetchImpl, telegramCalls, cfCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:tokenset"));
  await post(env, fetchImpl, messageUpdate(OWNER, GOOD_TOKEN, 50));

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:token"));
  assert.ok(lastKeyboard(telegramCalls).flat().some((b) => b.callback_data === "v1:acctadd"));

  telegramCalls.length = 0;
  cfCalls.length = 0;
  await addSecondAccount(env, fetchImpl);
  const deletes = telegramCalls.filter((c) => c.method === "deleteMessage").map((c) => c.payload.message_id);
  assert.deepEqual(deletes, [61]); // token-only: no id message needed
  assert.ok(cfCalls.some((c) => c.url.endsWith("/accounts?per_page=50"))); // discovered from token
  assert.match(lastText(telegramCalls), /اکانت تازه تست و ذخیره شد/);
  assert.equal(db.settings.get("cf_active_account"), SECOND_ID);
  const stored = db.settings.get("cf_accounts");
  assert.ok(!stored.includes(SECOND_TOKEN) && !stored.includes(GOOD_TOKEN));
  assert.ok(stored.includes("Second Fake")); // name from the API
  for (const row of db.auditRows) assert.ok(!JSON.stringify(row).includes(SECOND_TOKEN));

  // Data screens now use the second account.
  cfCalls.length = 0;
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  assert.match(lastText(telegramCalls), /Second Fake/);
  assert.ok(cfCalls[0].url.includes(SECOND_ID));
  assert.equal(cfCalls[0].auth, `Bearer ${SECOND_TOKEN}`);
});

test("account list: select switches active, delete needs two steps", async () => {
  const { db, env, fetchImpl, telegramCalls, cfCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:tokenset"));
  await post(env, fetchImpl, messageUpdate(OWNER, GOOD_TOKEN, 50));
  await addSecondAccount(env, fetchImpl);

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:token"));
  const flat = lastKeyboard(telegramCalls).flat();
  assert.ok(flat.some((b) => b.callback_data === `v1:acctsel:${DEFAULT_ID}`));
  assert.ok(flat.some((b) => /✅/.test(b.text) && /Second Fake/.test(b.text)));

  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:acctsel:${DEFAULT_ID}`));
  assert.equal(db.settings.get("cf_active_account"), DEFAULT_ID);
  cfCalls.length = 0;
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  assert.ok(cfCalls[0].url.includes(DEFAULT_ID));

  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:acctdel:${SECOND_ID}`));
  assert.match(lastText(telegramCalls), /حذف شود/);
  assert.ok(db.settings.get("cf_accounts").includes(SECOND_ID)); // not yet
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:acctdelok:${SECOND_ID}`));
  assert.ok(!db.settings.get("cf_accounts").includes(SECOND_ID));
  assert.equal(db.settings.get("cf_active_account"), DEFAULT_ID);
});

test("bad account id is deleted and rejected; stranger gets silence during add flow", async () => {
  const { db, env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:acctadd"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:acctmanual"));
  telegramCalls.length = 0;
  await post(env, fetchImpl, messageUpdate(STRANGER, SECOND_ID, 70));
  assert.equal(telegramCalls.length, 0); // silence, window untouched
  assert.ok(db.settings.get("acct_wait"));

  await post(env, fetchImpl, messageUpdate(OWNER, "not-an-account-id", 71));
  assert.equal(telegramCalls[0].method, "deleteMessage");
  assert.match(lastText(telegramCalls), /این شناسه نبود/);
  assert.ok(db.settings.get("acct_wait")); // window stays open
  await post(env, fetchImpl, messageUpdate(OWNER, SECOND_TOKEN, 72));
  assert.match(lastText(telegramCalls), /این توکن بود، نه شناسه/);
  assert.ok(db.settings.get("acct_wait"));
  assert.equal(db.settings.get("cf_accounts"), undefined);
});

test("legacy single token migrates to first account without loss", async () => {
  const { db, env, fetchImpl, telegramCalls, cfCalls } = await claimedSetup();
  db.settings.set("cf_token_enc", await encryptToken(GOOD_TOKEN, env.WEBHOOK_SECRET));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  assert.match(lastText(telegramCalls), /Fake Account/);
  assert.equal(cfCalls[0].auth, `Bearer ${GOOD_TOKEN}`);
  assert.equal(db.settings.get("cf_token_enc"), undefined); // migrated
  assert.ok(db.settings.get("cf_accounts").includes(DEFAULT_ID));
  assert.equal(db.settings.get("cf_active_account"), DEFAULT_ID);
});

test("env token wins over stored accounts and is marked in the list", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:tokenset"));
  await post(env, fetchImpl, messageUpdate(OWNER, GOOD_TOKEN, 50));
  await addSecondAccount(env, fetchImpl);

  const envWithToken = { ...env, CF_API_TOKEN: "fake-env-token-xyz" };
  cfCalls.length = 0;
  await post(envWithToken, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  assert.equal(cfCalls[0].auth, "Bearer fake-env-token-xyz");
  assert.ok(cfCalls[0].url.includes(DEFAULT_ID));

  await post(envWithToken, fetchImpl, callbackUpdate(OWNER, "v1:token"));
  assert.ok(lastKeyboard(telegramCalls).flat().some((b) => /اولویت با همین است/.test(b.text)));
});
