// Rich Message tests: payload shape, RTL, tables, HTML-injection
// escaping, and plain-text fallback. All data invented, no network.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const FAKE_ZONE_ID = "0123456789abcdef0123456789abcdef";

function makeEnv(db) {
  return {
    DB: db,
    BOT_TOKEN: "fake-bot-token",
    WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456",
    CF_API_TOKEN: "fake-cf-token",
    CF_ACCOUNT_ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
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

// telegramFail: (method, payload) => true makes that call return 400
// with telegramFailDescription.
function makeFetch(cfOverrides = {}, { telegramFail = null, telegramFailDescription = "fake rich failure" } = {}) {
  const telegramCalls = [];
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
    [/\/dns_records/, {
      result: [
        { type: "A", name: "example.invalid", content: "192.0.2.10", proxied: true },
      ],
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
      const method = u.split("/").pop();
      const payload = JSON.parse(init.body);
      telegramCalls.push({ method, payload, url: u });
      if (telegramFail && telegramFail(method, payload)) {
        return jsonResponse(400, { ok: false, description: telegramFailDescription });
      }
      return jsonResponse(200, { ok: true, result: {} });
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

function messageUpdate(userId, text) {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1),
    message: {
      message_id: 10,
      from: { id: userId },
      chat: { id: userId, type: "private" },
      text,
    },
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

async function post(env, fetchImpl, update) {
  const request = new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-telegram-bot-api-secret-token": "fake-webhook-secret",
    },
    body: JSON.stringify(update),
  });
  return handleRequest(request, env, {
    fetchImpl,
    now: () => 1_700_000_000_000,
  });
}

async function claimedSetup(cfOverrides, opts) {
  const db = new FakeD1();
  const env = makeEnv(db);
  const mock = makeFetch(cfOverrides, opts);
  await post(env, mock.fetchImpl, messageUpdate(OWNER, env.SETUP_CODE));
  const claimCalls = [...mock.telegramCalls];
  mock.telegramCalls.length = 0;
  return { db, env, claimCalls, ...mock };
}

function screens(telegramCalls) {
  return telegramCalls.filter((c) =>
    ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method),
  );
}

test("welcome is a rich RTL message with heading and keyboard", async () => {
  const { claimCalls } = await claimedSetup();
  const send = claimCalls.find((c) => c.method === "sendRichMessage");
  assert.ok(send, "expected sendRichMessage");
  assert.equal(send.payload.rich_message.is_rtl, true);
  assert.match(send.payload.rich_message.html, /<h1>🚕 منوی اصلی<\/h1>/);
  assert.match(send.payload.rich_message.html, /صاحب ربات ثبت شد/);
  assert.ok(send.payload.reply_markup.inline_keyboard.length > 0);
  assert.ok(!send.payload.rich_message.html.includes("<tg-button"));
});

test("workers list edits into a rich table, Persian lead-in per cell", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:workers:0"));
  const edit = screens(telegramCalls).at(-1);
  assert.equal(edit.method, "editMessageText");
  const html = edit.payload.rich_message.html;
  assert.equal(edit.payload.rich_message.is_rtl, true);
  assert.match(html, /<table bordered striped>/);
  assert.match(html, /<th>شماره<\/th><th>نام<\/th>/);
  assert.ok(html.includes("<td>\u200Ffake-worker-01</td>"), "RLM lead, no visible lead-in word");
  assert.ok(!html.includes("مقدار:") && !html.includes("نام: fake"));
  // No table cell starts with an English word in Persian.
  for (const cell of html.matchAll(/<td>([^<]*)/g)) {
    assert.ok(!/^[A-Za-z]/.test(cell[1]), `cell starts with English: ${cell[1]}`);
  }
  // Pagination of 10 is preserved (25 workers -> next button under
  // the message, in reply_markup, never inside the rich HTML).
  assert.ok(!html.includes("<tg-button"));
  const datas = edit.payload.reply_markup.inline_keyboard.flat().map((b) => b.callback_data);
  assert.ok(datas.includes("v1:workers:1"));
  assert.ok(datas.includes("v1:menu"));
  assert.equal((html.match(/<tr>/g) ?? []).length, 11); // header + 10
});

test("DNS screen is a rich table with proxy state and lead-ins", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:dns:${FAKE_ZONE_ID}:0`));
  const html = screens(telegramCalls).at(-1).payload.rich_message.html;
  assert.match(html, /<th>شماره<\/th><th>نام<\/th>/);
  assert.match(html, /پروکسی روشن/);
  assert.match(html, /example\.invalid/);
  const datas = screens(telegramCalls).at(-1).payload.reply_markup.inline_keyboard
    .flat().map((b) => b.callback_data);
  assert.ok(datas.includes("v1:rec:0")); // each record opens its detail
});

test("status screen bolds values in a table, English value gets lead-in", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:status"));
  const html = screens(telegramCalls).at(-1).payload.rich_message.html;
  assert.ok(html.includes("<td>نام حساب</td><td>\u200F<b>Fake Account</b></td>"));
});

test("Cloudflare data cannot inject HTML into rich messages", async () => {
  const evil = "<script>alert(1)</script><b>pwned</b>";
  const { env, fetchImpl, telegramCalls } = await claimedSetup({
    "/workers/scripts": {
      status: 200,
      body: { success: true, result: [{ id: evil }] },
    },
  });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:workers:0"));
  const html = screens(telegramCalls).at(-1).payload.rich_message.html;
  assert.ok(!html.includes("<script>"), "raw script tag leaked");
  assert.ok(!html.includes("<b>pwned</b>"), "raw injected bold leaked");
  assert.match(html, /&lt;script&gt;/);
});

test("rich send failure falls back to the plain message", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup({}, {
    telegramFail: (method) => method === "sendRichMessage",
  });
  await post(env, fetchImpl, messageUpdate(OWNER, "/start"));
  const plain = telegramCalls.find((c) => c.method === "sendMessage");
  assert.ok(plain, "expected plain fallback send");
  assert.match(plain.payload.text, /منوی اصلی/);
  assert.ok(plain.payload.reply_markup.inline_keyboard.length > 0);
});

test("rich edit failure falls back to a plain edit", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup({}, {
    telegramFail: (method, payload) =>
      method === "editMessageText" && payload.rich_message !== undefined,
  });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:workers:0"));
  const edits = telegramCalls.filter((c) => c.method === "editMessageText");
  assert.equal(edits.length, 2); // rich attempt, then plain
  assert.match(edits[1].payload.text, /fake-worker-01/);
  assert.equal(edits[1].payload.rich_message, undefined);
});

test("English screens are rich without is_rtl", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:langset:en"));
  const edit = screens(telegramCalls).at(-1);
  assert.equal(edit.payload.rich_message.is_rtl, undefined);
  assert.match(edit.payload.rich_message.html, /<h1>🚕 Main menu<\/h1>/);
});

test("oversized rich HTML falls back to capped plain text", async () => {
  const items = Array.from({ length: 10 }, () => ({ title: "&".repeat(600) }));
  const { env, fetchImpl, telegramCalls } = await claimedSetup({
    "/storage/kv/namespaces": {
      status: 200,
      body: {
        success: true,
        result: items,
        result_info: { total_count: 10 },
      },
    },
  });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:kv:0"));
  const last = screens(telegramCalls).at(-1);
  assert.equal(last.payload.rich_message, undefined);
  assert.ok(last.payload.text.length <= 3900, `plain was ${last.payload.text.length}`);
});

test("bot token with stray whitespace still sends", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  env.BOT_TOKEN = "  test-token\n";
  await post(env, fetchImpl, messageUpdate(OWNER, "/menu"));
  assert.ok(telegramCalls.length > 0);
  assert.ok(telegramCalls[0].url.includes("/bottest-token/"));
});

test("default fetch is bound (Workers illegal-invocation guard)", async () => {
  const { TelegramClient } = await import("../src/telegram.js");
  const client = new TelegramClient({ token: "fake" });
  assert.equal(typeof client.fetchImpl, "function");
  assert.notEqual(client.fetchImpl, globalThis.fetch);
});

test("main menu is light: heading, status quote, no section table, buttons under message", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, messageUpdate(OWNER, "/menu"));
  const send = screens(telegramCalls).at(-1);
  const html = send.payload.rich_message.html;
  assert.match(html, /<h1>🚕 منوی اصلی<\/h1>/);
  assert.match(html, /<blockquote>🔒 کنترل کامل حساب/);
  assert.ok(!html.includes("<table"), "main menu must not carry the heavy section table");
  assert.ok(!html.includes("<tg-button"), "no in-message buttons");
  const rows = send.payload.reply_markup.inline_keyboard;
  assert.equal(rows.length, 6); // 3 pairs + search/fav + more + help row
  assert.deepEqual(rows[0].map((b) => b.callback_data), ["v1:status", "v1:workers:0"]);
  assert.equal(rows[0][0].text, "📊 وضعیت");
  assert.deepEqual(rows[4].map((b) => b.callback_data), ["v1:more"]);
  assert.deepEqual(rows[3].map((b) => b.callback_data), ["v1:gsearch", "v1:fav"]);
  assert.deepEqual(rows[5].map((b) => b.callback_data), ["v1:token", "v1:help"]);
});

test("callback edits the same message, never sends a new one; buttons in reply_markup", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:storage"));
  const methods = telegramCalls.map((c) => c.method);
  assert.ok(!methods.includes("sendMessage") && !methods.includes("sendRichMessage"),
    `callback must edit, not send: ${methods}`);
  const edit = screens(telegramCalls).at(-1);
  assert.equal(edit.method, "editMessageText");
  assert.equal(edit.payload.message_id, 20);
  assert.ok(!edit.payload.rich_message.html.includes("<tg-button"));
  const datas = edit.payload.reply_markup.inline_keyboard.flat().map((b) => b.callback_data);
  assert.ok(datas.includes("v1:d1:0"));
  assert.ok(datas.includes("v1:menu"));
});

test("rich edit failure falls back to plain edit on the same message", async () => {
  const failing = await claimedSetup({}, {
    telegramFail: (method, payload) =>
      method === "editMessageText" && payload.rich_message !== undefined,
  });
  await post(failing.env, failing.fetchImpl, callbackUpdate(OWNER, "v1:storage"));
  const methods = failing.telegramCalls.map((c) => c.method);
  assert.ok(!methods.includes("sendMessage") && !methods.includes("sendRichMessage"));
  const plain = screens(failing.telegramCalls).at(-1);
  assert.equal(plain.method, "editMessageText");
  assert.equal(plain.payload.message_id, 20);
  assert.ok(plain.payload.reply_markup.inline_keyboard.flat()
    .some((b) => b.callback_data === "v1:d1:0"));
});

test("message is not modified is silent success, no duplicate send", async () => {
  const same = await claimedSetup({}, {
    telegramFail: (method, payload) =>
      method === "editMessageText" && payload.rich_message !== undefined,
    telegramFailDescription:
      "Bad Request: message is not modified: specified new message content and reply markup are exactly the same",
  });
  await post(same.env, same.fetchImpl, callbackUpdate(OWNER, "v1:menu"));
  const scr = screens(same.telegramCalls);
  assert.equal(scr.length, 1); // the rich edit only
  assert.equal(scr[0].method, "editMessageText");
});

test("new message only when both edits fail (e.g. message too old)", async () => {
  const dead = await claimedSetup({}, {
    telegramFail: (method) => method === "editMessageText",
    telegramFailDescription: "Bad Request: message can't be edited",
  });
  await post(dead.env, dead.fetchImpl, callbackUpdate(OWNER, "v1:storage"));
  const methods = dead.telegramCalls.map((c) => c.method);
  assert.equal(methods.filter((m) => m === "editMessageText").length, 2);
  assert.ok(methods.includes("sendRichMessage"));
});

test("help screen uses details and footer; zone buttons under message", async () => {
  const { env, fetchImpl, telegramCalls } = await claimedSetup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:help"));
  let html = screens(telegramCalls).at(-1).payload.rich_message.html;
  assert.match(html, /<details><summary>دستورهای میان‌بر<\/summary>/);
  assert.match(html, /<footer>/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zones:0"));
  const zonesEdit = screens(telegramCalls).at(-1);
  assert.ok(!zonesEdit.payload.rich_message.html.includes("<tg-button"));
  assert.ok(zonesEdit.payload.reply_markup.inline_keyboard.flat()
    .some((b) => b.callback_data === `v1:zone:${FAKE_ZONE_ID}`));
});
