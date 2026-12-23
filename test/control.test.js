// Full-control tests: per-resource detail/settings, write actions,
// confirmations, self-protection, read-only-token 403 handling.
// All data invented; Telegram + Cloudflare mocked at fetch boundary.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const ZONE = "0123456789abcdef0123456789abcdef";
const REC = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KVNS = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

function makeEnv(db) {
  return {
    DB: db,
    BOT_TOKEN: "fake-bot-token",
    WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456",
    CF_API_TOKEN: "fake-cf-token-xyz",
    CF_ACCOUNT_ID: "cccccccccccccccccccccccccccccccc",
  };
}

function jsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    clone() { return this; },
    async json() { return body; },
    async text() { return typeof body === "string" ? body : JSON.stringify(body); },
  };
}

// overrides: map of "METHOD substring" -> {status, body}
function makeFetch(overrides = {}) {
  const telegramCalls = [];
  const cfCalls = [];
  const routes = [
    [/\/accounts\/[a-f0-9]+$/, { result: { name: "Fake Account", type: "standard" } }],
    [/\/workers\/scripts$/, {
      result: [
        { id: "cab", created_on: "2026-01-01", modified_on: "2026-01-02" },
        { id: "fake-worker", created_on: "2026-01-01", modified_on: "2026-01-02" },
      ],
    }],
    [/\/workers\/scripts\/[^/]+\/settings$/, {
      result: {
        compatibility_date: "2025-01-01",
        bindings: [
          { type: "secret_text", name: "MY_SECRET" },
          { type: "plain_text", name: "MODE", text: "should-not-show" },
          { type: "d1", name: "DB" },
        ],
      },
    }],
    [/\/workers\/scripts\/[^/]+\/subdomain$/, { result: { enabled: true } }],
    [/\/workers\/routes$/, { result: [{ pattern: "example.invalid/*", script: "fake-worker" }] }],
    [/\/workers\/scripts\/[^/]+$/, "export default { fetch() {} }"],
    [/\/zones\?/, {
      result: [{ id: ZONE, name: "example.invalid", status: "active" }],
      result_info: { total_count: 1 },
    }],
    [/\/zones\/[a-f0-9]+\/settings\/development_mode$/, { result: { value: "off" } }],
    [/\/zones\/[a-f0-9]+\/settings\/ssl$/, { result: { value: "flexible" } }],
    [/\/zones\/[a-f0-9]+$/, {
      result: {
        id: ZONE, name: "example.invalid", status: "active",
        plan: { name: "Free" }, name_servers: ["ns1.example.invalid"],
        created_on: "2026-01-01",
      },
    }],
    [/\/dns_records(\?|$)/, {
      result: [{ id: REC, type: "A", name: "example.invalid", content: "192.0.2.10", proxied: true, ttl: 1 }],
      result_info: { total_count: 1 },
    }],
    [/\/dns_records\/[a-f0-9]+$/, { result: { id: REC, type: "A", name: "example.invalid", content: "192.0.2.10", proxied: true } }],
    [/\/d1\/database\/[^/]+\/query$/, { result: [{ results: [{ n: 42 }], success: true }] }],
    [/\/d1\/database\/[^/]+$/, {
      result: { uuid: "fake-uuid-1", name: "fake-db", created_at: "2026-01-01", num_tables: 3, file_size: 12345 },
    }],
    [/\/d1\/database/, {
      result: [{ uuid: "fake-uuid-1", name: "fake-db" }],
      result_info: { total_count: 1 },
    }],
    [/\/storage\/kv\/namespaces\/[a-f0-9]+\/keys/, { result: [{ name: "greeting" }] }],
    [/\/storage\/kv\/namespaces\/[a-f0-9]+\/values\//, "hello-value"],
    [/\/storage\/kv\/namespaces/, {
      result: [{ id: KVNS, title: "fake-kv" }],
      result_info: { total_count: 1 },
    }],
    [/\/r2\/buckets\/[^/]+\/objects(\?|$)/, { result: [{ key: "file.txt", size: 99 }] }],
    [/\/r2\/buckets$/, { result: { buckets: [{ name: "fake-bucket", creation_date: "2026-01-01" }] } }],
  ];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      telegramCalls.push({
        method: u.split("/").pop(),
        payload: init.body instanceof FormData ? { form: true } : JSON.parse(init.body),
      });
      return jsonResponse(200, { ok: true, result: {} });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      const method = init.method ?? "GET";
      cfCalls.push({ url: u, method, body: init.body ? JSON.parse(init.body) : null });
      for (const [key, override] of Object.entries(overrides)) {
        const [m, sub] = key.split(" ");
        if (method === m && u.includes(sub)) {
          return jsonResponse(override.status, override.body);
        }
      }
      for (const [pattern, body] of routes) {
        if (pattern.test(u)) {
          return typeof body === "string"
            ? jsonResponse(200, body)
            : jsonResponse(200, { success: true, ...body });
        }
      }
      return jsonResponse(404, { success: false, errors: [{ message: "fake" }] });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, telegramCalls, cfCalls };
}

function messageUpdate(userId, text) {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1),
    message: { message_id: 10, from: { id: userId }, chat: { id: userId, type: "private" }, text },
  };
}
function callbackUpdate(userId, data) {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1),
    callback_query: {
      id: "fake-callback-id", from: { id: userId }, data,
      message: { message_id: 20, chat: { id: userId, type: "private" } },
    },
  };
}

let nowMs = 1_700_000_000_000;
async function post(env, fetchImpl, update) {
  const request = new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-telegram-bot-api-secret-token": "fake-webhook-secret",
    },
    body: JSON.stringify(update),
  });
  return handleRequest(request, env, { fetchImpl, now: () => nowMs });
}

async function setup(overrides) {
  nowMs = 1_700_000_000_000;
  const db = new FakeD1();
  const env = makeEnv(db);
  const mock = makeFetch(overrides);
  await post(env, mock.fetchImpl, messageUpdate(OWNER, env.SETUP_CODE));
  mock.telegramCalls.length = 0;
  mock.cfCalls.length = 0;
  return { db, env, ...mock };
}

function lastText(calls) {
  const sends = calls.filter((c) =>
    ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method));
  if (!sends.length) return "";
  const p = sends[sends.length - 1].payload;
  return p.rich_message?.html ?? p.text ?? "";
}
function lastKeyboard(calls) {
  const sends = calls.filter((c) =>
    ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method));
  return sends.at(-1)?.payload.reply_markup?.inline_keyboard ?? [];
}

// -------------------------------------------------------------- workers

test("worker list items open detail with settings, binding names only", async () => {
  const { env, fetchImpl, telegramCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:workers:0"));
  const datas = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(datas.includes("v1:wk:1"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wk:1"));
  const text = lastText(telegramCalls);
  assert.match(text, /fake-worker/);
  assert.match(text, /MY_SECRET/);
  assert.ok(!text.includes("should-not-show")); // plain values never shown
  assert.match(text, /example\.invalid\/\*/); // route
  const actions = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(actions.includes("v1:wsub") && actions.includes("v1:wcode") && actions.includes("v1:wdel"));
});

test("subdomain toggle posts the flipped state", async () => {
  const { env, fetchImpl, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wk:1"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wsub"));
  const postCall = cfCalls.find((c) => c.method === "POST" && c.url.includes("/subdomain"));
  assert.ok(postCall);
  assert.deepEqual(postCall.body, { enabled: false });
});

test("worker code download sends a document", async () => {
  const { env, fetchImpl, telegramCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wk:1"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wcode"));
  assert.ok(telegramCalls.some((c) => c.method === "sendDocument"));
});

test("worker delete needs typed confirm word within the window", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wk:1"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wdel"));
  await post(env, fetchImpl, messageUpdate(OWNER, "wrong-name"));
  assert.ok(!cfCalls.some((c) => c.method === "DELETE"));
  assert.match(lastText(telegramCalls), /حذف نشد/);
  // Again, confirm word this time (exact name no longer needed).
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wk:1"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wdel"));
  await post(env, fetchImpl, messageUpdate(OWNER, " تأیید "));
  assert.ok(cfCalls.some((c) => c.method === "DELETE" && c.url.includes("/workers/scripts/fake-worker")));
});

test("worker delete confirmation expires after 2 minutes", async () => {
  const { env, fetchImpl, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wk:1"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wdel"));
  nowMs += 2 * 60 * 1000 + 1;
  await post(env, fetchImpl, messageUpdate(OWNER, "confirm"));
  assert.ok(!cfCalls.some((c) => c.method === "DELETE"));
});

test("self-protection: CAB's own worker cannot be deleted or disabled", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wk:0")); // cab itself
  assert.match(lastText(telegramCalls), /خود ربات CAB/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wdel"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wsub"));
  assert.ok(!cfCalls.some((c) => c.method === "DELETE"));
  assert.ok(!cfCalls.some((c) => c.method === "POST" && c.url.includes("/subdomain")));
});

test("read-only token 403 on write shows edit-token template button", async () => {
  const { env, fetchImpl, telegramCalls } = await setup({
    "POST /subdomain": { status: 403, body: { success: false, errors: [{ message: "no" }] } },
  });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wk:1"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wsub"));
  assert.match(lastText(telegramCalls), /فقط‌خواندنی/);
  const urlBtn = lastKeyboard(telegramCalls).flat().find((b) => b.url);
  assert.ok(urlBtn);
  assert.match(urlBtn.url, /dash\.cloudflare\.com\/profile\/api-tokens/);
  assert.match(decodeURIComponent(urlBtn.url), /workers_scripts/);
  assert.match(urlBtn.url, /accountId=cccccccccccccccccccccccccccccccc/);
});

// ---------------------------------------------------------------- zones

test("zone detail shows plan/nameservers and settings actions", async () => {
  const { env, fetchImpl, telegramCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  const text = lastText(telegramCalls);
  assert.match(text, /Free/);
  assert.match(text, /ns1\.example\.invalid/);
  assert.match(text, /flexible/);
  const datas = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  for (const d of ["v1:zdns", "v1:zpurge", "v1:zdev", "v1:zssl"]) assert.ok(datas.includes(d));
});

test("purge cache needs confirmation, then posts purge_everything", async () => {
  const { env, fetchImpl, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zpurge"));
  assert.ok(!cfCalls.some((c) => c.url.includes("purge_cache")));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zpurgeok"));
  const call = cfCalls.find((c) => c.url.includes("purge_cache"));
  assert.equal(call.method, "POST");
  assert.deepEqual(call.body, { purge_everything: true });
});

test("development mode and SSL mode change via PATCH", async () => {
  const { env, fetchImpl, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zdev"));
  const dev = cfCalls.find((c) => c.method === "PATCH" && c.url.includes("development_mode"));
  assert.deepEqual(dev.body, { value: "on" });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zssl"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:sslset:strict"));
  const ssl = cfCalls.find((c) => c.method === "PATCH" && c.url.includes("/ssl"));
  assert.deepEqual(ssl.body, { value: "strict" });
});

// ------------------------------------------------------------------ DNS

test("DNS add flow: type, name, content, proxy, confirm creates record", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zdns"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:radd"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:dnstype:A"));
  await post(env, fetchImpl, messageUpdate(OWNER, "www"));
  await post(env, fetchImpl, messageUpdate(OWNER, "192.0.2.20"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:dnsproxy:1"));
  assert.match(lastText(telegramCalls), /www/);
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:flowok:${JSON.parse(env.DB.settings.get("flow")).nonce}`));
  const call = cfCalls.find((c) => c.method === "POST" && c.url.includes("/dns_records"));
  assert.ok(call);
  assert.equal(call.body.type, "A");
  assert.equal(call.body.name, "www");
  assert.equal(call.body.content, "192.0.2.20");
  assert.equal(call.body.proxied, true);
});

test("DNS add rejects invalid content and saves nothing", async () => {
  const { env, fetchImpl, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zdns"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:radd"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:dnstype:A"));
  await post(env, fetchImpl, messageUpdate(OWNER, "www"));
  await post(env, fetchImpl, messageUpdate(OWNER, "not-an-ip"));
  assert.ok(!cfCalls.some((c) => c.method === "POST" && c.url.includes("/dns_records")));
});

test("record detail, edit flow updates, delete needs confirmation", async () => {
  const { env, fetchImpl, cfCalls, telegramCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zdns"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rec:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:redit"));
  await post(env, fetchImpl, messageUpdate(OWNER, "example.invalid"));
  await post(env, fetchImpl, messageUpdate(OWNER, "192.0.2.99"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:dnsproxy:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:flowok:${JSON.parse(env.DB.settings.get("flow")).nonce}`));
  const put = cfCalls.find((c) => c.method === "PUT");
  assert.ok(put && put.url.includes(`/dns_records/${REC}`));
  assert.equal(put.body.content, "192.0.2.99");
  assert.equal(put.body.proxied, false);
  // Delete: first tap only asks.
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rec:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rdel"));
  assert.ok(!cfCalls.some((c) => c.method === "DELETE"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rdelok"));
  assert.ok(cfCalls.some((c) => c.method === "DELETE" && c.url.includes(`/dns_records/${REC}`)));
});

// -------------------------------------------------------------- storage

test("D1 detail and SELECT query with capped output", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1sel:0"));
  assert.match(lastText(telegramCalls), /fake-db/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1sql"));
  await post(env, fetchImpl, messageUpdate(OWNER, "SELECT 42 AS n"));
  assert.match(lastText(telegramCalls), /n=42/);
  assert.ok(cfCalls.some((c) => c.method === "POST" && c.url.includes("/query")));
});

test("non-SELECT SQL is rejected before any Cloudflare call", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1sel:0"));
  for (const sql of [
    "DELETE FROM users",
    "SELECT 1; DROP TABLE users",
    "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
    "PRAGMA table_info(users)",
  ]) {
    await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1sql"));
    await post(env, fetchImpl, messageUpdate(OWNER, sql));
    assert.match(lastText(telegramCalls), /SELECT/);
  }
  assert.ok(!cfCalls.some((c) => c.url.includes("/query")));
});

test("KV keys: view value, delete with confirmation", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:kvsel:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:kvkey:0"));
  assert.match(lastText(telegramCalls), /hello-value/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:kvdel"));
  assert.ok(!cfCalls.some((c) => c.method === "DELETE"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:kvdelok"));
  assert.ok(cfCalls.some((c) => c.method === "DELETE" && c.url.includes("/values/greeting")));
});

test("R2 objects: list, detail, delete with confirmation", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:r2sel:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:r2obj:0"));
  assert.match(lastText(telegramCalls), /file\.txt/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:r2del"));
  assert.ok(!cfCalls.some((c) => c.method === "DELETE"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:r2delok"));
  assert.ok(cfCalls.some((c) => c.method === "DELETE" && c.url.includes("/objects/file.txt")));
});

test("stranger gets silence on control callbacks too", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(222000222, "v1:wk:1"));
  await post(env, fetchImpl, callbackUpdate(222000222, "v1:wdel"));
  assert.equal(telegramCalls.length, 0);
  assert.equal(cfCalls.length, 0);
});
