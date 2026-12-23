// Extra-areas tests: Pages, Queues, Tunnels, Access, firewall,
// redirects, analytics, audit log, opt-in raw API.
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
    [/\/pages\/projects/, { result: [{ name: "fake-page", subdomain: "fake-page.pages.dev", created_on: "2026-01-01" }] }],
    [/\/queues/, { result: [{ queue_id: "fake-queue-id", queue_name: "fake-queue", created_on: "2026-01-01" }] }],
    [/\/cfd_tunnel/, { result: [{ id: "fake-tunnel-id", name: "fake-tunnel", status: "healthy", created_at: "2026-01-01" }] }],
    [/\/access\/apps/, { result: [{ id: "fake-app-id", name: "fake-app", domain: "app.example.invalid", type: "self_hosted" }] }],
    [/\/rulesets\/[a-f0-9]+\/rules\/[a-f0-9]+$/, { result: {} }],
    [/\/rulesets\/[a-f0-9]+$/, { result: { id: "dddddddddddddddddddddddddddddddd", name: "fake-fw", phase: "http_request_firewall_custom",
      rules: [{ id: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", action: "block", expression: "(ip.src eq 192.0.2.1)", enabled: true, description: "block fake" }] } }],
    [/\/rulesets$/, { result: [{ id: "dddddddddddddddddddddddddddddddd", name: "fake-fw", phase: "http_request_firewall_custom", kind: "zone" }] }],
    [/\/pagerules/, { result: [{ id: "ffffffffffffffffffffffffffffffff", status: "active",
      targets: [{ constraint: { value: "example.invalid/old*" } }], actions: [{ id: "forwarding_url" }] }] }],
    [/\/analytics\/dashboard/, { result: { totals: { requests: { all: 1234 }, bandwidth: { all: 5678 }, threats: { all: 2 }, uniques: { all: 90 } } } }],
    [/\/audit_logs/, { result: [{ action: { type: "dns_record_create" }, actor: { email: "owner@example.invalid" }, when: "2026-01-01T00:00:00Z" }] }],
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


// ---------------------------------------------------------- extra areas

test("more menu lists every extra section", async () => {
  const { env, fetchImpl, telegramCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:more"));
  const datas = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  for (const d of ["v1:pages","v1:queues","v1:tunnels","v1:access","v1:fw","v1:redir","v1:analytics","v1:auditlog","v1:raw"]) {
    assert.ok(datas.includes(d), d);
  }
});

test("pages/queues/tunnels/access detail + two-step delete", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  for (const [list, idx, name] of [
    ["v1:pages", "v1:pageidx:0", "fake-page"],
    ["v1:queues", "v1:queueidx:0", "fake-queue"],
    ["v1:tunnels", "v1:tunidx:0", "fake-tunnel"],
    ["v1:access", "v1:accidx:0", "fake-app"],
  ]) {
    await post(env, fetchImpl, callbackUpdate(OWNER, list));
    await post(env, fetchImpl, callbackUpdate(OWNER, idx));
    assert.match(lastText(telegramCalls), new RegExp(name));
    await post(env, fetchImpl, callbackUpdate(OWNER, "v1:xdel"));
    const deletesBefore = cfCalls.filter((c) => c.method === "DELETE").length;
    await post(env, fetchImpl, callbackUpdate(OWNER, "v1:xdelok"));
    assert.equal(cfCalls.filter((c) => c.method === "DELETE").length, deletesBefore + 1);
  }
});

test("firewall ruleset rule toggle PATCHes enabled", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fw"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fwrs:0"));
  assert.match(lastText(telegramCalls), /block/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fwrule:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fwtoggle"));
  const patch = cfCalls.find((c) => c.method === "PATCH" && c.url.includes("/rules/"));
  assert.ok(patch);
  assert.deepEqual(patch.body, { enabled: false });
});

test("redirect page rule toggle and delete", async () => {
  const { env, fetchImpl, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:redir"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rediridx:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:redirtoggle"));
  const patch = cfCalls.find((c) => c.method === "PATCH" && c.url.includes("/pagerules/"));
  assert.deepEqual(patch.body, { status: "disabled" });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rediridx:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:xdel"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:xdelok"));
  assert.ok(cfCalls.some((c) => c.method === "DELETE" && c.url.includes("/pagerules/")));
});

test("analytics and audit log render", async () => {
  const { env, fetchImpl, telegramCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:analytics"));
  assert.match(lastText(telegramCalls), /1234/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:auditlog"));
  assert.match(lastText(telegramCalls), /dns_record_create/);
});

test("raw API is off by default, opt-in works, ownership denied", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:raw"));
  assert.match(lastText(telegramCalls), /خاموش/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rawgo")); // still off: no flow
  await post(env, fetchImpl, messageUpdate(OWNER, "GET /zones"));
  assert.ok(!cfCalls.some((c) => c.url.endsWith("/zones")));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rawon"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rawgo"));
  await post(env, fetchImpl, messageUpdate(OWNER, "GET /zones?per_page=1"));
  assert.ok(cfCalls.some((c) => c.method === "GET" && c.url.includes("/zones?per_page=1")));
  // Ownership endpoints stay denied even when on.
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rawgo"));
  await post(env, fetchImpl, messageUpdate(OWNER, "DELETE /user/tokens/abc"));
  assert.ok(!cfCalls.some((c) => c.url.includes("/user/tokens")));
  assert.match(lastText(telegramCalls), /مجاز نیست/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rawoff"));
});
