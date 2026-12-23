// Worker editing + full-coverage menus + detail-screen polish tests.
// All data invented; Telegram + Cloudflare mocked at fetch boundary.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const ZONE = "0123456789abcdef0123456789abcdef";
const KVNS = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const RULESET = "dddddddddddddddddddddddddddddddd";
const RULE = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const PAGERULE = "ffffffffffffffffffffffffffffffff";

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
    async arrayBuffer() {
      return new TextEncoder().encode(
        typeof body === "string" ? body : JSON.stringify(body)).buffer;
    },
  };
}

const BINDINGS = [
  { type: "secret_text", name: "MY_SECRET" },
  { type: "plain_text", name: "MODE", text: "prod" },
  { type: "d1", name: "DB", id: "fake-d1-id" },
  { type: "kv_namespace", name: "CACHE", namespace_id: KVNS },
  { type: "r2_bucket", name: "FILES", bucket_name: "fake-bucket" },
  { type: "durable_object_namespace", name: "ROOMS", class_name: "Room" },
];

function makeFetch() {
  const telegramCalls = [];
  const cfCalls = [];
  const zoneSettings = {
    development_mode: "off", ssl: "flexible", always_use_https: "off",
    http3: "on", brotli: "on", rocket_loader: "off", min_tls_version: "1.0",
  };
  const routes = [
    [/\/accounts\/[a-f0-9]+$/, { result: { name: "Fake Account", type: "standard" } }],
    [/\/workers\/scripts$/, {
      result: [
        { id: "cab", created_on: "2026-12-17T08:01:35.171915Z", modified_on: "2026-12-19T02:13:07.97316Z" },
        { id: "fake-worker", created_on: "2026-12-17T08:01:35.171915Z", modified_on: "2026-12-19T02:13:07.97316Z" },
      ],
    }],
    [/\/workers\/scripts\/[^/]+\/settings$/, {
      result: { compatibility_date: "2025-01-01", bindings: BINDINGS },
    }],
    [/\/workers\/scripts\/[^/]+\/subdomain$/, { result: { enabled: true } }],
    [/\/workers\/scripts\/[^/]+\/secrets(\/[^/]+)?$/, { result: {} }],
    [/\/workers\/routes(\/[^/]+)?$/, {
      result: [{ id: "route-1", pattern: "example.invalid/api/*", script: "fake-worker" }],
    }],
    [/\/workers\/scripts\/[^/]+$/, "export default { fetch() {} }"],
    [/\/zones\?/, {
      result: [{ id: ZONE, name: "example.invalid", status: "active" }],
      result_info: { total_count: 1 },
    }],
    [/\/zones\/[a-f0-9]+\/settings\/([a-z0-9_]+)$/, null], // dynamic below
    [/\/zones\/[a-f0-9]+\/rulesets\/[a-f0-9]+\/rules(\/[a-f0-9]+)?$/, { result: {} }],
    [/\/zones\/[a-f0-9]+\/rulesets\/[a-f0-9]+$/, {
      result: {
        id: RULESET, name: "custom", phase: "http_request_firewall_custom",
        rules: [{ id: RULE, action: "block", expression: "(ip.src.country eq \"XX\")", enabled: true, description: "fake rule" }],
      },
    }],
    [/\/zones\/[a-f0-9]+\/rulesets$/, {
      result: [{ id: RULESET, name: "custom", phase: "http_request_firewall_custom", kind: "zone" }],
    }],
    [/\/zones\/[a-f0-9]+\/pagerules(\/[a-f0-9]+)?$/, {
      result: [{
        id: PAGERULE, status: "active",
        targets: [{ target: "url", constraint: { operator: "matches", value: "example.invalid/old/*" } }],
        actions: [{ id: "forwarding_url", value: { url: "https://example.invalid/new", status_code: 301 } }],
      }],
    }],
    [/\/zones\/[a-f0-9]+$/, {
      result: {
        id: ZONE, name: "example.invalid", status: "active",
        plan: { name: "Free" }, name_servers: ["ns1.example.invalid"],
        created_on: "2026-01-01T00:00:00Z",
      },
    }],
    [/\/d1\/database\/[^/]+\/query$/, { result: [{ results: [{ n: 1 }], success: true }] }],
    [/\/d1\/database\/cab-db-uuid$/, {
      result: { uuid: "cab-db-uuid", name: "cab-db", created_at: "2026-01-01T00:00:00Z", num_tables: 5, file_size: 10 },
    }],
    [/\/d1\/database\/[^/]+$/, {
      result: { uuid: "fake-uuid-1", name: "fake-db", created_at: "2026-01-01T00:00:00Z", num_tables: 3, file_size: 12345 },
    }],
    [/\/d1\/database/, {
      result: [{ uuid: "cab-db-uuid", name: "cab-db" }, { uuid: "fake-uuid-1", name: "fake-db" }],
      result_info: { total_count: 2 },
    }],
    [/\/storage\/kv\/namespaces\/[a-f0-9]+\/keys/, { result: [{ name: "greeting" }] }],
    [/\/storage\/kv\/namespaces\/[a-f0-9]+\/values\//, "hello-value"],
    [/\/storage\/kv\/namespaces/, {
      result: [{ id: KVNS, title: "fake-kv" }],
      result_info: { total_count: 1 },
    }],
    [/\/r2\/buckets\/[^/]+\/objects\//, "object-bytes"],
    [/\/r2\/buckets\/[^/]+\/objects(\?|$)/, { result: [{ key: "file.txt", size: 99 }] }],
    [/\/r2\/buckets$/, { result: { buckets: [{ name: "fake-bucket", creation_date: "2026-01-01" }] } }],
    [/\/r2\/buckets\/[^/]+$/, { result: {} }],
    [/\/pages\/projects\/[^/]+\/deployments\/[^/]+$/, { result: {} }],
    [/\/pages\/projects\/[^/]+\/deployments$/, {
      result: [{
        id: "dep-1", environment: "production", url: "https://fake-page.pages.dev",
        created_on: "2026-01-02T00:00:00Z", latest_stage: { status: "success" },
      }],
    }],
    [/\/pages\/projects/, {
      result: [{ name: "fake-page", subdomain: "fake-page.pages.dev", created_on: "2026-01-01" }],
    }],
    [/\/queues(\/[^/]+)?$/, { result: [{ queue_id: "q1", queue_name: "fake-queue", created_on: "2026-01-01" }] }],
    [/\/cfd_tunnel(\/[^/]+)?$/, { result: [{ id: "tun1", name: "fake-tunnel", status: "healthy", created_at: "2026-01-01" }] }],
    [/\/access\/apps(\/[^/]+)?$/, { result: [{ id: "acc1", name: "fake-app", domain: "app.example.invalid", type: "self_hosted" }] }],
  ];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/file/")) {
      telegramCalls.push({ method: "downloadFile", payload: {} });
      return jsonResponse(200, "export default { fetch() { return new Response('hi') } }");
    }
    if (u.startsWith("https://api.telegram.org/")) {
      const method = u.split("/").pop();
      const payload = init.body instanceof FormData
        ? { form: true }
        : JSON.parse(init.body ?? "{}");
      telegramCalls.push({ method, payload });
      if (method === "getFile") {
        return jsonResponse(200, { ok: true, result: { file_path: "documents/fake.js" } });
      }
      return jsonResponse(200, { ok: true, result: {} });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      const method = init.method ?? "GET";
      let body = null;
      let formParts = null;
      if (init.body instanceof FormData) {
        formParts = {};
        for (const [k, v] of init.body.entries()) {
          formParts[k] = typeof v === "string" ? v : await v.text();
        }
      } else if (typeof init.body === "string") {
        try { body = JSON.parse(init.body); } catch { body = init.body; }
      } else if (init.body) {
        body = `<bytes:${init.body.byteLength ?? "?" }>`;
      }
      cfCalls.push({ url: u, method, body, formParts });
      const settingMatch = u.match(/\/settings\/([a-z0-9_]+)$/);
      if (settingMatch && u.includes("/zones/")) {
        if (method === "PATCH") zoneSettings[settingMatch[1]] = body.value;
        return jsonResponse(200, { success: true, result: { value: zoneSettings[settingMatch[1]] ?? "" } });
      }
      if (formParts) return jsonResponse(200, { success: true, result: {} });
      for (const [pattern, routeBody] of routes) {
        if (routeBody && pattern.test(u)) {
          return typeof routeBody === "string"
            ? jsonResponse(200, routeBody)
            : jsonResponse(200, { success: true, ...routeBody });
        }
      }
      return jsonResponse(200, { success: true, result: {} });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, telegramCalls, cfCalls, zoneSettings };
}

function messageUpdate(userId, text) {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1),
    message: { message_id: 10, from: { id: userId }, chat: { id: userId, type: "private" }, text },
  };
}
function documentUpdate(userId, fileName = "worker.js", fileSize = 100) {
  return {
    update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1),
    message: {
      message_id: 11, from: { id: userId }, chat: { id: userId, type: "private" },
      document: { file_id: "fake-file-id", file_name: fileName, file_size: fileSize },
    },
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

async function setup() {
  nowMs = 1_700_000_000_000;
  const db = new FakeD1();
  const env = makeEnv(db);
  const mock = makeFetch();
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
async function openWorker(env, fetchImpl) {
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wk:1")); // fake-worker
}

// ---------------------------------------------------------------- polish

test("polish: Persian-first title, readable Jalali date, clean binding lines, no مقدار:", async () => {
  const { env, fetchImpl, telegramCalls } = await setup();
  await openWorker(env, fetchImpl);
  const html = lastText(telegramCalls);
  assert.match(html, /<h1>⚙️ ورکر: fake-worker<\/h1>/);
  assert.ok(!html.includes("مقدار:"), "no repetitive lead-in");
  assert.ok(!html.includes("2026-12-17T"), "no raw ISO date");
  assert.match(html, /۱۴۰۵/, "Jalali year shown");
  assert.match(html, /سکرت: MY_SECRET/);
  assert.match(html, /متغیر معمولی: MODE/);
  assert.match(html, /دیتابیس D1: DB/);
  assert.match(html, /فضای KV: CACHE/);
  assert.ok(!html.includes("prod"), "plain value not on detail screen");
  for (const cell of html.matchAll(/<td>([^<]*)/g)) {
    assert.ok(!/^[A-Za-z]/.test(cell[1]), `cell starts with English: ${cell[1]}`);
  }
  const datas = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(datas.includes("v1:wedit"));
});

test("polish: zone detail title and date are clean", async () => {
  const { env, fetchImpl, telegramCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  const html = lastText(telegramCalls);
  assert.match(html, /<h1>🌐 دامنه: example\.invalid<\/h1>/);
  assert.ok(!html.includes("مقدار:"));
  assert.ok(!html.includes("2026-01-01T"));
  const datas = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(datas.includes("v1:zsettings"));
});

// ------------------------------------------------------------ worker edit

test("edit plain variable preserves every other binding in the PATCH", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await openWorker(env, fetchImpl);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wedit"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wvars"));
  assert.match(lastText(telegramCalls), /prod/); // plain value visible in edit screen
  assert.ok(!lastText(telegramCalls).includes("MY_SECRET_VALUE"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wvari:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wvaredit"));
  await post(env, fetchImpl, messageUpdate(OWNER, "staging"));
  const patch = cfCalls.find((c) => c.method === "PATCH" && c.url.includes("/settings"));
  assert.ok(patch, "settings PATCH sent");
  const settings = JSON.parse(patch.formParts.settings);
  const byName = Object.fromEntries(settings.bindings.map((b) => [b.name, b]));
  assert.equal(byName.MODE.text, "staging");
  assert.deepEqual(byName.MY_SECRET, { type: "secret_text", name: "MY_SECRET" });
  assert.equal(byName.DB.id, "fake-d1-id");
  assert.equal(byName.CACHE.namespace_id, KVNS);
  assert.equal(byName.FILES.bucket_name, "fake-bucket");
  assert.equal(byName.ROOMS.class_name, "Room");
});

test("add and delete plain variable; add secret deletes message, value never shown", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await openWorker(env, fetchImpl);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wvars"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wvaradd"));
  await post(env, fetchImpl, messageUpdate(OWNER, "NEW_VAR"));
  await post(env, fetchImpl, messageUpdate(OWNER, "hello"));
  let patch = cfCalls.filter((c) => c.method === "PATCH").at(-1);
  let settings = JSON.parse(patch.formParts.settings);
  assert.ok(settings.bindings.some((b) => b.name === "NEW_VAR" && b.text === "hello"));
  assert.ok(settings.bindings.some((b) => b.name === "DB"));

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wsecadd"));
  await post(env, fetchImpl, messageUpdate(OWNER, "API_KEY"));
  telegramCalls.length = 0;
  await post(env, fetchImpl, messageUpdate(OWNER, "super-secret-value"));
  assert.ok(telegramCalls.some((c) => c.method === "deleteMessage"));
  assert.ok(!lastText(telegramCalls).includes("super-secret-value"));
  const put = cfCalls.find((c) => c.method === "PUT" && c.url.includes("/secrets"));
  assert.deepEqual(put.body, { name: "API_KEY", text: "super-secret-value", type: "secret_text" });

  // Delete the secret with confirmation.
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wvars"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wseci:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wsecdel"));
  assert.ok(!cfCalls.some((c) => c.method === "DELETE" && c.url.includes("/secrets/")));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wsecdelok"));
  assert.ok(cfCalls.some((c) => c.method === "DELETE" && c.url.endsWith("/secrets/MY_SECRET")));
});

test("code upload needs confirmation first, keeps bindings, rejects bad files", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await openWorker(env, fetchImpl);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wupload"));
  // File before confirmation: not deployed.
  await post(env, fetchImpl, documentUpdate(OWNER));
  assert.ok(!cfCalls.some((c) => c.method === "PUT" && c.url.includes("/workers/scripts/fake-worker")));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wupload"));
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:fok:${JSON.parse(env.DB.settings.get("flow")).nonce}`));
  await post(env, fetchImpl, documentUpdate(OWNER, "evil.txt"));
  assert.ok(!cfCalls.some((c) => c.method === "PUT" && c.formParts?.metadata));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wupload"));
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:fok:${JSON.parse(env.DB.settings.get("flow")).nonce}`));
  await post(env, fetchImpl, documentUpdate(OWNER, "worker.js"));
  // File seen first: name/size confirm before anything deploys.
  assert.ok(!cfCalls.some((c) => c.method === "PUT" && c.formParts?.metadata));
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:fok:${JSON.parse(env.DB.settings.get("flow")).nonce}`));
  const put = cfCalls.find((c) => c.method === "PUT" && c.formParts?.metadata);
  assert.ok(put);
  const metadata = JSON.parse(put.formParts.metadata);
  assert.equal(metadata.main_module, "worker.js");
  assert.ok(metadata.keep_bindings.includes("secret_text"));
  assert.ok(metadata.keep_bindings.includes("d1"));
  assert.match(put.formParts["worker.js"], /export default/);
  assert.match(lastText(telegramCalls), /دیپلوی شد/);
});

test("create new worker from name + file; CAB name refused", async () => {
  const { env, fetchImpl, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:workers:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wnew"));
  await post(env, fetchImpl, messageUpdate(OWNER, "cab"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wnew"));
  await post(env, fetchImpl, messageUpdate(OWNER, "brand-new"));
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:fok:${JSON.parse(env.DB.settings.get("flow")).nonce}`));
  await post(env, fetchImpl, documentUpdate(OWNER));
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:fok:${JSON.parse(env.DB.settings.get("flow")).nonce}`));
  const put = cfCalls.find((c) => c.method === "PUT" && c.url.endsWith("/workers/scripts/brand-new"));
  assert.ok(put);
  assert.ok(!cfCalls.some((c) => c.method === "PUT" && c.url.endsWith("/workers/scripts/cab")));
});

test("self-protection: edit/upload/vars on CAB itself are blocked", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wk:0")); // cab
  for (const action of ["v1:wedit", "v1:wvars", "v1:wupload", "v1:wroutes"]) {
    await post(env, fetchImpl, callbackUpdate(OWNER, action));
    assert.match(lastText(telegramCalls), /خود ربات CAB/);
  }
  assert.ok(!cfCalls.some((c) => ["PUT", "PATCH", "POST", "DELETE"].includes(c.method)));
});

test("worker routes: list, add, delete with confirmation", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await openWorker(env, fetchImpl);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wroutes"));
  assert.match(lastText(telegramCalls), /example\.invalid\/api/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wrouteadd"));
  await post(env, fetchImpl, messageUpdate(OWNER, "example.invalid/web/*"));
  const created = cfCalls.find((c) => c.method === "POST" && c.url.includes("/workers/routes"));
  assert.deepEqual(created.body, { pattern: "example.invalid/web/*", script: "fake-worker" });
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wroutes"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wroutei:0"));
  assert.ok(!cfCalls.some((c) => c.method === "DELETE"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:wroutedelok"));
  assert.ok(cfCalls.some((c) => c.method === "DELETE" && c.url.endsWith("/workers/routes/route-1")));
});

// ------------------------------------------------------------- containers

test("create D1/KV/R2 and delete with typed confirm; CAB db protected", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1new"));
  await post(env, fetchImpl, messageUpdate(OWNER, "new-db"));
  assert.ok(cfCalls.some((c) => c.method === "POST" && c.url.includes("/d1/database") && c.body.name === "new-db"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:kvnew"));
  await post(env, fetchImpl, messageUpdate(OWNER, "new-kv"));
  assert.ok(cfCalls.some((c) => c.method === "POST" && c.url.includes("/storage/kv/namespaces")));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:r2new"));
  await post(env, fetchImpl, messageUpdate(OWNER, "new-bucket"));
  assert.ok(cfCalls.some((c) => c.method === "POST" && c.url.includes("/r2/buckets")));

  // Delete fake-db (index 1) needs the typed confirm word.
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1sel:1"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:contdel"));
  await post(env, fetchImpl, messageUpdate(OWNER, "wrong"));
  assert.ok(!cfCalls.some((c) => c.method === "DELETE"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1sel:1"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:contdel"));
  await post(env, fetchImpl, messageUpdate(OWNER, "تایید"));
  assert.ok(cfCalls.some((c) => c.method === "DELETE" && c.url.includes("/d1/database/fake-uuid-1")));

  // CAB's own database cannot be deleted.
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1sel:0"));
  assert.match(lastText(telegramCalls), /دیتابیس خود ربات CAB/);
  cfCalls.length = 0;
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:contdel"));
  assert.match(lastText(telegramCalls), /ممنوع/);
  assert.ok(!cfCalls.some((c) => c.method === "DELETE"));
});

test("KV write value and R2 upload/download", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:kvsel:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:kvaddkey"));
  await post(env, fetchImpl, messageUpdate(OWNER, "color"));
  await post(env, fetchImpl, messageUpdate(OWNER, "blue"));
  const put = cfCalls.find((c) => c.method === "PUT" && c.url.includes("/values/color"));
  assert.ok(put);
  assert.equal(put.body, "blue");

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:r2sel:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:r2upload"));
  await post(env, fetchImpl, documentUpdate(OWNER, "note.txt", 50));
  assert.ok(cfCalls.some((c) => c.method === "PUT" && c.url.includes("/objects/note.txt")));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:r2sel:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:r2obj:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:r2download"));
  assert.ok(telegramCalls.some((c) => c.method === "sendDocument"));
});

test("D1 write query needs explicit confirmation, single statement only", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1sel:1"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1write"));
  await post(env, fetchImpl, messageUpdate(OWNER, "INSERT INTO t VALUES (1); DROP TABLE t"));
  assert.ok(!cfCalls.some((c) => c.url.includes("/query")));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:d1write"));
  await post(env, fetchImpl, messageUpdate(OWNER, "INSERT INTO t VALUES (1)"));
  assert.match(lastText(telegramCalls), /هشدار/);
  assert.ok(!cfCalls.some((c) => c.url.includes("/query")));
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:fok:${JSON.parse(env.DB.settings.get("flow")).nonce}`));
  const q = cfCalls.find((c) => c.url.includes("/query"));
  assert.equal(q.body.sql, "INSERT INTO t VALUES (1)");
});

// ------------------------------------------------------------------ extra

test("pages deployments list/detail/delete", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:pages"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:pageidx:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:pagedeps"));
  assert.match(lastText(telegramCalls), /production/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:depidx:0"));
  assert.match(lastText(telegramCalls), /دیپلوی: fake-page/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:depdel"));
  assert.ok(!cfCalls.some((c) => c.method === "DELETE"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:depdelok"));
  assert.ok(cfCalls.some((c) => c.method === "DELETE" && c.url.includes("/deployments/dep-1")));
});

test("create queue, tunnel and access app", async () => {
  const { env, fetchImpl, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:qnew"));
  await post(env, fetchImpl, messageUpdate(OWNER, "new-queue"));
  assert.ok(cfCalls.some((c) => c.method === "POST" && c.url.includes("/queues") && c.body.queue_name === "new-queue"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:tunnew"));
  await post(env, fetchImpl, messageUpdate(OWNER, "new-tunnel"));
  const tun = cfCalls.find((c) => c.method === "POST" && c.url.includes("/cfd_tunnel"));
  assert.equal(tun.body.config_src, "cloudflare");
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:accnew"));
  await post(env, fetchImpl, messageUpdate(OWNER, "my app"));
  await post(env, fetchImpl, messageUpdate(OWNER, "app.example.invalid"));
  const acc = cfCalls.find((c) => c.method === "POST" && c.url.includes("/access/apps"));
  assert.equal(acc.body.domain, "app.example.invalid");
  assert.equal(acc.body.type, "self_hosted");
});

test("firewall rule create and edit; redirect create and edit", async () => {
  const { env, fetchImpl, cfCalls } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fw"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fwnew"));
  await post(env, fetchImpl, messageUpdate(OWNER, "(http.host eq \"example.invalid\")"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fwaction:challenge"));
  const created = cfCalls.find((c) => c.method === "POST" && c.url.includes("/rules"));
  assert.equal(created.body.action, "challenge");
  assert.match(created.body.expression, /http\.host/);

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fw"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fwrs:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fwrule:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fwedit"));
  await post(env, fetchImpl, messageUpdate(OWNER, "(ip.src.country eq \"YY\")"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:fwaction:block"));
  const patched = cfCalls.find((c) => c.method === "PATCH" && c.url.includes(`/rules/${RULE}`));
  assert.equal(patched.body.action, "block");

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:redir"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:redirnew"));
  await post(env, fetchImpl, messageUpdate(OWNER, "example.invalid/old/*"));
  await post(env, fetchImpl, messageUpdate(OWNER, "https://example.invalid/new"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:redirstatus:302"));
  const pr = cfCalls.find((c) => c.method === "POST" && c.url.includes("/pagerules"));
  assert.equal(pr.body.actions[0].value.status_code, 302);
  assert.equal(pr.body.targets[0].constraint.value, "example.invalid/old/*");

  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:redir"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rediridx:0"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:rediredit"));
  await post(env, fetchImpl, messageUpdate(OWNER, "example.invalid/older/*"));
  await post(env, fetchImpl, messageUpdate(OWNER, "https://example.invalid/newer"));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:redirstatus:301"));
  const put = cfCalls.find((c) => c.method === "PUT" && c.url.includes(`/pagerules/${PAGERULE}`));
  assert.ok(put);
});

test("zone settings toggles and min TLS", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls, zoneSettings } = await setup();
  await post(env, fetchImpl, callbackUpdate(OWNER, `v1:zone:${ZONE}`));
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zsettings"));
  assert.match(lastText(telegramCalls), /همیشه HTTPS/);
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zset:always_use_https"));
  assert.equal(zoneSettings.always_use_https, "on");
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:zset:rocket_loader"));
  assert.equal(zoneSettings.rocket_loader, "on");
  await post(env, fetchImpl, callbackUpdate(OWNER, "v1:ztls:1.2"));
  assert.equal(zoneSettings.min_tls_version, "1.2");
  assert.ok(cfCalls.some((c) => c.method === "PATCH" && c.url.includes("/settings/http3") === false));
});

test("stranger silence on new callbacks and document flows", async () => {
  const { env, fetchImpl, telegramCalls, cfCalls } = await setup();
  await openWorker(env, fetchImpl);
  telegramCalls.length = 0;
  cfCalls.length = 0;
  for (const data of ["v1:wedit", "v1:wvars", "v1:wupload", "v1:fok", "v1:d1new", "v1:contdel", "v1:fwnew", "v1:zsettings"]) {
    await post(env, fetchImpl, callbackUpdate(222000222, data));
  }
  await post(env, fetchImpl, documentUpdate(222000222));
  await post(env, fetchImpl, messageUpdate(222000222, "staging"));
  assert.equal(telegramCalls.length, 0);
  assert.equal(cfCalls.length, 0);
});
