// Add-domain tests: zones list button, name validation/normalization,
// POST /zones on the active account, nameserver next-step screen, and
// honest errors (exists / other account / permission with template
// button). All data invented; Telegram + Cloudflare mocked.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest, TOKEN_PERMISSIONS } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const ACCOUNT = "cccccccccccccccccccccccccccccccc";
const ZONE = "0123456789abcdef0123456789abcdef";

function makeEnv(db) {
  return {
    DB: db,
    BOT_TOKEN: "111:fake-bot-token",
    WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456",
    CF_API_TOKEN: "fake-cf-token",
    CF_ACCOUNT_ID: ACCOUNT,
  };
}

function jsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300, status,
    clone() { return this; },
    async json() { return body; },
    async text() { return JSON.stringify(body); },
  };
}

// createResult: {status, body} for POST /zones.
function makeFetch(createResult, zones = [{ id: ZONE, name: "old.example", status: "active" }]) {
  const telegramCalls = [];
  const cfCalls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      telegramCalls.push({ method: u.split("/").pop(), payload: JSON.parse(init.body) });
      return jsonResponse(200, { ok: true, result: {} });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      const method = init.method ?? "GET";
      cfCalls.push({ url: u, method, body: init.body ? JSON.parse(init.body) : null });
      if (method === "POST" && u.endsWith("/zones")) {
        return jsonResponse(createResult.status, createResult.body);
      }
      if (u.includes("/zones?")) {
        return jsonResponse(200, { success: true, result: zones, result_info: { total_count: zones.length } });
      }
      return jsonResponse(200, { success: true, result: { name: "Fake Account", type: "standard" } });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, telegramCalls, cfCalls };
}

const OK_CREATE = {
  status: 200,
  body: { success: true, result: {
    id: ZONE, name: "new.example", status: "pending",
    plan: { name: "Free" },
    name_servers: ["ada.ns.example", "bob.ns.example"],
  } },
};

let upd = 9000;
function messageUpdate(text) {
  return { update_id: ++upd,
    message: { message_id: 10, from: { id: OWNER }, chat: { id: OWNER, type: "private" }, text } };
}
function callbackUpdate(data) {
  return { update_id: ++upd,
    callback_query: { id: "fake-callback-id", from: { id: OWNER }, data,
      message: { message_id: 20, chat: { id: OWNER, type: "private" } } } };
}

async function post(env, fetchImpl, update) {
  const request = new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: { "Content-Type": "application/json",
      "x-telegram-bot-api-secret-token": "fake-webhook-secret" },
    body: JSON.stringify(update),
  });
  return handleRequest(request, env, { fetchImpl, now: () => 1_700_000_000_000 });
}

async function setup(createResult = OK_CREATE, zones) {
  const db = new FakeD1();
  const env = makeEnv(db);
  const mock = makeFetch(createResult, zones);
  await post(env, mock.fetchImpl, messageUpdate(env.SETUP_CODE));
  mock.telegramCalls.length = 0;
  mock.cfCalls.length = 0;
  return { db, env, ...mock };
}

function lastPayload(calls) {
  const sends = calls.filter((c) =>
    ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method));
  return sends.at(-1)?.payload ?? {};
}
function lastText(calls) {
  const p = lastPayload(calls);
  return p.rich_message?.html ?? p.text ?? "";
}
function lastButtons(calls) {
  return (lastPayload(calls).reply_markup?.inline_keyboard ?? []).flat();
}

async function addDomain(ctx, name) {
  await post(ctx.env, ctx.fetchImpl, callbackUpdate("v1:znew"));
  await post(ctx.env, ctx.fetchImpl, messageUpdate(name));
}

test("zones list has an add-domain button; success shows nameservers + pending", async () => {
  const ctx = await setup();
  await post(ctx.env, ctx.fetchImpl, callbackUpdate("v1:zones:0"));
  assert.ok(lastButtons(ctx.telegramCalls).some((b) => b.callback_data === "v1:znew"));

  await addDomain(ctx, "https://www.New.Example/");
  const create = ctx.cfCalls.find((c) => c.method === "POST" && c.url.endsWith("/zones"));
  assert.ok(create, "POST /zones called");
  assert.deepEqual(create.body, { name: "new.example", account: { id: ACCOUNT }, type: "full" });
  const text = lastText(ctx.telegramCalls);
  assert.match(text, /ada\.ns\.example/);
  assert.match(text, /bob\.ns\.example/);
  assert.match(text, /در انتظار|pending/);
  assert.match(text, /ثبت‌کننده|registrar/);
});

test("invalid domain names are rejected before any API write", async () => {
  for (const bad of ["localhost", "bad_name.example", "-bad.example", "a b.example", "192.0.2.1"]) {
    const ctx = await setup();
    await addDomain(ctx, bad);
    assert.ok(!ctx.cfCalls.some((c) => c.method === "POST"), `no POST for ${bad}`);
    assert.match(lastText(ctx.telegramCalls), /معتبر نیست|not a valid/);
  }
});

test("domain already in this account is reported, not re-created", async () => {
  const ctx = await setup(OK_CREATE, [{ id: ZONE, name: "new.example", status: "active" }]);
  await addDomain(ctx, "new.example");
  assert.ok(!ctx.cfCalls.some((c) => c.method === "POST"));
  assert.match(lastText(ctx.telegramCalls), /از قبل در همین اکانت|already in this account/);
});

test("domain in another account (1097) gets its own honest message", async () => {
  const ctx = await setup({ status: 400, body: { success: false,
    errors: [{ code: 1097, message: "fake" }] } });
  await addDomain(ctx, "new.example");
  assert.match(lastText(ctx.telegramCalls), /اکانت دیگری|another Cloudflare account/);
});

test("permission failure offers the ready-made token template button", async () => {
  const ctx = await setup({ status: 403, body: { success: false,
    errors: [{ code: 9109, message: "fake" }] } });
  await addDomain(ctx, "new.example");
  const btn = lastButtons(ctx.telegramCalls)
    .find((b) => String(b.url ?? "").includes("dash.cloudflare.com/profile/api-tokens"));
  assert.ok(btn, "template button present");
  const perms = JSON.parse(new URL(btn.url).searchParams.get("permissionGroupKeys"));
  assert.equal(Object.fromEntries(perms.map((p) => [p.key, p.type])).zone, "edit");
});

test("token template requests Zone Edit (zone creation permission)", () => {
  assert.equal(TOKEN_PERMISSIONS.find((p) => p.key === "zone")?.type, "edit");
});
