// Links & obvious-gap tests: worker/Pages/zone/record links, copyable
// ids, list search + refresh. All data invented, APIs mocked.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const ZONE = "0123456789abcdef0123456789abcdef";

function jsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300, status,
    clone() { return this; },
    async json() { return body; },
    async text() { return typeof body === "string" ? body : JSON.stringify(body); },
  };
}

// state: { subdomainEnabled, accountSubdomain (null = API error) }
function makeFetch(state = {}) {
  const telegramCalls = [];
  const routes = [
    [/\/workers\/subdomain$/, state.accountSubdomain === null
      ? null : { result: { subdomain: state.accountSubdomain ?? "fakeacct" } }],
    [/\/workers\/scripts$/, { result: [
      { id: "alpha-worker", created_on: "2026-01-01", modified_on: "2026-01-02" },
      { id: "beta-worker", created_on: "2026-01-01", modified_on: "2026-01-02" },
    ] }],
    [/\/workers\/scripts\/[^/]+\/settings$/, { result: { compatibility_date: "2025-01-01", bindings: [] } }],
    [/\/workers\/scripts\/[^/]+\/subdomain$/, { result: { enabled: state.subdomainEnabled !== false } }],
    [/\/workers\/routes$/, { result: [{ pattern: "example.invalid/api/*", script: "alpha-worker" }] }],
    [/\/pages\/projects\/[^/]+\/deployments$/, { result: [{
      id: "dep-1", environment: "production", url: "https://dep-1.fake-proj.pages.dev",
      created_on: "2026-01-01", latest_stage: { status: "success" },
    }] }],
    [/\/pages\/projects$/, { result: [{
      name: "fake-proj", subdomain: "fake-proj.pages.dev", created_on: "2026-01-01",
    }] }],
    [/\/zones\/[a-f0-9]+\/settings\//, { result: { value: "off" } }],
    [/\/dns_records(\?|$)/, {
      result: [{ id: "a".repeat(32), type: "A", name: "www.example.invalid", content: "192.0.2.10", proxied: true, ttl: 1 }],
      result_info: { total_count: 1 },
    }],
    [/\/zones\/[a-f0-9]+$/, { result: {
      id: ZONE, name: "example.invalid", status: "active",
      plan: { name: "Free" }, name_servers: ["ns1.example.invalid"], created_on: "2026-01-01",
    } }],
    [/\/accounts\/[a-f0-9]+$/, { result: { name: "Fake Account", type: "standard" } }],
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
    for (const [pattern, body] of routes) {
      if (pattern.test(u)) {
        return body === null
          ? jsonResponse(500, { success: false, errors: [{ message: "fake" }] })
          : jsonResponse(200, { success: true, ...body });
      }
    }
    return jsonResponse(404, { success: false, errors: [{ message: "fake" }] });
  };
  return { fetchImpl, telegramCalls };
}

let upd = 5000;
const msg = (text) => ({ update_id: ++upd, message: {
  message_id: 10, from: { id: OWNER }, chat: { id: OWNER, type: "private" }, text } });
const cb = (data) => ({ update_id: ++upd, callback_query: {
  id: "cb", from: { id: OWNER }, data,
  message: { message_id: 20, chat: { id: OWNER, type: "private" } } } });

async function post(env, fetchImpl, update) {
  return handleRequest(new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-telegram-bot-api-secret-token": "fake-webhook-secret" },
    body: JSON.stringify(update),
  }), env, { fetchImpl, now: () => 1_700_000_000_000 });
}

async function setup(state) {
  const env = {
    DB: new FakeD1(),
    BOT_TOKEN: "fake-bot-token", WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456",
    CF_API_TOKEN: "fake-cf-token", CF_ACCOUNT_ID: "c".repeat(32),
  };
  const mock = makeFetch(state);
  await post(env, mock.fetchImpl, msg(env.SETUP_CODE));
  mock.telegramCalls.length = 0;
  return { env, ...mock };
}

function lastText(calls) {
  const sends = calls.filter((c) => ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method));
  const p = sends.at(-1)?.payload ?? {};
  return p.rich_message?.html ?? p.text ?? "";
}
function lastKeyboard(calls) {
  const sends = calls.filter((c) => ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method));
  return sends.at(-1)?.payload.reply_markup?.inline_keyboard ?? [];
}

test("worker detail shows full link row and open button when subdomain on", async () => {
  const { env, fetchImpl, telegramCalls } = await setup();
  await post(env, fetchImpl, cb("v1:wk:0"));
  const text = lastText(telegramCalls);
  assert.match(text, /https:\/\/alpha-worker\.fakeacct\.workers\.dev/);
  assert.match(text, /<a href="https:\/\/example\.invalid\/api\/">example\.invalid\/api\/\*<\/a>/);
  const urls = lastKeyboard(telegramCalls).flat().map((b) => b.url).filter(Boolean);
  assert.deepEqual(urls, ["https://alpha-worker.fakeacct.workers.dev/"]);
});

test("worker detail: subdomain off means honest note and no open button", async () => {
  const { env, fetchImpl, telegramCalls } = await setup({ subdomainEnabled: false });
  await post(env, fetchImpl, cb("v1:wk:0"));
  assert.match(lastText(telegramCalls), /ساب‌دامین خاموش است/);
  assert.equal(lastKeyboard(telegramCalls).flat().filter((b) => b.url).length, 0);
});

test("worker detail: account subdomain read failure does not break the page", async () => {
  const { env, fetchImpl, telegramCalls } = await setup({ accountSubdomain: null });
  await post(env, fetchImpl, cb("v1:wk:0"));
  const text = lastText(telegramCalls);
  assert.match(text, /alpha-worker/);
  assert.match(text, /نامشخص/);
  assert.equal(lastKeyboard(telegramCalls).flat().filter((b) => b.url).length, 0);
});

test("pages project and deployment show link and open button", async () => {
  const { env, fetchImpl, telegramCalls } = await setup();
  await post(env, fetchImpl, cb("v1:pageidx:0"));
  assert.match(lastText(telegramCalls), /https:\/\/fake-proj\.pages\.dev/);
  assert.ok(lastKeyboard(telegramCalls).flat().some((b) => b.url === "https://fake-proj.pages.dev/"));
  await post(env, fetchImpl, cb("v1:pagedeps"));
  await post(env, fetchImpl, cb("v1:depidx:0"));
  assert.match(lastText(telegramCalls), /dep-1\.fake-proj\.pages\.dev/);
  assert.ok(lastKeyboard(telegramCalls).flat().some((b) => b.url?.includes("dep-1.fake-proj.pages.dev")));
});

test("zone and DNS record show link, copyable id and open button", async () => {
  const { env, fetchImpl, telegramCalls } = await setup();
  await post(env, fetchImpl, cb(`v1:zone:${ZONE}`));
  let text = lastText(telegramCalls);
  assert.match(text, /https:\/\/example\.invalid/);
  assert.ok(text.includes(`<code>${ZONE}</code>`));
  assert.match(text, /فعال/);
  await post(env, fetchImpl, cb("v1:zdns"));
  await post(env, fetchImpl, cb("v1:rec:0"));
  text = lastText(telegramCalls);
  assert.match(text, /https:\/\/www\.example\.invalid/);
  assert.ok(lastKeyboard(telegramCalls).flat().some((b) => b.url?.includes("www.example.invalid")));
});

test("list search filters, keeps original indexes, refresh and clear work", async () => {
  const { env, fetchImpl, telegramCalls } = await setup();
  await post(env, fetchImpl, cb("v1:workers:0"));
  let datas = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(datas.includes("v1:search:workers") && datas.includes("v1:list:workers") && datas.includes("v1:menu"));
  await post(env, fetchImpl, cb("v1:search:workers"));
  await post(env, fetchImpl, msg("beta"));
  const text = lastText(telegramCalls);
  assert.match(text, /beta-worker/);
  assert.ok(!text.includes("alpha-worker"));
  datas = lastKeyboard(telegramCalls).flat().map((b) => b.callback_data);
  assert.ok(datas.includes("v1:wk:1"), "filtered button keeps original index");
  assert.ok(datas.includes("v1:searchclear:workers"));
  await post(env, fetchImpl, cb("v1:searchclear:workers"));
  assert.match(lastText(telegramCalls), /alpha-worker/);
});
