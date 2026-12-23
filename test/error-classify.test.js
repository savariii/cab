// Error-classification + token-permission coverage tests.
// Regression: 403 code 9999 "Access is not enabled" was shown as a
// token read-permission problem with an edit-token button and a
// reversed "]9999[" code. All data invented; APIs mocked.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { handleRequest, TOKEN_PERMISSIONS } from "../src/worker.js";
import { classifyError } from "../src/cloudflare.js";
import { strings } from "../src/i18n.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const ACCOUNT = "cccccccccccccccccccccccccccccccc";

test("classifyError: code/message beats HTTP status", () => {
  assert.equal(classifyError(403, [9999],
    "access.api.error.not_enabled: Access is not enabled."), "access_not_enabled");
  assert.equal(classifyError(403, [], "R2 is not enabled for this account"), "not_enabled");
  assert.equal(classifyError(400, [1097], "zone in another account"), "other_account");
  assert.equal(classifyError(400, [1061], "already exists"), "already_exists");
  assert.equal(classifyError(400, [81057], "Record already exists."), "already_exists");
  assert.equal(classifyError(400, [], "A record with that name already exists"), "already_exists");
  assert.equal(classifyError(403, [], "You have exceeded the limit of zones"), "plan_limit");
  assert.equal(classifyError(400, [], "quota exceeded"), "plan_limit");
  assert.equal(classifyError(403, [9109], "Unauthorized to access requested resource"), "auth_invalid");
  assert.equal(classifyError(401, [10000], "Authentication error"), "permission");
  assert.equal(classifyError(403, [], "forbidden"), "permission");
  assert.equal(classifyError(404, [], "not found"), "not_found");
  assert.equal(classifyError(429, [], "slow down"), "rate_limit");
  assert.equal(classifyError(400, [], "bad value"), "invalid");
  assert.equal(classifyError(500, [], "boom"), "generic");
});

test("i18n: fa/en key parity, fileSent in both, error texts exist", () => {
  const fa = strings("fa"), en = strings("en");
  assert.deepEqual(Object.keys(fa).sort(), Object.keys(en).sort());
  assert.match(fa.fileSent, /فایل/);
  assert.match(en.fileSent, /File sent/);
  for (const k of ["errAccessNotEnabled", "errNotEnabled", "errAlreadyExists",
    "errOtherAccount", "errPlanLimit", "errAuthInvalid", "openDashboardBtn"]) {
    assert.ok(fa[k] && en[k], k);
  }
  assert.match(fa.errAccessNotEnabled, /ربطی به دسترسی توکن ندارد/);
  assert.match(en.errAccessNotEnabled, /not a token-permission problem/);
});

// ---- integration harness
function jsonResponse(status, body) {
  return { ok: status >= 200 && status < 300, status, clone() { return this; },
    async json() { return body; }, async text() { return JSON.stringify(body); } };
}
let upd = 40000;
const msg = (text) => ({ update_id: ++upd,
  message: { message_id: 10, from: { id: OWNER }, chat: { id: OWNER, type: "private" }, text } });
const cb = (data) => ({ update_id: ++upd,
  callback_query: { id: "fake-cb", from: { id: OWNER }, data,
    message: { message_id: 20, chat: { id: OWNER, type: "private" } } } });

async function setup(lang) {
  const db = new FakeD1();
  const env = { DB: db, BOT_TOKEN: "111:fake-bot-token",
    WEBHOOK_SECRET: "fake-webhook-secret", SETUP_CODE: "fake-setup-code-123456",
    CF_API_TOKEN: "fake-cf-token", CF_ACCOUNT_ID: ACCOUNT };
  const telegramCalls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      telegramCalls.push({ method: u.split("/").pop(), payload: JSON.parse(init.body) });
      return jsonResponse(200, { ok: true, result: {} });
    }
    if (u.includes("/access/apps")) {
      return jsonResponse(403, { success: false, errors: [{ code: 9999,
        message: "access.api.error.not_enabled: Access is not enabled. Visit the Access dashboard at https://dash.cloudflare.com/ and click the 'Enable Access' button." }] });
    }
    if (u.endsWith("/workers/scripts")) return jsonResponse(200, { success: true,
      result: [{ id: "worker-one", created_on: "2026-01-01T00:00:00Z" }] });
    if (u.includes("/workers/scripts/worker-one/settings")) return jsonResponse(200,
      { success: true, result: { compatibility_date: "2026-01-01", bindings: [] } });
    if (u.includes("/workers/scripts/worker-one/subdomain")) return jsonResponse(200,
      { success: true, result: { enabled: true } });
    if (u.endsWith("/workers/subdomain")) return jsonResponse(200,
      { success: true, result: { subdomain: "fake-sub" } });
    if (u.includes("/workers/routes")) return jsonResponse(200, { success: true, result: [] });
    return jsonResponse(200, { success: true, result: {} });
  };
  const post = (update) => handleRequest(new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: { "Content-Type": "application/json",
      "x-telegram-bot-api-secret-token": "fake-webhook-secret" },
    body: JSON.stringify(update),
  }), env, { fetchImpl, now: () => 1_700_000_000_000 });
  await post(msg(env.SETUP_CODE));
  if (lang) db.settings.set("language", lang);
  telegramCalls.length = 0;
  return { db, env, post, telegramCalls };
}
const lastPayload = (c) => c.filter((x) =>
  ["sendMessage", "sendRichMessage", "editMessageText"].includes(x.method)).at(-1)?.payload ?? {};
const lastText = (c) => lastPayload(c).rich_message?.html ?? lastPayload(c).text ?? "";
const lastButtons = (c) => (lastPayload(c).reply_markup?.inline_keyboard ?? []).flat();

for (const lang of ["fa", "en"]) {
  test(`access not enabled (${lang}): correct text, dashboard button, no token button, readable code`, async () => {
    const ctx = await setup(lang);
    await ctx.post(cb("v1:access"));
    const text = lastText(ctx.telegramCalls);
    const buttons = lastButtons(ctx.telegramCalls);
    if (lang === "fa") assert.match(text, /فعال نشده/);
    else assert.match(text, /not enabled on this account/);
    assert.doesNotMatch(text, /add the read permission|مجوز خواندن همین بخش را اضافه/);
    assert.ok(buttons.some((b) => b.url === "https://dash.cloudflare.com/"),
      "dashboard button present");
    assert.ok(!buttons.some((b) => String(b.url ?? "").includes("api-tokens")),
      "no edit-token button for a non-token error");
    assert.ok(text.includes("\u200E[9999]\u200E "), "code pinned LTR, reads [9999]");
    assert.ok(!text.includes("]9999["));
  });
}

test("delete confirmation follows the selected language (en)", async () => {
  const ctx = await setup("en");
  await ctx.post(cb("v1:workers:0"));
  const workerBtn = lastButtons(ctx.telegramCalls)
    .find((b) => String(b.callback_data ?? "").startsWith("v1:wk"));
  assert.ok(workerBtn, "worker button");
  await ctx.post(cb(workerBtn.callback_data));
  const delBtn = lastButtons(ctx.telegramCalls)
    .find((b) => b.callback_data === "v1:wdel");
  assert.ok(delBtn, "delete button");
  await ctx.post(cb("v1:wdel"));
  const text = lastText(ctx.telegramCalls);
  assert.match(text, /To confirm deletion, just type: confirm/);
  assert.doesNotMatch(text, /برای تأیید حذف/);
});

test("setup page: English by default, Persian on request", async () => {
  const db = new FakeD1();
  const env = { DB: db, WEBHOOK_SECRET: "fake-webhook-secret-16",
    SETUP_CODE: "fake-setup-code-123456" };
  const get = (url, headers = {}) => handleRequest(
    new Request(url, { method: "GET", headers }), env, {});
  const en = await (await get("https://cab.example.invalid/setup")).text();
  assert.match(en, /CAB setup/);
  assert.doesNotMatch(en, /راه‌اندازی CAB/);
  const fa = await (await get("https://cab.example.invalid/setup?lang=fa")).text();
  assert.match(fa, /راه‌اندازی CAB/);
  const faAccept = await (await get("https://cab.example.invalid/setup",
    { "accept-language": "fa-IR,fa;q=0.9" })).text();
  assert.match(faAccept, /راه‌اندازی CAB/);
});

// ---- token permission coverage: every API path segment the client
// calls must map to a template key, and the wizard links must match.
const SEGMENT_PERMISSION = [
  [/\/workers\/(scripts|domains|subdomain)/, "workers_scripts", "edit"],
  [/\/workers\/routes/, "workers_routes", "edit"],
  [/\/d1\//, "d1", "edit"],
  [/\/storage\/kv\//, "workers_kv_storage", "edit"],
  [/\/r2\//, "workers_r2", "edit"],
  [/\/pages\//, "page", "edit"],
  [/\/queues/, "queues", "edit"],
  [/\/cfd_tunnel/, "argotunnel", "edit"],
  [/\/access\//, "access", "edit"],
  // Audit endpoint accepts Account Settings Read (official docs).
  [/\/audit_logs/, "account_settings", "read"],
  [/\/graphql/, "account_analytics", "read"],
  [/\/dns_records/, "dns", "edit"],
  [/\/purge_cache/, "cache", "purge"],
  [/\/zones\/[^/]+\/settings\//, "zone_settings", "edit"],
  [/\/rulesets/, "firewall_services", "edit"],
  [/\/pagerules/, "page_rules", "edit"],
  [/\/analytics\/dashboard/, "analytics", "read"],
  [/\/zones/, "zone", "edit"],
  [/\/accounts/, "account_settings", "read"],
];

test("token permissions cover every API path in cloudflare.js", () => {
  const src = readFileSync(new URL("../src/cloudflare.js", import.meta.url), "utf8");
  const perms = Object.fromEntries(TOKEN_PERMISSIONS.map((p) => [p.key, p.type]));
  // Path fragments the client actually builds (acct()/zone literals).
  const fragments = [...src.matchAll(/acct\(`([^`]+)`\)|acct\("([^"]+)"\)|`(\/zones[^`]*)`|"(\/zones[^"]*)"|"(\/accounts[^"]*)"|"(\/graphql)"/g)]
    .map((m) => m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5] ?? m[6]);
  assert.ok(fragments.length > 30, `fragments found: ${fragments.length}`);
  for (const frag of fragments) {
    const hit = SEGMENT_PERMISSION.find(([re]) => re.test(frag));
    assert.ok(hit, `no permission mapping for API path ${frag}`);
    assert.equal(perms[hit[1]], hit[2],
      `${frag} needs ${hit[1]}:${hit[2]} in the template`);
  }
  // No ownership/billing/token-management or unused keys.
  for (const banned of ["billing", "account_api_tokens", "audit_logs",
    "account_logs", "logs", "ssl_and_certificates", "workers_r2_storage"]) {
    assert.ok(!(banned in perms), `${banned} must not be requested`);
  }
});

test("wizard token links match TOKEN_PERMISSIONS exactly", () => {
  for (const file of ["../wizard/index.html", "../docs/index.html"]) {
    const html = readFileSync(new URL(file, import.meta.url), "utf8");
    const m = html.match(/permissionGroupKeys=([^&"]+)/);
    assert.ok(m, `${file} has template link`);
    assert.deepEqual(JSON.parse(decodeURIComponent(m[1])), TOKEN_PERMISSIONS, file);
  }
});
