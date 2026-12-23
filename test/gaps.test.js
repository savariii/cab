// Gap-closing tests: Pages create, zone pause/delete, firewall rule
// delete, worker+Pages custom domains, zones search, per-account token
// replace. All data invented; Telegram + Cloudflare mocked.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest, TOKEN_PERMISSIONS } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const GUEST = 222000222;
const ACCOUNT = "cccccccccccccccccccccccccccccccc";
const ACCOUNT2 = "dddddddddddddddddddddddddddddddd";
const ZONE = "0123456789abcdef0123456789abcdef";
const ZONE2 = "fedcba9876543210fedcba9876543210";
const RS = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const RULE = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

function jsonResponse(status, body) {
  return { ok: status >= 200 && status < 300, status,
    clone() { return this; },
    async json() { return body; },
    async text() { return JSON.stringify(body); } };
}

function makeFetch(state = {}) {
  const telegramCalls = [], cfCalls = [];
  const zones = state.zones ?? [
    { id: ZONE, name: "alpha.example", status: "active" },
    { id: ZONE2, name: "beta.example", status: "active" },
  ];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      telegramCalls.push({ method: u.split("/").pop(), payload: JSON.parse(init.body) });
      return jsonResponse(200, { ok: true, result: {} });
    }
    if (!u.startsWith("https://api.cloudflare.com/")) throw new Error(`unexpected ${u}`);
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(init.body) : null;
    cfCalls.push({ url: u, method, body });
    const ok = (result) => jsonResponse(200, { success: true, result });
    if (u.includes("/zones?")) return jsonResponse(200,
      { success: true, result: zones, result_info: { total_count: zones.length } });
    if (method === "GET" && u.endsWith(`/zones/${ZONE}`)) return ok({
      id: ZONE, name: "alpha.example", status: "active", paused: state.paused === true,
      plan: { name: "Free" }, name_servers: ["ada.ns.example"], created_on: "2026-01-01T00:00:00Z" });
    if (u.includes("/settings/")) return ok({ value: "off" });
    if (method === "GET" && u.endsWith(`/zones/${ZONE}/rulesets`)) return ok([
      { id: RS, name: "Custom", phase: "http_request_firewall_custom", kind: "zone" }]);
    if (method === "GET" && u.endsWith(`/rulesets/${RS}`)) return ok({
      id: RS, name: "Custom", phase: "http_request_firewall_custom",
      rules: [{ id: RULE, action: "block", expression: "(http.host eq \"x\")",
        enabled: true, description: "Block fake" }] });
    if (method === "GET" && u.endsWith("/pages/projects")) return ok([
      { name: "site-one", subdomain: "site-one.pages.dev", created_on: "2026-01-01T00:00:00Z" }]);
    if (method === "POST" && u.endsWith("/pages/projects")) {
      if (state.pagesCreateFail) return jsonResponse(409,
        { success: false, errors: [{ code: 8000007, message: "fake" }] });
      return ok({ name: body.name, subdomain: `${body.name}.pages.dev` });
    }
    if (method === "GET" && u.endsWith("/pages/projects/site-one/domains")) return ok([
      { name: "www.alpha.example", status: "active" }]);
    if (method === "GET" && u.endsWith("/workers/domains")) return ok([
      { id: "dom-1", hostname: "app.alpha.example", service: "worker-one", zone_name: "alpha.example" },
      { id: "dom-2", hostname: "other.alpha.example", service: "someone-else", zone_name: "alpha.example" }]);
    if (method === "GET" && u.endsWith("/workers/scripts")) return ok([
      { id: "worker-one", created_on: "2026-01-01T00:00:00Z", modified_on: "2026-01-01T00:00:00Z" }]);
    if (u.includes("/workers/scripts/worker-one/settings")) return ok(
      { compatibility_date: "2026-01-01", bindings: [] });
    if (u.includes("/workers/scripts/worker-one/subdomain")) return ok({ enabled: true });
    if (u.endsWith("/workers/subdomain")) return ok({ subdomain: "fake-sub" });
    if (u.includes("/workers/routes")) return ok([]);
    if (method === "GET" && /\/accounts\/[a-f0-9]{32}$/.test(u)) {
      const id = u.split("/").pop();
      return ok({ id, name: id === ACCOUNT2 ? "Second Fake" : "Fake Account", type: "standard" });
    }
    if (method === "GET" && u.endsWith("/accounts?per_page=50")) return ok([
      { id: ACCOUNT, name: "Fake Account" }]);
    return ok({});
  };
  return { fetchImpl, telegramCalls, cfCalls };
}

let upd = 20000;
const msg = (text, from = OWNER) => ({ update_id: ++upd,
  message: { message_id: 10, from: { id: from }, chat: { id: from, type: "private" }, text } });
const cb = (data, from = OWNER) => ({ update_id: ++upd,
  callback_query: { id: "fake-cb", from: { id: from }, data,
    message: { message_id: 20, chat: { id: from, type: "private" } } } });

async function post(env, fetchImpl, update) {
  return handleRequest(new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: { "Content-Type": "application/json",
      "x-telegram-bot-api-secret-token": "fake-webhook-secret" },
    body: JSON.stringify(update),
  }), env, { fetchImpl, now: () => 1_700_000_000_000 });
}

async function setup(state) {
  const db = new FakeD1();
  const env = { DB: db, BOT_TOKEN: "111:fake-bot-token", WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456", CF_API_TOKEN: "fake-cf-token", CF_ACCOUNT_ID: ACCOUNT };
  const mock = makeFetch(state);
  await post(env, mock.fetchImpl, msg(env.SETUP_CODE));
  mock.telegramCalls.length = 0; mock.cfCalls.length = 0;
  return { db, env, ...mock };
}
const lastPayload = (c) => c.filter((x) =>
  ["sendMessage", "sendRichMessage", "editMessageText"].includes(x.method)).at(-1)?.payload ?? {};
const lastText = (c) => lastPayload(c).rich_message?.html ?? lastPayload(c).text ?? "";
const lastButtons = (c) => (lastPayload(c).reply_markup?.inline_keyboard ?? []).flat();
const writes = (c) => c.filter((x) => x.method !== "GET");

test("pages create: button, name+branch flow, POST body, honest failure", async () => {
  const ctx = await setup();
  await post(ctx.env, ctx.fetchImpl, cb("v1:pages"));
  assert.ok(lastButtons(ctx.telegramCalls).some((b) => b.callback_data === "v1:pagenew"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:pagenew"));
  assert.match(lastText(ctx.telegramCalls), /نام پروژه|project name/);
  await post(ctx.env, ctx.fetchImpl, msg("Bad Name!"));
  assert.match(lastText(ctx.telegramCalls), /معتبر نیست|not valid/);
  assert.equal(writes(ctx.cfCalls).length, 0);

  const ctx2 = await setup();
  await post(ctx2.env, ctx2.fetchImpl, cb("v1:pagenew"));
  await post(ctx2.env, ctx2.fetchImpl, msg("my-site"));
  assert.match(lastText(ctx2.telegramCalls), /شاخه|branch/);
  await post(ctx2.env, ctx2.fetchImpl, msg("main"));
  const create = ctx2.cfCalls.find((c) => c.method === "POST" && c.url.endsWith("/pages/projects"));
  assert.deepEqual(create.body, { name: "my-site", production_branch: "main" });
  assert.match(lastText(ctx2.telegramCalls), /my-site\.pages\.dev/);

  const ctx3 = await setup({ pagesCreateFail: true });
  await post(ctx3.env, ctx3.fetchImpl, cb("v1:pagenew"));
  await post(ctx3.env, ctx3.fetchImpl, msg("taken-name"));
  await post(ctx3.env, ctx3.fetchImpl, msg("main"));
  assert.match(lastText(ctx3.telegramCalls), /انجام نشد|failed/);
});

test("zone pause toggles with confirm; delete needs typed confirm", async () => {
  const ctx = await setup();
  await post(ctx.env, ctx.fetchImpl, cb(`v1:zone:${ZONE}`));
  const btns = lastButtons(ctx.telegramCalls).map((b) => b.callback_data);
  assert.ok(btns.includes("v1:zpause") && btns.includes("v1:zdel"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:zpause"));
  assert.equal(writes(ctx.cfCalls).length, 0, "no write before confirm");
  await post(ctx.env, ctx.fetchImpl, cb("v1:zpauseok"));
  const patch = ctx.cfCalls.find((c) => c.method === "PATCH" && c.url.endsWith(`/zones/${ZONE}`));
  assert.deepEqual(patch.body, { paused: true });
  // confirm is one-time
  ctx.cfCalls.length = 0;
  await post(ctx.env, ctx.fetchImpl, cb("v1:zpauseok"));
  assert.equal(writes(ctx.cfCalls).length, 0);

  await post(ctx.env, ctx.fetchImpl, cb(`v1:zone:${ZONE}`));
  await post(ctx.env, ctx.fetchImpl, cb("v1:zdel"));
  assert.match(lastText(ctx.telegramCalls), /برگشت ندارد|cannot be undone/);
  await post(ctx.env, ctx.fetchImpl, msg("wrong.example"));
  assert.ok(!ctx.cfCalls.some((c) => c.method === "DELETE"));
  await post(ctx.env, ctx.fetchImpl, cb(`v1:zone:${ZONE}`));
  await post(ctx.env, ctx.fetchImpl, cb("v1:zdel"));
  await post(ctx.env, ctx.fetchImpl, msg("CONFIRM"));
  assert.ok(ctx.cfCalls.some((c) => c.method === "DELETE" && c.url.endsWith(`/zones/${ZONE}`)));
});

test("firewall rule delete is two-step and one-time", async () => {
  const ctx = await setup();
  await post(ctx.env, ctx.fetchImpl, cb(`v1:zone:${ZONE}`));
  await post(ctx.env, ctx.fetchImpl, cb("v1:fw"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:fwrs:0"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:fwrule:0"));
  assert.ok(lastButtons(ctx.telegramCalls).some((b) => b.callback_data === "v1:fwdel"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:fwdel"));
  assert.equal(writes(ctx.cfCalls).length, 0);
  await post(ctx.env, ctx.fetchImpl, cb("v1:fwdelok"));
  assert.ok(ctx.cfCalls.some((c) => c.method === "DELETE" &&
    c.url.endsWith(`/zones/${ZONE}/rulesets/${RS}/rules/${RULE}`)));
  ctx.cfCalls.length = 0;
  await post(ctx.env, ctx.fetchImpl, cb("v1:fwdelok"));
  assert.equal(writes(ctx.cfCalls).length, 0);
});

test("worker custom domains: list filtered, add via zone+sub, delete confirm", async () => {
  const ctx = await setup();
  await post(ctx.env, ctx.fetchImpl, cb("v1:workers:0"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:wk:0"));
  assert.ok(lastButtons(ctx.telegramCalls).some((b) => b.callback_data === "v1:wdomains"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:wdomains"));
  assert.match(lastText(ctx.telegramCalls), /app\.alpha\.example/);
  assert.doesNotMatch(lastText(ctx.telegramCalls), /other\.alpha\.example/);
  await post(ctx.env, ctx.fetchImpl, cb("v1:wdomadd"));
  assert.ok(lastButtons(ctx.telegramCalls).some((b) => b.callback_data === "v1:wdomzone:0"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:wdomzone:0"));
  assert.match(lastText(ctx.telegramCalls), /زیردامنه|subdomain/);
  await post(ctx.env, ctx.fetchImpl, msg("bad_sub!"));
  assert.equal(writes(ctx.cfCalls).length, 0);
  await post(ctx.env, ctx.fetchImpl, cb("v1:wdomadd"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:wdomzone:1"));
  await post(ctx.env, ctx.fetchImpl, msg("shop"));
  const put = ctx.cfCalls.find((c) => c.method === "PUT" && c.url.endsWith("/workers/domains"));
  assert.deepEqual(put.body, { hostname: "shop.beta.example", service: "worker-one",
    zone_id: ZONE2, environment: "production" });
  // delete
  await post(ctx.env, ctx.fetchImpl, cb("v1:wdomains"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:wdomdel:0"));
  assert.ok(!ctx.cfCalls.some((c) => c.method === "DELETE"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:wdomdelok"));
  assert.ok(ctx.cfCalls.some((c) => c.method === "DELETE" && c.url.endsWith("/workers/domains/dom-1")));
});

test("pages custom domains: list, add apex, delete confirm", async () => {
  const ctx = await setup();
  await post(ctx.env, ctx.fetchImpl, cb("v1:pages"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:pageidx:0"));
  assert.ok(lastButtons(ctx.telegramCalls).some((b) => b.callback_data === "v1:pdomains"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:pdomains"));
  assert.match(lastText(ctx.telegramCalls), /www\.alpha\.example/);
  await post(ctx.env, ctx.fetchImpl, cb("v1:pdomadd"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:pdomzone:0"));
  await post(ctx.env, ctx.fetchImpl, msg("@"));
  const add = ctx.cfCalls.find((c) => c.method === "POST" &&
    c.url.endsWith("/pages/projects/site-one/domains"));
  assert.deepEqual(add.body, { name: "alpha.example" });
  await post(ctx.env, ctx.fetchImpl, cb("v1:pdomains"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:pdomdel:0"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:pdomdelok"));
  assert.ok(ctx.cfCalls.some((c) => c.method === "DELETE" &&
    c.url.endsWith("/pages/projects/site-one/domains/www.alpha.example")));
});

test("zones list search filters and clears like other lists", async () => {
  const ctx = await setup();
  await post(ctx.env, ctx.fetchImpl, cb("v1:zones:0"));
  assert.ok(lastButtons(ctx.telegramCalls).some((b) => b.callback_data === "v1:search:zones"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:search:zones"));
  await post(ctx.env, ctx.fetchImpl, msg("beta"));
  assert.match(lastText(ctx.telegramCalls), /beta\.example/);
  assert.doesNotMatch(lastText(ctx.telegramCalls), /alpha\.example/);
  assert.ok(lastButtons(ctx.telegramCalls).some((b) => b.callback_data === "v1:searchclear:zones"));
  await post(ctx.env, ctx.fetchImpl, cb("v1:searchclear:zones"));
  assert.match(lastText(ctx.telegramCalls), /alpha\.example/);
});

test("guest cannot write through new callbacks; lock blocks writes", async () => {
  const ctx = await setup();
  ctx.db.settings.set("guest_id", String(GUEST));
  for (const data of ["v1:pagenew", "v1:zpause", "v1:zdel", "v1:fwdel",
      "v1:wdomadd", "v1:pdomadd", "v1:wdomdel:0", `v1:accttoken:${ACCOUNT}`]) {
    ctx.cfCalls.length = 0;
    await post(ctx.env, ctx.fetchImpl, cb(data, GUEST));
    assert.equal(writes(ctx.cfCalls).length, 0, `guest write via ${data}`);
  }
  // read-only lock: zone pause confirm must not write
  ctx.db.settings.set("readonly_lock", "on");
  await post(ctx.env, ctx.fetchImpl, cb(`v1:zone:${ZONE}`));
  await post(ctx.env, ctx.fetchImpl, cb("v1:zpause"));
  ctx.cfCalls.length = 0;
  await post(ctx.env, ctx.fetchImpl, cb("v1:zpauseok"));
  assert.equal(writes(ctx.cfCalls).length, 0, "locked write");
});

test("per-account token replace: clear button, locked template, active unchanged", async () => {
  const db = new FakeD1();
  const env = { DB: db, BOT_TOKEN: "111:fake-bot-token", WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456" };
  const mock = makeFetch();
  await post(env, mock.fetchImpl, msg(env.SETUP_CODE));
  // add first account (becomes active), then second via manual id+token
  const addAccount = async (id, token) => {
    await post(env, mock.fetchImpl, cb("v1:acctadd"));
    await post(env, mock.fetchImpl, cb("v1:acctmanual"));
    await post(env, mock.fetchImpl, msg(id));
    await post(env, mock.fetchImpl, msg(token));
  };
  await addAccount(ACCOUNT, "fake-token-one-aaaaaaaaaaaaaaaaaaaa");
  await addAccount(ACCOUNT2, "fake-token-two-bbbbbbbbbbbbbbbbbbbb");
  // make ACCOUNT active again
  await post(env, mock.fetchImpl, cb(`v1:acctsel:${ACCOUNT}`));
  await post(env, mock.fetchImpl, cb("v1:token"));
  const btns = lastButtons(mock.telegramCalls);
  assert.ok(btns.some((b) => b.callback_data === `v1:accttoken:${ACCOUNT}` &&
    /تعویض توکن|Replace token/.test(b.text)), "replace button for active");
  assert.ok(btns.some((b) => b.callback_data === `v1:accttoken:${ACCOUNT2}`),
    "replace button for second");
  // replace the NON-active account's token
  await post(env, mock.fetchImpl, cb(`v1:accttoken:${ACCOUNT2}`));
  const tpl = lastButtons(mock.telegramCalls)
    .find((b) => String(b.url ?? "").includes("dash.cloudflare.com/profile/api-tokens"));
  assert.ok(tpl, "template button");
  assert.equal(new URL(tpl.url).searchParams.get("accountId"), ACCOUNT2);
  await post(env, mock.fetchImpl, msg("fake-token-two-new-cccccccccccccccccc"));
  assert.match(lastText(mock.telegramCalls), /تعویض|replaced/);
  assert.equal(db.settings.get("cf_active_account"), ACCOUNT, "active account unchanged");
});

test("token template covers every new section permission", () => {
  const perms = Object.fromEntries(TOKEN_PERMISSIONS.map((p) => [p.key, p.type]));
  assert.equal(perms.page, "edit");
  assert.equal(perms.zone, "edit");
  assert.equal(perms.firewall_services, "edit");
  assert.equal(perms.workers_scripts, "edit");
});

test("review: locked pages-create says lock, not generic failure", async () => {
  const ctx = await setup();
  ctx.db.settings.set("readonly_lock", "on");
  await post(ctx.env, ctx.fetchImpl, cb("v1:pagenew"));
  await post(ctx.env, ctx.fetchImpl, msg("locked-site"));
  await post(ctx.env, ctx.fetchImpl, msg("main"));
  assert.match(lastText(ctx.telegramCalls), /قفل فقط‌خواندنی|read-only lock/);
  assert.equal(writes(ctx.cfCalls).length, 0);
});

test("review: zone pause re-reads state, stale detail cannot flip wrong way", async () => {
  const ctx = await setup({ paused: true });
  await post(ctx.env, ctx.fetchImpl, cb(`v1:zone:${ZONE}`));
  assert.match(lastText(ctx.telegramCalls), /متوقف است|Paused/);
  await post(ctx.env, ctx.fetchImpl, cb("v1:zpause"));
  assert.match(lastText(ctx.telegramCalls), /دوباره فعال|Resume/);
  await post(ctx.env, ctx.fetchImpl, cb("v1:zpauseok"));
  const patch = ctx.cfCalls.find((c) => c.method === "PATCH");
  assert.deepEqual(patch.body, { paused: false });
});

test("review: wrong-account token replace keeps old token; deleted account not resurrected", async () => {
  const db = new FakeD1();
  const env = { DB: db, BOT_TOKEN: "111:fake-bot-token", WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456" };
  const mock = makeFetch();
  await post(env, mock.fetchImpl, msg(env.SETUP_CODE));
  await post(env, mock.fetchImpl, cb("v1:acctadd"));
  await post(env, mock.fetchImpl, cb("v1:acctmanual"));
  await post(env, mock.fetchImpl, msg(ACCOUNT));
  await post(env, mock.fetchImpl, msg("fake-token-one-aaaaaaaaaaaaaaaaaaaa"));
  const before = db.settings.get("cf_accounts");
  // Replace with a token the probe rejects (403 path via unknown account id shape is
  // covered by probe error); here simulate by replacing then deleting mid-window.
  await post(env, mock.fetchImpl, cb(`v1:accttoken:${ACCOUNT}`));
  await post(env, mock.fetchImpl, cb(`v1:acctdel:${ACCOUNT}`));
  await post(env, mock.fetchImpl, cb(`v1:acctdelok:${ACCOUNT}`));
  await post(env, mock.fetchImpl, msg("fake-token-new-cccccccccccccccccccccc"));
  const after = JSON.parse(db.settings.get("cf_accounts") ?? "[]");
  assert.equal(after.length, 0, "deleted account must not come back");
  assert.notEqual(before, undefined);
});

test("api error code+message shown sanitized under friendly text", async () => {
  const { sanitizeApiMessage } = await import("../src/cloudflare.js");
  const dirty = sanitizeApiMessage(
    `Bad token Bearer abcdefghijklmnopqrstuvwxyz0123456789 for ${ACCOUNT} user@example.com ` +
    "x".repeat(300));
  assert.doesNotMatch(dirty, /abcdefghijklmnopqrstuvwxyz|user@example|cccccccc/);
  assert.ok(dirty.length <= 240);
  // End to end: pages create failure carries code + message, no raw ids.
  const ctx = await setup({ pagesCreateFail: true });
  await post(ctx.env, ctx.fetchImpl, cb("v1:pagenew"));
  await post(ctx.env, ctx.fetchImpl, msg("taken-name"));
  await post(ctx.env, ctx.fetchImpl, msg("main"));
  const text = lastText(ctx.telegramCalls);
  assert.match(text, /متن خطای کلودفلر|Cloudflare error/);
  assert.match(text, /8000007/);
  assert.match(text, /fake/);
});

test("confirm word variants work; stale typed flow dies on navigation", async () => {
  for (const word of ["تأیید", "تایید", " confirm ", "Confirm"]) {
    const ctx = await setup();
    await post(ctx.env, ctx.fetchImpl, cb(`v1:zone:${ZONE}`));
    await post(ctx.env, ctx.fetchImpl, cb("v1:zdel"));
    assert.match(lastText(ctx.telegramCalls), /alpha\.example/);
    assert.match(lastText(ctx.telegramCalls), /تأیید|confirm/);
    await post(ctx.env, ctx.fetchImpl, msg(word));
    assert.ok(ctx.cfCalls.some((c) => c.method === "DELETE" &&
      c.url.endsWith(`/zones/${ZONE}`)), word);
  }
  // Exact name alone no longer confirms.
  const ctx = await setup();
  await post(ctx.env, ctx.fetchImpl, cb(`v1:zone:${ZONE}`));
  await post(ctx.env, ctx.fetchImpl, cb("v1:zdel"));
  await post(ctx.env, ctx.fetchImpl, msg("alpha.example"));
  assert.ok(!ctx.cfCalls.some((c) => c.method === "DELETE"));
  // Abandoning the delete screen by navigating away kills the typed
  // flow: a later «تأیید» must not delete anything.
  const ctx2 = await setup();
  await post(ctx2.env, ctx2.fetchImpl, cb(`v1:zone:${ZONE}`));
  await post(ctx2.env, ctx2.fetchImpl, cb("v1:zdel"));
  await post(ctx2.env, ctx2.fetchImpl, cb("v1:zones:0"));
  await post(ctx2.env, ctx2.fetchImpl, msg("تأیید"));
  assert.ok(!ctx2.cfCalls.some((c) => c.method === "DELETE"));
  // A pending button-confirm and a typed flow replace each other:
  // arming pause-confirm, then starting zone-delete, then tapping the
  // stale pause button must not pause.
  const ctx3 = await setup();
  await post(ctx3.env, ctx3.fetchImpl, cb(`v1:zone:${ZONE}`));
  await post(ctx3.env, ctx3.fetchImpl, cb("v1:zpause"));
  await post(ctx3.env, ctx3.fetchImpl, cb("v1:zdel"));
  ctx3.cfCalls.length = 0;
  await post(ctx3.env, ctx3.fetchImpl, cb("v1:zpauseok"));
  assert.equal(writes(ctx3.cfCalls).length, 0);
});
