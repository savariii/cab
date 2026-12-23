// Regression tests for attack rounds 1-5 (auth/guest, webhook/replay,
// destructive+undo, token/accounts, raw-API guard). Invented data only.

import { test } from "node:test";
import assert from "node:assert/strict";

import { handleRequest } from "../src/worker.js";
import { rawApiAllowed, isWhitelisted, CloudflareClient } from "../src/cloudflare.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const GUEST = 222000222;
const ZONE = "0123456789abcdef0123456789abcdef";
const ACCT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REC = "11111111111111111111111111111111";

function jr(status, body) {
  return {
    ok: status >= 200 && status < 300, status,
    clone() { return this; },
    async json() { return body; },
    async text() { return typeof body === "string" ? body : JSON.stringify(body); },
    async arrayBuffer() {
      return new TextEncoder().encode(typeof body === "string" ? body : JSON.stringify(body)).buffer;
    },
  };
}
function makeEnv(db, overrides = {}) {
  return {
    DB: db, BOT_TOKEN: "123456:fake-bot-token-value",
    WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-1234567890",
    CF_API_TOKEN: "fake-cf-token", CF_ACCOUNT_ID: ACCT, ...overrides,
  };
}
function makeFetch(state = {}) {
  const tg = [], cf = [];
  const dns = [{ id: REC, type: "A", name: "alpha.example.invalid", content: "192.0.2.10", proxied: true, ttl: 1 }];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url), method = init.method ?? "GET";
    if (u.startsWith("https://api.telegram.org/")) {
      const name = u.split("/").pop();
      let payload = {};
      if (init.body && !(init.body instanceof FormData)) payload = JSON.parse(init.body);
      tg.push({ method: name, payload });
      if (name === "deleteMessage" && state.failDelete) return jr(400, { ok: false });
      return jr(200, { ok: true, result: {} });
    }
    if (u.startsWith("https://api.cloudflare.com/")) {
      cf.push({ url: u, method, body: init.body });
      const p = new URL(u).pathname;
      const R = (result, extra = {}) => jr(200, { success: true, result, ...extra });
      if (/\/workers\/scripts$/.test(p)) return R([{ id: "alpha-worker" }, { id: "cab" }]);
      if (/\/workers\/scripts\/[^/]+\/settings$/.test(p)) {
        return R({ bindings: [
          { type: "plain_text", name: "MODE", text: "prod" },
          { type: "secret_text", name: "MY_SECRET" }] });
      }
      if (/\/workers\/scripts\/[^/]+\/subdomain$/.test(p)) return R({ enabled: true });
      if (p.endsWith("/workers/subdomain")) return R({ subdomain: "fake-sub" });
      if (/\/zones$/.test(p)) return R([{ id: ZONE, name: "example.invalid", status: "active" }], { result_info: { total_count: 1 } });
      if (new RegExp(`/zones/${ZONE}$`).test(p)) return R({ id: ZONE, name: "example.invalid", status: "active" });
      if (/\/dns_records$/.test(p)) return R(dns, { result_info: { total_count: 1 } });
      if (/\/dns_records\//.test(p)) return R({});
      if (/\/d1\/database$/.test(p)) return R([{ uuid: "db-self-uuid", name: "cab-db" }], { result_info: { total_count: 1 } });
      if (/\/d1\/database\/[^/]+\/query$/.test(p)) { state.sqlCalls = (state.sqlCalls ?? 0) + 1; return R([{ results: [] }]); }
      if (new RegExp(`/accounts/${ACCT}$`).test(p)) return R({ name: "Fake", type: "standard" });
      return jr(404, { success: false, errors: [{ message: "fake" }] });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  return { fetchImpl, tg, cf, dns };
}
let upd = 20000;
const msg = (text, from = OWNER, id = ++upd) => ({ update_id: id, message: {
  message_id: 10, from: { id: from }, chat: { id: from, type: "private" }, text } });
const cb = (data, from = OWNER, id = ++upd) => ({ update_id: id, callback_query: {
  id: "cb1", from: { id: from }, data,
  message: { message_id: 20, chat: { id: from, type: "private" } } } });
async function post(env, fetchImpl, update, nowMs) {
  return handleRequest(new Request("https://cab.example.invalid/webhook", {
    method: "POST",
    headers: { "Content-Type": "application/json",
      "x-telegram-bot-api-secret-token": env.WEBHOOK_SECRET },
    body: JSON.stringify(update),
  }), env, { fetchImpl, now: () => nowMs ?? Date.now() });
}
function claimedDb(extra = {}) {
  const db = new FakeD1();
  db.settings.set("owner_id", String(OWNER));
  for (const [k, v] of Object.entries(extra)) db.settings.set(k, v);
  return db;
}
const tgText = (tg) => tg.map((c) => JSON.stringify(c.payload)).join("\n");

// Round 4 critical: token pasted into a search flow is deleted, never stored/echoed.
test("r4: token-shaped message in search flow is deleted, not stored", async () => {
  const db = claimedDb();
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  await post(env, fetchImpl, cb("v1:search:workers"));
  const fakeToken = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd";
  await post(env, fetchImpl, msg(fakeToken));
  assert.ok(tg.some((c) => c.method === "deleteMessage"));
  assert.ok(![...db.settings.values()].join(" ").includes(fakeToken));
  assert.ok(!tgText(tg).includes(fakeToken));
  // Guest too.
  const db2 = claimedDb({ guest_id: String(GUEST) });
  const env2 = makeEnv(db2);
  const f2 = makeFetch();
  await post(env2, f2.fetchImpl, cb("v1:gsearch", GUEST));
  await post(env2, f2.fetchImpl, msg(fakeToken, GUEST));
  assert.ok(f2.tg.some((c) => c.method === "deleteMessage"));
  assert.ok(![...db2.settings.values()].join(" ").includes(fakeToken));
});

// Round 2: guest garbage callbacks cannot burn owner update_ids.
test("r2: garbage callback burns no dedupe row; owner update still lands", async () => {
  const db = claimedDb({ guest_id: String(GUEST) });
  const env = makeEnv(db);
  const { fetchImpl, tg } = makeFetch();
  const futureId = upd + 5000;
  await post(env, fetchImpl, cb("garbage-data", GUEST, futureId));
  assert.equal(db.settings.has(`upd:${futureId}`), false);
  tg.length = 0;
  await post(env, fetchImpl, msg("/menu", OWNER, futureId));
  assert.match(tgText(tg), /منوی اصلی/);
  // Missing update_id fails closed.
  tg.length = 0;
  const noId = msg("/menu"); delete noId.update_id;
  await post(env, fetchImpl, noId);
  assert.equal(tg.length, 0);
});

// Round 2: concurrent double fok executes SQL once; stale nonce rejected.
test("r2/r3: double confirm executes once, stale nonce does nothing", async () => {
  const db = claimedDb({ sel: JSON.stringify({ d1uuid: "db-alpha" }) });
  const env = makeEnv(db);
  const state = {};
  const { fetchImpl } = makeFetch(state);
  await post(env, fetchImpl, cb("v1:d1write"));
  await post(env, fetchImpl, msg("INSERT INTO t VALUES (1)"));
  const nonce = JSON.parse(db.settings.get("flow")).nonce;
  await Promise.all([
    post(env, fetchImpl, cb(`v1:fok:${nonce}`)),
    post(env, fetchImpl, cb(`v1:fok:${nonce}`)),
  ]);
  assert.equal(state.sqlCalls, 1);
  // Stale button from a previous flow against a new flow.
  await post(env, fetchImpl, cb("v1:d1write"));
  await post(env, fetchImpl, msg("DELETE FROM t"));
  await post(env, fetchImpl, cb(`v1:fok:${nonce}`));
  assert.equal(state.sqlCalls, 1);
});

// Round 3: undo survives lock; no-snapshot change clears older undo.
test("r3: undo blocked by lock keeps snapshot; works after unlock", async () => {
  const db = claimedDb({ sel: JSON.stringify({ zoneId: ZONE, recordId: REC }) });
  const env = makeEnv(db);
  const { fetchImpl, cf } = makeFetch();
  await post(env, fetchImpl, cb("v1:rdel"));
  await post(env, fetchImpl, cb("v1:rdelok"));
  assert.ok(db.settings.has("undo_pending"));
  await post(env, fetchImpl, msg("/lock"));
  await post(env, fetchImpl, cb("v1:undo"));
  assert.ok(db.settings.has("undo_pending"), "snapshot kept while locked");
  assert.ok(!cf.some((c) => c.method === "POST" && c.url.includes("dns_records")));
  await post(env, fetchImpl, cb("v1:lockoff"));
  await post(env, fetchImpl, cb("v1:lockoffok"));
  await post(env, fetchImpl, cb("v1:undo"));
  assert.ok(cf.some((c) => c.method === "POST" && c.url.includes("dns_records")));
});

// Round 5: raw guard credential endpoints, zone pin, self D1 by UUID, routes body.
test("r5: raw deny-list covers credential endpoints and dirty segments", () => {
  for (const path of [
    `/accounts/${ACCT}/access/service_tokens`,
    `/accounts/${ACCT}/cfd_tunnel/tun1/token`,
    `/accounts/${ACCT}/r2/temp-access-credentials`,
    `/accounts/${ACCT}/tokens.`,
    `/accounts/${ACCT}/tokens%20`,
    "/graphql",
    "/zones?account.id=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  ]) {
    assert.equal(rawApiAllowed("POST", path, ACCT), false, path);
  }
  assert.equal(isWhitelisted("DELETE", `/accounts/${ACCT}/workers/scripts/%2e%2e`), false);
});

test("r5: locked client refuses WITH...DELETE", async () => {
  let fetched = false;
  const client = new CloudflareClient({
    token: "fake", accountId: ACCT,
    fetchImpl: async () => { fetched = true; return jr(200, { success: true, result: [] }); },
  });
  client.readOnly = true;
  await assert.rejects(
    client.queryD1("db-alpha", "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x"),
    /locked/);
  assert.equal(fetched, false);
});

test("r5: raw cannot delete own D1 by UUID or route to own worker", async () => {
  const db = claimedDb({ raw_api: "on" });
  const env = makeEnv(db);
  const { fetchImpl, tg, cf } = makeFetch();
  await post(env, fetchImpl, cb("v1:rawgo"));
  await post(env, fetchImpl, msg(`DELETE /accounts/${ACCT}/d1/database/db-self-uuid`));
  assert.match(tgText(tg), /خود|حفاظت|ربات/);
  assert.ok(!cf.some((c) => c.method === "DELETE"));
  await post(env, fetchImpl, cb("v1:rawgo"));
  await post(env, fetchImpl, msg(
    `POST /accounts/${ACCT}/workers/routes\n{"pattern":"*/*","script":"cab"}`));
  assert.ok(!cf.some((c) => c.method === "POST" && c.url.includes("routes")));
  // Zone outside active account denied.
  await post(env, fetchImpl, cb("v1:rawgo"));
  await post(env, fetchImpl, msg("GET /zones/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
  assert.ok(!cf.some((c) => c.url.includes("bbbb")));
});

// Round 1: guest crafted zoneId outside account reads nothing.
test("r1: guest zone outside active account is refused", async () => {
  const db = claimedDb({ guest_id: String(GUEST) });
  const env = makeEnv(db);
  const { fetchImpl, cf } = makeFetch();
  await post(env, fetchImpl, cb("v1:zone:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", GUEST));
  assert.ok(!cf.some((c) => c.url.includes("bbbb")));
});

// Round 2/1: setup page validates webhook secret and brakes guessing per IP.
test("r2: setup refuses bad webhook secret before registering", async () => {
  const db = new FakeD1();
  const env = makeEnv(db, { WEBHOOK_SECRET: "short" });
  const { fetchImpl, tg } = makeFetch();
  const form = new FormData();
  form.set("setup_code", env.SETUP_CODE);
  form.set("bot_token", "123456:fake-bot-token-value");
  const res = await handleRequest(new Request("https://cab.example.invalid/setup", {
    method: "POST", body: form,
  }), env, { fetchImpl });
  assert.equal(res.status, 500);
  assert.equal(db.settings.has("setup_done"), false);
  assert.equal(tg.length, 0);
});

test("r1: setup guessing is braked per IP before comparison", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl } = makeFetch();
  const attempt = async (code, ip) => {
    const form = new FormData();
    form.set("setup_code", code);
    form.set("bot_token", "123456:fake-bot-token-value");
    return handleRequest(new Request("https://cab.example.invalid/setup", {
      method: "POST", body: form, headers: { "cf-connecting-ip": ip },
    }), env, { fetchImpl });
  };
  for (let i = 0; i < 10; i++) {
    assert.equal((await attempt("wrong-code-guess", "192.0.2.1")).status, 403);
  }
  // Even the correct code from the flooding IP is braked now...
  assert.equal((await attempt(env.SETUP_CODE, "192.0.2.1")).status, 429);
  // ...but the owner from another address is not locked out.
  assert.equal((await attempt(env.SETUP_CODE, "192.0.2.2")).status, 200);
});
