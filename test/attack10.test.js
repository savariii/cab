// Regression tests for the 10-round trace/debug/attack pass.
// Each test names its round and finding; invented data only.

import { test } from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../src/worker.js";
import { FakeD1 } from "./helpers/fake-d1.js";

const OWNER = 111000111;
const NOW = 1_700_000_000_000;

function makeEnv(db, overrides = {}) {
  return {
    DB: db,
    BOT_TOKEN: "fake-bot-token",
    WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456",
    CF_ACCOUNT_ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ...overrides,
  };
}
function makeFetch() {
  const telegramCalls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      telegramCalls.push({ method: u.split("/").pop(), payload: JSON.parse(init.body) });
      return { ok: true, status: 200, clone() { return this; },
    async json() { return { ok: true, result: {} }; } };
    }
    return { ok: true, status: 200, async json() { return { success: true, result: { name: "Fake", type: "standard" } }; } };
  };
  return { fetchImpl, telegramCalls };
}
function msg(userId, text, extra = {}) {
  return { update_id: extra.updateId ?? 1, message: { message_id: 10, from: { id: userId, ...(extra.from ?? {}) }, chat: { id: extra.chatId ?? userId, type: extra.chatType ?? "private" }, text } };
}
async function post(env, fetchImpl, update, opts = {}) {
  const request = new Request(opts.url ?? "https://cab.example.invalid/webhook", {
    method: opts.method ?? "POST",
    headers: { "Content-Type": "application/json", ...(opts.secret === null ? {} : { "x-telegram-bot-api-secret-token": opts.secret ?? "fake-webhook-secret" }) },
    body: opts.method === "GET" ? undefined : (opts.rawBody ?? JSON.stringify(update)),
  });
  return handleRequest(request, env, { fetchImpl, now: () => opts.now ?? NOW });
}
async function claimed(overrides = {}) {
  const db = new FakeD1();
  const env = makeEnv(db, overrides);
  const mock = makeFetch();
  await post(env, mock.fetchImpl, msg(OWNER, env.SETUP_CODE.trim()));
  mock.telegramCalls.length = 0;
  return { db, env, ...mock };
}

// Round 1: SETUP_CODE stored with surrounding whitespace bricked claim.
test("r1: setup code env with surrounding whitespace still claims", async () => {
  const db = new FakeD1();
  const env = makeEnv(db, { SETUP_CODE: "  fake-setup-code-123456\n" });
  const { fetchImpl, telegramCalls } = makeFetch();
  await post(env, fetchImpl, msg(OWNER, "fake-setup-code-123456"));
  assert.ok(telegramCalls.length > 0, "owner should receive welcome");
});
// Round 1: is_bot as string "true" was treated as human.
test("r1: is_bot non-boolean is rejected silently", async () => {
  const db = new FakeD1();
  const env = makeEnv(db);
  const { fetchImpl, telegramCalls } = makeFetch();
  await post(env, fetchImpl, msg(OWNER, env.SETUP_CODE, { from: { is_bot: "true" } }));
  assert.equal(telegramCalls.length, 0);
});

// Round 2: replayed update_id must not execute twice.
test("r2: replayed owner update executes once", async () => {
  const { env, fetchImpl, telegramCalls } = await claimed();
  await post(env, fetchImpl, msg(OWNER, "/menu", { updateId: 777001 }));
  const n = telegramCalls.length;
  assert.ok(n > 0);
  await post(env, fetchImpl, msg(OWNER, "/menu", { updateId: 777001 }));
  assert.equal(telegramCalls.length, n);
});
test("r2: short webhook secret fails closed", async () => {
  const db = new FakeD1();
  const env = makeEnv(db, { WEBHOOK_SECRET: "x" });
  const { fetchImpl, telegramCalls } = makeFetch();
  const res = await post(env, fetchImpl, msg(OWNER, env.SETUP_CODE), { secret: "x" });
  assert.equal(res.status, 403);
  assert.equal(telegramCalls.length, 0);
});

// Round 3: direct ok callback without confirm screen must not delete tokens.
test("r3: tokendelok without armed confirm does nothing", async () => {
  const { db, env, fetchImpl } = await claimed();
  db.settings.set("cf_accounts", "[]");
  const cb = { update_id: 777101, callback_query: { id: "c1", from: { id: OWNER }, data: "v1:tokendelok", message: { message_id: 20, chat: { id: OWNER, type: "private" } } } };
  await post(env, fetchImpl, cb);
  assert.equal(db.settings.get("cf_accounts"), "[]");
});

// Round 4: stray token-shaped message outside window is deleted.
test("r4: stray token-shaped message deleted", async () => {
  const { env, fetchImpl, telegramCalls } = await claimed();
  await post(env, fetchImpl, msg(OWNER, "FakeTokenMarker0123456789abcd", { updateId: 777201 }));
  assert.ok(telegramCalls.some((c) => c.method === "deleteMessage"));
});

// Round 5: raw deny-list cannot be bypassed by encoding tricks.
import { rawApiAllowed } from "../src/cloudflare.js";
test("r5: raw ownership deny survives encoding tricks", () => {
  const acct = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  for (const p of [`/accounts/${acct}/tokens#x`, `/accounts/${acct}\\tokens\\xyz`,
    "/x/%2e%2e/user", "/./user", `/accounts/${acct}/invites`, "/memberships",
    `/accounts/${acct}/%74okens`, `/accounts/${acct}/TOKENS`]) {
    assert.equal(rawApiAllowed("GET", p, acct), false, p);
  }
  assert.equal(rawApiAllowed("GET", `/accounts/${acct}/workers/scripts`, acct), true);
  assert.equal(rawApiAllowed("GET", `/accounts/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/workers`, acct), false);
});
