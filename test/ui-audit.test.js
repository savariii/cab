// Permanent UI audit: walks every screen (menu, status, workers, edit,
// vars/secrets, routes, zones, DNS flows, zone settings, storage
// D1/KV/R2 + create/delete, SQL, usage, language, help, accounts/token,
// more: Pages+deployments, queues, tunnels, access, firewall, redirects,
// analytics, audit log, raw API, confirm/error/success screens) with
// realistic fake data: long English names, long values, empty lists,
// paginated lists, 403 permission errors, plain-text fallback, nulls.
// Every captured screen must satisfy: Persian direction (no line/cell/
// title starting with English), no repeated مقدار:/نام: in cells, readable
// dates (no raw ISO), length cap, a back/cancel/menu button (no dead
// ends), button labels <= 40 chars, callbacks whitelisted and <= 64
// bytes, no empty tables, no undefined/null leaking into the UI.
// All data invented; Telegram + Cloudflare mocked at fetch boundary.

import { handleRequest } from "../src/worker.js";
import { parseCallback } from "../src/security.js";
import { FakeD1 } from "./helpers/fake-d1.js";
import { test } from "node:test";
import assert from "node:assert/strict";

const OWNER = 111000111;
const ZONE = "0123456789abcdef0123456789abcdef";
const LONG = "very-long-resource-name-that-keeps-going-and-going-0123456789";
let MODE = { empty: false, forbidden: false, richFail: false, nulls: false };

function jr(status, body) {
  return { ok: status >= 200 && status < 300, status,
    clone() { return this; },
    async json() { return body; },
    async text() { return typeof body === "string" ? body : JSON.stringify(body); },
    async arrayBuffer() { return new TextEncoder().encode(typeof body === "string" ? body : JSON.stringify(body)).buffer; } };
}
const workers = () => MODE.empty ? [] : [{ id: "cab", created_on: "2026-12-17T08:01:35.171915Z", modified_on: "2026-12-19T02:13:07.97316Z" },
  ...Array.from({ length: 24 }, (_, i) => ({ id: `${LONG}-${i}`, created_on: MODE.nulls ? null : "2026-12-17T08:01:35Z", modified_on: null }))];
const zones = () => MODE.empty ? [] : Array.from({ length: 12 }, (_, i) => ({ id: ZONE, name: `${LONG}.example.invalid`, status: i ? "pending" : "active" }));
const records = () => MODE.empty ? [] : Array.from({ length: 15 }, (_, i) => ({ id: `rec${i}`, type: i ? "TXT" : "A", name: `${LONG}.example.invalid`, content: "v=spf1 include:_spf.example.invalid ~all ".repeat(4), proxied: i % 2 === 0, ttl: 1 }));

function cfBody(u, method) {
  if (MODE.forbidden) return jr(403, { success: false, errors: [{ code: 10000, message: "Authentication error" }] });
  const R = (result, extra = {}) => jr(200, { success: true, result, ...extra });
  const p = new URL(u).pathname;
  if (/\/accounts\/[a-f0-9]+$/.test(p)) return R({ name: MODE.nulls ? null : "Fake Account With A Rather Long Name", type: "standard" });
  if (/\/workers\/scripts$/.test(p)) return R(workers());
  if (/\/workers\/scripts\/[^/]+\/settings$/.test(p)) return R({ compatibility_date: "2025-01-01", bindings: MODE.empty ? [] : [
    { type: "secret_text", name: "MY_VERY_LONG_SECRET_NAME_HERE" },
    { type: "plain_text", name: "MODE", text: "prod-".repeat(30) },
    { type: "plain_text", name: "EMPTY_ONE", text: "" },
    { type: "d1", name: "DB", id: "fake-d1-id" },
    { type: "kv_namespace", name: "CACHE", namespace_id: "b".repeat(32) },
    { type: "r2_bucket", name: "FILES", bucket_name: LONG },
    { type: "durable_object_namespace", name: "ROOMS", class_name: "Room" },
    { type: "service", name: "OTHER", service: LONG },
    { type: "queue", name: "Q", queue_name: LONG },
    { type: "analytics_engine", name: "AE", dataset: "ds" },
    { type: "hyperdrive", name: "HD", id: "x" },
    { type: "unknown_future_type", name: "FUTURE" },
  ]});
  if (/\/workers\/scripts\/[^/]+\/subdomain$/.test(p)) return R({ enabled: true });
  if (/\/workers\/scripts\/[^/]+\/secrets/.test(p)) return R({});
  if (/\/workers\/routes/.test(p)) return R(MODE.empty ? [] : [{ id: "route-1", pattern: `${LONG}.example.invalid/api/*`, script: LONG }, { id: "route-2", pattern: "other.example.invalid/*", script: "someone-else" }]);
  if (/\/workers\/scripts\/[^/]+$/.test(p)) return jr(200, "export default { fetch() {} }");
  if (/\/zones$/.test(p)) return R(zones(), { result_info: { total_count: zones().length } });
  if (/\/zones\/[a-f0-9]+\/dns_records(\/[^/]+)?$/.test(p)) return method === "GET" ? R(records(), { result_info: { total_count: records().length } }) : R(records()[0] ?? {});
  if (/\/zones\/[a-f0-9]+\/settings\/([a-z0-9_]+)$/.test(p)) {
    const key = p.split("/").pop();
    const vals = { development_mode: "off", ssl: "flexible", always_use_https: "off", http3: "on", brotli: "on", rocket_loader: "off", min_tls_version: "1.0" };
    return R({ value: vals[key] ?? "off" });
  }
  if (/\/zones\/[a-f0-9]+\/purge_cache$/.test(p)) return R({});
  if (/\/zones\/[a-f0-9]+\/rulesets\/[a-f0-9]+\/rules/.test(p)) return R({});
  if (/\/zones\/[a-f0-9]+\/rulesets\/[a-f0-9]+$/.test(p)) return R({ id: "d".repeat(32), name: LONG, phase: "http_request_firewall_custom", rules: MODE.empty ? [] : [
    { id: "e".repeat(32), action: "block", expression: `(ip.src.country eq "XX") and (http.host contains "${LONG}")`, enabled: true, description: "fake rule with long description ".repeat(3) },
    { id: "f".repeat(32), action: "managed_challenge", expression: "(cf.threat_score gt 10)", enabled: false, description: null },
  ]});
  if (/\/zones\/[a-f0-9]+\/rulesets$/.test(p)) return method === "GET" ? R(MODE.empty ? [] : [{ id: "d".repeat(32), name: LONG, phase: "http_request_firewall_custom", kind: "zone" }, { id: "a".repeat(32), name: "managed", phase: "http_request_firewall_managed", kind: "managed" }]) : R({ id: "d".repeat(32) });
  if (/\/zones\/[a-f0-9]+\/pagerules/.test(p)) return method === "GET" ? R(MODE.empty ? [] : [{
    id: "f".repeat(32), status: "active",
    targets: [{ target: "url", constraint: { operator: "matches", value: `${LONG}.example.invalid/old/*` } }],
    actions: [{ id: "forwarding_url", value: { url: `https://${LONG}.example.invalid/new`, status_code: 301 } }],
  }]) : R({});
  if (/\/zones\/[a-f0-9]+\/analytics\/dashboard$/.test(p)) return R({ totals: { requests: { all: 123456 }, bandwidth: { all: 987654321 }, threats: { all: 3 }, pageviews: { all: 4567 }, uniques: { all: 890 } } });
  if (/\/zones\/[a-f0-9]+$/.test(p)) return R({ id: ZONE, name: `${LONG}.example.invalid`, status: "active", plan: MODE.nulls ? null : { name: "Free" }, name_servers: MODE.empty ? [] : [`ns1.${LONG}.example.invalid`, "ns2.example.invalid"], created_on: "2026-01-01T00:00:00Z" });
  if (/\/d1\/database\/[^/]+\/query$/.test(p)) return R([{ results: Array.from({length: 30}, (_, i) => ({ id: i, name: LONG, note: null })), success: true }]);
  if (/\/d1\/database\/[^/]+$/.test(p)) return method === "GET" ? R({ uuid: "fake-uuid-1", name: LONG, created_at: "2026-01-01T00:00:00Z", num_tables: MODE.nulls ? null : 3, file_size: 123456789 }) : R({});
  if (/\/d1\/database$/.test(p)) return method === "GET" ? R(MODE.empty ? [] : [{ uuid: "cab-db-uuid", name: "cab-db" }, ...Array.from({length: 11}, (_, i) => ({ uuid: `uuid-${i}`, name: `${LONG}-${i}` }))], { result_info: { total_count: 12 } }) : R({});
  if (/\/storage\/kv\/namespaces\/[a-f0-9]+\/keys/.test(p)) return R(MODE.empty ? [] : Array.from({length: 15}, (_, i) => ({ name: `${LONG}:key:${i}` })));
  if (/\/storage\/kv\/namespaces\/[a-f0-9]+\/values\//.test(p)) return method === "GET" ? jr(200, "hello-value-".repeat(50)) : R({});
  if (/\/storage\/kv\/namespaces/.test(p)) return method === "GET" ? R(MODE.empty ? [] : Array.from({length: 12}, (_, i) => ({ id: "b".repeat(32), title: `${LONG}-${i}` })), { result_info: { total_count: 12 } }) : R({});
  if (/\/r2\/buckets\/[^/]+\/objects\//.test(p)) return method === "GET" ? jr(200, "object-bytes") : R({});
  if (/\/r2\/buckets\/[^/]+\/objects/.test(p)) return R(MODE.empty ? [] : Array.from({length: 15}, (_, i) => ({ key: `${LONG}/file-${i}.txt`, size: 1234567 * (i + 1), uploaded: "2026-01-01T00:00:00Z" })));
  if (/\/r2\/buckets$/.test(p)) return method === "GET" ? R({ buckets: MODE.empty ? [] : Array.from({length: 12}, (_, i) => ({ name: `${LONG}-${i}`, creation_date: "2026-01-01T00:00:00Z" })) }) : R({});
  if (/\/r2\/buckets\/[^/]+$/.test(p)) return R({});
  if (/\/pages\/projects\/[^/]+\/deployments\/[^/]+$/.test(p)) return R({});
  if (/\/pages\/projects\/[^/]+\/deployments$/.test(p)) return R(MODE.empty ? [] : Array.from({length: 12}, (_, i) => ({ id: `dep-${i}`, environment: i ? "preview" : "production", url: `https://${LONG}.pages.dev`, created_on: "2026-01-02T00:00:00Z", latest_stage: { status: "success" } })));
  if (/\/pages\/projects/.test(p)) return method === "GET" ? R(MODE.empty ? [] : Array.from({length: 12}, (_, i) => ({ name: `${LONG}-${i}`, subdomain: `${LONG}.pages.dev`, created_on: "2026-01-01T00:00:00Z" }))) : R({});
  if (/\/queues/.test(p)) return method === "GET" ? R(MODE.empty ? [] : Array.from({length: 12}, (_, i) => ({ queue_id: `q${i}`, queue_name: `${LONG}-${i}`, created_on: "2026-01-01T00:00:00Z" }))) : R({});
  if (/\/cfd_tunnel/.test(p)) return method === "GET" ? R(MODE.empty ? [] : Array.from({length: 12}, (_, i) => ({ id: `tun${i}`, name: `${LONG}-${i}`, status: "healthy", created_at: "2026-01-01T00:00:00Z" }))) : R({});
  if (/\/access\/apps/.test(p)) return method === "GET" ? R(MODE.empty ? [] : Array.from({length: 12}, (_, i) => ({ id: `acc${i}`, name: `${LONG}-${i}`, domain: `${LONG}.example.invalid`, type: "self_hosted" }))) : R({});
  if (/\/audit_logs/.test(p)) return R(MODE.empty ? [] : Array.from({length: 15}, (_, i) => ({ id: `log${i}`, action: { type: "worker_update" }, actor: { email: "fake@example.invalid" }, when: "2026-01-01T00:00:00Z" })));
  return R({});
}

function makeFetch(calls) {
  return async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/file/")) return jr(200, "export default { fetch() { return new Response('hi') } }");
    if (u.startsWith("https://api.telegram.org/")) {
      const method = u.split("/").pop();
      const payload = init.body instanceof FormData ? { form: true, caption: init.body.get("caption") } : JSON.parse(init.body ?? "{}");
      calls.push({ method, payload });
      if (MODE.richFail && (payload.rich_message)) return jr(400, { ok: false, error_code: 400, description: "Bad Request: rich not supported" });
      if (method === "getFile") return jr(200, { ok: true, result: { file_path: "documents/fake.js" } });
      return jr(200, { ok: true, result: {} });
    }
    if (u.startsWith("https://api.cloudflare.com/")) { return cfBody(u, init.method ?? "GET"); }
    throw new Error("unexpected " + u);
  };
}

let nowMs = 1_700_000_000_000;
async function setup() {
  const db = new FakeD1();
  const env = { DB: db, BOT_TOKEN: "123456:fake-bot-token", WEBHOOK_SECRET: "fake-webhook-secret",
    SETUP_CODE: "fake-setup-code-123456", CF_API_TOKEN: "fake-cf-token-0123456789abcdef", CF_ACCOUNT_ID: "c".repeat(32) };
  const calls = [];
  const fetchImpl = makeFetch(calls);
  const post = async (update) => { try { return await handleRequest(new Request("https://cab.example.invalid/webhook", {
    method: "POST", headers: { "Content-Type": "application/json", "x-telegram-bot-api-secret-token": "fake-webhook-secret" },
    body: JSON.stringify(update) }), env, { fetchImpl, now: () => (nowMs += 2100) }); } catch (e) { throw e; } };
  const msg = (text, extra = {}) => post({ update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1), message: { message_id: 10, from: { id: OWNER }, chat: { id: OWNER, type: "private" }, text, ...extra } });
  const cb = (data) => post({ update_id: (globalThis.__upd = (globalThis.__upd ?? 1000) + 1), callback_query: { id: "cb1", from: { id: OWNER }, data, message: { message_id: 20, chat: { id: OWNER, type: "private" } } } });
  await msg(env.SETUP_CODE);
  calls.length = 0;
  return { env, calls, msg, cb };
}

const screens = [];
function capture(label, calls) {
  const sends = calls.filter((c) => ["sendMessage", "sendRichMessage", "editMessageText"].includes(c.method));
  const last = sends.at(-1);
  if (!last) { screens.push({ label, missing: true, issues: ["NO SCREEN SENT"] }); return; }
  const html = last.payload.rich_message?.html ?? last.payload.text ?? "";
  const kb = last.payload.reply_markup?.inline_keyboard ?? [];
  screens.push({ label, html, kb, rich: Boolean(last.payload.rich_message), issues: check(label, html, kb) });
  calls.length = 0;
}
function check(label, html, kb) {
  const issues = [];
  if (html.length > 3900) issues.push(`LENGTH ${html.length} > 3900`);
  if (/<td>[^<]*(مقدار|نام):/.test(html)) issues.push("مقدار:/نام: تکراری");
  if (/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(html)) issues.push("raw ISO date");
  if (/undefined|\[object|NaN/.test(html)) issues.push("undefined/object/NaN");
  if (/>null</.test(html) || /\bnull\b/.test(html.replace(/<[^>]+>/g, " "))) issues.push("literal null");
  // lines/cells starting with English
  const cells = html.replace(/<\/(p|h1|h2|h3|td|th|li|blockquote|footer|summary|tr)>/g, "\n").replace(/<br\s*\/?>/g, "\n").replace(/<[^>]+>/g, "");
  for (const raw of cells.split("\n")) {
    const line = raw.trim();
    if (/^[A-Za-z]/.test(line) && !/english|back to fa/.test(label)) issues.push(`EN-START: ${line.slice(0, 60)}`);
  }
  if (/<table[^>]*>\s*(<thead>.*?<\/thead>)?\s*(<tbody>)?\s*(<\/tbody>)?\s*<\/table>/s.test(html) && !/<td/.test(html)) issues.push("empty table");
  const flat = kb.flat();
  for (const b of flat) {
    if (!b.text?.trim()) issues.push("empty button text");
    if (b.text && b.text.length > 40) issues.push(`LONG BTN (${b.text.length}): ${b.text.slice(0, 50)}`);
    if (b.callback_data && !parseCallback(b.callback_data)) issues.push(`BAD CALLBACK: ${b.callback_data}`);
    if (b.callback_data && b.callback_data.length > 64) issues.push("callback >64");
  }
  const hasBack = flat.some((b) => /بازگشت|لغو|منوی اصلی|Back|Cancel/.test(b.text ?? "") || ["v1:menu","v1:status"].includes(b.callback_data));
  if (!hasBack && !/منوی اصلی|خوش آمدی/.test(html)) issues.push("NO BACK BUTTON");
  return [...new Set(issues)];
}

async function walk(tag) {
  const { env, calls, msg, cb } = await setup();
  const S = async (label, fn) => { await fn(); capture(`${tag} ${label}`, calls); };
  await S("menu", () => msg("/start"));
  await S("status", () => cb("v1:status"));
  await S("workers p1", () => cb("v1:workers:0"));
  await S("workers p2", () => cb("v1:workers:1"));
  await S("workers p3", () => cb("v1:workers:2"));
  await S("worker detail", () => cb("v1:wk:1"));
  await S("worker self detail", () => cb("v1:wk:0"));
  await S("worker edit menu", async () => { await cb("v1:wk:1"); calls.length=0; await cb("v1:wedit"); });
  await S("worker vars", () => cb("v1:wvars"));
  await S("var detail", () => cb("v1:wvari:0"));
  await S("secret detail", () => cb("v1:wseci:0"));
  await S("var add ask", () => cb("v1:wvaradd"));
  await S("var add name->value ask", () => msg("NEW_VAR"));
  await S("var add done", () => msg("some-value"));
  await S("secret add ask", () => cb("v1:wsecadd"));
  await S("secret add name ask", () => msg("NEW_SECRET"));
  await S("secret add done", () => msg("shh-value"));
  await S("routes", () => cb("v1:wroutes"));
  await S("route detail", () => cb("v1:wroutei:0"));
  await S("route add ask", () => cb("v1:wrouteadd"));
  await S("route add done", () => msg("new.example.invalid/*"));
  await S("upload ask", () => cb("v1:wupload"));
  await S("upload confirm/done", () => msg("", { document: { file_id: "f1", file_name: "worker.js", file_size: 100 } }));
  await S("new worker ask", () => cb("v1:wnew"));
  await S("new worker name ask file", () => msg("brand-new-worker"));
  await S("worker delete ask", async () => { await cb("v1:wk:1"); calls.length = 0; await cb("v1:wdel"); });
  await S("worker delete mismatch", () => msg("wrong-name"));
  await S("zones p1", () => cb("v1:zones:0"));
  await S("zones p2", () => cb("v1:zones:1"));
  await S("zone detail", () => cb(`v1:zone:${ZONE}`));
  await S("zone settings", () => cb("v1:zsettings"));
  await S("ssl page", () => cb("v1:zssl"));
  await S("tls set", () => cb("v1:ztls:1.2"));
  await S("purge ask", () => cb("v1:zpurge"));
  await S("purge done", () => cb("v1:zpurgeok"));
  await S("devmode toggle", () => cb("v1:zdev"));
  await S("dns list p1", () => cb("v1:zdnslist:0"));
  await S("dns list p2", () => cb("v1:zdnslist:1"));
  await S("record detail", () => cb("v1:rec:0"));
  await S("record add type ask", () => cb("v1:radd"));
  await S("record add name ask", () => cb("v1:dnstype:A"));
  await S("record add content ask", () => msg("www"));
  await S("record add proxy ask", () => msg("192.0.2.1"));
  await S("record add confirm", () => cb("v1:dnsproxy:1"));
  await S("record add done", () => cb(`v1:flowok:${(JSON.parse(env.DB.settings.get("flow") ?? "{}").nonce ?? "00000000")}`));
  await S("record edit type ask", async () => { await cb("v1:zdnslist:0"); await cb("v1:rec:0"); calls.length = 0; await cb("v1:redit"); });
  await S("record delete ask", async () => { await cb("v1:zdnslist:0"); await cb("v1:rec:0"); calls.length = 0; await cb("v1:rdel"); });
  await S("record delete done", () => cb("v1:rdelok"));
  await S("storage menu", () => cb("v1:storage"));
  await S("d1 list", () => cb("v1:d1:0"));
  await S("d1 detail", () => cb("v1:d1sel:1"));
  await S("d1 sql ask", () => cb("v1:d1sql"));
  await S("d1 sql result", () => msg("SELECT * FROM t"));
  await S("d1 write ask", () => cb("v1:d1write"));
  await S("d1 write confirm", () => msg("DELETE FROM t WHERE id=1"));
  await S("d1 write done", () => cb(`v1:fok:${(JSON.parse(env.DB.settings.get("flow") ?? "{}").nonce ?? "00000000")}`));
  await S("d1 new ask", () => cb("v1:d1new"));
  await S("d1 new done", () => msg("new-db"));
  await S("kv list", () => cb("v1:kv:0"));
  await S("kv detail", () => cb("v1:kvsel:0"));
  await S("kv keys", () => cb("v1:kvkeys:0"));
  await S("kv key detail", () => cb("v1:kvkey:0"));
  await S("kv edit val ask", () => cb("v1:kveditval"));
  await S("kv edit val done", () => msg("new-value"));
  await S("kv add key ask", () => cb("v1:kvaddkey"));
  await S("kv add key name->val", () => msg("mykey"));
  await S("kv add key done", () => msg("myvalue"));
  await S("kv delete ask", async () => { await cb("v1:kvkeys:0"); await cb("v1:kvkey:0"); calls.length = 0; await cb("v1:kvdel"); });
  await S("kv delete done", () => cb("v1:kvdelok"));
  await S("kv new ask", () => cb("v1:kvnew"));
  await S("kv new done", () => msg("new-kv"));
  await S("r2 list", () => cb("v1:r2:0"));
  await S("r2 detail", () => cb("v1:r2sel:0"));
  await S("r2 objects", () => cb("v1:r2objs:0"));
  await S("r2 object detail", () => cb("v1:r2obj:0"));
  await S("r2 download", () => cb("v1:r2download"));
  await S("r2 upload ask", () => cb("v1:r2upload"));
  await S("r2 upload done", () => msg("", { document: { file_id: "f2", file_name: "note.txt", file_size: 50 } }));
  await S("r2 delete ask", async () => { await cb("v1:r2objs:0"); await cb("v1:r2obj:0"); calls.length = 0; await cb("v1:r2del"); });
  await S("r2 delete done", () => cb("v1:r2delok"));
  await S("r2 new ask", () => cb("v1:r2new"));
  await S("r2 new done", () => msg("new-bucket"));
  await S("container delete ask", async () => { await cb("v1:d1:0"); await cb("v1:d1sel:1"); calls.length = 0; await cb("v1:contdel"); });
  await S("usage", () => cb("v1:usage"));
  await S("language", () => cb("v1:lang"));
  await S("help", () => cb("v1:help"));
  await S("accounts", () => cb("v1:token"));
  await S("account add id ask", () => cb("v1:acctadd"));
  await S("account add bad id", () => msg("not-an-id"));
  await S("token set ask", () => cb("v1:tokenset"));
  await S("token bad format", () => msg("hello there friend"));
  await S("token delete ask", () => cb("v1:tokendel"));
  await S("more menu", () => cb("v1:more"));
  await S("pages list", () => cb("v1:pages"));
  await S("page detail", () => cb("v1:pageidx:0"));
  await S("deployments", () => cb("v1:pagedeps"));
  await S("deployment detail", () => cb("v1:depidx:0"));
  await S("deployment delete ask", () => cb("v1:depdel"));
  await S("deployment delete done", () => cb("v1:depdelok"));
  await S("queues list", () => cb("v1:queues"));
  await S("queue detail", () => cb("v1:queueidx:0"));
  await S("queue new ask", () => cb("v1:qnew"));
  await S("queue new done", () => msg("new-queue"));
  await S("tunnels list", () => cb("v1:tunnels"));
  await S("tunnel detail", () => cb("v1:tunidx:0"));
  await S("tunnel new ask", () => cb("v1:tunnew"));
  await S("tunnel new done", () => msg("new-tunnel"));
  await S("access list", () => cb("v1:access"));
  await S("access detail", () => cb("v1:accidx:0"));
  await S("access new ask", () => cb("v1:accnew"));
  await S("access new name->domain", () => msg("new-app"));
  await S("access new done", () => msg("app.example.invalid"));
  await S("extra delete ask", async () => { await cb("v1:queues"); await cb("v1:queueidx:0"); calls.length = 0; await cb("v1:xdel"); });
  await S("extra delete done", () => cb("v1:xdelok"));
  await S("firewall rulesets", async () => { await cb(`v1:zone:${ZONE}`); calls.length = 0; await cb("v1:fw"); });
  await S("ruleset detail", () => cb("v1:fwrs:0"));
  await S("rule detail", () => cb("v1:fwrule:0"));
  await S("rule toggle", () => cb("v1:fwtoggle"));
  await S("rule new ask", () => cb("v1:fwnew"));
  await S("rule new expr->action", () => msg('(ip.src.country eq "XX")'));
  await S("rule new done", () => cb("v1:fwaction:block"));
  await S("rule edit ask", async () => { await cb("v1:fw"); await cb("v1:fwrs:0"); await cb("v1:fwrule:0"); calls.length = 0; await cb("v1:fwedit"); });
  await S("redirects list", () => cb("v1:redir"));
  await S("redirect detail", () => cb("v1:rediridx:0"));
  await S("redirect toggle", () => cb("v1:redirtoggle"));
  await S("redirect new ask", () => cb("v1:redirnew"));
  await S("redirect new src->dst", () => msg("old.example.invalid/*"));
  await S("redirect new dst->status", () => msg("https://example.invalid/new"));
  await S("redirect new done", () => cb("v1:redirstatus:301"));
  await S("redirect edit ask", async () => { await cb("v1:redir"); await cb("v1:rediridx:0"); calls.length = 0; await cb("v1:rediredit"); });
  await S("analytics", () => cb("v1:analytics"));
  await S("audit log", () => cb("v1:auditlog"));
  await S("raw page", () => cb("v1:raw"));
  await S("raw on", () => cb("v1:rawon"));
  await S("raw go ask", () => cb("v1:rawgo"));
  await S("raw denied", () => msg("DELETE /accounts/abc/tokens/xyz"));
  await S("raw ok", async () => { await cb("v1:rawgo"); calls.length = 0; await msg("GET /accounts"); });
  await S("raw off", () => cb("v1:rawoff"));
  await S("unknown text", () => msg("سلام ربات"));
  await S("english menu", () => cb("v1:langset:en"));
  await S("english worker detail", async () => { await cb("v1:workers:0"); calls.length = 0; await cb("v1:wk:1"); });
  await S("back to fa", () => cb("v1:langset:fa"));
}

test("UI audit: every screen, full/empty/403/plain/nulls, direction+length+back+buttons", async () => {
  for (const [tag, mode] of [
    ["FULL", { empty: false, forbidden: false, richFail: false, nulls: false }],
    ["EMPTY", { empty: true, forbidden: false, richFail: false, nulls: false }],
    ["403", { empty: false, forbidden: true, richFail: false, nulls: false }],
    ["PLAIN", { empty: false, forbidden: false, richFail: true, nulls: false }],
    ["NULLS", { empty: false, forbidden: false, richFail: false, nulls: true }],
  ]) {
    MODE = mode;
    await walk(tag);
  }
  assert.ok(screens.length >= 700, `expected 700+ screens, got ${screens.length}`);
  const bad = screens.filter((x) => x.issues.length)
    .map((x) => `${x.label}: ${x.issues.join(" | ")}`);
  assert.deepEqual(bad, []);
});
