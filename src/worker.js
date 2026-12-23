// CAB — Cloudflare Account Bot. Phase 1: read-only.
//
// Request path:
//   POST /webhook -> webhook-secret check -> shape/size validation ->
//   actor validation -> owner gate -> rate limit (strangers: silence,
//   and after an owner exists they cost no D1 writes at all)
//   -> menu / read-only Cloudflare screens.
//
// Secrets from env (Worker secrets): BOT_TOKEN, WEBHOOK_SECRET,
// SETUP_CODE, CF_ACCOUNT_ID, optional CF_API_TOKEN and TOKEN_KEY.
// Binding: DB (D1). The owner may instead enter the Cloudflare token
// in the bot (/token): it is tested, then stored AES-GCM-encrypted in
// D1 under a key derived from TOKEN_KEY (preferred) or WEBHOOK_SECRET.
// An env CF_API_TOKEN always takes priority over the stored token.

import { CloudflareClient, CloudflareError, canonicalSegments } from "./cloudflare.js";
import { TelegramClient } from "./telegram.js";
import { Store } from "./store.js";
import { strings } from "./i18n.js";
import { timingSafeEqual, escapeHtml, parseCallback, callbackData, isZoneId, encryptToken, decryptToken } from "./security.js";

const MAX_BODY_BYTES = 64 * 1024;
const PAGE_SIZE = 10;
const MIN_SETUP_CODE_LENGTH = 16;
// Telegram rejects messages over 4096 chars; cap well below that so
// a huge Cloudflare-returned name can never stale the screen.
const MAX_LINE_CHARS = 300;
const MAX_MESSAGE_CHARS = 3900;
const TOKEN_WAIT_MS = 15 * 60 * 1000;
// Bot version, shown in Status/Settings and compared by the update
// check. Keep in step with package.json / CHANGELOG on release.
export const CAB_VERSION = "1.0.0";
const UNDO_MS = 5 * 60 * 1000;

export default {
  async fetch(request, env, execCtx) {
    return handleRequest(request, env, {
      waitUntil: execCtx?.waitUntil?.bind(execCtx),
    });
  },
  async scheduled(event, env, execCtx) {
    await handleScheduled(env, {
      waitUntil: execCtx?.waitUntil?.bind(execCtx),
    });
  },
};

/**
 * Testable entry point. deps may inject fetchImpl and now() so tests never
 * touch the network or the wall clock.
 */
export async function handleRequest(request, env, deps = {}) {
  const fetchImpl = deps.fetchImpl ?? globalThis.fetch.bind(globalThis).bind(globalThis);
  const now = deps.now ?? (() => Date.now());
  const url = new URL(request.url);

  if (url.pathname === "/setup" && (request.method === "GET" || request.method === "POST")) {
    return handleSetupPage(request, env, deps);
  }
  if (request.method !== "POST" || url.pathname !== "/webhook") {
    return silent(404);
  }

  // 1) Webhook secret: constant-time, silent failure, no Telegram reply.
  const secret = request.headers.get("x-telegram-bot-api-secret-token");
  const envSecret = typeof env.WEBHOOK_SECRET === "string" ? env.WEBHOOK_SECRET.trim() : "";
  if (envSecret.length < 16 || !timingSafeEqual(secret ?? "", envSecret)) {
    return silent(403);
  }

  // 2) Size cap before parsing.
  const declared = Number(request.headers.get("content-length") ?? 0);
  if (declared > MAX_BODY_BYTES) return silent(413);
  // Cap in BYTES, not chars: multibyte text must not smuggle a body
  // several times the limit past a character count.
  let bodyBytes;
  try { bodyBytes = await request.arrayBuffer(); } catch { return silent(400); }
  if (bodyBytes.byteLength > MAX_BODY_BYTES) return silent(413);
  let raw;
  try { raw = new TextDecoder("utf-8", { fatal: true }).decode(bodyBytes); }
  catch { return silent(400); }

  let update;
  try {
    update = JSON.parse(raw);
  } catch {
    return silent(400);
  }
  if (!update || typeof update !== "object") return silent(400);

  const ctx = {
    env,
    updateId: Number.isSafeInteger(update.update_id) && update.update_id > 0 ? update.update_id : null,
    now,
    waitUntil: typeof deps.waitUntil === "function" ? deps.waitUntil : null,
    store: new Store(env.DB),
    tg: new TelegramClient({ token: env.BOT_TOKEN, fetchImpl }),
    fetchImpl,
    cf: new CloudflareClient({
      token: env.CF_API_TOKEN,
      accountId: env.CF_ACCOUNT_ID,
      fetchImpl,
    }),
  };

  // A message/callback without a valid update_id cannot be deduped;
  // Telegram always sends one, so anything else fails closed.
  if ((update.message || update.callback_query) && !ctx.updateId) {
    return silent(400);
  }
  await resolveBotToken(ctx);
  try {
    if (update.callback_query) await onCallback(ctx, update.callback_query);
    else if (update.message) await onMessage(ctx, update.message);
    else if (update.edited_message) {
      const m = update.edited_message;
      const body = `${m.text ?? ""} ${m.caption ?? ""}`;
      if (/\b\d{5,}:[A-Za-z0-9_-]{20,}\b/.test(body) ||
          /\b[A-Za-z0-9_-]{40}\b/.test(body)) {
        const [ownerId, guestId] = await Promise.all([
          ctx.store.getSetting("owner_id"), ctx.store.getSetting("guest_id")]);
        if (String(m.from?.id) === ownerId || String(m.from?.id) === guestId) {
          await ctx.tg.deleteMessage(m.chat.id, m.message_id);
          await safeAudit(ctx, "token_stray", "edited_deleted");
        }
      }
    }
    // Any other update type is ignored silently.
  } catch {
    // Never leak internals; Telegram gets a plain 200 so it does not retry
    // a poisoned update forever.
    await safeAudit(ctx, "internal_error", "error");
  }
  return new Response("ok", { status: 200 });
}

function silent(status) {
  return new Response(null, { status });
}

async function safeAudit(ctx, action, result) {
  // Guest rows are labelled so they never bury the owner's history.
  if (ctx.isGuest && !action.startsWith("guest_")) action = `guest_${action}`;
  const write = ctx.store.audit(action, result, ctx.now()).catch(() => {
    // Auditing must never break the request path.
  });
  // The screen is already rendered when this runs; in production the
  // audit write finishes after the webhook response via waitUntil
  // instead of adding a D1 round trip to every tap. Without
  // waitUntil (tests) it is awaited, so audit rows stay observable.
  if (ctx.waitUntil) ctx.waitUntil(write);
  else await write;
}

/** Background bookkeeping (cache writes): waitUntil when available. */
async function background(ctx, promise) {
  const safe = Promise.resolve(promise).catch(() => {});
  if (ctx.waitUntil) ctx.waitUntil(safe);
  else await safe;
}

// Settings every owner request needs; read once, in one D1 query.
const PREFETCH_KEYS = [
  "owner_id", "language", "acct_wait", "token_wait_until", "flow",
  "sel", "confirm", "raw_api", "cf_accounts", "cf_active_account",
  "cf_token_enc", "readonly_lock", "feat_usage_alert", "feat_health",
  "feat_daily", "daily_hour", "commands_registered",
  "favorites", "guest_id", "feat_dns_watch", "undo_pending",
  "sel_guest", "flow_guest", "confirm_guest",
];
const PREFETCH_PREFIXES = ["search_", "acct_subdomain:"];

// ---------------------------------------------------------------- messages

async function onMessage(ctx, message) {
  const chat = message.chat;
  const from = message.from;
  if (!validPrivateActor(from, chat)) return; // groups/bots/bad ids: silence

  const text = typeof message.text === "string" ? message.text : "";
  await ctx.store.prefetchSettings(PREFETCH_KEYS, PREFETCH_PREFIXES);
  await applyLock(ctx);
  const ownerId = await ctx.store.getOwnerId();

  if (!ownerId) {
    // No owner yet. Check the exact setup code FIRST (constant-time,
    // trimmed, minimum length): a correct code always proceeds to
    // claim, so a guessing flood can never lock the real owner out.
    // Wrong guesses hit the global claim brake, then the per-user
    // limit, and get silence either way — no oracle. The brake still
    // caps total guessing and D1 writes across rotating user ids.
    if (isSetupCode(ctx, text)) {
      ctx.setupMessageId = message.message_id;
      await maybeClaim(ctx, chat.id, from.id, text);
      return;
    }
    if (!(await ctx.store.allowClaimAttempt(ctx.now()))) return;
    if (!(await ctx.store.allowRequest(from.id, ctx.now()))) return;
    return; // wrong code: silence
  }
  // Owner exists: strangers (and burned-code replays) are turned away
  // BEFORE any rate-limit write, so they cost one settings read only.
  // The one optional read-only guest is the only exception.
  const guestId = await ctx.store.getSetting("guest_id");
  ctx.isOwner = String(from.id) === ownerId;
  ctx.isGuest = !ctx.isOwner && Boolean(guestId) && String(from.id) === guestId;
  if (!ctx.isOwner && !ctx.isGuest) return;
  if (ctx.isGuest) ctx.cf.readOnly = true;
  if (isSetupCode(ctx, text)) return;
  const lang0 = await ctx.store.getLanguage();
  const caption = typeof message.caption === "string" ? message.caption : "";
  // Dedupe + rate limit in parallel on the ordinary path. When a
  // token/account entry is pending, or the text looks like a stray
  // token, keep the old order: dedupe first, token handling (delete
  // first) before the rate limit, so a pasted token is always
  // deleted even if the owner is over the limit.
  const entryPending = ctx.isOwner && (
    (await ctx.store.getSetting("acct_wait")) ||
    (await ctx.store.getSetting("token_wait_until")));
  // A token-shaped message (Cloudflare or Telegram bot token) outside
  // the entry window is deleted first and never consumed by a flow:
  // search terms and flow inputs are stored/echoed, tokens must not be.
  const rawText = (text || caption).trim();
  const pendingFlow = await getFlow(ctx);
  const flowExpectsValue = pendingFlow &&
    !["search", "gsearch"].includes(pendingFlow.kind);
  const tokenShaped = !flowExpectsValue &&
    (TOKEN_SHAPE_RE.test(rawText) || BOT_TOKEN_SHAPE_RE.test(rawText) ||
     /\b\d{5,}:[A-Za-z0-9_-]{20,}\b/.test(rawText) ||
     /\b[A-Za-z0-9_-]{40}\b/.test(rawText));
  if (tokenShaped && !entryPending) {
    if (!(await ctx.store.markUpdateSeen(ctx.updateId, ctx.now()))) return;
    await setFlow(ctx, null);
    const deleted = await ctx.tg.deleteMessage(chat.id, message.message_id);
    const t0 = strings(lang0);
    await sendText(ctx, chat.id, lang0,
      titledScreen(t0.tokenTitle, deleted ? t0.tokenExpired : t0.tokenStrayDeleteFailed, "🔑"),
      await mainMenuKeyboard(ctx, t0));
    await safeAudit(ctx, "token_stray", deleted ? "deleted" : "delete_failed");
    return;
  }
  if (!entryPending) {
    // Rate first, dedupe second: an over-limit update is not burned,
    // so Telegram's retry can still deliver it.
    if (!(await ctx.store.allowRequest(from.id, ctx.now()))) return;
    if (!(await ctx.store.markUpdateSeen(ctx.updateId, ctx.now()))) return;
  } else {
    if (!(await ctx.store.markUpdateSeen(ctx.updateId, ctx.now()))) return;
    if (await handleTokenMessage(ctx, chat.id, message.message_id, text || caption, lang0)) return;
    if (!(await ctx.store.allowRequest(from.id, ctx.now()))) return;
  }

  const lang = lang0;
  const t = strings(lang);
  const command = normalizeCommand(text);
  const ESCAPE_COMMANDS = ["/start", "/menu", "/help", "/cancel",
    "شروع", "منو", "راهنما", "لغو"];
  if (ESCAPE_COMMANDS.includes(command)) {
    await setFlow(ctx, null);
  } else if (await handleFlowMessage(ctx, chat.id, message.message_id, text, lang, message)) return;
  if (ctx.isGuest) return guestMessage(ctx, chat.id, lang, command);

  if (["/start", "شروع"].includes(command) && !(await hasAnyToken(ctx))) {
    // First start with no token anywhere: ask for it right away and
    // open the 5-minute entry window; "Later" goes to the menu.
    const entryId = await entryAccountId(ctx);
    await ctx.store.setSetting("token_wait_until", String(ctx.now() + TOKEN_WAIT_MS));
    if (entryId) await ctx.store.setSetting("token_wait_target", entryId);
    else await ctx.store.deleteSetting("token_wait_target");
    const ok = await sendText(
      ctx, chat.id, lang,
      tokenGuideScreen(t, t.tokenTitle, t.firstTokenAsk, entryId),
      tokenGuideKeyboard(t, entryId, [
        [{ text: `⏭️ ${t.laterBtn}`, callback_data: callbackData("menu") }],
      ]),
    );
    await safeAudit(ctx, "token_wait", auditResult(ctx, ok));
  } else if (["/start", "/menu", "شروع", "منو", "لغو", "/cancel"].includes(command)) {
    await registerCommands(ctx);
    const ok = await sendText(ctx, chat.id, lang, mainMenuScreen(t), await mainMenuKeyboard(ctx, t));
    await safeAudit(ctx, "menu", auditResult(ctx, ok));
  } else if (["/token", "/accounts", "توکن"].includes(command)) {
    await showTokenPage(ctx, chat.id, null, lang);
  } else if (["/status", "وضعیت"].includes(command)) {
    await showStatus(ctx, chat.id, null, lang);
  } else if (command === "/workers") {
    await showWorkersList(ctx, chat.id, null, lang, 0);
  } else if (command === "/zones") {
    await showZones(ctx, chat.id, null, lang, 0);
  } else if (command === "/storage") {
    await showStorage(ctx, chat.id, null, lang);
  } else if (command === "/usage") {
    await showUsage(ctx, chat.id, null, lang);
  } else if (["/settings", "تنظیمات"].includes(command)) {
    await showFeatures(ctx, chat.id, null, lang);
  } else if (command === "/lock") {
    await setLock(ctx, chat.id, null, lang, true);
  } else if (command === "/unlock") {
    await askUnlock(ctx, chat.id, null, lang);
  } else if (command === "/backup") {
    await showBackupPage(ctx, chat.id, null, lang);
  } else if (["/search", "جست‌وجو"].includes(command)) {
    await askGlobalSearch(ctx, chat.id, null, lang);
  } else if (command === "/chart") {
    await showChart(ctx, chat.id, null, lang);
  } else if (command === "/history") {
    await showHistory(ctx, chat.id, null, lang);
  } else if (command === "/favorites") {
    await showFavorites(ctx, chat.id, null, lang);
  } else if (["/help", "راهنما"].includes(command)) {
    const ok = await sendText(ctx, chat.id, lang, helpScreen(t), backKeyboard(t));
    await safeAudit(ctx, "help", auditResult(ctx, ok));
  } else {
    const menu = mainMenuScreen(t);
    const ok = await sendText(
      ctx,
      chat.id,
      lang,
      screen(quote(`${ICONS.error} ${t.unknownText}`) + "\n" + menu.rich, `${escapeHtml(t.unknownText)}\n\n${menu.plain}`),
      await mainMenuKeyboard(ctx, t),
    );
    await safeAudit(ctx, "unknown_text", auditResult(ctx, ok));
  }
}

/**
 * Strict actor shape: a real human user, positive safe-integer id,
 * private chat whose id IS the user id (Telegram's invariant for
 * private chats). Anything else — groups, bots, float/string/negative
 * ids, chat/from mismatch — gets complete silence.
 */
function validPrivateActor(from, chat) {
  return Boolean(
    from &&
      chat &&
      chat.type === "private" &&
      Number.isSafeInteger(from.id) &&
      from.id > 0 &&
      (from.is_bot === false || from.is_bot === undefined) &&
      chat.id === from.id,
  );
}

/** "/start@SomeBot" (group-style command) means "/start" here too. */
function normalizeCommand(text) {
  const command = text.trim().toLowerCase();
  const match = command.match(/^(\/[a-z]+)@[a-z0-9_]+$/);
  return match ? match[1] : command;
}

function auditResult(ctx, sent) {
  if (sent) return "ok";
  const detail = ctx.tg.lastError;
  return detail ? `send_failed:${detail}`.slice(0, 160) : "send_failed";
}

function isSetupCode(ctx, text) {
  const raw = ctx.env.SETUP_CODE;
  const code = typeof raw === "string" ? raw.trim() : "";
  return code.length >= MIN_SETUP_CODE_LENGTH && timingSafeEqual(text.trim(), code);
}

async function maybeClaim(ctx, chatId, userId, text) {
  if (!isSetupCode(ctx, text)) return; // wrong code: silence, no oracle
  const won = await ctx.store.claimOwner(userId);
  if (!won) return; // lost a concurrent claim: silence
  ctx.isOwner = true;
  await registerCommands(ctx);
  await ctx.tg.deleteMessage(chatId, ctx.setupMessageId).catch(() => false);
  const lang = await ctx.store.getLanguage();
  const t = strings(lang);
  if (!(await hasAnyToken(ctx))) {
    // Fresh claim and no token yet: welcome + ask for the token now.
    const entryId = await entryAccountId(ctx);
    await ctx.store.setSetting("token_wait_until", String(ctx.now() + TOKEN_WAIT_MS));
    if (entryId) await ctx.store.setSetting("token_wait_target", entryId);
    else await ctx.store.deleteSetting("token_wait_target");
    const ask = tokenGuideScreen(t, t.tokenTitle, t.firstTokenAsk, entryId);
    const ok = await sendText(
      ctx, chatId, lang,
      screen(
        heading(t.welcomeTitle, ICONS.welcome, 1) + "\n" + paras(t.welcome) + "\n" + divider() + "\n" + ask.rich,
        `${escapeHtml(t.welcome)}\n\n${ask.plain}`,
      ),
      tokenGuideKeyboard(t, entryId, [
        [{ text: `⏭️ ${t.laterBtn}`, callback_data: callbackData("menu") }],
      ]),
    );
    await safeAudit(ctx, "owner_claim", auditResult(ctx, ok));
    return;
  }
  const menu = mainMenuScreen(t);
  const ok = await sendText(
    ctx, chatId, lang,
    screen(heading(t.welcomeTitle, ICONS.welcome, 1) + "\n" + paras(t.welcome) + "\n" + divider() + "\n" + menu.rich, `${escapeHtml(t.welcome)}\n\n${menu.plain}`),
    await mainMenuKeyboard(ctx, t),
  );
  await safeAudit(ctx, "owner_claim", auditResult(ctx, ok));
}

// Read-only guest: only viewing callbacks. Everything else (writes,
// settings, token, raw API, backup, lock, favorites, history, guest
// management) is refused, and the Cloudflare client itself is forced
// read-only, so even a missed callback cannot write.
const GUEST_CALLBACKS = new Set([
  "menu", "status", "workers", "zones", "dns", "storage", "d1", "kv",
  "r2", "usage", "help", "lang", "wk", "zone", "zdns", "zdnslist",
  "rec", "d1sel", "kvsel", "kvkeys", "kvkey", "r2sel", "r2objs",
  "r2obj", "search", "searchclear", "list", "more", "pages", "queues",
  "tunnels", "access", "pageidx", "queueidx", "tunidx", "accidx",
  "fw", "fwrs", "fwrule", "redir", "rediridx", "analytics",
  "pagedeps", "depidx", "gsearch", "gopen", "chart", "flowcancel",
  "wdomains", "pdomains",
]);

async function guestMessage(ctx, chatId, lang, command) {
  const t = strings(lang);
  if (["/start", "/menu", "شروع", "منو", "/cancel", "لغو"].includes(command)) {
    const ok = await sendText(ctx, chatId, lang, mainMenuScreen(t), await mainMenuKeyboard(ctx, t));
    await safeAudit(ctx, "guest_menu", auditResult(ctx, ok));
  } else if (["/status", "وضعیت"].includes(command)) {
    await showStatus(ctx, chatId, null, lang);
  } else if (command === "/workers") {
    await showWorkersList(ctx, chatId, null, lang, 0);
  } else if (command === "/zones") {
    await showZones(ctx, chatId, null, lang, 0);
  } else if (command === "/storage") {
    await showStorage(ctx, chatId, null, lang);
  } else if (command === "/usage") {
    await showUsage(ctx, chatId, null, lang);
  } else if (["/search", "جست‌وجو"].includes(command)) {
    await askGlobalSearch(ctx, chatId, null, lang);
  } else if (command === "/chart") {
    await showChart(ctx, chatId, null, lang);
  } else if (["/help", "راهنما"].includes(command)) {
    const ok = await sendText(ctx, chatId, lang, helpScreen(t), backKeyboard(t));
    await safeAudit(ctx, "guest_help", auditResult(ctx, ok));
  } else {
    const ok = await sendText(ctx, chatId, lang,
      titledScreen(t.guestTitle, t.guestBlocked, ICONS.lock),
      await mainMenuKeyboard(ctx, t));
    await safeAudit(ctx, "guest_blocked", "message");
  }
}

// --------------------------------------------------------------- callbacks

async function onCallback(ctx, query) {
  const from = query.from;
  const message = query.message;
  if (!validPrivateActor(from, message?.chat)) return;

  // Owner check before any write: stranger callbacks cost the one
  // bundle read and no D1 write, and get no answer (silence).
  await ctx.store.prefetchSettings(PREFETCH_KEYS, PREFETCH_PREFIXES);
  await applyLock(ctx);
  const ownerId = await ctx.store.getOwnerId();
  if (!ownerId) return;
  const guestId = await ctx.store.getSetting("guest_id");
  ctx.isOwner = String(from.id) === ownerId;
  ctx.isGuest = !ctx.isOwner && Boolean(guestId) && String(from.id) === guestId;
  if (!ctx.isOwner && !ctx.isGuest) return; // stranger: silence
  if (ctx.isGuest) ctx.cf.readOnly = true;

  // Parse before rate-limit accounting: tampered owner callbacks must
  // not consume the owner's budget or lock them out. Dedupe, rate
  // limit and answering the callback (stops the Telegram spinner)
  // are independent, so they run in parallel; rendering still waits
  // for dedupe + rate, so a replay or over-limit tap never renders.
  const parsed = parseCallback(query.data);
  if (!parsed) {
    // Garbage callbacks burn no dedupe row and no rate budget, so a
    // guest cannot pre-burn the owner's future update_ids.
    await ctx.tg.answerCallback(query.id);
    return;
  }
  const [allowed] = await Promise.all([
    ctx.store.allowRequest(from.id, ctx.now()),
    ctx.tg.answerCallback(query.id),
  ]);
  if (!allowed) return;
  if (!(await ctx.store.markUpdateSeen(ctx.updateId, ctx.now()))) return;
  const chatId = message.chat.id;
  if (ctx.isGuest && !GUEST_CALLBACKS.has(parsed.action)) {
    const t = strings(await ctx.store.getLanguage());
    await render(ctx, chatId, message.message_id, await ctx.store.getLanguage(),
      titledScreen(t.guestTitle, t.guestBlocked, ICONS.lock),
      [[backButton(t)]]);
    await safeAudit(ctx, "guest_blocked", parsed.action);
    return;
  }
  const messageId = message.message_id;
  let lang = await ctx.store.getLanguage();
  // Navigating away abandons a pending typed flow: the next text the
  // user sends must not be consumed by a flow they already left.
  if (!["fok", "flowcancel", "dnstype", "dnsproxy", "flowok", "fwaction", "redirstatus"].includes(parsed.action)) {
    await ctx.store.deleteSetting(stateKey(ctx, "flow"));
  }

  switch (parsed.action) {
    case "menu": {
      // Going to the menu cancels any pending token/account entry
      // (this is also the "Later" button on the first-start ask).
      await ctx.store.deleteSettings(ctx.isGuest
        ? ["flow_guest", "confirm_guest"]
        : ["token_wait_until", "acct_wait", "token_wait_target", "flow", "confirm"]);
      const t = strings(lang);
      await render(ctx, chatId, messageId, lang, mainMenuScreen(t), await mainMenuKeyboard(ctx, t));
      break;
    }
    case "status":
      await showStatus(ctx, chatId, messageId, lang);
      break;
    case "workers":
      await showWorkersList(ctx, chatId, messageId, lang, parsed.page);
      break;
    case "zones":
      await showZones(ctx, chatId, messageId, lang, parsed.page);
      break;
    case "dns":
      await setSel(ctx, { zoneId: parsed.zoneId });
      await showDnsList(ctx, chatId, messageId, lang, parsed.page);
      break;
    case "storage":
      await showStorage(ctx, chatId, messageId, lang);
      break;
    case "d1": {
      const t = strings(lang);
      await showItemList(ctx, chatId, messageId, lang, {
        title: t.d1, icon: ICONS.d1, page: parsed.page,
        listAction: "d1", action: "d1sel", audit: "d1", searchKey: "d1",
        backTo: callbackData("storage"),
        load: () => ctx.cf.listD1Databases(),
        label: (d) => d.name,
        extraButtons: [[{ text: t.createBtn, callback_data: callbackData("d1new") }]],
      });
      break;
    }
    case "kv": {
      const t = strings(lang);
      await showItemList(ctx, chatId, messageId, lang, {
        title: t.kv, icon: ICONS.kv, page: parsed.page,
        listAction: "kv", action: "kvsel", audit: "kv", searchKey: "kv",
        backTo: callbackData("storage"),
        load: () => ctx.cf.listKvNamespaces(),
        label: (n) => n.title,
        extraButtons: [[{ text: t.createBtn, callback_data: callbackData("kvnew") }]],
      });
      break;
    }
    case "r2": {
      const t = strings(lang);
      await showItemList(ctx, chatId, messageId, lang, {
        title: t.r2, icon: ICONS.r2, page: parsed.page,
        listAction: "r2", action: "r2sel", audit: "r2", searchKey: "r2",
        backTo: callbackData("storage"),
        load: () => ctx.cf.listR2Buckets(),
        label: (b) => b.name,
        extraButtons: [[{ text: t.createBtn, callback_data: callbackData("r2new") }]],
      });
      break;
    }
    case "usage":
      await showUsage(ctx, chatId, messageId, lang);
      break;
    case "lang": {
      const t = strings(lang);
      await render(
        ctx, chatId, messageId, lang,
        titledScreen(t.langTitle, t.langHint, ICONS.language),
        [
          [
            { text: `🇮🇷 ${t.langFa}`, callback_data: callbackData("langset", "fa") },
            { text: `🇬🇧 ${t.langEn}`, callback_data: callbackData("langset", "en") },
          ],
          [backButton(t)],
        ],
      );
      break;
    }
    case "langset": {
      await ctx.store.setLanguage(parsed.lang);
      lang = parsed.lang;
      const t = strings(lang);
      const sent = await render(ctx, chatId, messageId, lang, mainMenuScreen(t), await mainMenuKeyboard(ctx, t));
      await safeAudit(ctx, "language_set", auditResult(ctx, sent));
      break;
    }
    case "token":
      await showTokenPage(ctx, chatId, messageId, lang);
      break;
    case "tokenset": {
      const t = strings(lang);
      await setFlow(ctx, null);
      const entryId = await entryAccountId(ctx);
      if (!entryId) {
        // No known account yet: collect the account id first instead
        // of asking for a token that can never be tested.
        await ctx.store.setSetting("acct_wait", JSON.stringify({ step: "tokenonly", until: ctx.now() + TOKEN_WAIT_MS }));
        const sent = await render(ctx, chatId, messageId, lang,
          tokenGuideScreen(t, t.accountsTitle, t.accountAskTokenOnly, "", "➕"),
          tokenGuideKeyboard(t, "", [
            [{ text: t.accountManualBtn, callback_data: callbackData("acctmanual") }],
            [backButton(t, callbackData("token"))],
          ]));
        await safeAudit(ctx, "account_wait", auditResult(ctx, sent));
        break;
      }
      await ctx.store.setSetting("token_wait_until", String(ctx.now() + TOKEN_WAIT_MS));
      await ctx.store.setSetting("token_wait_target", entryId);
      await ctx.store.deleteSetting("token_wait_keep");
      const sent = await render(
        ctx, chatId, messageId, lang,
        tokenGuideScreen(t, t.tokenTitle, t.tokenAsk, entryId),
        tokenGuideKeyboard(t, entryId, [[backButton(t, callbackData("token"))]]),
      );
      await safeAudit(ctx, "token_wait", auditResult(ctx, sent));
      break;
    }
    case "tokendel": {
      const t = strings(lang);
      await armConfirm(ctx, "tokendelok");
      await render(
        ctx, chatId, messageId, lang,
        titledScreen(t.tokenTitle, t.tokenDeleteAsk, "🔑"),
        [
          [{ text: `🗑️ ${t.tokenDeleteYes}`, callback_data: callbackData("tokendelok") }],
          [backButton(t, callbackData("token"))],
        ],
      );
      break;
    }
    case "acctadd": {
      const t = strings(lang);
      await setFlow(ctx, null);
      await ctx.store.deleteSetting("token_wait_until");
      // Token-only first: the account is discovered from the token
      // (GET /accounts). Manual ID entry stays as a fallback button.
      await ctx.store.setSetting("acct_wait", JSON.stringify({ step: "tokenonly", until: ctx.now() + TOKEN_WAIT_MS }));
      const sent = await render(
        ctx, chatId, messageId, lang,
        tokenGuideScreen(t, t.accountsTitle, t.accountAskTokenOnly, "", "➕"),
        tokenGuideKeyboard(t, "", [
          [{ text: t.accountManualBtn, callback_data: callbackData("acctmanual") }],
          [backButton(t, callbackData("token"))],
        ]),
      );
      await safeAudit(ctx, "account_wait", auditResult(ctx, sent));
      break;
    }
    case "acctmanual": {
      const t = strings(lang);
      await ctx.store.setSetting("acct_wait", JSON.stringify({ step: "id", until: ctx.now() + TOKEN_WAIT_MS }));
      const sent = await render(
        ctx, chatId, messageId, lang,
        titledScreen(t.accountsTitle, t.accountAskId, "➕"),
        [[backButton(t, callbackData("token"))]],
      );
      await safeAudit(ctx, "account_wait", auditResult(ctx, sent));
      break;
    }
    case "acctpick": {
      const t = strings(lang);
      const raw = await ctx.store.getSetting("acct_pending");
      let pending = null;
      try { pending = raw ? JSON.parse(raw) : null; } catch { pending = null; }
      const choice = pending?.accounts?.find((a) => a.id === parsed.accountId);
      if (!pending || ctx.now() > Number(pending.until) || !choice) {
        await ctx.store.deleteSetting("acct_pending");
        await render(ctx, chatId, messageId, lang,
          titledScreen(t.accountsTitle, t.accountPickExpired, "➕"),
          [[backButton(t, callbackData("token"))]]);
        await safeAudit(ctx, "account_add", "fail:pick_expired");
        break;
      }
      await ctx.store.deleteSetting("acct_pending");
      const token = await decryptToken(pending.tokenEnc, tokenKeySecret(ctx));
      if (!token) {
        await render(ctx, chatId, messageId, lang,
          titledScreen(t.accountsTitle, t.accountPickExpired, "➕"),
          [[backButton(t, callbackData("token"))]]);
        await safeAudit(ctx, "account_add", "fail:pick_decrypt");
        break;
      }
      await finishAccountAdd(ctx, chatId, lang, token, choice.id, choice.name, true);
      break;
    }
    case "accttoken": {
      const t = strings(lang);
      const accounts = await loadAccounts(ctx);
      const account = accounts.find((a) => a.id === parsed.accountId);
      if (!account) { await showTokenPage(ctx, chatId, messageId, lang); break; }
      await setFlow(ctx, null);
      await ctx.store.deleteSetting("acct_wait");
      await ctx.store.setSetting("token_wait_until", String(ctx.now() + TOKEN_WAIT_MS));
      await ctx.store.setSetting("token_wait_target", account.id);
      // Replacing a non-active account's token must not switch active.
      await ctx.store.setSetting("token_wait_keep", "1");
      const sent = await render(
        ctx, chatId, messageId, lang,
        tokenGuideScreen(t, t.accountsTitle,
          t.tokenReplaceAsk(truncate(account.name || maskId(account.id), 60)), account.id, "✏️"),
        tokenGuideKeyboard(t, account.id, [[backButton(t, callbackData("token"))]]),
      );
      await safeAudit(ctx, "token_replace_wait", auditResult(ctx, sent));
      break;
    }
    case "acctsel": {
      const accounts = await loadAccounts(ctx);
      if (accounts.some((a) => a.id === parsed.accountId)) {
        await ctx.store.setSetting("cf_active_account", parsed.accountId);
        await ctx.store.deleteSettings(["flow", "sel", "confirm",
          "gsearch_results", "gsearch_results_guest",
          "sel_guest", "flow_guest", "confirm_guest"]);
        await clearSearchTerms(ctx);
        await safeAudit(ctx, "account_select", "ok");
      }
      await showTokenPage(ctx, chatId, messageId, lang);
      break;
    }
    case "acctdel": {
      const t = strings(lang);
      await armConfirm(ctx, "acctdelok", parsed.accountId);
      const accounts = await loadAccounts(ctx);
      const account = accounts.find((a) => a.id === parsed.accountId);
      await render(
        ctx, chatId, messageId, lang,
        titledScreen(t.accountsTitle, `${account ? `${t.accountNameLead}${truncate(account.name || maskId(account.id), 60)}\n` : ""}${t.accountDeleteAsk}`, "🗑️"),
        [
          [{ text: `🗑️ ${t.tokenDeleteYes}`, callback_data: callbackData("acctdelok", parsed.accountId) }],
          [backButton(t, callbackData("token"))],
        ],
      );
      break;
    }
    case "acctdelok": {
      const t = strings(lang);
      if (await lockBlocksSecurity(ctx, chatId, messageId, lang)) break;
      if (!(await confirmGate(ctx, chatId, messageId, lang, "acctdelok", parsed.accountId))) break;
      const accounts = (await loadAccounts(ctx)).filter((a) => a.id !== parsed.accountId);
      await saveAccounts(ctx, accounts);
      const active = await ctx.store.getSetting("cf_active_account");
      if (active === parsed.accountId) {
        if (accounts.length) await ctx.store.setSetting("cf_active_account", accounts[0].id);
        else await ctx.store.deleteSetting("cf_active_account");
      }
      await ctx.store.deleteSettings(
        ["token_wait_until", "acct_wait", "token_wait_target", "flow", "sel",
         "confirm", "gsearch_results", "gsearch_results_guest", "hist_results",
         "sel_guest", "flow_guest", "confirm_guest", "cf_token_enc",
         `acct_subdomain:${parsed.accountId}`]);
      await clearSearchTerms(ctx);
      const sent = await render(
        ctx, chatId, messageId, lang,
        titledScreen(t.accountsTitle, t.accountDeleted, "🗑️"),
        [[backButton(t)]],
      );
      await safeAudit(ctx, "account_delete", auditResult(ctx, sent));
      break;
    }
    case "tokendelok": {
      const t = strings(lang);
      if (await lockBlocksSecurity(ctx, chatId, messageId, lang)) break;
      if (!(await confirmGate(ctx, chatId, messageId, lang, "tokendelok"))) break;
      await ctx.store.deleteSettings(
        ["cf_token_enc", "cf_accounts", "cf_active_account",
         "token_wait_until", "acct_wait", "token_wait_target", "flow", "sel",
         "confirm", "gsearch_results", "gsearch_results_guest", "hist_results",
         "sel_guest", "flow_guest", "confirm_guest"]);
      await clearSearchTerms(ctx);
      const sent = await render(
        ctx, chatId, messageId, lang,
        titledScreen(t.tokenTitle, t.tokenDeleted, "🔑"),
        [[backButton(t)]],
      );
      await safeAudit(ctx, "token_delete", auditResult(ctx, sent));
      break;
    }
    case "wk": {
      await ensureCfToken(ctx);
      try {
        const workers = await ctx.cf.listWorkers();
        const worker = workers[parsed.index];
        if (!worker) throw new CloudflareError("not_found");
        await setSel(ctx, { worker: worker.id });
        await showWorkerDetail(ctx, chatId, messageId, lang, worker.id, worker);
      } catch (err) {
        await showError(ctx, chatId, messageId, lang, "worker_detail", err);
      }
      break;
    }
    case "wsub":
    case "wcode":
    case "wdel":
      await workerAction(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "zone":
      await showZoneDetail(ctx, chatId, messageId, lang, parsed.zoneId);
      break;
    case "zdns":
      await showDnsList(ctx, chatId, messageId, lang, 0);
      break;
    case "znew": {
      const t = strings(lang);
      await ensureCfToken(ctx);
      await inputFlow(ctx, "zone_add", "name");
      const sent = await askScreen(ctx, chatId, messageId, lang,
        t.addZoneBtn, ICONS.zones, t.askZoneName);
      await safeAudit(ctx, "zone_create_wait", auditResult(ctx, sent));
      break;
    }
    case "zdnslist":
      await showDnsList(ctx, chatId, messageId, lang, parsed.page);
      break;
    case "zpurge":
    case "zpurgeok":
    case "zpause":
    case "zpauseok":
    case "zdel":
    case "zdev":
    case "zssl":
    case "sslset":
      await zoneAction(ctx, chatId, messageId, lang, parsed.action, parsed);
      break;
    case "rec": {
      await ensureCfToken(ctx);
      try {
        const sel = await getSel(ctx);
        const { items } = await ctx.cf.listDnsRecords(sel.zoneId);
        const record = items[parsed.index];
        if (!record) throw new CloudflareError("not_found");
        await showRecordDetail(ctx, chatId, messageId, lang, record);
      } catch (err) {
        await showError(ctx, chatId, messageId, lang, "dns_detail", err);
      }
      break;
    }
    case "radd":
      await startDnsFlow(ctx, chatId, messageId, lang, "add", null);
      break;
    case "redit": {
      await ensureCfToken(ctx);
      try {
        const sel = await getSel(ctx);
        const { items } = await ctx.cf.listDnsRecords(sel.zoneId);
        const record = items.find((r) => r.id === sel.recordId);
        if (!record) throw new CloudflareError("not_found");
        await startDnsFlow(ctx, chatId, messageId, lang, "edit", record);
      } catch (err) {
        await showError(ctx, chatId, messageId, lang, "dns_edit", err);
      }
      break;
    }
    case "dnstype":
    case "dnsproxy":
    case "flowok":
      await dnsFlowCallback(ctx, chatId, messageId, lang, parsed.action, parsed);
      break;
    case "flowcancel": {
      await setFlow(ctx, null);
      await ctx.store.deleteSettings(
        [stateKey(ctx, "confirm"), ...(ctx.isGuest ? [] : ["restore_pending"])]);
      const t = strings(lang);
      await render(ctx, chatId, messageId, lang, mainMenuScreen(t), await mainMenuKeyboard(ctx, t));
      break;
    }
    case "rdel":
    case "rdelok":
    case "kvdel":
    case "kvdelok":
    case "r2del":
    case "r2delok":
      await deleteFlow(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "d1sel": {
      await ensureCfToken(ctx);
      try {
        const { items } = await ctx.cf.listD1Databases();
        const db = items[parsed.index];
        if (!db) throw new CloudflareError("not_found");
        await showD1Detail(ctx, chatId, messageId, lang, db);
      } catch (err) {
        await showError(ctx, chatId, messageId, lang, "d1_detail", err);
      }
      break;
    }
    case "d1sql": {
      const sel = await getSel(ctx);
      const t = strings(lang);
      if (String(sel.d1name ?? "").toLowerCase() === selfDbName(ctx)) {
        await render(ctx, chatId, messageId, lang,
          titledScreen(t.sqlBtn, t.selfDbProtect, ICONS.lock), [[backButton(t, callbackData("d1", 0))]]);
        break;
      }
      await setFlow(ctx, { kind: "sql", uuid: sel.d1uuid, until: ctx.now() + FLOW_MS });
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(t.sqlBtn, t.askSql, ICONS.d1),
        [[{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }]]);
      await safeAudit(ctx, "d1_query_wait", auditResult(ctx, sent));
      break;
    }
    case "kvsel": {
      await ensureCfToken(ctx);
      try {
        const { items } = await ctx.cf.listKvNamespaces();
        const ns = items[parsed.index];
        if (!ns) throw new CloudflareError("not_found");
        await showKvDetail(ctx, chatId, messageId, lang, ns);
      } catch (err) {
        await showError(ctx, chatId, messageId, lang, "kv_detail", err);
      }
      break;
    }
    case "kvkeys": {
      const sel = await getSel(ctx);
      if (!sel.kvId) { await showError(ctx, chatId, messageId, lang, "kv_keys", new CloudflareError("not_found")); break; }
      await showKvDetail(ctx, chatId, messageId, lang, { id: sel.kvId, title: sel.kvTitle ?? "" });
      break;
    }
    case "kvkey": {
      await ensureCfToken(ctx);
      try {
        const sel = await getSel(ctx);
        const { items } = await ctx.cf.listKvKeys(sel.kvId);
        const key = items[parsed.index];
        if (!key) throw new CloudflareError("not_found");
        await showKvKey(ctx, chatId, messageId, lang, key.name);
      } catch (err) {
        await showError(ctx, chatId, messageId, lang, "kv_key", err);
      }
      break;
    }
    case "r2sel": {
      await ensureCfToken(ctx);
      try {
        const { items } = await ctx.cf.listR2Buckets();
        const bucket = items[parsed.index];
        if (!bucket) throw new CloudflareError("not_found");
        await showR2Detail(ctx, chatId, messageId, lang, bucket);
      } catch (err) {
        await showError(ctx, chatId, messageId, lang, "r2_detail", err);
      }
      break;
    }
    case "r2objs": {
      const sel = await getSel(ctx);
      if (!sel.r2bucket) { await showError(ctx, chatId, messageId, lang, "r2_objects", new CloudflareError("not_found")); break; }
      await showR2Detail(ctx, chatId, messageId, lang, { name: sel.r2bucket });
      break;
    }
    case "r2obj": {
      await ensureCfToken(ctx);
      try {
        const sel = await getSel(ctx);
        const { items } = await ctx.cf.listR2Objects(sel.r2bucket);
        const obj = items[parsed.index];
        if (!obj) throw new CloudflareError("not_found");
        await showR2Object(ctx, chatId, messageId, lang, obj);
      } catch (err) {
        await showError(ctx, chatId, messageId, lang, "r2_object", err);
      }
      break;
    }
    case "search": {
      const t = strings(lang);
      await setFlow(ctx, { kind: "search", key: parsed.key, until: ctx.now() + CONFIRM_MS });
      await render(ctx, chatId, messageId, lang,
        titledScreen(t.searchBtn, t.searchAsk, "🔍"),
        [[{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }]]);
      break;
    }
    case "searchclear":
      await ctx.store.deleteSetting(`search_${parsed.key}${ctx.isGuest ? "_guest" : ""}`);
      await renderList(ctx, chatId, messageId, lang, parsed.key);
      break;
    case "list":
      await renderList(ctx, chatId, messageId, lang, parsed.key);
      break;
    case "more":
      await showMore(ctx, chatId, messageId, lang);
      break;
    case "pages":
    case "queues":
    case "tunnels":
    case "access":
      await showExtraList(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "pageidx":
    case "queueidx":
    case "tunidx":
    case "accidx":
      await showExtraDetail(ctx, chatId, messageId, lang, EXTRA_INDEX[parsed.action], parsed.index);
      break;
    case "xdel":
    case "xdelok":
      await extraDelete(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "fw":
      await showFirewall(ctx, chatId, messageId, lang);
      break;
    case "fwrs":
      await showRuleset(ctx, chatId, messageId, lang, parsed.index);
      break;
    case "fwrule":
      await showRule(ctx, chatId, messageId, lang, parsed.index);
      break;
    case "fwtoggle": {
      await ensureCfToken(ctx);
      const sel = await getSel(ctx);
      try {
        await ctx.cf.setRuleEnabled(sel.zoneId, sel.rulesetId, sel.ruleId, !sel.ruleEnabled);
        await safeAudit(ctx, "firewall_toggle", "ok");
        await showFirewall(ctx, chatId, messageId, lang);
      } catch (err) {
        await showWriteError(ctx, chatId, messageId, lang, "firewall_toggle", err, callbackData("fw"));
      }
      break;
    }
    case "fwdel":
    case "fwdelok":
      await firewallDelete(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "wdomains":
      await showCustomDomains(ctx, chatId, messageId, lang, "worker");
      break;
    case "pdomains":
      await showCustomDomains(ctx, chatId, messageId, lang, "pages");
      break;
    case "wdomadd":
      await pickCustomDomainZone(ctx, chatId, messageId, lang, "worker");
      break;
    case "pdomadd":
      await pickCustomDomainZone(ctx, chatId, messageId, lang, "pages");
      break;
    case "wdomzone":
      await startCustomDomainFlow(ctx, chatId, messageId, lang, "worker", parsed.index);
      break;
    case "pdomzone":
      await startCustomDomainFlow(ctx, chatId, messageId, lang, "pages", parsed.index);
      break;
    case "wdomdel":
      await customDomainDelete(ctx, chatId, messageId, lang, "worker", parsed.index);
      break;
    case "pdomdel":
      await customDomainDelete(ctx, chatId, messageId, lang, "pages", parsed.index);
      break;
    case "wdomdelok":
      await customDomainDeleteOk(ctx, chatId, messageId, lang, "worker");
      break;
    case "pdomdelok":
      await customDomainDeleteOk(ctx, chatId, messageId, lang, "pages");
      break;
    case "redir":
      await showRedirects(ctx, chatId, messageId, lang);
      break;
    case "rediridx":
      await showRedirectDetail(ctx, chatId, messageId, lang, parsed.index);
      break;
    case "redirtoggle": {
      await ensureCfToken(ctx);
      const sel = await getSel(ctx);
      try {
        await ctx.cf.setPageRuleStatus(sel.zoneId, sel.extraId,
          sel.pageRuleStatus === "active" ? "disabled" : "active");
        await safeAudit(ctx, "redirect_toggle", "ok");
        await showRedirects(ctx, chatId, messageId, lang);
      } catch (err) {
        await showWriteError(ctx, chatId, messageId, lang, "redirect_toggle", err, callbackData("redir"));
      }
      break;
    }
    case "analytics":
      await showAnalytics(ctx, chatId, messageId, lang);
      break;
    case "auditlog":
      await showAuditLog(ctx, chatId, messageId, lang);
      break;
    case "raw":
      await showRawPage(ctx, chatId, messageId, lang);
      break;
    case "rawon":
      if (await lockBlocksSecurity(ctx, chatId, messageId, lang)) break;
      await ctx.store.setSetting("raw_api", "on");
      await safeAudit(ctx, "raw_api", "on");
      await showRawPage(ctx, chatId, messageId, lang);
      break;
    case "rawoff":
      await ctx.store.deleteSetting("raw_api");
      await setFlow(ctx, null);
      await safeAudit(ctx, "raw_api", "off");
      await showRawPage(ctx, chatId, messageId, lang);
      break;
    case "rawgo": {
      const t = strings(lang);
      if ((await ctx.store.getSetting("raw_api")) !== "on") {
        await showRawPage(ctx, chatId, messageId, lang);
        break;
      }
      await setFlow(ctx, { kind: "raw", until: ctx.now() + FLOW_MS });
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(t.rawApi, t.rawAsk, "🧪"),
        [[{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }]]);
      await safeAudit(ctx, "raw_wait", auditResult(ctx, sent));
      break;
    }
    case "wedit":
    case "wvars":
    case "wvaradd":
    case "wsecadd":
    case "wvaredit":
    case "wvardel":
    case "wvardelok":
    case "wsecdel":
    case "wsecdelok":
    case "wupload":
    case "wnew":
    case "wroutes":
    case "wrouteadd":
    case "wroutedelok":
      await workerEditAction(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "wvari":
    case "wseci":
    case "wroutei":
      await workerEditIndex(ctx, chatId, messageId, lang, parsed.action, parsed.index);
      break;
    case "fok":
      await flowConfirm(ctx, chatId, messageId, lang, parsed.nonce);
      break;
    case "pagenew":
    case "d1new":
    case "kvnew":
    case "r2new":
    case "qnew":
    case "tunnew":
    case "accnew":
      await startCreateFlow(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "contdel":
      await startContainerDelete(ctx, chatId, messageId, lang);
      break;
    case "kvaddkey":
    case "kveditval":
    case "r2upload":
    case "r2download":
    case "d1write":
      await storageAction(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "pagedeps":
      await showPagesDeployments(ctx, chatId, messageId, lang);
      break;
    case "depidx":
      await showDeploymentDetail(ctx, chatId, messageId, lang, parsed.index);
      break;
    case "depdel":
    case "depdelok":
      await deploymentDelete(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "fwnew":
    case "fwedit":
    case "redirnew":
    case "rediredit":
      await startRuleFlow(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "fwaction":
    case "redirstatus":
      await ruleFlowCallback(ctx, chatId, messageId, lang, parsed);
      break;
    case "zsettings":
    case "zset":
    case "ztls":
      await zoneSettingsAction(ctx, chatId, messageId, lang, parsed);
      break;
    case "feat":
      await showFeatures(ctx, chatId, messageId, lang);
      break;
    case "featusage":
    case "feathealth":
    case "featdaily":
    case "feathour":
      await featureToggle(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "backup":
      await showBackupPage(ctx, chatId, messageId, lang);
      break;
    case "backupgo":
      await makeBackup(ctx, chatId, messageId, lang);
      break;
    case "restore":
      await startRestore(ctx, chatId, messageId, lang);
      break;
    case "restoreok":
      await applyRestore(ctx, chatId, messageId, lang);
      break;
    case "lock":
      await showLockPage(ctx, chatId, messageId, lang);
      break;
    case "lockon":
      await setLock(ctx, chatId, messageId, lang, true);
      break;
    case "lockoff":
      await askUnlock(ctx, chatId, messageId, lang);
      break;
    case "lockoffok":
      await setLock(ctx, chatId, messageId, lang, false);
      break;
    case "gsearch":
      await askGlobalSearch(ctx, chatId, messageId, lang);
      break;
    case "gopen":
      await openGlobalResult(ctx, chatId, messageId, lang, parsed.index);
      break;
    case "fav":
      await showFavorites(ctx, chatId, messageId, lang);
      break;
    case "favtoggle":
      await toggleFavorite(ctx, chatId, messageId, lang);
      break;
    case "favopen":
      await openFavorite(ctx, chatId, messageId, lang, parsed.index);
      break;
    case "favdel": {
      const favs = await loadFavorites(ctx);
      const fav = favs[parsed.index];
      if (fav) {
        await setSel(ctx, { currentFav: fav });
        await toggleFavorite(ctx, chatId, messageId, lang);
      } else {
        await showFavorites(ctx, chatId, messageId, lang);
      }
      break;
    }
    case "history":
      await showHistory(ctx, chatId, messageId, lang);
      break;
    case "histredo":
      await redoHistory(ctx, chatId, messageId, lang, parsed.index);
      break;
    case "undo":
      await applyUndo(ctx, chatId, messageId, lang);
      break;
    case "chart":
      await showChart(ctx, chatId, messageId, lang);
      break;
    case "featdnswatch":
      await featureToggle(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "guest":
      await showGuestPage(ctx, chatId, messageId, lang);
      break;
    case "guestadd":
      if (await lockBlocksSecurity(ctx, chatId, messageId, lang)) break;
      await askGuestId(ctx, chatId, messageId, lang);
      break;
    case "guestdel":
    case "guestdelok":
      await guestDelete(ctx, chatId, messageId, lang, parsed.action);
      break;
    case "update":
      await showUpdatePage(ctx, chatId, messageId, lang);
      break;
    case "updatecheck":
      await checkUpdate(ctx, chatId, messageId, lang, true);
      break;
    case "updateapply":
      await showUpdatePage(ctx, chatId, messageId, lang, true);
      break;
    case "help": {
      const t = strings(lang);
      const sent = await render(ctx, chatId, messageId, lang, helpScreen(t), backKeyboard(t));
      await safeAudit(ctx, "help", auditResult(ctx, sent));
      break;
    }
  }
}

// ----------------------------------------------------------------- screens

/**
 * A screen carries both renderings: rich HTML (headings, real tables)
 * and the plain HTML text. Rich is tried first; any failure falls
 * back to the plain message so the bot never goes silent.
 */
function screen(rich, plain) {
  return { rich, plain };
}

function safeFilename(name) {
  const clean = String(name ?? "file")
    .replace(/[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069\\/:*?"<>|]/g, "_")
    .slice(0, 120);
  return clean && clean !== "." && clean !== ".." ? clean : "file";
}
function cleanKeyboard(keyboard) {
  if (!Array.isArray(keyboard)) return keyboard;
  return keyboard.map((row) => row
    .filter((b) => !b.url || linkValue(b.url))
    .map((b) => ({
    ...b,
    text: String(b.text ?? "")
      .replace(/[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, " ")
      .replace(/\s+/g, " ").trim() || "•",
  })));
}
async function sendText(ctx, chatId, lang, scr, keyboard) {
  keyboard = cleanKeyboard(keyboard);
  const rich = capRich(scr.rich);
  if (rich && (await ctx.tg.sendRich(chatId, rich, lang === "fa", keyboard))) {
    return true;
  }
  return ctx.tg.sendMessage(chatId, capMessage(scr.plain), keyboard);
}

/**
 * Callback navigation edits the SAME message in place; a new message
 * is sent only when there is no message to edit or both edits fail
 * (e.g. the message is too old). "message is not modified" counts as
 * success inside TelegramClient, so it never triggers a duplicate.
 * Returns true only if Telegram actually accepted the screen.
 */
async function render(ctx, chatId, messageId, lang, scr, keyboard) {
  keyboard = cleanKeyboard(keyboard);
  if (ctx.isGuest && Array.isArray(keyboard)) {
    keyboard = keyboard
      .map((row) => row.filter((b) => {
        if (b.url) return true;
        const parsed = parseCallback(b.callback_data ?? "");
        return parsed && GUEST_CALLBACKS.has(parsed.action);
      }))
      .filter((row) => row.length);
  }
  if (messageId) {
    const rich = capRich(scr.rich);
    if (rich && (await ctx.tg.editRich(chatId, messageId, rich, lang === "fa", keyboard))) {
      return true;
    }
    if (await ctx.tg.editMessage(chatId, messageId, capMessage(scr.plain), keyboard)) {
      return true;
    }
  }
  return sendText(ctx, chatId, lang, scr, keyboard);
}

/**
 * Rich HTML is never truncated mid-table (that would leave unclosed
 * tags): if it exceeds the same cap as plain messages, it is dropped
 * and the capped plain rendering is used instead. Cell values are
 * truncated before escaping, so this only triggers on extreme data.
 */
function capRich(html) {
  return html && html.length <= MAX_MESSAGE_CHARS ? html : null;
}

// ------------------------------------------------------------ rich builders
// Every dynamic value is escaped before it enters rich HTML, exactly
// as in the plain rendering: Cloudflare data can never inject markup.
// Persian cells/paragraphs never start with an English word (Telegram
// flips direction); leadCell prefixes a Persian lead-in when needed.

const ICONS = {
  menu: "🚕", status: "📊", workers: "⚙️", zones: "🌐", dns: "🧭",
  storage: "🗄️", d1: "🛢️", kv: "🗝️", r2: "🪣", usage: "📈",
  language: "🌍", help: "❓", back: "↩️", error: "⚠️", welcome: "🎉",
  empty: "📭", lock: "🔒",
};

function heading(text, icon = "", level = 2) {
  const lead = icon ? `${icon} ` : "";
  return `<h${level}>${lead}${escapeHtml(text)}</h${level}>`;
}

function quote(text, expandable = false) {
  return `<blockquote${expandable ? " expandable" : ""}>${escapeHtml(text)}</blockquote>`;
}

function details(summary, bodyHtml) {
  return `<details><summary>${escapeHtml(summary)}</summary>\n${bodyHtml}\n</details>`;
}

function divider() {
  return "<hr/>";
}

function footer(text) {
  return `<footer>${escapeHtml(text)}</footer>`;
}

function backButton(t, target = callbackData("menu")) {
  return { text: `${ICONS.back} ${t.back}`, callback_data: target };
}

function paras(text) {
  return String(text)
    .split("\n")
    .map((line) => `<p>${escapeHtml(line)}</p>`)
    .join("\n");
}

function richTable(headers, rows, attrs = "bordered striped") {
  const head = headers.map((h) => `<th>${escapeHtml(h)}</th>`).join("");
  const body = rows
    .map((row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join("")}</tr>`)
    .join("\n");
  return `<table ${attrs}>\n<tr>${head}</tr>\n${body}\n</table>`;
}

/**
 * Escaped cell. In Persian, a value starting with Latin/digits gets an
 * invisible right-to-left mark (U+200F) in front: the cell keeps RTL
 * direction without a visible, repetitive lead-in word.
 */
function leadCell(t, value, lead = t.nameLead) {
  const raw = String(value ?? "");
  const escaped = escapeHtml(raw);
  const firstStrong = raw.match(/[A-Za-z0-9\u0590-\u08FF]/)?.[0] ?? "";
  return lead && /[A-Za-z0-9]/.test(firstStrong) ? `${lead}${escaped}` : escaped;
}

/** ISO timestamp -> readable date/time in Tehran (Jalali in Persian). */
const FORMATTER_CACHE = new Map();
function cachedFormatter(lang, dateOnly) {
  const key = `${lang}:${dateOnly}`;
  if (!FORMATTER_CACHE.has(key)) {
    FORMATTER_CACHE.set(key, new Intl.DateTimeFormat(
      lang === "fa" ? "fa-IR" : "en-GB", {
        timeZone: dateOnly ? "UTC" : "Asia/Tehran",
        dateStyle: "medium",
        ...(dateOnly ? {} : { timeStyle: "short" }),
      }));
  }
  return FORMATTER_CACHE.get(key);
}
function formatDate(value, lang) {
  const raw = String(value ?? "").trim();
  if (!raw || raw === "-") return "-";
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(raw);
  const d = new Date(dateOnly ? `${raw}T00:00:00Z` : raw);
  if (Number.isNaN(d.getTime())) return raw;
  try {
    return cachedFormatter(lang, dateOnly).format(d);
  } catch {
    return raw;
  }
}

const ISO_LIKE = /^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}.*)?$/;
/** Detail-row value: ISO dates become readable; arrays stay line-wise. */
function detailValue(value, lang) {
  if (Array.isArray(value)) return value;
  const raw = String(value ?? "-");
  return ISO_LIKE.test(raw.trim()) ? formatDate(raw, lang) : raw;
}

function titledScreen(title, hint, icon = "") {
  // Button labels carry their own ➕/⬆️; with a heading icon too the
  // title would show two icons ("➕ ➕ ساخت تازه"). Keep one.
  const clean = icon ? String(title).replace(/^[➕⬆️]+\s*/u, "") : title;
  const rich = heading(clean, icon, 1) + "\n" + quote(hint);
  return screen(rich, `<b>${icon} ${escapeHtml(clean)}</b>\n${escapeHtml(hint)}`);
}

/**
 * Automatic notifications (daily report, usage/health/DNS/update
 * alerts) share one rich layout: heading, short intro, a real table
 * with a header and one row per value, an optional list section and
 * a footer. Plain fallback keeps the same label: value lines.
 */
function notifyScreen(t, { title, icon, intro, rows, listTitle, listItems, footerText }) {
  const parts = [heading(title, icon, 1)];
  if (intro) parts.push(quote(intro));
  parts.push(richTable([t.notifySection, t.notifyValue],
    rows.map(([label, value]) => [leadCell(t, label), leadCell(t, value)])));
  if (listTitle) {
    parts.push(heading(listTitle, "", 3));
    parts.push(listItems?.length
      ? `<ul>\n${listItems.map((item) => `<li>${leadCell(t, item)}</li>`).join("\n")}\n</ul>`
      : paras(t.dailyNoRecent));
  }
  if (footerText) parts.push(divider(), footer(footerText));
  const plainLines = rows.map(([label, value]) => `${label}: ${value}`);
  if (listTitle) {
    plainLines.push("", listTitle,
      ...(listItems?.length ? listItems.map((item) => `• ${item}`) : [t.dailyNoRecent]));
  }
  const plain = `<b>${icon} ${escapeHtml(title)}</b>` +
    (intro ? `\n${escapeHtml(intro)}` : "") +
    `\n${escapeHtml(plainLines.join("\n"))}` +
    (footerText ? `\n${escapeHtml(footerText)}` : "");
  return screen(parts.join("\n"), plain);
}

function helpScreen(t) {
  const lines = t.helpBody.split("\n");
  const rich =
    heading(t.helpTitle, ICONS.help, 1) + "\n" +
    paras(lines[0]) + "\n" +
    quote(lines[1]) + "\n" +
    details(t.helpMore, paras(lines[2])) + "\n" +
    divider() + "\n" +
    footer(lines[3]);
  return screen(rich, `<b>${ICONS.help} ${escapeHtml(t.helpTitle)}</b>\n${escapeHtml(t.helpBody)}`);
}

/**
 * Cap every line and the whole message below Telegram's 4096-char
 * limit. Truncation never splits an HTML entity or tag, and the
 * keyboard (with its Back button) is untouched, so the screen always
 * stays navigable however long Cloudflare-returned names are.
 */
function capMessage(text) {
  const lines = String(text).split("\n").map((line) => capLine(line, MAX_LINE_CHARS));
  let out = lines.join("\n");
  if (out.length > MAX_MESSAGE_CHARS) {
    out = capLine(out, MAX_MESSAGE_CHARS);
  }
  return out;
}

function capLine(line, max) {
  if (line.length <= max) return line;
  let cut = line.slice(0, max - 1);
  // Do not split an entity (&amp;) or a tag (<b>) at the cut point.
  const amp = cut.lastIndexOf("&");
  if (amp > cut.lastIndexOf(";")) cut = cut.slice(0, amp);
  const lt = cut.lastIndexOf("<");
  if (lt > cut.lastIndexOf(">")) cut = cut.slice(0, lt);
  cut = dropLoneHighSurrogate(cut);
  // Close any tag the cut left open, or Telegram rejects the HTML.
  const open = [];
  for (const m of cut.matchAll(/<\/?(b|i|code|a|blockquote)(?:\s[^>]*)?>/g)) {
    if (m[0].startsWith("</")) {
      const i = open.lastIndexOf(m[1]);
      if (i >= 0) open.splice(i, 1);
    } else open.push(m[1]);
  }
  return `${cut}…${open.reverse().map((tag) => `</${tag}>`).join("")}`;
}

/** Remove a trailing high surrogate whose pair was cut away. */
function dropLoneHighSurrogate(s) {
  if (!s.length) return s;
  const code = s.charCodeAt(s.length - 1);
  return code >= 0xd800 && code <= 0xdbff ? s.slice(0, -1) : s;
}

function mainMenuScreen(t) {
  // Light by design: heading + short status quote. The inline
  // keyboard under the message already shows every section, so no
  // section table here.
  const rich =
    heading(t.mainTitle, ICONS.menu, 1) + "\n" +
    quote(`${ICONS.lock} ${t.menuBadge}`) + "\n" +
    paras(t.mainHint);
  const plain =
    `<b>${ICONS.menu} ${escapeHtml(t.mainTitle)}</b>\n` +
    `${ICONS.lock} ${escapeHtml(t.menuBadge)}\n` +
    escapeHtml(t.mainHint);
  return screen(rich, plain);
}

async function mainMenuKeyboard(ctx, t) {
  if (ctx.isGuest) {
    return [
      [
        { text: `${ICONS.status} ${t.status}`, callback_data: callbackData("status") },
        { text: `${ICONS.workers} ${t.workers}`, callback_data: callbackData("workers", 0) },
      ],
      [
        { text: `${ICONS.zones} ${t.zones}`, callback_data: callbackData("zones", 0) },
        { text: `${ICONS.storage} ${t.storage}`, callback_data: callbackData("storage") },
      ],
      [
        { text: `🔍 ${t.gsearchBtn}`, callback_data: callbackData("gsearch") },
        { text: `${ICONS.usage} ${t.usage}`, callback_data: callbackData("usage") },
      ],
      [{ text: `🧩 ${t.more}`, callback_data: callbackData("more") }],
      [{ text: `${ICONS.help} ${t.help}`, callback_data: callbackData("help") }],
    ];
  }
  // Favorites sit above everything: pinned items first.
  const favs = await loadFavorites(ctx);
  const favRows = [];
  for (let i = 0; i < Math.min(favs.length, 6); i += 2) {
    favRows.push(favs.slice(i, i + 2).map((f, j) => ({
      text: `📌 ${truncate(f.name, 28)}`,
      callback_data: callbackData("favopen", i + j),
    })));
  }
  // The accounts/token button is always visible: token entry, account
  // add/switch/delete must be reachable from the menu, not only /token.
  const lastRow = [
    { text: `🔑 ${t.accountsTitle}`, callback_data: callbackData("token") },
    { text: `${ICONS.help} ${t.help}`, callback_data: callbackData("help") },
  ];
  return [
    ...favRows,
    [
      { text: `${ICONS.status} ${t.status}`, callback_data: callbackData("status") },
      { text: `${ICONS.workers} ${t.workers}`, callback_data: callbackData("workers", 0) },
    ],
    [
      { text: `${ICONS.zones} ${t.zones}`, callback_data: callbackData("zones", 0) },
      { text: `${ICONS.storage} ${t.storage}`, callback_data: callbackData("storage") },
    ],
    [
      { text: `${ICONS.usage} ${t.usage}`, callback_data: callbackData("usage") },
      { text: `${ICONS.language} ${t.language}`, callback_data: callbackData("lang") },
    ],
    [
      { text: `🔍 ${t.gsearchBtn}`, callback_data: callbackData("gsearch") },
      { text: `📌 ${t.favBtn}`, callback_data: callbackData("fav") },
    ],
    [{ text: `🧩 ${t.more}`, callback_data: callbackData("more") }],
    lastRow,
  ];
}

function backKeyboard(t, target = callbackData("menu")) {
  // From anywhere, one tap back to the main menu too.
  return target === callbackData("menu")
    ? [[backButton(t, target)]]
    : [[backButton(t, target), { text: `🏠 ${t.menuBtn}`, callback_data: callbackData("menu") }]];
}

async function showStatus(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  try {
    const account = await ctx.cf.getAccount();
    const rows = [
      [t.accountName, truncate(account.name ?? "-", 100)],
      [t.accountId, { code: ctx.isGuest ? maskId(ctx.cf.accountId) : ctx.cf.accountId }],
      [t.accountType, truncate(account.type ?? "-", 100)],
      [t.versionLabel, CAB_VERSION],
    ];
    const lines = [
      `<b>${t.statusTitle}</b>`,
      ...rows.map(([label, value]) =>
        `${label}: ${value && typeof value === "object" ? `<code>${escapeHtml(value.code)}</code>` : escapeHtml(value)}`),
      escapeHtml(t.readOnlyNote),
    ];
    const rich =
      heading(t.statusTitle, ICONS.status, 1) +
      "\n" +
      richTable(
        [t.colName, t.colValue],
        rows.map(([label, value]) => [
          escapeHtml(label),
          value && typeof value === "object"
            ? `${t.valueLead ?? ""}<code>${escapeHtml(value.code)}</code>`
            : leadCell(t, value, t.valueLead).replace(
                escapeHtml(value),
                () => `<b>${escapeHtml(value)}</b>`,
              ),
        ]),
      ) +
      "\n" + divider() + "\n" +
      quote(`${ICONS.lock} ${t.readOnlyNote}`);
    const sent = await render(
      ctx, chatId, messageId, lang,
      screen(rich, lines.join("\n")),
      [[{ text: `🔄 ${t.refreshBtn}`, callback_data: callbackData("status") }], ...backKeyboard(t)],
    );
    await safeAudit(ctx, "status", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "status", err);
  }
}

async function showZones(ctx, chatId, messageId, lang, page) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  try {
    const [{ items: allItems, total }, queryRaw] = await Promise.all([
      ctx.cf.listZones(),
      ctx.store.getSetting(`search_zones${ctx.isGuest ? "_guest" : ""}`),
    ]);
    const query = String(queryRaw ?? "").trim();
    const items = query
      ? allItems.filter((z) => z.name.toLowerCase().includes(query.toLowerCase()))
      : allItems;
    const { slice, page: p, totalPages } = paginate(items, page);
    // Only conforming zone ids become buttons; a malformed id would
    // produce callback data parseCallback rejects (dead button) or
    // break the keyboard. Such zones stay visible as plain text.
    const keyboard = slice
      .filter((z) => isZoneId(z.id))
      .map((z) => [
        { text: `${ICONS.zones} ${truncate(z.name, 34)}`, callback_data: callbackData("zone", z.id.toLowerCase()) },
      ]);
    keyboard.push(...paginationRow(t, p, totalPages, (pg) => callbackData("zones", pg)));
    keyboard.push([{ text: t.addZoneBtn, callback_data: callbackData("znew") }]);
    keyboard.push([
      { text: `🔍 ${t.searchBtn}`, callback_data: callbackData("search", "zones") },
      { text: `🔄 ${t.refreshBtn}`, callback_data: callbackData("list", "zones") },
      ...(query ? [{ text: `✖️ ${t.searchClearBtn}`, callback_data: callbackData("searchclear", "zones") }] : []),
    ]);
    keyboard.push([backButton(t),
      { text: `🏠 ${t.menuBtn}`, callback_data: callbackData("menu") }]);
    const lines = [`<b>${t.zonesTitle}</b>`, escapeHtml(t.zonesHint)];
    if (query) lines.push(escapeHtml(`${t.searchNote}: ${query}`));
    if (items.length === 0) lines.push(escapeHtml(t.empty));
    else {
      for (const z of slice) {
        // Persian lead-in first: a line starting with the (English) zone
        // name would flip direction in Telegram.
        // Status before the long zone name so line truncation (incl.
        // HTML-entity expansion of the name) can never hide it.
        const lead = lang === "fa" ? "دامنه: " : "";
        lines.push(`${lead}${t.zoneStatus}: ${escapeHtml(truncate(z.status, 40))} — ${escapeHtml(truncate(z.name, 100))}`);
      }
      lines.push(escapeHtml(t.page(p + 1, totalPages)));
      if (total > allItems.length) lines.push(escapeHtml(t.truncatedNote));
    }
    let rich = heading(t.zonesTitle, ICONS.zones, 1) + "\n" + quote(t.zonesHint) +
      (query ? "\n" + quote(`🔍 ${t.searchNote}: ${query}`) : "");
    if (items.length === 0) rich += "\n" + quote(`${ICONS.empty} ${t.empty}`);
    else {
      rich += "\n" + richTable(
        [t.colNumber, t.colName, t.zoneStatus],
        slice.map((z, i) => [
          String(p * PAGE_SIZE + i + 1),
          leadCell(t, truncate(z.name, 100)),
          leadCell(t, truncate(z.status, 40), t.valueLead),
        ]),
      );
      rich += "\n" + divider() + "\n" + footer(t.page(p + 1, totalPages));
      if (total > allItems.length) rich += "\n" + quote(`${ICONS.error} ${t.truncatedNote}`);
    }
    const sent = await render(
      ctx, chatId, messageId, lang,
      screen(rich, lines.join("\n")),
      keyboard,
    );
    await safeAudit(ctx, "zones", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "zones", err);
  }
}

async function showList(ctx, chatId, messageId, lang, action, page, load) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const titles = {
    workers: t.workersTitle,
    dns: t.dnsTitle,
    d1: t.d1,
    kv: t.kv,
    r2: t.r2,
  };
  try {
    const { items, total, line, cells, backTo, pageData } = await load();
    const { slice, page: p, totalPages } = paginate(items, page);
    const lines = [`<b>${titles[action]}</b>`];
    if (items.length === 0) {
      lines.push(escapeHtml(t.empty));
    } else {
      slice.forEach((item, i) => {
        lines.push(`${p * PAGE_SIZE + i + 1}. ${escapeHtml(truncate(line(item), 200))}`);
      });
      lines.push(escapeHtml(t.page(p + 1, totalPages)));
      if (total > items.length) lines.push(escapeHtml(t.truncatedNote));
    }
    const keyboard = [
      ...paginationRow(t, p, totalPages, pageData ?? ((pg) => callbackData(action, pg))),
      [backButton(t, backTo ?? callbackData("menu"))],
    ];
    const hints = {
      workers: t.workersHint, dns: t.dnsHint,
      d1: t.d1Hint, kv: t.kvHint, r2: t.r2Hint,
    };
    let rich = heading(titles[action], ICONS[action] ?? "", 1) +
      "\n" + quote(hints[action] ?? "");
    if (items.length === 0) rich += "\n" + quote(`${ICONS.empty} ${t.empty}`);
    else {
      const headers =
        action === "dns"
          ? [t.colType, t.colProxy, t.colName, t.colValue]
          : [t.colNumber, t.colName];
      rich += "\n" + richTable(
        headers,
        slice.map((item, i) =>
          cells
            ? cells(item)
            : [
                String(p * PAGE_SIZE + i + 1),
                leadCell(t, truncate(line(item), 200)),
              ],
        ),
      );
      rich += "\n" + divider() + "\n" + footer(t.page(p + 1, totalPages));
      if (total > items.length) rich += "\n" + quote(`${ICONS.error} ${t.truncatedNote}`);
    }
    const sent = await render(
      ctx, chatId, messageId, lang,
      screen(rich, lines.join("\n")),
      keyboard,
    );
    await safeAudit(ctx, action, auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, action, err);
  }
}

async function showUsage(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const [workers, zones, d1, kv, r2] = await Promise.allSettled([
    ctx.cf.listWorkers(),
    ctx.cf.listZones(),
    ctx.cf.listD1Databases(),
    ctx.cf.listKvNamespaces(),
    ctx.cf.listR2Buckets(),
  ]);
  const count = (r, pick) =>
    r.status === "fulfilled" ? String(pick(r.value)) : t.unavailable;
  const rows = [
    [`${ICONS.workers} ${t.countWorkers}`, count(workers, (v) => v.length)],
    [`${ICONS.zones} ${t.countZones}`, count(zones, (v) => v.total)],
    [`${ICONS.d1} ${t.countD1}`, count(d1, (v) => v.total)],
    [`${ICONS.kv} ${t.countKv}`, count(kv, (v) => v.total)],
    [`${ICONS.r2} ${t.countR2}`, count(r2, (v) => v.total)],
  ];
  const lines = [
    `<b>${t.usageTitle}</b>`,
    ...rows.map(([label, value]) => `${label}: ${escapeHtml(value)}`),
    escapeHtml(t.readOnlyNote),
  ];
  const rich =
    heading(t.usageTitle, ICONS.usage, 1) +
    "\n" +
    richTable(
      [t.colName, t.colValue],
      rows.map(([label, value]) => [
        escapeHtml(label),
        leadCell(t, value, t.valueLead).replace(
          escapeHtml(value),
          () => `<b>${escapeHtml(value)}</b>`,
        ),
      ]),
    ) +
    "\n" + divider() + "\n" +
    quote(`${ICONS.lock} ${t.readOnlyNote}`);
  const sent = await render(
    ctx, chatId, messageId, lang,
    screen(rich, lines.join("\n")),
    [
      [{ text: `📊 ${t.chartBtn}`, callback_data: callbackData("chart") }],
      [{ text: `🔄 ${t.refreshBtn}`, callback_data: callbackData("usage") }],
      ...backKeyboard(t),
    ],
  );
  await safeAudit(ctx, "usage", auditResult(ctx, sent));
}

/** Sanitized Cloudflare code+message under the friendly error text. */
function apiErrorDetail(t, err) {
  const codes = Array.isArray(err?.codes) ? err.codes : [];
  const message = String(err?.apiMessage ?? "");
  if (!codes.length && !message) return "";
  // LRM marks pin the LTR code+message so brackets never flip to
  // "]9999[" inside a Persian line (isolates are stripped by
  // escapeHtml as anti-spoofing; LRM survives). Harmless in English.
  const detail = codes.length
    ? `\u200E[${codes.join(", ")}]\u200E ${message}` : `\u200E${message}`;
  return `\n\n${t.apiErrorLead} ${detail}`.trimEnd();
}

async function showError(ctx, chatId, messageId, lang, action, err) {
  const t = strings(lang);
  const kind = err instanceof CloudflareError ? err.kind : "generic";
  const text =
    kind === "locked" ? t.lockBlocked
    : kind === "permission" ? t.errPermission
    : kind === "auth_invalid" ? t.errAuthInvalid
    : kind === "access_not_enabled" ? t.errAccessNotEnabled
    : kind === "not_enabled" ? t.errNotEnabled
    : kind === "already_exists" ? t.errAlreadyExists
    : kind === "other_account" ? t.errOtherAccount
    : kind === "plan_limit" ? t.errPlanLimit
    : kind === "not_found" ? t.errNotFound
    : kind === "rate_limit" ? t.errRateLimit
    : kind === "config" ? t.errConfig
    : kind === "invalid" ? t.errInvalid
    : t.errGeneric;
  const fullText = text + apiErrorDetail(t, err);
  const rich = heading(t.errorTitle, ICONS.error, 1) + "\n" + quote(fullText, true) + "\n" + divider() + "\n" + footer(t.errorFooter);
  const rows = [];
  // Remedy must match the cause: a fresh token only for genuine
  // token problems; dashboard enablement for not-enabled services.
  if (kind === "access_not_enabled" || kind === "not_enabled") {
    rows.push([{ text: t.openDashboardBtn, url: "https://dash.cloudflare.com/" }]);
  }
  if (!ctx.isGuest && (kind === "config" || kind === "permission" || kind === "auth_invalid")) {
    rows.push([{ text: t.accountsTitle, callback_data: callbackData("token") }]);
    const acctId = ctx.cf?.accountId;
    if ((kind === "permission" || kind === "auth_invalid") && acctId) {
      rows.push([{ text: t.editTokenBtn, url: editTokenUrl(acctId) }]);
    }
  }
  rows.push(...backKeyboard(t));
  const sent = await render(ctx, chatId, messageId, lang, screen(rich, escapeHtml(fullText)), rows);
  await safeAudit(ctx, action, sent ? `error_${kind}` : `error_${kind}_send_failed`);
}


// ------------------------------------------------------------ token entry

function tokenKeySecret(ctx) {
  return ctx.env.TOKEN_KEY || ctx.env.WEBHOOK_SECRET || ctx.env.SETUP_CODE;
}

const ACCOUNT_ID_RE = /^[a-f0-9]{32}$/i;

/**
 * Every permission the bot's menus need, extracted from the API
 * guard whitelist in cloudflare.js (workers/routes, D1, KV, R2,
 * Pages, Queues, Tunnel, Access, zones/DNS/settings/cache,
 * firewall rulesets, page rules, analytics, audit). Keys are
 * Cloudflare's documented template keys; note R2 is `workers_r2`
 * (the older `workers_r2_storage` is silently dropped by the
 * dashboard) and Tunnel is `argotunnel` (established short key,
 * absent from the reference table). Audit logs need no extra key:
 * the endpoint accepts Account Settings Read, already requested.
 * SSL mode rides on Zone Settings Edit; no Logs/SSL-certificate
 * endpoint is called, so those keys are not requested. No
 * token-management, billing or membership permission ever.
 */
export const TOKEN_PERMISSIONS = [
  { key: "account_settings", type: "read" },
  { key: "workers_scripts", type: "edit" },
  { key: "workers_routes", type: "edit" },
  { key: "d1", type: "edit" },
  { key: "workers_kv_storage", type: "edit" },
  { key: "workers_r2", type: "edit" },
  { key: "queues", type: "edit" },
  { key: "page", type: "edit" },
  { key: "argotunnel", type: "edit" },
  { key: "access", type: "edit" },
  { key: "account_analytics", type: "read" },
  { key: "zone", type: "edit" },
  { key: "zone_settings", type: "edit" },
  { key: "dns", type: "edit" },
  { key: "firewall_services", type: "edit" },
  { key: "page_rules", type: "edit" },
  { key: "cache", type: "purge" },
  { key: "analytics", type: "read" },
];

/**
 * Prefilled token-template link with every permission above ticked.
 * With a known account id the token is locked to that account;
 * without one accountId=* lets the user pick the account themselves.
 */
export function tokenTemplateUrl(accountId) {
  const locked = ACCOUNT_ID_RE.test(String(accountId ?? ""));
  const params = new URLSearchParams({
    permissionGroupKeys: JSON.stringify(TOKEN_PERMISSIONS),
    accountId: locked ? String(accountId).toLowerCase() : "*",
    zoneId: "all",
    name: "CAB",
  });
  return `https://dash.cloudflare.com/profile/api-tokens?${params}`;
}

/** Token-ask screen: intro line plus the step-by-step guide. */
function tokenGuideScreen(t, title, intro, accountId, icon = "🔑") {
  const locked = ACCOUNT_ID_RE.test(String(accountId ?? ""));
  const body = `${intro}\n\n${t.tokenGuide}${locked ? "" : `\n${t.tokenGuideChooseAccount}`}\n\n${t.tokenFooter}`;
  return titledScreen(title, body, icon);
}

/** Link button row for the template, above any extra rows. */
function tokenGuideKeyboard(t, accountId, extraRows = []) {
  return [
    [{ text: t.tokenTemplateBtn, url: tokenTemplateUrl(accountId) }],
    ...extraRows,
  ];
}

/** Account the next plain token entry replaces: env, else active stored. */
async function entryAccountId(ctx) {
  const envId = String(ctx.env.CF_ACCOUNT_ID ?? "").trim().toLowerCase();
  if (String(ctx.env.CF_API_TOKEN ?? "").replace(/\s+/g, "") && ACCOUNT_ID_RE.test(envId)) return envId;
  const accounts = await loadAccounts(ctx);
  if (accounts.length) {
    const activeId = await ctx.store.getSetting("cf_active_account");
    return (accounts.find((a) => a.id === activeId) ?? accounts[0]).id;
  }
  return ACCOUNT_ID_RE.test(envId) ? envId : "";
}

/**
 * Stored accounts live in settings as JSON: [{id, name, tokenEnc}].
 * Each token stays AES-GCM-encrypted; ids/names are not secrets.
 * A legacy single token (cf_token_enc + env CF_ACCOUNT_ID) migrates
 * into the list as the first account, losslessly, on first load.
 */
async function loadAccounts(ctx, fresh = false) {
  const raw = fresh
    ? await ctx.store.getSettingFresh("cf_accounts")
    : await ctx.store.getSetting("cf_accounts");
  if (raw) {
    try {
      const list = JSON.parse(raw);
      if (Array.isArray(list)) {
        return list.filter(
          (a) => a && ACCOUNT_ID_RE.test(a.id ?? "") && typeof a.tokenEnc === "string",
        ).map((a) => ({ id: a.id.toLowerCase(), name: String(a.name ?? ""), tokenEnc: a.tokenEnc }));
      }
    } catch { /* corrupted row: fall through to legacy/empty */ }
  }
  const legacy = await ctx.store.getSetting("cf_token_enc");
  if (legacy && ACCOUNT_ID_RE.test(ctx.env.CF_ACCOUNT_ID ?? "")) {
    const accounts = [{ id: ctx.env.CF_ACCOUNT_ID.toLowerCase(), name: "", tokenEnc: legacy }];
    if (ctx.isGuest) return accounts; // guest never writes shared state
    await saveAccounts(ctx, accounts);
    if (!(await ctx.store.getSetting("cf_active_account"))) {
      await ctx.store.setSetting("cf_active_account", accounts[0].id);
    }
    await ctx.store.deleteSetting("cf_token_enc");
    return accounts;
  }
  return [];
}

async function saveAccounts(ctx, accounts) {
  if (!accounts.length) {
    await ctx.store.deleteSetting("cf_accounts");
    return;
  }
  await ctx.store.setSetting("cf_accounts", JSON.stringify(accounts));
}

async function hasAnyToken(ctx) {
  if (String(ctx.env.CF_API_TOKEN ?? "").replace(/\s+/g, "")) return true;
  return (await loadAccounts(ctx)).length > 0;
}

async function clearSearchTerms(ctx) {
  await ctx.store.deleteSettingsLike("search_");
}
async function clearPendingEntry(ctx) {
  await ctx.store.deleteSettings(["token_wait_until", "acct_wait", "token_wait_target", "token_wait_keep", "acct_pending"]);
}

/**
 * Resolve which account data screens use. Env CF_API_TOKEN (with env
 * CF_ACCOUNT_ID) always wins; otherwise the active stored account,
 * its token decrypted once per request.
 */
async function ensureCfToken(ctx) {
  if (ctx.tokenResolved) return;
  ctx.tokenResolved = true;
  const envToken = String(ctx.env.CF_API_TOKEN ?? "").replace(/\s+/g, "");
  if (envToken) {
    ctx.cf.token = envToken;
    ctx.cf.accountId = String(ctx.env.CF_ACCOUNT_ID ?? "").trim().toLowerCase();
    return;
  }
  const accounts = await loadAccounts(ctx);
  if (!accounts.length) return;
  const activeId = await ctx.store.getSetting("cf_active_account");
  const account = accounts.find((a) => a.id === activeId) ?? accounts[0];
  const token = await decryptToken(account.tokenEnc, tokenKeySecret(ctx));
  if (token) {
    ctx.cf.token = token;
    ctx.cf.accountId = account.id;
  }
}

async function showTokenPage(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  await clearPendingEntry(ctx); // arriving here cancels any entry flow
  const accounts = await loadAccounts(ctx);
  const activeId = await ctx.store.getSetting("cf_active_account");
  const envToken = Boolean(String(ctx.env.CF_API_TOKEN ?? "").replace(/\s+/g, ""));
  const note = envToken ? t.tokenEnv : accounts.length ? t.accountsHint : t.tokenNone;
  const keyboard = [];
  if (envToken) {
    keyboard.push([{
      text: `✅ ${t.accountEnvMark}`,
      callback_data: callbackData("token"),
    }]);
  }
  for (const account of accounts) {
    const isActive = !envToken && (account.id === activeId || (!activeId && account === accounts[0]));
    keyboard.push([
      {
        text: `${isActive ? "✅" : "👤"} ${truncate(account.name || maskId(account.id), 40)}`,
        callback_data: callbackData("acctsel", account.id),
      },
      { text: "🗑️", callback_data: callbackData("acctdel", account.id) },
    ]);
    keyboard.push([{
      text: `✏️ ${t.tokenReplaceBtn}`,
      callback_data: callbackData("accttoken", account.id),
    }]);
  }
  if (!accounts.length && !envToken) {
    keyboard.push([{ text: `🔑 ${t.tokenSetBtn}`, callback_data: callbackData("tokenset") }]);
  }
  keyboard.push([{ text: t.addAccountBtn, callback_data: callbackData("acctadd") }]);
  keyboard.push([backButton(t)]);
  const sent = await render(ctx, chatId, messageId, lang, titledScreen(t.accountsTitle, note, "🔑"), keyboard);
  await safeAudit(ctx, "token_page", auditResult(ctx, sent));
}

const TOKEN_SHAPE_RE = /^[A-Za-z0-9._-]{20,200}$/;
const BOT_TOKEN_SHAPE_RE = /^[0-9]{5,15}:[A-Za-z0-9_-]{30,}$/;


/** Probe + store a token for a known account id; shared by every add path. */
async function finishAccountAdd(ctx, chatId, lang, candidate, accountId, knownName, deleted, verify = false) {
  const t = strings(lang);
  let name = knownName || "";
  if (verify || !name) {
    const probe = new CloudflareClient({ token: candidate, accountId, fetchImpl: ctx.cf.fetchImpl });
    try {
      const account = await probe.getAccount();
      if (account?.id && String(account.id).toLowerCase() !== accountId.toLowerCase()) {
        const ok = await sendText(ctx, chatId, lang,
          titledScreen(t.accountsTitle, t.tokenWrongAccount, "🔑"), await mainMenuKeyboard(ctx, t));
        await safeAudit(ctx, "account_add", "fail:config:id");
        return true;
      }
      name = String(account?.name ?? name);
    } catch (err) {
      const status = err?.status ?? 0;
      const note = (status === 401 || status === 403) ? t.tokenWrongAccount : t.tokenBadTest;
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.accountsTitle, note, "🔑"), await mainMenuKeyboard(ctx, t));
      await safeAudit(ctx, "account_add", `fail:${err?.kind ?? "generic"}:${status}`);
      return true;
    }
  }
  const encrypted = await encryptToken(candidate, tokenKeySecret(ctx));
  const accounts = await loadAccounts(ctx, true);
  const entry = { id: accountId.toLowerCase(), name: truncate(name, 80), tokenEnc: encrypted };
  const existing = accounts.findIndex((a) => a.id === entry.id);
  if (existing >= 0) accounts[existing] = entry; else accounts.push(entry);
  await saveAccounts(ctx, accounts);
  await ctx.store.setSetting("cf_active_account", entry.id);
  await ctx.store.deleteSettings(
    ["flow", "sel", "confirm", "sel_guest", "flow_guest", "confirm_guest",
     "gsearch_results", "gsearch_results_guest", "hist_results", "acct_pending",
     `acct_subdomain:${entry.id}`]);
  ctx.cf.token = ctx.env.CF_API_TOKEN || candidate;
  ctx.cf.accountId = ctx.env.CF_API_TOKEN ? ctx.env.CF_ACCOUNT_ID : entry.id;
  ctx.tokenResolved = true;
  const envWins = Boolean(String(ctx.env.CF_API_TOKEN ?? "").replace(/\s+/g, ""));
  const okText = (deleted ? t.accountAdded : t.accountAddedDeleteFailed) +
    (envWins ? `\n${t.envTokenStillActive}` : "");
  const ok = await sendText(ctx, chatId, lang,
    titledScreen(t.accountsTitle, okText, "🔑"), await mainMenuKeyboard(ctx, t));
  await safeAudit(ctx, "account_add", "ok");
  return true;
}

/**
 * Owner message while a token/account entry is pending. Returns true
 * when consumed. Sensitive messages (token, account id) are deleted
 * before any validation/testing/storage. Audit records only action +
 * result; secrets never reach log/audit/reply.
 */
async function handleTokenMessage(ctx, chatId, messageId, text, lang) {
  const acctRaw = await ctx.store.getSetting("acct_wait");
  const waitRaw = await ctx.store.getSetting("token_wait_until");
  if (!acctRaw && !waitRaw) return false;
  const t = strings(lang);
  const trimmed = text.trim();
  const commandLike =
    !trimmed || trimmed.startsWith("/") ||
    ["شروع", "منو", "لغو", "وضعیت", "راهنما", "توکن"].includes(trimmed.toLowerCase());

  let acctWait = null;
  if (acctRaw) {
    try { acctWait = JSON.parse(acctRaw); } catch { acctWait = null; }
    if (!acctWait || !["id", "token", "tokenonly", "idwithtoken"].includes(acctWait.step)) {
      await ctx.store.deleteSetting("acct_wait");
      acctWait = null;
    }
  }
  const until = acctWait ? Number(acctWait.until) : Number(waitRaw);
  if (!Number.isFinite(until) || ctx.now() > until) {
    await clearPendingEntry(ctx);
    // Expired window plus a token-shaped message: still delete it,
    // the token must not sit in history just because the window lapsed.
    if (!commandLike && TOKEN_SHAPE_RE.test(trimmed)) {
      const deleted = await ctx.tg.deleteMessage(chatId, messageId);
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.tokenTitle, deleted ? t.tokenExpired : t.tokenStrayDeleteFailed, "🔑"),
        await mainMenuKeyboard(ctx, t));
      await safeAudit(ctx, acctWait ? "account_add" : "token_set",
        deleted ? "fail:expired" : "fail:expired_delete_failed");
      return true;
    }
    return false;
  }
  if (commandLike) {
    await clearPendingEntry(ctx);
    return false; // cancelled; normal command handling continues
  }

  // Add-account step 1: the account id.
  if (acctWait?.step === "id" || acctWait?.step === "idwithtoken") {
    await ctx.tg.deleteMessage(chatId, messageId);
    if (!ACCOUNT_ID_RE.test(trimmed)) {
      // Keep the window open: the common mistake is sending the token
      // at the ID step. Say so plainly and let them send the ID next.
      const sentToken = TOKEN_SHAPE_RE.test(trimmed) && trimmed.length !== 32;
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.accountsTitle, sentToken ? t.accountSentTokenAtId : t.accountBadId, "➕"),
        [[backButton(t, callbackData("token"))]]);
      await safeAudit(ctx, "account_add", sentToken ? "fail:token_at_id" : "fail:bad_id");
      return true;
    }
    if (acctWait.step === "idwithtoken" && acctWait.tokenEnc) {
      await ctx.store.deleteSetting("acct_wait");
      const held = await decryptToken(acctWait.tokenEnc, tokenKeySecret(ctx));
      if (!held) {
        const ok = await sendText(ctx, chatId, lang,
          titledScreen(t.accountsTitle, t.accountPickExpired, "➕"), await mainMenuKeyboard(ctx, t));
        await safeAudit(ctx, "account_add", "fail:held_decrypt");
        return true;
      }
      return finishAccountAdd(ctx, chatId, lang, held, trimmed.toLowerCase(), "", true, true);
    }
    await ctx.store.setSetting("acct_wait", JSON.stringify({
      step: "token", id: trimmed.toLowerCase(), until: ctx.now() + TOKEN_WAIT_MS,
    }));
    const ok = await sendText(
      ctx, chatId, lang,
      tokenGuideScreen(t, t.accountsTitle, t.accountAskToken, trimmed.toLowerCase()),
      tokenGuideKeyboard(t, trimmed.toLowerCase(), [[backButton(t, callbackData("token"))]]),
    );
    await safeAudit(ctx, "account_wait", auditResult(ctx, ok));
    return true;
  }

  // Token-only add: discover the account from the token itself.
  if (acctWait?.step === "tokenonly") {
    const deleted = await ctx.tg.deleteMessage(chatId, messageId);
    if (ACCOUNT_ID_RE.test(trimmed)) {
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.accountsTitle, t.accountSentIdAtToken, "🔑"),
        [[backButton(t, callbackData("token"))]]);
      await safeAudit(ctx, "account_add", "fail:id_at_token");
      return true;
    }
    if (!TOKEN_SHAPE_RE.test(trimmed)) {
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.accountsTitle, t.tokenBadFormat, "🔑"),
        [[backButton(t, callbackData("token"))]]);
      await safeAudit(ctx, "account_add", "fail:format");
      return true;
    }
    await ctx.store.deleteSetting("acct_wait");
    const probe = new CloudflareClient({ token: trimmed, accountId: "", fetchImpl: ctx.cf.fetchImpl });
    let found = [];
    try { found = await probe.listAccounts(); } catch { found = []; }
    if (found.length === 1) {
      return finishAccountAdd(ctx, chatId, lang, trimmed, found[0].id, found[0].name, deleted);
    }
    if (found.length > 1) {
      const tokenEnc = await encryptToken(trimmed, tokenKeySecret(ctx));
      await ctx.store.setSetting("acct_pending", JSON.stringify({
        tokenEnc, accounts: found.slice(0, 20), until: ctx.now() + TOKEN_WAIT_MS,
      }));
      const rows = found.slice(0, 20).map((a) => [{
        text: `👤 ${truncate(a.name || maskId(a.id), 40)}`,
        callback_data: callbackData("acctpick", a.id),
      }]);
      rows.push([backButton(t, callbackData("token"))]);
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.accountsTitle, t.accountPick, "➕"), rows);
      await safeAudit(ctx, "account_pick", auditResult(ctx, ok));
      return true;
    }
    // Discovery failed (token scope may hide the list): keep the token
    // encrypted and fall back to asking for the ID only.
    const tokenEnc = await encryptToken(trimmed, tokenKeySecret(ctx));
    await ctx.store.setSetting("acct_wait", JSON.stringify({
      step: "idwithtoken", tokenEnc, until: ctx.now() + TOKEN_WAIT_MS,
    }));
    const ok = await sendText(ctx, chatId, lang,
      titledScreen(t.accountsTitle, t.accountListFailed, "➕"),
      [[backButton(t, callbackData("token"))]]);
    await safeAudit(ctx, "account_add", "fail:list_fallback");
    return true;
  }

  // Swapped input: an account ID sent at the token step. Keep the
  // window open and ask for the token instead of burning the claim.
  if (ACCOUNT_ID_RE.test(trimmed)) {
    await ctx.tg.deleteMessage(chatId, messageId);
    const ok = await sendText(ctx, chatId, lang,
      titledScreen(t.accountsTitle, t.accountSentIdAtToken, "🔑"),
      [[backButton(t, callbackData("token"))]]);
    await safeAudit(ctx, acctWait ? "account_add" : "token_set", "fail:id_at_token");
    return true;
  }

  // Token step: plain token entry (default account) or add-account.
  const accountId = acctWait?.step === "token" ? acctWait.id
    : (await ctx.store.getSetting("token_wait_target")) || (await entryAccountId(ctx));
  // Atomic one-time claim: two concurrent token messages, one wins.
  const keepActive = !acctWait && (await ctx.store.getSetting("token_wait_keep")) === "1";
  const claimKey = acctWait ? "acct_wait" : "token_wait_until";
  const claimRaw = acctWait ? acctRaw : waitRaw;
  const won = claimRaw
    ? await ctx.store.claimSetting(claimKey, claimRaw) : false;
  await ctx.store.deleteSettings(
    ["token_wait_until", "acct_wait", "token_wait_target", "token_wait_keep"]
      .filter((k) => k !== claimKey));
  if (!won) {
    await ctx.tg.deleteMessage(chatId, messageId);
    await safeAudit(ctx, acctWait ? "account_add" : "token_set", "fail:raced");
    return true;
  }
  const deleted = await ctx.tg.deleteMessage(chatId, messageId);
  const candidate = trimmed;
  const action = acctWait ? "account_add" : "token_set";
  const fail = async (note, reason = "format") => {
    const full = deleted ? note : `${note}\n${t.tokenStrayDeleteFailed}`;
    const ok = await sendText(ctx, chatId, lang, titledScreen(t.tokenTitle, full, "🔑"), await mainMenuKeyboard(ctx, t));
    await safeAudit(ctx, action, deleted ? `fail:${reason}` : `fail:${reason}_delete_failed`);
    return true;
  };
  if (!TOKEN_SHAPE_RE.test(candidate)) return fail(t.tokenBadFormat, "format");
  if (!ACCOUNT_ID_RE.test(accountId ?? "")) return fail(t.tokenBadTest, "config:0");
  // Test with a read-only call against that account.
  const probe = new CloudflareClient({
    token: candidate,
    accountId,
    fetchImpl: ctx.cf.fetchImpl,
  });
  let account;
  try {
    account = await probe.getAccount();
  } catch (err) {
    const kind = err?.kind ?? "generic";
    const status = err?.status ?? 0;
    const note = (status === 401 || status === 403)
      ? t.tokenWrongAccount : `${t.tokenBadTest} (${kind}${status ? ` ${status}` : ""})`;
    return fail(note, `${kind}:${status}`);
  }
  if (!account || typeof account !== "object" ||
      (account.id && String(account.id).toLowerCase() !== accountId.toLowerCase())) {
    return fail(t.tokenWrongAccount, "config:id");
  }
  const encrypted = await encryptToken(candidate, tokenKeySecret(ctx));
  // Fresh read: a concurrent delete must not be resurrected.
  const accounts = await loadAccounts(ctx, true);
  const entry = {
    id: accountId.toLowerCase(),
    name: truncate(String(account?.name ?? ""), 80),
    tokenEnc: encrypted,
  };
  const existing = accounts.findIndex((a) => a.id === entry.id);
  if (keepActive && existing < 0) {
    return fail(t.accountPickExpired, "replace_deleted");
  }
  if (existing >= 0) accounts[existing] = entry;
  else accounts.push(entry);
  await saveAccounts(ctx, accounts);
  const prevActive = await ctx.store.getSetting("cf_active_account");
  const keepPrev = keepActive && prevActive && accounts.some((a) => a.id === prevActive);
  if (!keepPrev) await ctx.store.setSetting("cf_active_account", entry.id);
  // Fresh account/token: drop any cached account subdomain for it.
  await ctx.store.deleteSettings(
    ["flow", "sel", "confirm", "sel_guest", "flow_guest", "confirm_guest",
     "gsearch_results", "gsearch_results_guest", "hist_results",
     `acct_subdomain:${entry.id}`]);
  if (!keepPrev) {
    ctx.cf.token = ctx.env.CF_API_TOKEN || candidate;
    ctx.cf.accountId = ctx.env.CF_API_TOKEN ? ctx.env.CF_ACCOUNT_ID : entry.id;
    ctx.tokenResolved = true;
  }
  const envWins = Boolean(String(ctx.env.CF_API_TOKEN ?? "").replace(/\s+/g, ""));
  const okText = (acctWait
    ? (deleted ? t.accountAdded : t.accountAddedDeleteFailed)
    : keepActive
      ? (deleted ? t.tokenReplaced : `${t.tokenReplaced}\n${t.tokenStrayDeleteFailed}`)
      : (deleted ? t.tokenOk : t.tokenOkDeleteFailed)) +
    (envWins ? `\n${t.envTokenStillActive}` : "");
  const ok = await sendText(
    ctx, chatId, lang,
    titledScreen(t.accountsTitle, okText, "🔑"),
    await mainMenuKeyboard(ctx, t),
  );
  await safeAudit(ctx, action, "ok");
  return true;
}

// ------------------------------------------------------------------ helpers

function paginate(items, page) {
  const totalPages = Math.max(1, Math.ceil(items.length / PAGE_SIZE));
  const p = Math.min(Math.max(0, page), totalPages - 1);
  return { slice: items.slice(p * PAGE_SIZE, p * PAGE_SIZE + PAGE_SIZE), page: p, totalPages };
}

function paginationRow(t, page, totalPages, pageData) {
  if (totalPages <= 1) return [];
  const row = [];
  if (page > 0) row.push({ text: `◀️ ${t.prev}`, callback_data: pageData(page - 1) });
  if (page < totalPages - 1) row.push({ text: `${t.next} ▶️`, callback_data: pageData(page + 1) });
  return [row];
}

function truncate(value, max) {
  const s = String(value ?? "");
  // Cut on a code-point boundary: never leave a lone surrogate.
  return s.length > max ? `${dropLoneHighSurrogate(s.slice(0, max - 1))}…` : s;
}

function maskId(id) {
  const s = String(id ?? "");
  if (s.length <= 4) return "…";
  let tail = s.slice(-4);
  const code = tail.charCodeAt(0);
  if (code >= 0xdc00 && code <= 0xdfff) tail = tail.slice(1); // lone low surrogate
  return `…${tail}`;
}

// ---------------------------------------------------------- full control
// Every resource opens its own detail/settings screen. Buttons carry
// list indexes only; the selection is stored server-side (settings
// "sel") and re-resolved from live lists, so callback data stays far
// under Telegram's 64-byte cap and tampered buttons can only point at
// real list entries. Multi-step flows live in settings "flow" with an
// expiry. Deletes always need a separate confirmation; worker delete
// needs «تأیید»/confirm typed within 2 minutes.

const FLOW_MS = 5 * 60 * 1000;
const CONFIRM_MS = 2 * 60 * 1000;
const MAX_CODE_BYTES = 8 * 1024 * 1024;

// Selection/flow/confirm state is per actor: the read-only guest
// navigating must never move the owner's pending selection or flow.
function stateKey(ctx, base) {
  return ctx.isGuest ? `${base}_guest` : base;
}
async function getSel(ctx) {
  try {
    return JSON.parse((await ctx.store.getSetting(stateKey(ctx, "sel"))) ?? "{}") ?? {};
  } catch {
    return {};
  }
}
async function setSel(ctx, patch) {
  const sel = { ...(await getSel(ctx)), ...patch };
  await ctx.store.setSetting(stateKey(ctx, "sel"), JSON.stringify(sel));
  return sel;
}
async function getFlow(ctx) {
  try {
    const flow = JSON.parse((await ctx.store.getSetting(stateKey(ctx, "flow"))) ?? "null");
    return flow && typeof flow.kind === "string" ? flow : null;
  } catch {
    return null;
  }
}
/** Typed confirmation word: «تأیید» / «تایید» / "confirm". */
function isConfirmWord(text) {
  const w = String(text ?? "").trim().replace(/\s+/g, " ").toLowerCase();
  return ["تأیید", "تایید", "تأييد", "تاييد", "confirm"].includes(w);
}
async function setFlow(ctx, flow) {
  if (!flow) return ctx.store.deleteSetting(stateKey(ctx, "flow"));
  // A new typed flow replaces any pending button confirmation, so a
  // stale confirm can never fire while the user is in another flow.
  await ctx.store.deleteSetting(stateKey(ctx, "confirm"));
  if (["input", "sql", "raw", "wdel", "dns"].includes(flow.kind)) {
    if (!flow.account) flow.account = await currentAccountKey(ctx);
    if (!flow.nonce) flow.nonce = flowNonce();
  }
  await ctx.store.setSetting(stateKey(ctx, "flow"), JSON.stringify(flow));
  return flow;
}
/** Atomically take the pending flow: concurrent duplicate taps or
 *  messages can never execute the same flow step twice. */
async function claimFlow(ctx) {
  const raw = await ctx.store.getSetting(stateKey(ctx, "flow"));
  if (!raw) return null;
  if (!(await ctx.store.claimSetting(stateKey(ctx, "flow"), raw))) return null;
  try {
    const flow = JSON.parse(raw);
    return flow && typeof flow.kind === "string" ? flow : null;
  } catch {
    return null;
  }
}
async function flowAccountOk(ctx, flow) {
  if (!flow?.account) return true;
  return flow.account === (await currentAccountKey(ctx));
}


function canon(v){ if(!v||typeof v!=="object") return JSON.stringify(v); return "{"+Object.keys(v).sort().map(k=>JSON.stringify(k)+":"+canon(v[k])).join(",")+"}"; }
async function currentAccountKey(ctx){
  const envToken = String(ctx.env.CF_API_TOKEN ?? "").replace(/\s+/g, "");
  if (envToken) return `env:${String(ctx.env.CF_ACCOUNT_ID ?? "").trim().toLowerCase()}`;
  const active = await ctx.store.getSetting("cf_active_account");
  if (active) return `acct:${active}`;
  const accounts = await loadAccounts(ctx);
  return `acct:${accounts[0]?.id ?? ""}`;
}
async function shortHash(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest).slice(0, 6)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}
function flowNonce() {
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
/** Arm a one-time, 2-minute, target+account-bound confirmation. */
async function armConfirm(ctx, okAction, extra=""){
  // A button confirmation replaces any pending typed flow.
  await ctx.store.deleteSetting(stateKey(ctx, "flow"));
  await ctx.store.setSetting(stateKey(ctx, "confirm"), JSON.stringify({action:okAction, extra, sel:canon(await getSel(ctx)), account:await currentAccountKey(ctx), until:ctx.now()+CONFIRM_MS}));
}
/** Consume it: stale/direct/reused/wrong-target confirms never execute. */
async function consumeConfirm(ctx, okAction, extra=""){
  const raw=await ctx.store.getSetting(stateKey(ctx, "confirm"));
  if (!raw || !(await ctx.store.claimSetting(stateKey(ctx, "confirm"), raw))) return false;
  let c=null; try{c=JSON.parse(raw??"null");}catch{}
  return Boolean(c && c.action===okAction && c.extra===extra && ctx.now()<=c.until &&
    c.sel===canon(await getSel(ctx)) && c.account===await currentAccountKey(ctx));
}

/** consumeConfirm + a visible screen when the tap is stale/expired. */
async function confirmGate(ctx, chatId, messageId, lang, okAction, extra = "") {
  if (await consumeConfirm(ctx, okAction, extra)) return true;
  const t = strings(lang);
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.errorTitle, t.confirmExpired, ICONS.error),
    [[{ text: `🏠 ${t.menuBtn}`, callback_data: callbackData("menu") }]]);
  await safeAudit(ctx, okAction, auditResult(ctx, sent));
  return false;
}
function selfWorkerName(ctx) {
  return (ctx.env.CAB_WORKER_NAME || "cab").trim().toLowerCase();
}
function selfWorkerNameOld(ctx) {
  return ctx.env.CAB_WORKER_NAME || "cab";
}

/** Prefilled full-permission template link for the active account. */
function editTokenUrl(accountId) {
  return tokenTemplateUrl(accountId);
}

/**
 * Write-action error screen. A 401/403 almost always means the token
 * is read-only: say so in plain words and offer the prefilled
 * edit-token template. Never a raw API dump.
 */
async function showWriteError(ctx, chatId, messageId, lang, action, err, backTo) {
  const t = strings(lang);
  const kind = err instanceof CloudflareError ? err.kind : "generic";
  if (kind === "permission" || kind === "auth_invalid") {
    const keyboard = [
      [{ text: t.editTokenBtn, url: editTokenUrl(ctx.cf.accountId) }],
      [backButton(t, backTo ?? callbackData("menu"))],
    ];
    const body = kind === "permission" ? t.errWritePermission : t.errAuthInvalid;
    const sent = await render(
      ctx, chatId, messageId, lang,
      titledScreen(t.errorTitle, body + apiErrorDetail(t, err), ICONS.error),
      keyboard,
    );
    await safeAudit(ctx, action, sent ? `error_${kind}` : `error_${kind}_send_failed`);
    return;
  }
  await showError(ctx, chatId, messageId, lang, action, err);
}

/** Safe https link value for a detail row: { link: url } or null. */
function linkValue(url, label) {
  try {
    const raw = String(url ?? "");
    if (raw.length > 2000) return null;
    const u = new URL(raw);
    const hostOk = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i
      .test(u.hostname) &&
      !/^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(u.hostname);
    return u.protocol === "https:" && hostOk &&
      !u.username && !u.password && !u.port
      ? { link: u.href, label: label ?? u.href } : null;
  } catch {
    return null;
  }
}

/** Worker route pattern -> openable https link, or null (wildcards). */
function routeLink(pattern) {
  const raw = String(pattern ?? "").trim();
  const host = raw.split("/")[0];
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(host)) return null;
  const path = raw.slice(host.length).replace(/\*$/, "");
  return linkValue(`https://${host}${path || "/"}`, raw);
}

/** Bytes -> readable size (KB/MB/GB), Persian digits in fa. */
function humanSize(bytes, lang) {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return "-";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = bytes, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  const num = i === 0 ? String(v) : v.toFixed(v >= 100 ? 0 : 1);
  const text = `${num} ${units[i]}`;
  return lang === "fa" ? text.replace(/[0-9]/g, (d) => "۰۱۲۳۴۵۶۷۸۹"[d]) : text;
}

function detailScreen(t, lang, title, icon, rows, note) {
  // A {link} value renders as a tappable link and {code} as copyable
  // monospace; the RLM lead keeps the Persian cell direction.
  const linkCell = (value) => value.link
    ? `${t.valueLead ?? ""}<a href="${escapeHtml(value.link)}">${escapeHtml(truncate(value.label ?? value.link, 120))}</a>`
    : `${t.valueLead ?? ""}<code>${escapeHtml(truncate(value.code, 120))}</code>`;
  const cell = (value) => {
    if (value && typeof value === "object" && !Array.isArray(value)) return linkCell(value);
    const v = detailValue(value, lang);
    if (Array.isArray(v)) {
      return v.length
        ? v.slice(0, 30).map((line) =>
            line && typeof line === "object" ? linkCell(line) : leadCell(t, truncate(line, 120), t.valueLead),
          ).join("<br/>")
        : "-";
    }
    return leadCell(t, truncate(v, 200), t.valueLead);
  };
  const plainValue = (value) => {
    if (value && typeof value === "object" && !Array.isArray(value)) return linkCell(value);
    const v = detailValue(value, lang);
    return Array.isArray(v)
      ? (v.length
          ? "\n" + v.slice(0, 30).map((line) =>
              `• ${line && typeof line === "object" ? linkCell(line) : escapeHtml(truncate(line, 120))}`,
            ).join("\n")
          : "-")
      : escapeHtml(truncate(v, 200));
  };
  const rich =
    heading(title, icon, 1) + "\n" +
    richTable(
      [t.colName, t.colValue],
      rows.map(([label, value]) => [escapeHtml(label), cell(value)]),
    ) +
    (note ? "\n" + divider() + "\n" + quote(note) : "");
  const plain =
    `<b>${icon} ${escapeHtml(title)}</b>\n` +
    rows.map(([label, value]) => `${escapeHtml(label)}: ${plainValue(value)}`).join("\n") +
    (note ? `\n${escapeHtml(note)}` : "");
  return screen(rich, plain);
}

function bindingTypeLabel(t, type) {
  return t.bindingTypes?.[type] ?? `${t.otherBinding} (${type})`;
}

/** Re-render a searchable list by key (refresh / after search text). */
async function renderList(ctx, chatId, messageId, lang, key) {
  const t = strings(lang);
  const sel = await getSel(ctx);
  switch (key) {
    case "workers":
      return showItemList(ctx, chatId, messageId, lang, {
        title: t.workersTitle, icon: ICONS.workers, page: 0,
        listAction: "workers", action: "wk", audit: "workers", searchKey: "workers",
        load: async () => { const items = await ctx.cf.listWorkers(); return { items, total: items.length }; },
        label: (w) => w.id,
        extraButtons: [[{ text: t.newWorkerBtn, callback_data: callbackData("wnew") }]],
      });
    case "d1":
    case "kv":
    case "r2": {
      const conf = {
        d1: [t.d1, ICONS.d1, "d1sel", () => ctx.cf.listD1Databases(), (d) => d.name, "d1new"],
        kv: [t.kv, ICONS.kv, "kvsel", () => ctx.cf.listKvNamespaces(), (n) => n.title, "kvnew"],
        r2: [t.r2, ICONS.r2, "r2sel", () => ctx.cf.listR2Buckets(), (b) => b.name, "r2new"],
      }[key];
      return showItemList(ctx, chatId, messageId, lang, {
        title: conf[0], icon: conf[1], page: 0, listAction: key, action: conf[2],
        audit: key, searchKey: key, backTo: callbackData("storage"),
        load: conf[3], label: conf[4],
        extraButtons: [[{ text: t.createBtn, callback_data: callbackData(conf[5]) }]],
      });
    }
    case "pages": case "queues": case "tunnels": case "access":
      return showExtraList(ctx, chatId, messageId, lang, key);
    case "zones":
      return showZones(ctx, chatId, messageId, lang, 0);
    case "dns":
      return showDnsList(ctx, chatId, messageId, lang, 0);
    case "kvkeys":
      return showKvDetail(ctx, chatId, messageId, lang, { id: sel.kvId, title: sel.kvTitle ?? "" });
    case "r2objs":
      return showR2Detail(ctx, chatId, messageId, lang, { name: sel.r2bucket });
    case "pagedeps":
      return showPagesDeployments(ctx, chatId, messageId, lang);
    default:
      return showError(ctx, chatId, messageId, lang, "list", new CloudflareError("not_found"));
  }
}

/** List screen where every item is a button opening its detail. */
async function showItemList(ctx, chatId, messageId, lang, opts) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  try {
    // Search term rides in the bundle prefetch; load + read in
    // parallel anyway so a cache miss never serializes behind the API.
    const [loaded, queryRaw] = await Promise.all([
      opts.load(),
      opts.searchKey ? ctx.store.getSetting(`search_${opts.searchKey}${ctx.isGuest ? "_guest" : ""}`) : "",
    ]);
    const total = loaded.total;
    // Optional per-list search: filter by label, keep ORIGINAL indexes
    // so detail buttons still resolve against the unfiltered list.
    const query = String(queryRaw ?? "").trim();
    const entries = loaded.items.map((item, idx) => ({ item, idx }));
    const filtered = query
      ? entries.filter((e) => opts.label(e.item).toLowerCase().includes(query.toLowerCase()))
      : entries;
    const items = filtered.map((e) => e.item);
    const { slice, page: p, totalPages } = opts.noPagination
      ? { slice: filtered.slice(0, 50), page: 0, totalPages: 1 }
      : paginate(filtered, opts.page);
    const keyboard = slice.map(({ item, idx }) => [
      {
        text: `${opts.icon} ${truncate(opts.label(item), 34)}`,
        callback_data: callbackData(opts.action, idx),
      },
    ]);
    if (opts.extraButtons) keyboard.push(...opts.extraButtons);
    if (!opts.noPagination) {
      keyboard.push(...paginationRow(t, p, totalPages, (pg) => callbackData(opts.listAction, pg)));
    }
    if (opts.searchKey) {
      keyboard.push([
        { text: `🔍 ${t.searchBtn}`, callback_data: callbackData("search", opts.searchKey) },
        { text: `🔄 ${t.refreshBtn}`, callback_data: callbackData("list", opts.searchKey) },
        ...(query ? [{ text: `✖️ ${t.searchClearBtn}`, callback_data: callbackData("searchclear", opts.searchKey) }] : []),
      ]);
    }
    keyboard.push([
      backButton(t, opts.backTo ?? callbackData("menu")),
      { text: `🏠 ${t.menuBtn}`, callback_data: callbackData("menu") },
    ]);
    const lines = [`<b>${escapeHtml(opts.title)}</b>`, escapeHtml(t.tapHint)];
    if (!items.length) lines.push(escapeHtml(t.empty));
    else {
      if (query) lines.push(escapeHtml(`${t.searchNote}: ${query}`));
      slice.forEach(({ item }, i) => {
        lines.push(`${p * PAGE_SIZE + i + 1}. ${escapeHtml(truncate(opts.label(item), 120))}`);
      });
      lines.push(escapeHtml(t.page(p + 1, totalPages)));
      if (total > items.length) lines.push(escapeHtml(t.truncatedNote));
    }
    let rich = heading(opts.title, opts.icon, 1) + "\n" + quote(t.tapHint) +
      (query ? "\n" + quote(`🔍 ${t.searchNote}: ${query}`) : "");
    if (!items.length) rich += "\n" + quote(`${ICONS.empty} ${t.empty}`);
    else {
      rich += "\n" + richTable(
        [t.colNumber, t.colName],
        slice.map(({ item }, i) => [
          String(p * PAGE_SIZE + i + 1),
          leadCell(t, truncate(opts.label(item), 120)),
        ]),
      );
      rich += "\n" + divider() + "\n" + footer(t.page(p + 1, totalPages));
      if (total > items.length) rich += "\n" + quote(`${ICONS.error} ${t.truncatedNote}`);
    }
    const sent = await render(ctx, chatId, messageId, lang, screen(rich, lines.join("\n")), keyboard);
    await safeAudit(ctx, opts.audit, auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, opts.audit, err);
  }
}

// ------------------------------------------------------------- workers

const SUBDOMAIN_CACHE_MS = 60 * 60 * 1000; // 1 hour

/**
 * Account workers.dev subdomain, cached in D1 per account for an
 * hour: it changes rarely, and reading it from Cloudflare on every
 * worker-detail tap cost a full API round trip. The cache row rides
 * along in the settings bundle prefetch, so a hit costs nothing.
 * Keyed by account id, so switching accounts can never serve the
 * wrong subdomain; add/delete of an account drops its row. Only
 * successful reads are cached ("" = none set); errors return null
 * and are retried next time.
 */
async function accountSubdomainCached(ctx) {
  const key = `acct_subdomain:${ctx.cf.accountId}`;
  try {
    const cached = JSON.parse((await ctx.store.getSetting(key)) ?? "null");
    if (cached && typeof cached.v === "string" && ctx.now() < cached.until) {
      return cached.v;
    }
  } catch { /* corrupted cache row: refetch below */ }
  let value;
  try {
    value = await ctx.cf.getAccountSubdomain();
  } catch {
    return null; // read failed: say so, never break the page
  }
  if (!ctx.isGuest) {
    await background(ctx, ctx.store.setSetting(key, JSON.stringify({
      v: value, until: ctx.now() + SUBDOMAIN_CACHE_MS,
    })));
  }
  return value;
}

async function showWorkerDetail(ctx, chatId, messageId, lang, name, knownWorker = null) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  try {
    const [workers, settings, subdomain, routes, accountSubdomain] =
      await Promise.all([
        // The list tap already fetched the workers; do not refetch.
        knownWorker ? [knownWorker] : ctx.cf.listWorkers(),
        ctx.cf.getWorkerSettings(name).catch(() => ({ compatibilityDate: "", bindings: [] })),
        ctx.cf.getWorkerSubdomain(name).catch(() => ({ enabled: false })),
        ctx.cf.listWorkerRoutes(name),
        accountSubdomainCached(ctx),
      ]);
    const worker = workers.find((w) => w.id === name);
    if (!worker && !knownWorker) throw new CloudflareError("not_found");
    await setSel(ctx, { worker: name, currentFav: { kind: "worker", id: name, name } });
    const isSelf = name === selfWorkerName(ctx);
    const workerLink = subdomain.enabled && accountSubdomain
      ? linkValue(`https://${name}.${accountSubdomain}.workers.dev`)
      : null;
    const rows = [
      [t.createdOn, worker.createdOn || "-"],
      [t.modifiedOn, worker.modifiedOn || "-"],
      [t.subdomain, subdomain.enabled ? t.on : t.off],
      [t.linkLabel, workerLink ?? (!subdomain.enabled
        ? t.linkOff
        : accountSubdomain === null ? t.linkUnknown : t.linkNoAccountSubdomain)],
      [t.routes, routes.length ? routes.map((r) => routeLink(r) ?? r) : "-"],
      [t.compatDate, settings.compatibilityDate || "-"],
      [
        t.bindings,
        settings.bindings.length
          ? settings.bindings.map((b) => `${bindingTypeLabel(t, b.type)}: ${b.name}`)
          : "-",
      ],
    ];
    const keyboard = [
      ...(workerLink ? [[{ text: `🔗 ${t.openWorkerBtn}`, url: workerLink.link }]] : []),
      [{ text: `✏️ ${t.editWorkerBtn}`, callback_data: callbackData("wedit") }],
      [{ text: `🌐 ${t.cdomBtn}`, callback_data: callbackData("wdomains") }],
      [{ text: `🔀 ${t.toggleSubdomainBtn}`, callback_data: callbackData("wsub") }],
      [{ text: `⬇️ ${t.downloadCodeBtn}`, callback_data: callbackData("wcode") }],
      [{ text: `🗑️ ${t.deleteWorkerBtn}`, callback_data: callbackData("wdel") }],
      [await favButton(ctx, t, { kind: "worker", id: name, name })],
      [backButton(t, callbackData("workers", 0))],
    ];
    const sent = await render(
      ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t.workerSingular}: ${name}`, ICONS.workers, rows, isSelf ? t.selfProtect : null),
      keyboard,
    );
    await safeAudit(ctx, "worker_detail", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "worker_detail", err);
  }
}

async function workerAction(ctx, chatId, messageId, lang, action) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  const name = sel.worker;
  if (!name) return showError(ctx, chatId, messageId, lang, action, new CloudflareError("not_found"));
  const isSelf = name === selfWorkerName(ctx);
  try {
    if (action === "wsub") {
      if (isSelf) {
        const sent = await render(ctx, chatId, messageId, lang,
          titledScreen(`${t.workerSingular}: ${name}`, t.selfProtect, ICONS.lock),
          [[backButton(t, callbackData("workers", 0))]]);
        await safeAudit(ctx, "worker_subdomain", "blocked_self");
        return sent;
      }
      const current = await ctx.cf.getWorkerSubdomain(name);
      await ctx.cf.setWorkerSubdomain(name, !current.enabled);
      await safeAudit(ctx, "worker_subdomain", "ok");
      return showWorkerDetail(ctx, chatId, messageId, lang, name);
    }
    if (action === "wcode") {
      const code = await ctx.cf.downloadWorkerScript(name);
      if (new TextEncoder().encode(code).length > MAX_CODE_BYTES) {
        const sent = await render(ctx, chatId, messageId, lang,
          titledScreen(`${t.workerSingular}: ${name}`, t.codeTooBig, ICONS.error),
          [[backButton(t, callbackData("workers", 0))]]);
        await safeAudit(ctx, "worker_code", "too_big");
        return sent;
      }
      const ok = await ctx.tg.sendDocument(chatId, `${name}.js`, code, t.codeSent);
      await safeAudit(ctx, "worker_code", ok ? "ok" : "send_failed");
      return showWorkerDetail(ctx, chatId, messageId, lang, name);
    }
    if (action === "wdel") {
      if (isSelf) {
        const sent = await render(ctx, chatId, messageId, lang,
          titledScreen(`${t.workerSingular}: ${name}`, t.selfProtect, ICONS.lock),
          [[backButton(t, callbackData("workers", 0))]]);
        await safeAudit(ctx, "worker_delete", "blocked_self");
        return sent;
      }
      await setFlow(ctx, { kind: "wdel", name, until: ctx.now() + CONFIRM_MS });
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(`${t.deleteWorkerBtn}: ${name}`, t.confirmTypeName, "🗑️"),
        [[{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }]]);
      await safeAudit(ctx, "worker_delete_wait", auditResult(ctx, sent));
      return sent;
    }
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, `worker_${action}`, err, callbackData("workers", 0));
  }
}

// ---------------------------------------------------------------- zones

async function guestZoneOk(ctx, zoneId) {
  if (!ctx.isGuest) return true;
  try {
    const { items } = await ctx.cf.listZones();
    return items.some((z) => z.id === zoneId);
  } catch {
    return false;
  }
}
async function showZoneDetail(ctx, chatId, messageId, lang, zoneId) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  if (!(await guestZoneOk(ctx, zoneId))) {
    return showError(ctx, chatId, messageId, lang, "zone_detail", new CloudflareError("not_found"));
  }
  try {
    const zone = await ctx.cf.getZone(zoneId);
    await setSel(ctx, { zoneId, zoneName: zone.name, zonePaused: zone.paused === true, currentFav: { kind: "zone", id: zoneId, name: zone.name } });
    const [dev, ssl] = await Promise.all([
      ctx.cf.getZoneSetting(zoneId, "development_mode").catch(() => ""),
      ctx.cf.getZoneSetting(zoneId, "ssl").catch(() => ""),
    ]);
    const zoneLink = linkValue(`https://${zone.name}`);
    const rows = [
      [t.linkLabel, zoneLink ?? "-"],
      [t.idLabel, { code: zoneId }],
      [t.zoneStatus, zone.status === "active" ? t.zoneActive
        : zone.status === "pending" ? t.zonePending : zone.status || "-"],
      [t.plan, zone.plan || "-"],
      [t.nameServers, zone.nameServers.length ? zone.nameServers : "-"],
      [t.createdOn, zone.createdOn || "-"],
      [t.zonePausedLabel, zone.paused ? t.zonePausedOn : t.zonePausedOff],
      [t.devModeBtn, dev === "on" ? t.on : t.off],
      [t.sslBtn, ssl || "-"],
    ];
    const keyboard = [
      ...(zoneLink ? [[{ text: `🔗 ${t.openZoneBtn}`, url: zoneLink.link }]] : []),
      [{ text: `${ICONS.dns} ${t.dnsBtn}`, callback_data: callbackData("zdns") }],
      [{ text: `🧹 ${t.purgeBtn}`, callback_data: callbackData("zpurge") }],
      [
        { text: `🛠️ ${t.devModeBtn}: ${dev === "on" ? t.on : t.off}`, callback_data: callbackData("zdev") },
        { text: `🔒 ${t.sslBtn}: ${ssl || "-"}`, callback_data: callbackData("zssl") },
      ],
      [{ text: `⚙️ ${t.zoneSettingsBtn}`, callback_data: callbackData("zsettings") }],
      [{ text: `${zone.paused ? "▶️" : "⏸️"} ${zone.paused ? t.zoneResumeBtn : t.zonePauseBtn}`, callback_data: callbackData("zpause") }],
      [{ text: `🗑️ ${t.zoneDeleteBtn}`, callback_data: callbackData("zdel") }],
      [await favButton(ctx, t, { kind: "zone", id: zoneId, name: zone.name })],
      [backButton(t, callbackData("zones", 0))],
    ];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t.zoneSingular}: ${zone.name}`, ICONS.zones, rows), keyboard);
    await safeAudit(ctx, "zone_detail", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "zone_detail", err);
  }
}

async function zoneAction(ctx, chatId, messageId, lang, action, parsed) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  const zoneId = sel.zoneId;
  if (!zoneId) return showError(ctx, chatId, messageId, lang, action, new CloudflareError("not_found"));
  try {
    if (action === "zdns") return showDnsList(ctx, chatId, messageId, lang, 0);
    if (action === "zpurge") {
      await armConfirm(ctx, "zpurgeok");
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(t.purgeBtn, t.purgeAsk, "🧹"),
        [
          [{ text: `🧹 ${t.purgeYes}`, callback_data: callbackData("zpurgeok") }],
          [backButton(t, callbackData("zone", zoneId))],
        ]);
      await safeAudit(ctx, "zone_purge_wait", auditResult(ctx, sent));
      return sent;
    }
    if (action === "zpurgeok") {
      if (!(await confirmGate(ctx, chatId, messageId, lang, "zpurgeok"))) return;
      await ctx.cf.purgeZoneCache(zoneId);
      await safeAudit(ctx, "zone_purge", "ok");
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(t.purgeBtn, t.purgeDone, "🧹"),
        [[backButton(t, callbackData("zone", zoneId))]]);
      return sent;
    }
    if (action === "zpause") {
      const zone = await ctx.cf.getZone(zoneId);
      await setSel(ctx, { zonePaused: zone.paused === true, zoneName: zone.name });
      await armConfirm(ctx, "zpauseok");
      const paused = zone.paused === true;
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(`${t.zoneSingular}: ${sel.zoneName ?? ""}`,
          paused ? t.zoneResumeAsk : t.zonePauseAsk, paused ? "▶️" : "⏸️"),
        [
          [{ text: paused ? t.zoneResumeYes : t.zonePauseYes, callback_data: callbackData("zpauseok") }],
          [backButton(t, callbackData("zone", zoneId))],
        ]);
      await safeAudit(ctx, "zone_pause_wait", auditResult(ctx, sent));
      return sent;
    }
    if (action === "zpauseok") {
      if (!(await confirmGate(ctx, chatId, messageId, lang, "zpauseok"))) return;
      await ctx.cf.setZonePaused(zoneId, sel.zonePaused !== true);
      await safeAudit(ctx, sel.zonePaused ? "zone_resume" : "zone_pause", "ok");
      return showZoneDetail(ctx, chatId, messageId, lang, zoneId);
    }
    if (action === "zdel") {
      // Two-step: this button, then typing «تأیید»/confirm.
      // The flow is account-bound by setFlow and expires in 2 minutes.
      await setFlow(ctx, {
        kind: "input", purpose: "zone_delete", step: "typed",
        data: { zoneId, name: sel.zoneName ?? "" },
        until: ctx.now() + CONFIRM_MS,
      });
      const sent = await askScreen(ctx, chatId, messageId, lang,
        `${t.zoneDeleteBtn}: ${sel.zoneName ?? ""}`, "🗑️", t.zoneDeleteAsk);
      await safeAudit(ctx, "zone_delete_wait", auditResult(ctx, sent));
      return sent;
    }
    if (action === "zdev") {
      const current = await ctx.cf.getZoneSetting(zoneId, "development_mode");
      await ctx.cf.setZoneSetting(zoneId, "development_mode", current === "on" ? "off" : "on");
      await safeAudit(ctx, "zone_dev_mode", "ok");
      return showZoneDetail(ctx, chatId, messageId, lang, zoneId);
    }
    if (action === "zssl") {
      const current = await ctx.cf.getZoneSetting(zoneId, "ssl").catch(() => "");
      const modes = ["off", "flexible", "full", "strict"];
      const keyboard = modes.map((mode) => [
        {
          text: `${mode === current ? "✅" : "🔒"} ${mode}`,
          callback_data: callbackData("sslset", mode),
        },
      ]);
      keyboard.push([backButton(t, callbackData("zone", zoneId))]);
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(t.sslBtn, `${t.sslHint} ${current || "-"}`, "🔒"), keyboard);
      await safeAudit(ctx, "zone_ssl_page", auditResult(ctx, sent));
      return sent;
    }
    if (action === "sslset") {
      await ctx.cf.setZoneSetting(zoneId, "ssl", parsed.mode);
      await safeAudit(ctx, "zone_ssl", "ok");
      return showZoneDetail(ctx, chatId, messageId, lang, zoneId);
    }
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, `zone_${action}`, err, callbackData("zone", zoneId));
  }
}

// ------------------------------------------------------------------ DNS

async function showDnsList(ctx, chatId, messageId, lang, page) {
  const t = strings(lang);
  const sel = await getSel(ctx);
  await ensureCfToken(ctx);
  if (!(await guestZoneOk(ctx, sel.zoneId))) {
    return showError(ctx, chatId, messageId, lang, "dns", new CloudflareError("not_found"));
  }
  await showItemList(ctx, chatId, messageId, lang, {
    title: t.dnsTitle,
    icon: ICONS.dns,
    page,
    listAction: "zdnslist",
    action: "rec",
    audit: "dns", searchKey: "dns",
    backTo: sel.zoneId ? callbackData("zone", sel.zoneId) : callbackData("zones", 0),
    load: () => ctx.cf.listDnsRecords(sel.zoneId),
    label: (r) => `${truncate(r.type,20)} (${r.proxied ? t.dnsProxied : t.dnsDirect}) ${truncate(r.name,60)} → ${truncate(r.content,40)}`,
    extraButtons: [[{ text: t.addRecordBtn, callback_data: callbackData("radd") }]],
  });
}

async function showRecordDetail(ctx, chatId, messageId, lang, record) {
  const t = strings(lang);
  const sel = await getSel(ctx);
  await setSel(ctx, { recordId: record.id });
  const recordLink = ["A", "AAAA", "CNAME"].includes(record.type)
    ? linkValue(`https://${record.name}`) : null;
  const rows = [
    [t.colType, record.type],
    [t.colName, record.name],
    [t.colValue, record.content],
    ...(recordLink ? [[t.linkLabel, recordLink]] : []),
    [t.colProxy, record.proxied ? t.dnsProxied : t.dnsDirect],
    [t.ttl, record.ttl === null ? "-" : String(record.ttl)],
    ...(record.id ? [[t.idLabel, { code: record.id }]] : []),
  ];
  const keyboard = [
    ...(recordLink ? [[{ text: `🔗 ${t.openRecordBtn}`, url: recordLink.link }]] : []),
    [
      { text: `✏️ ${t.editBtn}`, callback_data: callbackData("redit") },
      { text: `🗑️ ${t.deleteBtn}`, callback_data: callbackData("rdel") },
    ],
    [backButton(t, callbackData("zdns"))],
  ];
  const sent = await render(ctx, chatId, messageId, lang,
    detailScreen(t, lang, `${t.recordSingular}: ${record.type} ${record.name}`, ICONS.dns, rows), keyboard);
  await safeAudit(ctx, "dns_detail", auditResult(ctx, sent));
  return sel;
}

const DNS_TYPES = ["A", "AAAA", "CNAME", "TXT", "MX", "NS"];
const PROXIABLE = ["A", "AAAA", "CNAME"];
const HOSTNAME_RE = /^(@|\*\.)?[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$/;

/** Normalize a user-typed domain for zone creation, or null. */
function normalizeZoneName(raw) {
  let name = String(raw ?? "").trim().toLowerCase();
  name = name.replace(/^https?:\/\//, "").replace(/\/.*$/, "")
    .replace(/\.$/, "").replace(/^www\./, "");
  if (!name || name.length > 253 || /[\s_@*]/.test(name)) return null;
  const labels = name.split(".");
  if (labels.length < 2) return null;
  if (!labels.every((l) => /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(l) && l.length <= 63)) return null;
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,}$/.test(tld) && !/^xn--[a-z0-9-]+$/.test(tld)) return null;
  return name;
}

function validDnsName(name) {
  if (name === "@") return true;
  return name.length >= 1 && name.length <= 253 &&
    name.split(".").every((label) => label.length <= 63) &&
    HOSTNAME_RE.test(name);
}
function validDnsContent(type, content) {
  if (!content || content.length > 1024 || /[\r\n]/.test(content)) return false;
  if (type === "A") {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(content) &&
      content.split(".").every((o) => Number(o) <= 255);
  }
  if (type === "AAAA") {
    if (!/^[0-9a-fA-F:]+$/.test(content) || !content.includes(":")) return false;
    const halves = content.split("::");
    if (halves.length > 2) return false;
    const groups = content.split(":").filter((g) => g !== "");
    return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g)) &&
      (halves.length === 2 ? groups.length <= 7 : groups.length === 8);
  }
  if (["CNAME", "MX", "NS"].includes(type)) {
    const target = content.replace(/\.$/, "");
    return !target.startsWith("*.") && validDnsName(target);
  }
  return true; // TXT
}

async function startDnsFlow(ctx, chatId, messageId, lang, mode, record) {
  const t = strings(lang);
  const sel = await getSel(ctx);
  await setFlow(ctx, {
    kind: "dns", mode, zoneId: sel.zoneId,
    recordId: record?.id ?? null,
    type: record?.type ?? null, name: record?.name ?? null,
    content: record?.content ?? null, proxied: record?.proxied ?? false,
    orig: record ? { type: record.type, name: record.name, content: record.content,
      proxied: record.proxied === true, ttl: record.ttl ?? 1,
      ...(record.priority != null ? { priority: record.priority } : {}) } : null,
    step: record ? "name" : "type",
    until: ctx.now() + FLOW_MS,
  });
  if (record) {
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.dnsTitle, t.askRecordName, ICONS.dns),
      [[{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }]]);
    await safeAudit(ctx, "dns_edit_wait", auditResult(ctx, sent));
    return sent;
  }
  const keyboard = [
    DNS_TYPES.slice(0, 3).map((type) => ({ text: type, callback_data: callbackData("dnstype", type) })),
    DNS_TYPES.slice(3).map((type) => ({ text: type, callback_data: callbackData("dnstype", type) })),
    [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
  ];
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.addRecordBtn, t.askRecordType, ICONS.dns), keyboard);
  await safeAudit(ctx, "dns_add_wait", auditResult(ctx, sent));
  return sent;
}

async function dnsConfirmScreen(ctx, chatId, messageId, lang, flow) {
  const t = strings(lang);
  const rows = [
    [t.colType, flow.type],
    [t.colName, flow.name],
    [t.colValue, flow.content],
    [t.colProxy, flow.proxied ? t.dnsProxied : t.dnsDirect],
  ];
  const keyboard = [
    [{ text: t.confirmSaveBtn, callback_data: callbackData("flowok", flow.nonce ?? "") }],
    [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
  ];
  return render(ctx, chatId, messageId, lang,
    detailScreen(t, lang, t.dnsTitle, ICONS.dns, rows), keyboard);
}

async function dnsFlowCallback(ctx, chatId, messageId, lang, action, parsed) {
  const t = strings(lang);
  const flow = await claimFlow(ctx);
  if (!flow || flow.kind !== "dns" || ctx.now() > flow.until ||
      !(await flowAccountOk(ctx, flow)) ||
      (action === "flowok" && flow.nonce && parsed.nonce !== flow.nonce)) {
    return showError(ctx, chatId, messageId, lang, "dns_flow", new CloudflareError("not_found"));
  }
  if (action === "dnstype" && flow.step === "type") {
    flow.type = parsed.type;
    flow.step = "name";
    flow.until = ctx.now() + FLOW_MS;
    await setFlow(ctx, flow);
    return render(ctx, chatId, messageId, lang,
      titledScreen(t.dnsTitle, t.askRecordName, ICONS.dns),
      [[{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }]]);
  }
  if (action === "dnsproxy" && flow.step === "proxy") {
    flow.proxied = parsed.proxied;
    flow.step = "confirm";
    flow.until = ctx.now() + FLOW_MS;
    await setFlow(ctx, flow);
    return dnsConfirmScreen(ctx, chatId, messageId, lang, flow);
  }
  if (action === "flowok" && flow.step === "confirm" && flow.type && flow.name && flow.content) {
    await ensureCfToken(ctx);
    const record = {
      type: flow.type, name: flow.name, content: flow.content,
      proxied: PROXIABLE.includes(flow.type) ? flow.proxied === true : false,
      ttl: 1,
    };
    try {
      let undoData = null;
      if (flow.mode === "edit") {
        await ctx.cf.updateDnsRecord(flow.zoneId, flow.recordId, record);
        if (flow.orig) undoData = { kind: "dns_edit", zoneId: flow.zoneId, recordId: flow.recordId, record: flow.orig };
      } else {
        const created = await ctx.cf.createDnsRecord(flow.zoneId, record);
        if (created.id) undoData = { kind: "dns_create", zoneId: flow.zoneId, recordId: created.id };
      }
      await saveUndoOrClear(ctx, undoData);
      await refreshDnsSnapshot(ctx, flow.zoneId);
      await safeAudit(ctx, flow.mode === "edit" ? "dns_update" : "dns_create", "ok");
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(t.dnsTitle, undoData ? `${t.recordSaved}\n${t.undoHint}` : t.recordSaved, ICONS.dns),
        [...(undoData ? [[undoButton(t)]] : []), [backButton(t, callbackData("zdns"))]]);
      return sent;
    } catch (err) {
      await showWriteError(ctx, chatId, messageId, lang, "dns_save", err, callbackData("zdns"));
    }
  }
}

// -------------------------------------------------------------- storage

async function showD1Detail(ctx, chatId, messageId, lang, db) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  try {
    const detail = await ctx.cf.getD1Database(db.uuid).catch(() => db);
    await setSel(ctx, { d1uuid: db.uuid, d1name: db.name, contKind: "d1", contId: db.uuid, contName: db.name, currentFav: { kind: "d1", id: db.uuid, name: db.name } });
    const rows = [
      [t.colName, detail.name || db.name],
      [t.idLabel, { code: db.uuid }],
      [t.createdOn, detail.createdAt || "-"],
      [t.numTables, detail.numTables === null || detail.numTables === undefined ? "-" : String(detail.numTables)],
      [t.fileSize, humanSize(detail.fileSize, lang)],
    ];
    const keyboard = [
      [{ text: `🔎 ${t.sqlBtn}`, callback_data: callbackData("d1sql") }],
      [{ text: `✍️ ${t.sqlWriteBtn}`, callback_data: callbackData("d1write") }],
      [{ text: `🗑️ ${t.deleteBtn}`, callback_data: callbackData("contdel") }],
      [await favButton(ctx, t, { kind: "d1", id: db.uuid, name: db.name })],
      [backButton(t, callbackData("d1", 0))],
    ];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t.dbSingular}: ${db.name}`, ICONS.d1, rows,
        String(db.name).toLowerCase() === selfDbName(ctx) ? t.selfDbProtect : null), keyboard);
    await safeAudit(ctx, "d1_detail", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "d1_detail", err);
  }
}

const SQL_FORBIDDEN = /\b(insert|update|delete|drop|alter|create|pragma|attach|detach|replace|vacuum|reindex|truncate|grant|load_extension|readfile|writefile)\b/i;
function validSelectSql(sql) {
  const s = String(sql ?? "").trim().replace(/;\s*$/, "");
  if (!s || s.length > 2000) return null;
  if (s.includes(";")) return null; // one statement only
  if (!/^(select|with)\b/i.test(s)) return null;
  if (SQL_FORBIDDEN.test(s)) return null;
  return s;
}

async function showKvDetail(ctx, chatId, messageId, lang, ns) {
  const t = strings(lang);
  await setSel(ctx, { kvId: ns.id, kvTitle: ns.title, contKind: "kv", contId: ns.id, contName: ns.title, currentFav: { kind: "kv", id: ns.id, name: ns.title } });
  await showItemList(ctx, chatId, messageId, lang, {
    title: `${t.kvSingular}: ${ns.title}`,
    icon: ICONS.kv,
    page: 0,
    listAction: "kvkeys",
    noPagination: true,
    action: "kvkey",
    audit: "kv_keys", searchKey: "kvkeys",
    backTo: callbackData("kv", 0),
    load: () => ctx.cf.listKvKeys(ns.id),
    label: (k) => k.name,
    extraButtons: [
      [{ text: t.kvAddKeyBtn, callback_data: callbackData("kvaddkey") }],
      [{ text: `🗑️ ${t.deleteBtn}`, callback_data: callbackData("contdel") }],
      [await favButton(ctx, t, { kind: "kv", id: ns.id, name: ns.title })],
    ],
  });
}

async function showKvKey(ctx, chatId, messageId, lang, key) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  await setSel(ctx, { kvKey: key });
  try {
    const value = await ctx.cf.getKvValue(sel.kvId, key);
    const rows = [
      [t.colName, key],
      [t.idLabel, { code: sel.kvId ?? "-" }],
      [t.keyValue, truncate(value, 500)],
    ];
    const keyboard = [
      [{ text: `✏️ ${t.varEditBtn}`, callback_data: callbackData("kveditval") }],
      [{ text: `🗑️ ${t.deleteBtn}`, callback_data: callbackData("kvdel") }],
      [backButton(t, callbackData("kv", 0))],
    ];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t.keySingular}: ${key}`, ICONS.kv, rows), keyboard);
    await safeAudit(ctx, "kv_key", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "kv_key", err);
  }
}

async function showR2Detail(ctx, chatId, messageId, lang, bucket) {
  const t = strings(lang);
  await setSel(ctx, { r2bucket: bucket.name, contKind: "r2", contId: bucket.name, contName: bucket.name, currentFav: { kind: "r2", id: bucket.name, name: bucket.name } });
  await showItemList(ctx, chatId, messageId, lang, {
    title: `${t.bucketSingular}: ${bucket.name}`,
    icon: ICONS.r2,
    page: 0,
    listAction: "r2objs",
    noPagination: true,
    action: "r2obj",
    audit: "r2_objects", searchKey: "r2objs",
    backTo: callbackData("r2", 0),
    load: () => ctx.cf.listR2Objects(bucket.name),
    label: (o) => o.key,
    extraButtons: [
      [{ text: t.r2UploadBtn, callback_data: callbackData("r2upload") }],
      [{ text: `🗑️ ${t.deleteBtn}`, callback_data: callbackData("contdel") }],
      [await favButton(ctx, t, { kind: "r2", id: bucket.name, name: bucket.name })],
    ],
  });
}

async function showR2Object(ctx, chatId, messageId, lang, obj) {
  const t = strings(lang);
  await setSel(ctx, { r2key: obj.key, r2size: obj.size });
  const sel = await getSel(ctx);
  const rows = [
    [t.colName, obj.key],
    [t.bucketSingular, sel.r2bucket ?? "-"],
    [t.size, humanSize(obj.size, lang)],
  ];
  const keyboard = [
    [{ text: t.r2DownloadBtn, callback_data: callbackData("r2download") }],
    [{ text: `🗑️ ${t.deleteBtn}`, callback_data: callbackData("r2del") }],
    [backButton(t, callbackData("r2", 0))],
  ];
  const sent = await render(ctx, chatId, messageId, lang,
    detailScreen(t, lang, `${t.objectSingular}: ${obj.key}`, ICONS.r2, rows), keyboard);
  await safeAudit(ctx, "r2_object", auditResult(ctx, sent));
}

/** Two-step delete confirmations for record / KV key / R2 object. */
async function deleteFlow(ctx, chatId, messageId, lang, action) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  const conf = {
    rdel: { ask: t.recordDeleteAsk, ok: "rdelok", back: callbackData("zdns") },
    kvdel: { ask: t.keyDeleteAsk, ok: "kvdelok", back: callbackData("kv", 0) },
    r2del: { ask: t.objectDeleteAsk, ok: "r2delok", back: callbackData("r2", 0) },
  }[action];
  if (conf) {
    await armConfirm(ctx, conf.ok);
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.deleteBtn, conf.ask, "🗑️"),
      [
        [{ text: `🗑️ ${t.deleteYes}`, callback_data: callbackData(conf.ok) }],
        [backButton(t, conf.back)],
      ]);
    await safeAudit(ctx, `${action}_wait`, auditResult(ctx, sent));
    return sent;
  }
  if (!(await confirmGate(ctx, chatId, messageId, lang, action))) return;
  try {
    if (action === "rdelok") {
      const { items } = await ctx.cf.listDnsRecords(sel.zoneId).catch(() => ({ items: [] }));
      const orig = items.find((r) => r.id === sel.recordId);
      await ctx.cf.deleteDnsRecord(sel.zoneId, sel.recordId);
      const undoData = orig ? { kind: "dns_delete", zoneId: sel.zoneId,
        record: { type: orig.type, name: orig.name, content: orig.content,
          proxied: orig.proxied === true, ttl: orig.ttl ?? 1,
          ...(orig.priority != null ? { priority: orig.priority } : {}) } } : null;
      await saveUndoOrClear(ctx, undoData);
      await refreshDnsSnapshot(ctx, sel.zoneId);
      await safeAudit(ctx, "dns_delete", "ok");
      return render(ctx, chatId, messageId, lang,
        titledScreen(t.dnsTitle, undoData ? `${t.recordDeleted}\n${t.undoHint}` : t.recordDeleted, ICONS.dns),
        [...(undoData ? [[undoButton(t)]] : []), [backButton(t, callbackData("zdns"))]]);
    }
    if (action === "kvdelok") {
      let old = null, readOk = true;
      try { old = await ctx.cf.getKvValue(sel.kvId, sel.kvKey); }
      catch (e) { if (e?.kind !== "not_found") readOk = false; }
      await ctx.cf.deleteKvKey(sel.kvId, sel.kvKey);
      const undoData = readOk && typeof old === "string" && old.length <= 20000
        ? { kind: "kv_delete", nsId: sel.kvId, key: sel.kvKey, value: old } : null;
      await saveUndoOrClear(ctx, undoData);
      await safeAudit(ctx, "kv_delete", "ok");
      return render(ctx, chatId, messageId, lang,
        titledScreen(t.kv, undoData ? `${t.keyDeleted}\n${t.undoHint}` : t.keyDeleted, ICONS.kv),
        [...(undoData ? [[undoButton(t)]] : []), [backButton(t, callbackData("kv", 0))]]);
    }
    if (action === "r2delok") {
      await ctx.cf.deleteR2Object(sel.r2bucket, sel.r2key);
      await safeAudit(ctx, "r2_delete", "ok");
      return render(ctx, chatId, messageId, lang,
        titledScreen(t.r2, t.objectDeleted, ICONS.r2),
        [[backButton(t, callbackData("r2", 0))]]);
    }
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, action, err, callbackData("menu"));
  }
}

// ------------------------------------------------------- flow messages

/**
 * Owner text while a control flow is pending (worker-delete confirm,
 * DNS fields, SQL). Returns true when consumed.
 */
async function handleFlowMessage(ctx, chatId, messageId, text, lang, message = {}) {
  const flow = await claimFlow(ctx);
  if (!flow) return false;
  const t = strings(lang);
  const trimmed = text.trim();
  if (["/cancel", "لغو"].includes(normalizeCommand(text))) {
    const ok = await sendText(ctx, chatId, lang, mainMenuScreen(t), await mainMenuKeyboard(ctx, t));
    await safeAudit(ctx, "flow_cancel", auditResult(ctx, ok));
    return true;
  }
  if (ctx.now() > flow.until) {
    const note = flow.kind === "wdel" ? t.confirmExpired : t.badInput;
    const ok = await sendText(ctx, chatId, lang,
      titledScreen(t.errorTitle, note, ICONS.error), await mainMenuKeyboard(ctx, t));
    await safeAudit(ctx, `flow_${flow.kind}`, "fail:expired");
    return true;
  }
  // Guest flows are read-only search only; anything else is refused
  // even if a flow row somehow exists for the guest.
  if (ctx.isGuest && flow.kind !== "search" && flow.kind !== "gsearch") {
    const ok = await sendText(ctx, chatId, lang,
      titledScreen(t.guestTitle, t.guestBlocked, ICONS.lock),
      await mainMenuKeyboard(ctx, t));
    await safeAudit(ctx, "guest_blocked", `flow:${flow.kind}`);
    return true;
  }
  if (flow.kind === "guest_add") {
    const ownerId = await ctx.store.getOwnerId();
    const valid = /^[1-9][0-9]{4,14}$/.test(trimmed) && trimmed !== String(ownerId) &&
      Number.isSafeInteger(Number(trimmed));
    if (!valid) {
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.guestTitle, t.guestBadId, ICONS.error),
        [[backButton(t, callbackData("guest"))]]);
      await safeAudit(ctx, "guest_add", "fail:invalid");
      return true;
    }
    await ctx.store.setSetting("guest_id", trimmed);
    await ctx.store.deleteSettings(["sel_guest", "flow_guest", "confirm_guest"]);
    const ok = await sendText(ctx, chatId, lang,
      titledScreen(t.guestTitle, t.guestAdded, "👀"),
      [[backButton(t, callbackData("guest"))]]);
    await safeAudit(ctx, "guest_add", auditResult(ctx, ok));
    return true;
  }
  if (!(await flowAccountOk(ctx, flow))) {
    const ok = await sendText(ctx, chatId, lang,
      titledScreen(t.errorTitle, t.confirmExpired, ICONS.error),
      await mainMenuKeyboard(ctx, t));
    await safeAudit(ctx, `flow_${flow.kind}`, "fail:account");
    return true;
  }
  await ensureCfToken(ctx);

  if (flow.kind === "gsearch") {
    if (!trimmed) {
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.gsearchTitle, t.gsearchNone, "🔍"), await mainMenuKeyboard(ctx, t));
      await safeAudit(ctx, "gsearch", "fail:empty");
      return true;
    }
    return runGlobalSearch(ctx, chatId, lang, trimmed);
  }
  if (flow.kind === "search") {
    await ctx.store.setSetting(`search_${flow.key}${ctx.isGuest ? "_guest" : ""}`, trimmed.slice(0, 80));
    await renderList(ctx, chatId, null, lang, flow.key);
    return true;
  }
  if (flow.kind === "input") {
    return handleInputFlow(ctx, chatId, messageId, text, lang, message, flow);
  }

  if (flow.kind === "wdel") {
    if (!isConfirmWord(trimmed)) {
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.deleteWorkerBtn, t.confirmMismatch, ICONS.error),
        await mainMenuKeyboard(ctx, t));
      await safeAudit(ctx, "worker_delete", "fail:mismatch");
      return true;
    }
    if (flow.name === selfWorkerName(ctx)) {
      await safeAudit(ctx, "worker_delete", "blocked_self");
      return true;
    }
    try {
      await ctx.cf.deleteWorker(flow.name);
      await safeAudit(ctx, "worker_delete", "ok");
      await sendText(ctx, chatId, lang,
        titledScreen(t.workersTitle, t.workerDeleted, ICONS.workers),
        await mainMenuKeyboard(ctx, t));
    } catch (err) {
      await showWriteError(ctx, chatId, null, lang, "worker_delete", err, callbackData("workers", 0));
    }
    return true;
  }

  if (flow.kind === "sql") {
    const sql = validSelectSql(trimmed);
    if (!sql) {
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.sqlBtn, t.sqlRejected, ICONS.error),
        [[backButton(t, callbackData("d1", 0))]]);
      await safeAudit(ctx, "d1_query", "fail:rejected");
      return true;
    }
    try {
      const rows = await ctx.cf.queryD1(flow.uuid, sql);
      const shown = rows.slice(0, 20).map((row) => "\u200F" +
        Object.entries(row ?? {})
          .map(([k, v]) => `${k}=${truncate(String(v ?? ""), 80)}`)
          .join(" ، "),
      );
      const body = shown.length ? shown.join("\n") : t.empty;
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.sqlResult, truncate(body, 3000), ICONS.d1),
        [[backButton(t, callbackData("d1", 0))]]);
      await safeAudit(ctx, "d1_query", auditResult(ctx, ok));
    } catch (err) {
      await showWriteError(ctx, chatId, null, lang, "d1_query", err, callbackData("d1", 0));
    }
    return true;
  }

  if (flow.kind === "raw") {
    if ((await ctx.store.getSetting("raw_api")) !== "on") {
      await safeAudit(ctx, "raw_api_call", "fail:off");
      return true;
    }
    const lines = trimmed.split("\n");
    const head = (lines[0] ?? "").trim().match(/^(GET|POST|PUT|PATCH|DELETE)\s+(\/\S+)$/i);
    let body;
    let bodyOk = true;
    if (lines.length > 1 && lines.slice(1).join("").trim()) {
      try { body = JSON.parse(lines.slice(1).join("\n")); } catch { bodyOk = false; }
    }
    if (!head || !bodyOk || text.length > 4000) {
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.rawApi, t.rawDenied, ICONS.error),
        [[backButton(t, callbackData("raw"))]]);
      await safeAudit(ctx, "raw_api_call", "fail:shape");
      return true;
    }
    const method = head[1].toUpperCase();
    const path = head[2];
    const segs = canonicalSegments(path) ?? [];
    let selfHit = segs.some((seg, i) =>
      (seg === "scripts" && segs[i + 1] === selfWorkerName(ctx)) ||
      (seg === "database" && segs[i + 1] === selfDbName(ctx)));
    // D1 is addressed by UUID, not name: resolve it before deciding.
    const dbIdx = segs.indexOf("database");
    if (!selfHit && method !== "GET" && dbIdx >= 0 && segs[dbIdx + 1]) {
      try {
        const { items } = await ctx.cf.listD1Databases();
        const target = items.find((d) => d.uuid.toLowerCase() === segs[dbIdx + 1]);
        if (target && target.name.toLowerCase() === selfDbName(ctx)) selfHit = true;
      } catch { selfHit = true; /* lookup failed: fail closed */ }
    }
    // Routes name the worker in the body, not the path.
    if (!selfHit && method !== "GET" && segs.includes("routes") &&
        body && typeof body === "object" &&
        String(body.script ?? "").toLowerCase() === selfWorkerName(ctx)) {
      selfHit = true;
    }
    if (!selfHit && method !== "GET" && segs.includes("routes")) {
      try {
        const routes = await ctx.cf.listAllRoutes();
        const routeId = segs[segs.indexOf("routes") + 1];
        if (routeId && routes.some((r) =>
            r.id.toLowerCase() === routeId &&
            r.script.toLowerCase() === selfWorkerName(ctx))) selfHit = true;
        if (body && typeof body === "object" && body.pattern &&
            routes.some((r) => r.pattern === String(body.pattern) &&
              r.script.toLowerCase() === selfWorkerName(ctx))) selfHit = true;
      } catch { selfHit = true; /* lookup failed: fail closed */ }
    }
    if (method !== "GET" && selfHit) {
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.rawApi, t.selfProtect, ICONS.lock),
        [[backButton(t, callbackData("raw"))]]);
      await safeAudit(ctx, "raw_api_call", "blocked_self");
      return true;
    }
    // Zone paths carry no account: verify the zone belongs to the
    // active account before any raw call touches it.
    if (segs[0] === "zones" && segs[1]) {
      let belongs = false;
      try {
        const { items } = await ctx.cf.listZones();
        belongs = items.some((z) => z.id.toLowerCase() === segs[1]);
      } catch { belongs = false; }
      if (!belongs) {
        const ok = await sendText(ctx, chatId, lang,
          titledScreen(t.rawApi, t.rawDenied, ICONS.error),
          [[backButton(t, callbackData("raw"))]]);
        await safeAudit(ctx, "raw_api_call", "fail:zone_pin");
        return true;
      }
    }
    try {
      const result = await ctx.cf.rawRequest(method, path, body);
      const ok = await sendText(ctx, chatId, lang,
        titledScreen(t.rawResult, truncate(result, 3000), "🧪"),
        [[backButton(t, callbackData("raw"))]]);
      await safeAudit(ctx, "raw_api_call", auditResult(ctx, ok));
    } catch (err) {
      if (err && err.name === "GuardError") {
        const ok = await sendText(ctx, chatId, lang,
          titledScreen(t.rawApi, t.rawDenied, ICONS.error),
          [[backButton(t, callbackData("raw"))]]);
        await safeAudit(ctx, "raw_api_call", "fail:denied");
      } else {
        await showWriteError(ctx, chatId, null, lang, "raw_api_call", err, callbackData("raw"));
      }
    }
    return true;
  }

  if (flow.kind === "dns") {
    if (flow.step === "name") {
      if (!validDnsName(trimmed)) {
            const ok = await sendText(ctx, chatId, lang,
          titledScreen(t.dnsTitle, t.badInput, ICONS.error),
          [[backButton(t, callbackData("zdns"))]]);
        await safeAudit(ctx, "dns_flow", "fail:bad_name");
        return true;
      }
      flow.name = trimmed;
      flow.step = "content";
      flow.until = ctx.now() + FLOW_MS;
      await setFlow(ctx, flow);
      await sendText(ctx, chatId, lang,
        titledScreen(t.dnsTitle, t.askRecordContent, ICONS.dns),
        [[{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }]]);
      return true;
    }
    if (flow.step === "content") {
      if (!validDnsContent(flow.type, trimmed)) {
            const ok = await sendText(ctx, chatId, lang,
          titledScreen(t.dnsTitle, t.badInput, ICONS.error),
          [[backButton(t, callbackData("zdns"))]]);
        await safeAudit(ctx, "dns_flow", "fail:bad_content");
        return true;
      }
      flow.content = trimmed;
      flow.until = ctx.now() + FLOW_MS;
      if (PROXIABLE.includes(flow.type)) {
        flow.step = "proxy";
        await setFlow(ctx, flow);
        await sendText(ctx, chatId, lang,
          titledScreen(t.dnsTitle, t.askRecordProxy, ICONS.dns),
          [
            [{ text: `🟠 ${t.proxyOnBtn}`, callback_data: callbackData("dnsproxy", 1) }],
            [{ text: `⚪ ${t.proxyOffBtn}`, callback_data: callbackData("dnsproxy", 0) }],
            [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
          ]);
      } else {
        flow.proxied = false;
        flow.step = "confirm";
        await setFlow(ctx, flow);
        await dnsConfirmScreen(ctx, chatId, null, lang, flow);
      }
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------- extra areas
// Pages, Queues, Tunnels, Access, zone firewall rulesets, page-rule
// redirects, zone analytics, account audit log, and the opt-in raw
// API mode. Same rules as the core: index buttons, server-side
// selection, two-step deletes, write-403 template button.

const EXTRA = {
  pages: { icon: "📄", list: (cf) => cf.listPagesProjects(), del: (cf, item) => cf.deletePagesProject(item.id),
    link: (i) => linkValue(`https://${i.subdomain}`), openBtn: (t) => t.openPagesBtn,
    rows: (t, i) => [[t.colName, i.name],
      [t.linkLabel, linkValue(`https://${i.subdomain}`) ?? (i.subdomain || "-")],
      [t.createdOn, i.createdOn || "-"]] },
  queues: { icon: "📬", list: (cf) => cf.listQueues(), del: (cf, item) => cf.deleteQueue(item.id),
    rows: (t, i) => [[t.colName, i.name], [t.idLabel, { code: i.id }], [t.createdOn, i.createdOn || "-"]] },
  tunnels: { icon: "🚇", list: (cf) => cf.listTunnels(), del: (cf, item) => cf.deleteTunnel(item.id),
    rows: (t, i) => [[t.colName, i.name], [t.idLabel, { code: i.id }],
      [t.statusLabel, i.status || "-"], [t.createdOn, i.createdOn || "-"]] },
  access: { icon: "🛡️", list: (cf) => cf.listAccessApps(), del: (cf, item) => cf.deleteAccessApp(item.id),
    link: (i) => linkValue(`https://${String(i.domain ?? "").split("/")[0]}`), openBtn: (t) => t.openAccessBtn,
    rows: (t, i) => [[t.colName, i.name], [t.idLabel, { code: i.id }],
      [t.domainLabel, i.domain || "-"],
      [t.linkLabel, linkValue(`https://${String(i.domain ?? "").split("/")[0]}`) ?? "-"],
      [t.typeLabel, i.type || "-"]] },
};
const EXTRA_INDEX = { pageidx: "pages", queueidx: "queues", tunidx: "tunnels", accidx: "access" };
const CREATE_ACTION = { pages: "pagenew", queues: "qnew", tunnels: "tunnew", access: "accnew" };

async function showMore(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const keyboard = [
    [{ text: `📄 ${t.pages}`, callback_data: callbackData("pages") },
     { text: `📬 ${t.queues}`, callback_data: callbackData("queues") }],
    [{ text: `🚇 ${t.tunnels}`, callback_data: callbackData("tunnels") },
     { text: `🛡️ ${t.access}`, callback_data: callbackData("access") }],
    [{ text: `🧱 ${t.firewall}`, callback_data: callbackData("fw") },
     { text: `↪️ ${t.redirects}`, callback_data: callbackData("redir") }],
    [{ text: `📊 ${t.analytics}`, callback_data: callbackData("analytics") },
     { text: `🧾 ${t.auditLog}`, callback_data: callbackData("auditlog") }],
    [{ text: `🧪 ${t.rawApi}`, callback_data: callbackData("raw") },
     { text: `⚙️ ${t.settingsBtn}`, callback_data: callbackData("feat") }],
    [backButton(t)],
  ];
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.moreTitle, t.moreHint, "🧩"), keyboard);
  await safeAudit(ctx, "more", auditResult(ctx, sent));
}

async function showExtraList(ctx, chatId, messageId, lang, kind) {
  const t = strings(lang);
  const conf = EXTRA[kind];
  const indexAction = Object.keys(EXTRA_INDEX).find((k) => EXTRA_INDEX[k] === kind);
  await showItemList(ctx, chatId, messageId, lang, {
    title: t[kind], icon: conf.icon, page: 0,
    listAction: kind,
    noPagination: true, action: indexAction, audit: kind, searchKey: kind,
    backTo: callbackData("more"),
    load: () => conf.list(ctx.cf),
    label: (i) => i.name || i.id,
    extraButtons: CREATE_ACTION[kind]
      ? [[{ text: t.createBtn, callback_data: callbackData(CREATE_ACTION[kind]) }]]
      : undefined,
  });
}

async function showExtraDetail(ctx, chatId, messageId, lang, kind, index) {
  const t = strings(lang);
  const conf = EXTRA[kind];
  await ensureCfToken(ctx);
  try {
    const { items } = await conf.list(ctx.cf);
    const item = items[index];
    if (!item) throw new CloudflareError("not_found");
    await setSel(ctx, { extraKind: kind, extraId: item.id, extraName: item.name, currentFav: { kind, id: item.id, name: item.name || item.id } });
    const itemLink = conf.link ? conf.link(item) : null;
    const keyboard = [
      ...(itemLink ? [[{ text: `🔗 ${conf.openBtn(t)}`, url: itemLink.link }]] : []),
      ...(kind === "pages"
        ? [[{ text: `🚀 ${t.deploymentsBtn}`, callback_data: callbackData("pagedeps") }],
           [{ text: `🌐 ${t.cdomBtn}`, callback_data: callbackData("pdomains") }]]
        : []),
      [{ text: `🗑️ ${t.deleteBtn}`, callback_data: callbackData("xdel") }],
      [await favButton(ctx, t, { kind, id: item.id, name: item.name || item.id })],
      [backButton(t, callbackData(kind))],
    ];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t[`${kind}Singular`] ?? t[kind]}: ${item.name || item.id}`, conf.icon, conf.rows(t, item)), keyboard);
    await safeAudit(ctx, `${kind}_detail`, auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, `${kind}_detail`, err);
  }
}

async function extraDelete(ctx, chatId, messageId, lang, action) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  const kind = sel.extraKind;
  if (kind === "pagerule") {
    if (action === "xdel") {
      await armConfirm(ctx, "xdelok");
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(t.deleteBtn, t.genericDeleteAsk, "🗑️"),
        [
          [{ text: `🗑️ ${t.deleteYes}`, callback_data: callbackData("xdelok") }],
          [backButton(t, callbackData("redir"))],
        ]);
      await safeAudit(ctx, "redirect_delete_wait", auditResult(ctx, sent));
      return sent;
    }
    if (!(await confirmGate(ctx, chatId, messageId, lang, "xdelok"))) return;
    try {
      await ctx.cf.deletePageRule(sel.zoneId, sel.extraId);
      await safeAudit(ctx, "redirect_delete", "ok");
      return render(ctx, chatId, messageId, lang,
        titledScreen(t.redirects, t.deletedDone, "↪️"),
        [[backButton(t, callbackData("redir"))]]);
    } catch (err) {
      await showWriteError(ctx, chatId, messageId, lang, "redirect_delete", err, callbackData("redir"));
      return;
    }
  }
  if (!EXTRA[kind]) return showError(ctx, chatId, messageId, lang, action, new CloudflareError("not_found"));
  if (action === "xdel") {
    await armConfirm(ctx, "xdelok");
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.deleteBtn, `${t.itemNameLead}${truncate(sel.extraName || sel.extraId, 60)}\n${t.genericDeleteAsk}`, "🗑️"),
      [
        [{ text: `🗑️ ${t.deleteYes}`, callback_data: callbackData("xdelok") }],
        [backButton(t, callbackData(kind))],
      ]);
    await safeAudit(ctx, `${kind}_delete_wait`, auditResult(ctx, sent));
    return sent;
  }
  if (!(await confirmGate(ctx, chatId, messageId, lang, "xdelok"))) return;
  try {
    await EXTRA[kind].del(ctx.cf, { id: sel.extraId, name: sel.extraName });
    await safeAudit(ctx, `${kind}_delete`, "ok");
    return render(ctx, chatId, messageId, lang,
      titledScreen(t[kind], t.deletedDone, EXTRA[kind].icon),
      [[backButton(t, callbackData(kind))]]);
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, `${kind}_delete`, err, callbackData(kind));
  }
}

async function needZone(ctx, chatId, messageId, lang) {
  const sel = await getSel(ctx);
  if (sel.zoneId) return sel;
  const t = strings(lang);
  await render(ctx, chatId, messageId, lang,
    titledScreen(t.zonesTitle, t.needZone, ICONS.zones),
    [[{ text: `${ICONS.zones} ${t.zones}`, callback_data: callbackData("zones", 0) }], [backButton(t, callbackData("more"))]]);
  return null;
}

async function showFirewall(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const sel = await needZone(ctx, chatId, messageId, lang);
  if (!sel) return;
  await showItemList(ctx, chatId, messageId, lang, {
    title: `${t.firewall}: ${sel.zoneName ?? ""}`, icon: "🧱", page: 0,
    listAction: "fw",
    noPagination: true, action: "fwrs", audit: "firewall",
    backTo: callbackData("more"),
    load: () => ctx.cf.listZoneRulesets(sel.zoneId),
    label: (r) => `${r.name} (${r.phase})`,
    extraButtons: [[{ text: t.fwNewBtn, callback_data: callbackData("fwnew") }]],
  });
}

async function showRuleset(ctx, chatId, messageId, lang, index) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  try {
    const { items } = await ctx.cf.listZoneRulesets(sel.zoneId);
    const rs = items[index];
    if (!rs) throw new CloudflareError("not_found");
    const detail = await ctx.cf.getZoneRuleset(sel.zoneId, rs.id);
    await setSel(ctx, { rulesetId: rs.id, rulesetName: rs.name });
    const keyboard = detail.rules.slice(0, 10).map((rule, i) => [
      {
        text: `${rule.enabled ? "✅" : "⏸️"} ${truncate(rule.description || rule.action, 34)}`,
        callback_data: callbackData("fwrule", i),
      },
    ]);
    keyboard.push([backButton(t, callbackData("fw"))]);
    const rows = [
      [t.colName, detail.name],
      [t.phaseLabel, detail.phase],
      ...detail.rules.slice(0, 10).map((rule, i) => [
        `${i + 1}. ${rule.action}`,
        `${rule.enabled ? t.on : t.off} — ${truncate(rule.expression, 80)}`,
      ]),
    ];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t.firewall}: ${detail.name}`, "🧱", rows), keyboard);
    await safeAudit(ctx, "firewall_ruleset", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "firewall_ruleset", err);
  }
}

async function showRule(ctx, chatId, messageId, lang, index) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  try {
    const detail = await ctx.cf.getZoneRuleset(sel.zoneId, sel.rulesetId);
    const rule = detail.rules[index];
    if (!rule) throw new CloudflareError("not_found");
    await setSel(ctx, { ruleId: rule.id, ruleEnabled: rule.enabled, ruleName: rule.description || rule.action });
    const rows = [
      [t.actionLabel, rule.action],
      [t.statusLabel, rule.enabled ? t.on : t.off],
      [t.expressionLabel, truncate(rule.expression, 200)],
    ];
    const keyboard = [
      [{ text: `✏️ ${t.fwEditBtn}`, callback_data: callbackData("fwedit") }],
      [{ text: `🔀 ${t.toggleBtn}`, callback_data: callbackData("fwtoggle") }],
      [{ text: `🗑️ ${t.fwDeleteBtn}`, callback_data: callbackData("fwdel") }],
      [backButton(t, callbackData("fw"))],
    ];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t.firewall}: ${rule.description || rule.action}`, "🧱", rows), keyboard);
    await safeAudit(ctx, "firewall_rule", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "firewall_rule", err);
  }
}

/** Two-step firewall-rule delete: confirm button, bound to target+account. */
async function firewallDelete(ctx, chatId, messageId, lang, action) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  if (!sel.zoneId || !sel.rulesetId || !sel.ruleId) {
    return showError(ctx, chatId, messageId, lang, "firewall_delete", new CloudflareError("not_found"));
  }
  if (action === "fwdel") {
    await armConfirm(ctx, "fwdelok");
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(`${t.firewall}: ${truncate(sel.ruleName ?? "", 60)}`, t.fwDeleteAsk, "🗑️"),
      [
        [{ text: `🗑️ ${t.deleteYes}`, callback_data: callbackData("fwdelok") }],
        [backButton(t, callbackData("fw"))],
      ]);
    await safeAudit(ctx, "firewall_delete_wait", auditResult(ctx, sent));
    return sent;
  }
  if (!(await confirmGate(ctx, chatId, messageId, lang, "fwdelok"))) return;
  try {
    await ctx.cf.deleteZoneRule(sel.zoneId, sel.rulesetId, sel.ruleId);
    await safeAudit(ctx, "firewall_delete", "ok");
    return showFirewall(ctx, chatId, messageId, lang);
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, "firewall_delete", err, callbackData("fw"));
  }
}

// ------------------------------------------------------- custom domains
// Worker custom domains (PUT /workers/domains) and Pages custom
// domains (POST .../domains). Add flow: pick a zone from the list,
// then send only the subdomain (@ = apex). Delete is two-step and
// bound to target+account like every other delete.

async function customDomainItems(ctx, kind, target) {
  if (kind === "pages") {
    const domains = await ctx.cf.listPagesDomains(target);
    return domains.map((d) => ({ id: d.name, hostname: d.name, status: d.status }));
  }
  const domains = await ctx.cf.listWorkerDomains();
  return domains.filter((d) => d.service === target)
    .map((d) => ({ id: d.id, hostname: d.hostname, status: "" }));
}

function customDomainTarget(sel, kind) {
  return kind === "pages"
    ? (sel.extraKind === "pages" ? sel.extraName || sel.extraId : "")
    : sel.worker;
}

async function showCustomDomains(ctx, chatId, messageId, lang, kind) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  const target = customDomainTarget(sel, kind);
  if (!target) return showError(ctx, chatId, messageId, lang, "cdom_list", new CloudflareError("not_found"));
  const isSelf = kind === "worker" && target === selfWorkerName(ctx);
  try {
    const items = (await customDomainItems(ctx, kind, target)).slice(0, 50);
    await setSel(ctx, { cdomKind: kind, cdomTarget: target });
    const keyboard = items.map((d, i) => [
      { text: `🌐 ${truncate(d.hostname, 34)}`,
        callback_data: isSelf ? callbackData("wdomains")
          : callbackData(kind === "pages" ? "pdomdel" : "wdomdel", i) },
    ]);
    if (!isSelf) {
      keyboard.push([{ text: t.cdomAddBtn, callback_data: callbackData(kind === "pages" ? "pdomadd" : "wdomadd") }]);
    }
    keyboard.push([backButton(t, kind === "pages" ? callbackData("pages") : callbackData("workers", 0))]);
    const rows = items.length
      ? items.map((d, i) => [`${i + 1}.`, d.status ? `${d.hostname} (${d.status})` : d.hostname])
      : [[t.cdomBtn, "-"]];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t.cdomBtn}: ${target}`, "🌐", rows,
        isSelf ? t.selfProtect : t.cdomHint),
      keyboard);
    await safeAudit(ctx, "cdom_list", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "cdom_list", err);
  }
}

async function pickCustomDomainZone(ctx, chatId, messageId, lang, kind) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  const target = customDomainTarget(sel, kind);
  if (!target || (kind === "worker" && target === selfWorkerName(ctx))) {
    return showError(ctx, chatId, messageId, lang, "cdom_add", new CloudflareError("not_found"));
  }
  try {
    const { items } = await ctx.cf.listZones();
    const zones = items.filter((z) => isZoneId(z.id)).slice(0, 50);
    if (!zones.length) {
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(t.cdomBtn, t.cdomNoZone, "🌐"),
        [[backButton(t, callbackData(kind === "pages" ? "pdomains" : "wdomains"))]]);
      await safeAudit(ctx, "cdom_add", auditResult(ctx, sent));
      return sent;
    }
    const keyboard = zones.map((z, i) => [
      { text: `${ICONS.zones} ${truncate(z.name, 34)}`,
        callback_data: callbackData(kind === "pages" ? "pdomzone" : "wdomzone", i) },
    ]);
    keyboard.push([backButton(t, callbackData(kind === "pages" ? "pdomains" : "wdomains"))]);
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.cdomAddBtn, t.cdomPickZone, "🌐"), keyboard);
    await safeAudit(ctx, "cdom_pick_zone", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "cdom_add", err);
  }
}

async function startCustomDomainFlow(ctx, chatId, messageId, lang, kind, index) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  const target = customDomainTarget(sel, kind);
  if (!target || (kind === "worker" && target === selfWorkerName(ctx))) {
    return showError(ctx, chatId, messageId, lang, "cdom_add", new CloudflareError("not_found"));
  }
  try {
    const { items } = await ctx.cf.listZones();
    const zone = items.filter((z) => isZoneId(z.id))[index];
    if (!zone) throw new CloudflareError("not_found");
    await inputFlow(ctx, "cdom_add", "sub",
      { kind, target, zoneId: zone.id.toLowerCase(), zoneName: zone.name.toLowerCase() });
    const sent = await askScreen(ctx, chatId, messageId, lang,
      t.cdomAddBtn, "🌐", t.cdomAskSub(zone.name.toLowerCase()));
    await safeAudit(ctx, "cdom_add_wait", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "cdom_add", err);
  }
}

async function customDomainDelete(ctx, chatId, messageId, lang, kind, index) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  const target = customDomainTarget(sel, kind);
  if (!target || (kind === "worker" && target === selfWorkerName(ctx))) {
    return showError(ctx, chatId, messageId, lang, "cdom_delete", new CloudflareError("not_found"));
  }
  try {
    const items = (await customDomainItems(ctx, kind, target)).slice(0, 50);
    const item = items[index];
    if (!item) throw new CloudflareError("not_found");
    await setSel(ctx, { cdomKind: kind, cdomTarget: target, cdomId: item.id, cdomHost: item.hostname });
    await armConfirm(ctx, kind === "pages" ? "pdomdelok" : "wdomdelok");
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(`${t.cdomBtn}: ${item.hostname}`, t.cdomDeleteAsk, "🗑️"),
      [
        [{ text: `🗑️ ${t.deleteYes}`, callback_data: callbackData(kind === "pages" ? "pdomdelok" : "wdomdelok") }],
        [backButton(t, callbackData(kind === "pages" ? "pdomains" : "wdomains"))],
      ]);
    await safeAudit(ctx, "cdom_delete_wait", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "cdom_delete", err);
  }
}

async function customDomainDeleteOk(ctx, chatId, messageId, lang, kind) {
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  if (!(await confirmGate(ctx, chatId, messageId, lang, kind === "pages" ? "pdomdelok" : "wdomdelok"))) return;
  try {
    if (kind === "pages") await ctx.cf.deletePagesDomain(sel.cdomTarget, sel.cdomId);
    else await ctx.cf.deleteWorkerDomain(sel.cdomId);
    await safeAudit(ctx, "cdom_delete", "ok");
    return showCustomDomains(ctx, chatId, messageId, lang, kind);
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, "cdom_delete", err,
      callbackData(kind === "pages" ? "pdomains" : "wdomains"));
  }
}

async function showRedirects(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const sel = await needZone(ctx, chatId, messageId, lang);
  if (!sel) return;
  await showItemList(ctx, chatId, messageId, lang, {
    title: `${t.redirects}: ${sel.zoneName ?? ""}`, icon: "↪️", page: 0,
    listAction: "redir",
    noPagination: true, action: "rediridx", audit: "redirects",
    backTo: callbackData("more"),
    load: () => ctx.cf.listPageRules(sel.zoneId),
    label: (r) => `${r.target} (${r.status})`,
    extraButtons: [[{ text: t.redirNewBtn, callback_data: callbackData("redirnew") }]],
  });
}

async function showRedirectDetail(ctx, chatId, messageId, lang, index) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  try {
    const { items } = await ctx.cf.listPageRules(sel.zoneId);
    const rule = items[index];
    if (!rule) throw new CloudflareError("not_found");
    await setSel(ctx, { extraKind: "pagerule", extraId: rule.id, extraName: rule.target, pageRuleStatus: rule.status });
    const rows = [
      [t.colName, rule.target],
      [t.colValue, rule.forwardUrl || "-"],
      [t.statusLabel, rule.status],
      [t.actionLabel, rule.actions || "-"],
    ];
    const keyboard = [
      [{ text: `✏️ ${t.redirEditBtn}`, callback_data: callbackData("rediredit") }],
      [{ text: `🔀 ${t.toggleBtn}`, callback_data: callbackData("redirtoggle") }],
      [{ text: `🗑️ ${t.deleteBtn}`, callback_data: callbackData("xdel") }],
      [backButton(t, callbackData("redir"))],
    ];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t.redirects}: ${rule.target}`, "↪️", rows), keyboard);
    await safeAudit(ctx, "redirect_detail", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "redirect_detail", err);
  }
}

async function showAnalytics(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const sel = await needZone(ctx, chatId, messageId, lang);
  if (!sel) return;
  await ensureCfToken(ctx);
  try {
    const a = await ctx.cf.zoneAnalytics(sel.zoneId);
    const fmt = (v) => (v === null || v === undefined ? t.unavailable : String(v));
    const rows = [
      [t.requestsLabel, fmt(a.requests)],
      [t.bandwidthLabel, fmt(a.bandwidth)],
      [t.threatsLabel, fmt(a.threats)],
      [t.uniquesLabel, fmt(a.uniques)],
    ];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t.analytics}: ${sel.zoneName ?? ""}`, "📊", rows),
      [[backButton(t, callbackData("more"))]]);
    await safeAudit(ctx, "analytics", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "analytics", err);
  }
}

async function showAuditLog(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  try {
    const { items } = await ctx.cf.listAuditLogs();
    const rows = items.length
      ? items.map((a, i) => [`${i + 1}. ${a.action}`, `${a.actor} — ${formatDate(a.when, lang)}`])
      : [[t.colName, t.empty]];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, t.auditLog, "🧾", rows),
      [[backButton(t, callbackData("more"))]]);
    await safeAudit(ctx, "audit_log", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "audit_log", err);
  }
}

async function showRawPage(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const on = (await ctx.store.getSetting("raw_api")) === "on";
  const keyboard = on
    ? [
        [{ text: `▶️ ${t.rawApi}`, callback_data: callbackData("rawgo") }],
        [{ text: `⏸️ ${t.rawOffBtn}`, callback_data: callbackData("rawoff") }],
        [backButton(t, callbackData("more"))],
      ]
    : [
        [{ text: `🧪 ${t.rawOnBtn}`, callback_data: callbackData("rawon") }],
        [backButton(t, callbackData("more"))],
      ];
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.rawApi, `${t.rawHint}\n${t.statusLabel}: ${on ? t.on : t.off}`, "🧪"), keyboard);
  await safeAudit(ctx, "raw_page", auditResult(ctx, sent));
}

// ------------------------------------------------------- worker editing
// Variables/secrets/code/routes. CAB's own worker is fully blocked
// here (edit, upload, vars, secrets, routes) so the bot cannot break
// or hijack itself. Binding updates always send the FULL preserved
// binding set; secrets go through the dedicated secrets endpoints.

const MAX_UPLOAD_CODE_BYTES = 2 * 1024 * 1024;
const MAX_R2_UPLOAD_BYTES = 10 * 1024 * 1024;
const MAX_R2_DOWNLOAD_BYTES = 20 * 1024 * 1024;
const VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const WORKER_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;

function selfDbName(ctx) {
  return (ctx.env.CAB_DB_NAME || "cab-db").trim().toLowerCase();
}

async function inputFlow(ctx, purpose, step, data = {}) {
  return setFlow(ctx, { kind: "input", purpose, step, data, until: ctx.now() + FLOW_MS });
}

async function askScreen(ctx, chatId, messageId, lang, title, icon, body, extra = []) {
  const t = strings(lang);
  return render(ctx, chatId, messageId, lang, titledScreen(title, body, icon), [
    ...extra,
    [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
  ]);
}

async function doneScreen(ctx, chatId, messageId, lang, title, icon, body, backTo) {
  const t = strings(lang);
  return render(ctx, chatId, messageId, lang, titledScreen(title, body, icon),
    [[backButton(t, backTo)]]);
}

async function blockedSelf(ctx, chatId, messageId, lang, name, audit) {
  const t = strings(lang);
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(`${t.workerSingular}: ${name}`, t.selfProtect, ICONS.lock),
    [[backButton(t, callbackData("workers", 0))]]);
  await safeAudit(ctx, audit, "blocked_self");
  return sent;
}

async function workerEditAction(ctx, chatId, messageId, lang, action) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  if (action === "wnew") {
    await inputFlow(ctx, "new_worker", "name");
    const sent = await askScreen(ctx, chatId, messageId, lang,
      t.newWorkerBtn, ICONS.workers, t.newWorkerAskName);
    await safeAudit(ctx, "worker_create_wait", auditResult(ctx, sent));
    return sent;
  }
  const sel = await getSel(ctx);
  const name = sel.worker;
  if (!name) return showError(ctx, chatId, messageId, lang, action, new CloudflareError("not_found"));
  if (name === selfWorkerName(ctx)) return blockedSelf(ctx, chatId, messageId, lang, name, "worker_edit");
  try {
    if (action === "wedit") {
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(`${t.editWorkerBtn}: ${name}`, t.tapHint, "✏️"),
        [
          [{ text: `🔑 ${t.varsBtn}`, callback_data: callbackData("wvars") }],
          [{ text: `⬆️ ${t.uploadCodeBtn}`, callback_data: callbackData("wupload") }],
          [{ text: `🧭 ${t.routesBtn}`, callback_data: callbackData("wroutes") }],
          [backButton(t, callbackData("workers", 0))],
        ]);
      await safeAudit(ctx, "worker_edit_page", auditResult(ctx, sent));
      return sent;
    }
    if (action === "wvars") return showWorkerVars(ctx, chatId, messageId, lang, name);
    if (action === "wvaradd") {
      await inputFlow(ctx, "var_add", "name", { worker: name });
      return askScreen(ctx, chatId, messageId, lang, t.varAddBtn, "🔑", t.askVarName);
    }
    if (action === "wsecadd") {
      await inputFlow(ctx, "secret_add", "name", { worker: name });
      return askScreen(ctx, chatId, messageId, lang, t.secretAddBtn, "🔑", t.askSecretName);
    }
    if (action === "wvaredit") {
      await inputFlow(ctx, "var_edit", "value", { worker: name, varName: sel.varName });
      return askScreen(ctx, chatId, messageId, lang,
        `${t.varEditBtn}: ${sel.varName}`, "✏️", t.askVarValue);
    }
    if (action === "wvardel" || action === "wsecdel") {
      const isSecret = action === "wsecdel";
      await armConfirm(ctx, isSecret ? "wsecdelok" : "wvardelok");
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(`${isSecret ? t.secretVar : t.plainVar}: ${sel.varName}`,
          isSecret ? t.secretDeleteAsk : t.varDeleteAsk, "🗑️"),
        [
          [{ text: `🗑️ ${t.deleteYes}`, callback_data: callbackData(isSecret ? "wsecdelok" : "wvardelok") }],
          [backButton(t, callbackData("wvars"))],
        ]);
      await safeAudit(ctx, isSecret ? "worker_secret_delete_wait" : "worker_var_delete_wait",
        auditResult(ctx, sent));
      return sent;
    }
    if (action === "wvardelok") {
      if (!(await confirmGate(ctx, chatId, messageId, lang, "wvardelok"))) return;
      const oldVar = await mutatePlainVar(ctx, name, sel.varName, null);
      await saveUndo(ctx, { kind: "var", worker: name, varName: sel.varName, value: oldVar });
      await safeAudit(ctx, "worker_var_delete", "ok");
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(t.varsBtn, `${t.varDeleted}\n${t.undoHint}`, "🔑"),
        [[undoButton(t)], [backButton(t, callbackData("wvars"))]]);
      return sent;
    }
    if (action === "wsecdelok") {
      if (!(await confirmGate(ctx, chatId, messageId, lang, "wsecdelok"))) return;
      await ctx.cf.deleteWorkerSecret(name, sel.varName);
      await safeAudit(ctx, "worker_secret_delete", "ok");
      return showWorkerVars(ctx, chatId, messageId, lang, name);
    }
    if (action === "wupload") {
      const upFlow = await inputFlow(ctx, "upload_code", "confirm", { worker: name });
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(`${t.uploadCodeBtn}: ${name}`, t.uploadConfirm, "⬆️"),
        [
          [{ text: t.confirmSaveBtn, callback_data: callbackData("fok", upFlow.nonce) }],
          [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
        ]);
      await safeAudit(ctx, "worker_upload_wait", auditResult(ctx, sent));
      return sent;
    }
    if (action === "wroutes") return showWorkerRoutes(ctx, chatId, messageId, lang, name);
    if (action === "wrouteadd") {
      await inputFlow(ctx, "route_add", "pattern", { worker: name });
      return askScreen(ctx, chatId, messageId, lang, t.routeAddBtn, "🧭", t.askRoute);
    }
    if (action === "wroutedelok") {
      if (!(await confirmGate(ctx, chatId, messageId, lang, "wroutedelok"))) return;
      await ctx.cf.deleteWorkerRoute(sel.routeId);
      await safeAudit(ctx, "worker_route_delete", "ok");
      return showWorkerRoutes(ctx, chatId, messageId, lang, name);
    }
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, `worker_${action}`, err, callbackData("wedit"));
  }
}

async function showWorkerVars(ctx, chatId, messageId, lang, name) {
  const t = strings(lang);
  const settings = await ctx.cf.getWorkerSettings(name);
  await setSel(ctx, { bindingCount: settings.bindings.length });
  const vars = settings.bindings.filter((b) => b.type === "plain_text");
  const secrets = settings.bindings.filter((b) => b.type === "secret_text");
  const others = settings.bindings.filter(
    (b) => b.type !== "plain_text" && b.type !== "secret_text");
  const rows = [
    ...vars.map((b) => [`${t.plainVar}: ${b.name}`, truncate(b.text ?? "", 80) || "-"]),
    ...secrets.map((b) => [`${t.secretVar}: ${b.name}`, "••••••"]),
    ...others.map((b) => [bindingTypeLabel(t, b.type), b.name]),
  ];
  if (!rows.length) rows.push([t.colName, t.empty]);
  const keyboard = [
    ...vars.slice(0, 25).map((b, i) => [{ text: `✏️ ${truncate(b.name, 34)}`, callback_data: callbackData("wvari", i) }]),
    ...secrets.slice(0, 25).map((b, i) => [{ text: `🔒 ${truncate(b.name, 34)}`, callback_data: callbackData("wseci", i) }]),
    [{ text: t.varAddBtn, callback_data: callbackData("wvaradd") }],
    [{ text: t.secretAddBtn, callback_data: callbackData("wsecadd") }],
    [backButton(t, callbackData("wedit"))],
  ];
  const sent = await render(ctx, chatId, messageId, lang,
    detailScreen(t, lang, `${t.varsBtn}: ${name}`, "🔑", rows, t.secretNote), keyboard);
  await safeAudit(ctx, "worker_vars", auditResult(ctx, sent));
  return sent;
}

async function workerEditIndex(ctx, chatId, messageId, lang, action, index) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  const name = sel.worker;
  if (!name) return showError(ctx, chatId, messageId, lang, action, new CloudflareError("not_found"));
  if (name === selfWorkerName(ctx)) return blockedSelf(ctx, chatId, messageId, lang, name, "worker_edit");
  try {
    if (action === "wroutei") {
      const routes = await ctx.cf.listRoutesForWorker(name);
      const route = routes[index];
      if (!route) throw new CloudflareError("not_found");
      await setSel(ctx, { routeId: route.id });
      await armConfirm(ctx, "wroutedelok");
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(`${t.routesBtn}: ${route.pattern}`, t.routeDeleteAsk, "🗑️"),
        [
          [{ text: `🗑️ ${t.deleteYes}`, callback_data: callbackData("wroutedelok") }],
          [backButton(t, callbackData("wroutes"))],
        ]);
      await safeAudit(ctx, "worker_route_delete_wait", auditResult(ctx, sent));
      return sent;
    }
    const settings = await ctx.cf.getWorkerSettings(name);
    const isSecret = action === "wseci";
    const list = settings.bindings.filter(
      (b) => b.type === (isSecret ? "secret_text" : "plain_text"));
    const item = list[index];
    if (!item) throw new CloudflareError("not_found");
    await setSel(ctx, { varName: item.name });
    const rows = isSecret
      ? [[t.secretVar, item.name], [t.colValue, "••••••"]]
      : [[t.plainVar, item.name], [t.colValue, item.text ?? "-"]];
    const keyboard = [
      ...(isSecret ? [] : [[{ text: `✏️ ${t.varEditBtn}`, callback_data: callbackData("wvaredit") }]]),
      [{ text: `🗑️ ${t.deleteBtn}`, callback_data: callbackData(isSecret ? "wsecdel" : "wvardel") }],
      [backButton(t, callbackData("wvars"))],
    ];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${isSecret ? t.secretVar : t.plainVar}: ${item.name}`, "🔑",
        rows, isSecret ? t.secretNote : null), keyboard);
    await safeAudit(ctx, isSecret ? "worker_secret_detail" : "worker_var_detail",
      auditResult(ctx, sent));
    return sent;
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, `worker_${action}`, err, callbackData("wedit"));
  }
}

async function showWorkerRoutes(ctx, chatId, messageId, lang, name) {
  const t = strings(lang);
  const routes = await ctx.cf.listRoutesForWorker(name);
  const rows = routes.length
    ? routes.map((r, i) => [`${i + 1}. ${t.routes}`, r.pattern])
    : [[t.routes, t.empty]];
  const keyboard = [
    ...routes.slice(0, 25).map((r, i) => [
      { text: `🗑️ ${truncate(r.pattern, 34)}`, callback_data: callbackData("wroutei", i) },
    ]),
    [{ text: t.routeAddBtn, callback_data: callbackData("wrouteadd") }],
    [backButton(t, callbackData("wedit"))],
  ];
  const sent = await render(ctx, chatId, messageId, lang,
    detailScreen(t, lang, `${t.routesBtn}: ${name}`, "🧭", rows), keyboard);
  await safeAudit(ctx, "worker_routes", auditResult(ctx, sent));
  return sent;
}

/**
 * Add/edit/delete ONE plain variable. The PATCH replaces the whole
 * binding set, so the full current set is read first and sent back
 * with only that variable changed — D1/KV/R2/DO/service bindings and
 * secrets (name-only entries) are preserved. An empty read right
 * after the vars screen showed bindings is treated as suspect
 * (known Cloudflare settings-read flakiness) and refused.
 */
async function mutatePlainVar(ctx, worker, varName, value, opts = {}) {
  let raw = await ctx.cf.getWorkerBindingsRaw(worker);
  const again = await ctx.cf.getWorkerBindingsRaw(worker);
  if (again.length > raw.length) raw = again;
  const sel = await getSel(ctx);
  const knownCount = sel.worker === worker ? Number(sel.bindingCount) : NaN;
  if (Number.isFinite(knownCount) && knownCount > 0 && raw.length < knownCount) {
    throw new CloudflareError("generic");
  }
  // An empty read is suspect (known settings-read flakiness): only
  // trust it when the vars screen just showed this worker has none.
  if (!raw.length && knownCount !== 0 && !opts.allowEmpty) {
    throw new CloudflareError("generic");
  }
  const prev = raw.find((b) => b && b.type === "plain_text" && b.name === varName);
  const next = raw.filter((b) => !(b && b.type === "plain_text" && b.name === varName));
  if (value !== null) next.push({ type: "plain_text", name: varName, text: value });
  await ctx.cf.patchWorkerBindings(worker, next);
  if (sel.worker === worker) await setSel(ctx, { bindingCount: next.length });
  // Previous plain value (null = was absent) for the undo snapshot.
  // Secrets are never read here: only plain_text bindings carry text.
  return prev ? String(prev.text ?? "") : null;
}

// ------------------------------------------------- generic input flows

async function flowConfirm(ctx, chatId, messageId, lang, nonce = "") {
  const t = strings(lang);
  const flow = await claimFlow(ctx);
  if (!flow || flow.kind !== "input" ||
      !["confirm", "file_confirm"].includes(flow.step) || ctx.now() > flow.until ||
      !(await flowAccountOk(ctx, flow)) ||
      (flow.nonce && nonce !== flow.nonce)) {
    return showError(ctx, chatId, messageId, lang, "flow_confirm", new CloudflareError("not_found"));
  }
  await ensureCfToken(ctx);
  const d = flow.data ?? {};
  try {
    if (flow.purpose === "upload_code" || flow.purpose === "new_worker") {
      if (flow.step === "file_confirm") {
        return deployCodeFile(ctx, chatId, messageId, lang, flow);
      }
      flow.step = "file";
      flow.until = ctx.now() + FLOW_MS;
      await setFlow(ctx, flow);
      return askScreen(ctx, chatId, messageId, lang,
        `${t.uploadCodeBtn}: ${d.worker}`, "⬆️", t.uploadAsk);
    }
    if (flow.purpose === "sql_write") {
      await ctx.cf.queryD1(d.uuid, d.sql);
      await safeAudit(ctx, "d1_write_query", "ok");
      return doneScreen(ctx, chatId, messageId, lang, t.sqlWriteBtn, ICONS.d1,
        t.sqlDone, callbackData("d1", 0));
    }
  } catch (err) {
    await setFlow(ctx, null);
    await showWriteError(ctx, chatId, messageId, lang, "flow_confirm", err, callbackData("menu"));
  }
}

function validCreateName(kind, name) {
  if (!name || name.length > 64 || /[\r\n]/.test(name)) return false;
  if (kind === "pages") return /^[a-z0-9][a-z0-9-]{0,57}$/.test(name);
  if (kind === "r2" || kind === "queue") return /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(name);
  return true;
}

async function startCreateFlow(ctx, chatId, messageId, lang, action) {
  const t = strings(lang);
  const kind = { pagenew: "pages", d1new: "d1", kvnew: "kv", r2new: "r2", qnew: "queue", tunnew: "tunnel", accnew: "access" }[action];
  const title = { pages: t.pages, d1: t.d1, kv: t.kv, r2: t.r2, queue: t.queues, tunnel: t.tunnels, access: t.access }[kind];
  await inputFlow(ctx, "create", "name", { kind });
  const sent = await askScreen(ctx, chatId, messageId, lang, title, "➕",
    kind === "access" ? `${t.accessNote}\n${t.askName}`
      : kind === "pages" ? t.pagesCreateAskName : t.askName);
  await safeAudit(ctx, `${kind}_create_wait`, auditResult(ctx, sent));
  return sent;
}

async function startContainerDelete(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const sel = await getSel(ctx);
  if (!sel.contKind || !sel.contName) {
    return showError(ctx, chatId, messageId, lang, "container_delete", new CloudflareError("not_found"));
  }
  if (sel.contKind === "d1" && String(sel.contName).toLowerCase() === selfDbName(ctx)) {
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(`${t.dbSingular}: ${sel.contName}`, t.selfDbProtect, ICONS.lock),
      [[backButton(t, callbackData("d1", 0))]]);
    await safeAudit(ctx, "d1_delete", "blocked_self");
    return sent;
  }
  await setFlow(ctx, {
    kind: "input", purpose: "cont_delete", step: "typed",
    data: { kind: sel.contKind, id: sel.contId, name: sel.contName },
    until: ctx.now() + CONFIRM_MS,
  });
  const sent = await askScreen(ctx, chatId, messageId, lang,
    `${t.deleteBtn}: ${sel.contName}`, "🗑️", t.deleteTypeName);
  await safeAudit(ctx, `${sel.contKind}_delete_wait`, auditResult(ctx, sent));
  return sent;
}

async function storageAction(ctx, chatId, messageId, lang, action) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  const need = { kvaddkey: sel.kvId, kveditval: sel.kvId && sel.kvKey, r2upload: sel.r2bucket,
    r2download: sel.r2bucket && sel.r2key, d1write: sel.d1uuid }[action];
  if (!need) return showError(ctx, chatId, messageId, lang, action, new CloudflareError("not_found"));
  try {
    if (action === "kvaddkey") {
      await inputFlow(ctx, "kv_put", "key", { nsId: sel.kvId });
      return askScreen(ctx, chatId, messageId, lang, t.kvAddKeyBtn, ICONS.kv, t.askKeyName);
    }
    if (action === "kveditval") {
      await inputFlow(ctx, "kv_put", "value", { nsId: sel.kvId, key: sel.kvKey });
      return askScreen(ctx, chatId, messageId, lang,
        `${t.varEditBtn}: ${sel.kvKey}`, "✏️", t.askKeyValue);
    }
    if (action === "r2upload") {
      await inputFlow(ctx, "r2_upload", "file", { bucket: sel.r2bucket });
      return askScreen(ctx, chatId, messageId, lang, t.r2UploadBtn, ICONS.r2, t.r2UploadAsk);
    }
    if (action === "r2download") {
      if (!Number.isFinite(Number(sel.r2size)) || sel.r2size === null ||
          Number(sel.r2size) > MAX_R2_DOWNLOAD_BYTES) {
        const sent = await render(ctx, chatId, messageId, lang,
          titledScreen(`${t.objectSingular}: ${sel.r2key}`, t.r2TooBig, ICONS.error),
          [[backButton(t, callbackData("r2", 0))]]);
        await safeAudit(ctx, "r2_download", "too_big");
        return sent;
      }
      const bytes = await ctx.cf.getR2Object(sel.r2bucket, sel.r2key);
      if (bytes.byteLength > MAX_R2_DOWNLOAD_BYTES) {
        await safeAudit(ctx, "r2_download", "too_big");
        return doneScreen(ctx, chatId, messageId, lang, t.r2DownloadBtn, ICONS.error,
          t.r2TooBig, callbackData("r2", 0));
      }
      const filename = safeFilename(String(sel.r2key).split("/").pop() || "file");
      const ok = await ctx.tg.sendDocument(chatId, filename, bytes, t.fileSent);
      await safeAudit(ctx, "r2_download", ok ? "ok" : "send_failed");
      if (!ok) {
        return doneScreen(ctx, chatId, messageId, lang, t.r2DownloadBtn, ICONS.error,
          t.errGeneric, callbackData("r2", 0));
      }
      return showR2Detail(ctx, chatId, messageId, lang, { name: sel.r2bucket });
    }
    if (action === "d1write") {
      if (String(sel.d1name ?? "").toLowerCase() === selfDbName(ctx)) {
        return doneScreen(ctx, chatId, messageId, lang, t.sqlWriteBtn, ICONS.lock, t.selfDbProtect, callbackData("d1", 0));
      }
      await inputFlow(ctx, "sql_write", "sql", { uuid: sel.d1uuid });
      return askScreen(ctx, chatId, messageId, lang, t.sqlWriteBtn, ICONS.d1, t.askSqlWrite);
    }
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, action, err, callbackData("storage"));
  }
}

const SQL_WRITE_RE = /^(insert|update|delete|create|drop|replace|alter)\b/i;
function validWriteSql(sql) {
  const s = String(sql ?? "").trim().replace(/;\s*$/, "");
  if (!s || s.length > 2000 || s.includes(";")) return null;
  return SQL_WRITE_RE.test(s) ? s : null;
}

async function confirmReminder(ctx, chatId, lang, t, flow = null) {
  if (flow) await setFlow(ctx, flow); // claimed earlier; put it back
  const ok = await sendText(ctx, chatId, lang,
    titledScreen(t.errorTitle, t.confirmPending, ICONS.error),
    [
      [{ text: t.confirmSaveBtn, callback_data: callbackData("fok", flow?.nonce ?? "") }],
      [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
    ]);
  await safeAudit(ctx, "flow_confirm_pending", auditResult(ctx, ok));
  return true;
}

async function handleInputFlow(ctx, chatId, messageId, text, lang, message, flow) {
  const t = strings(lang);
  const trimmed = text.trim();
  const d = flow.data ?? {};
  const fail = async (title, icon, body, audit, backTo = callbackData("menu")) => {
    const ok = await sendText(ctx, chatId, lang, titledScreen(title, body, icon),
      [[backButton(t, backTo)]]);
    await safeAudit(ctx, audit, "fail:invalid");
    return true;
  };
  const advance = async (step, data, title, icon, body) => {
    await inputFlow(ctx, flow.purpose, step, data);
    await sendText(ctx, chatId, lang, titledScreen(title, body, icon),
      [[{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }]]);
    return true;
  };
  try {
    switch (flow.purpose) {
      case "var_add":
      case "secret_add": {
        const isSecret = flow.purpose === "secret_add";
        if (flow.step === "name") {
          if (!VAR_NAME_RE.test(trimmed)) {
            return fail(t.varsBtn, ICONS.error, t.badInput, isSecret ? "worker_secret_add" : "worker_var_add", callbackData("wvars"));
          }
          let existing;
          try {
            existing = (await ctx.cf.getWorkerSettings(d.worker))
              .bindings.find((b) => b.name === trimmed);
          } catch {
            return fail(t.varsBtn, ICONS.error, t.errGeneric,
              isSecret ? "worker_secret_add" : "worker_var_add", callbackData("wvars"));
          }
          if (existing) {
            return fail(t.varsBtn, ICONS.error,
              existing.type === "secret_text" ? t.secretExists : t.varNameTaken,
              isSecret ? "worker_secret_add" : "worker_var_add", callbackData("wvars"));
          }
          return advance("value", { ...d, varName: trimmed },
            `${isSecret ? t.secretAddBtn : t.varAddBtn}: ${trimmed}`, "🔑",
            isSecret ? t.askSecretValue : t.askVarValue);
        }
        if (isSecret) {
          const deleted = await ctx.tg.deleteMessage(chatId, messageId);
          if (!trimmed) return fail(t.varsBtn, ICONS.error, t.badInput, "worker_secret_add", callbackData("wvars"));
          // Recheck right before writing: a secret created in the
          // meantime must never be silently overwritten.
          let clash;
          try {
            clash = (await ctx.cf.getWorkerSettings(d.worker))
              .bindings.find((b) => b.name === d.varName);
          } catch {
            return fail(t.varsBtn, ICONS.error, t.errGeneric, "worker_secret_add", callbackData("wvars"));
          }
          if (clash) return fail(t.varsBtn, ICONS.error, t.secretExists, "worker_secret_add", callbackData("wvars"));
          await ctx.cf.putWorkerSecret(d.worker, d.varName, trimmed);
          await safeAudit(ctx, "worker_secret_add", "ok");
          await sendText(ctx, chatId, lang,
            titledScreen(t.varsBtn, deleted ? t.secretSaved : t.secretSavedDeleteFailed, "🔑"),
            [[backButton(t, callbackData("wvars"))]]);
          return true;
        }
        const oldVar = await mutatePlainVar(ctx, d.worker, d.varName, trimmed);
        await saveUndo(ctx, { kind: "var", worker: d.worker, varName: d.varName, value: oldVar });
        await safeAudit(ctx, "worker_var_add", "ok");
        await sendText(ctx, chatId, lang, titledScreen(t.varsBtn, `${t.varSaved}\n${t.undoHint}`, "🔑"),
          [[undoButton(t)], [backButton(t, callbackData("wvars"))]]);
        return true;
      }
      case "var_edit": {
        const oldVar = await mutatePlainVar(ctx, d.worker, d.varName, trimmed);
        await saveUndo(ctx, { kind: "var", worker: d.worker, varName: d.varName, value: oldVar });
        await safeAudit(ctx, "worker_var_edit", "ok");
        await sendText(ctx, chatId, lang, titledScreen(t.varsBtn, `${t.varSaved}\n${t.undoHint}`, "🔑"),
          [[undoButton(t)], [backButton(t, callbackData("wvars"))]]);
        return true;
      }
      case "new_worker": {
        if (flow.step === "name") {
          if (!WORKER_NAME_RE.test(trimmed) || trimmed === selfWorkerName(ctx)) {
            return fail(t.newWorkerBtn, ICONS.error, t.badInput, "worker_create", callbackData("workers", 0));
          }
          const existing = await ctx.cf.listWorkers().catch(() => []);
          if (existing.some((w) => String(w.id).toLowerCase() === trimmed.toLowerCase())) {
            return fail(t.newWorkerBtn, ICONS.error, t.badInput, "worker_create", callbackData("workers", 0));
          }
          const nwFlow = await inputFlow(ctx, "new_worker", "confirm", { worker: trimmed });
          await sendText(ctx, chatId, lang,
            titledScreen(`${t.newWorkerBtn}: ${trimmed}`, t.newWorkerConfirm, "➕"),
            [
              [{ text: t.confirmSaveBtn, callback_data: callbackData("fok", nwFlow.nonce) }],
              [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
            ]);
          return true;
        }
        if (flow.step !== "file") return confirmReminder(ctx, chatId, lang, t, flow);
        return handleCodeFile(ctx, chatId, messageId, lang, message, d.worker, true);
      }
      case "upload_code":
        if (flow.step !== "file") return confirmReminder(ctx, chatId, lang, t, flow);
        return handleCodeFile(ctx, chatId, messageId, lang, message, d.worker, false);
      case "route_add": {
        if (!/^[A-Za-z0-9.*_-]+(\/[^\s]*)?$/.test(trimmed) || trimmed.length > 200) {
          return fail(t.routesBtn, ICONS.error, t.badInput, "worker_route_add", callbackData("wroutes"));
        }
        let allRoutes;
        try { allRoutes = await ctx.cf.listAllRoutes(); }
        catch {
          return fail(t.routesBtn, ICONS.error, t.errGeneric,
            "worker_route_add", callbackData("wroutes"));
        }
        const clash = allRoutes.find((r) => r.pattern === trimmed && r.script !== d.worker);
        if (clash) {
          return fail(t.routesBtn, ICONS.error,
            t.routeTaken(clash.script || "?"), "worker_route_add", callbackData("wroutes"));
        }
        await ctx.cf.createWorkerRoute(trimmed, d.worker);
        await safeAudit(ctx, "worker_route_add", "ok");
        await sendText(ctx, chatId, lang, titledScreen(t.routesBtn, t.routeSaved, "🧭"),
          [[backButton(t, callbackData("wroutes"))]]);
        return true;
      }
      case "create": {
        if (flow.step === "name") {
          if (!validCreateName(d.kind, trimmed)) {
            return fail(t.createBtn, ICONS.error,
              d.kind === "pages" ? t.pagesBadName : t.badInput, `${d.kind}_create`,
              d.kind === "pages" ? callbackData("pages") : callbackData("menu"));
          }
          if (d.kind === "pages") {
            return advance("branch", { ...d, name: trimmed }, t.pages, "📄",
              t.pagesCreateAskBranch);
          }
          if (d.kind === "access") {
            return advance("domain", { ...d, name: trimmed }, t.access, "🛡️", t.askAccessDomain);
          }
            if (d.kind === "d1") await ctx.cf.createD1Database(trimmed);
          else if (d.kind === "kv") await ctx.cf.createKvNamespace(trimmed);
          else if (d.kind === "r2") await ctx.cf.createR2Bucket(trimmed);
          else if (d.kind === "queue") await ctx.cf.createQueue(trimmed);
          else if (d.kind === "tunnel") await ctx.cf.createTunnel(trimmed);
          await safeAudit(ctx, `${d.kind}_create`, "ok");
          await sendText(ctx, chatId, lang, titledScreen(t.createBtn, t.createdDone, "➕"),
            [[backButton(t)]]);
          return true;
        }
        if (d.kind === "pages") {
          if (!/^[A-Za-z0-9][A-Za-z0-9._\/-]{0,99}$/.test(trimmed) || trimmed.includes("..")) {
            return fail(t.pages, ICONS.error, t.pagesBadBranch, "pages_create", callbackData("pages"));
          }
          try {
            const project = await ctx.cf.createPagesProject(d.name, trimmed);
            await safeAudit(ctx, "pages_create", "ok");
            await sendText(ctx, chatId, lang,
              titledScreen(t.pages, `${t.pagesCreated}\n${project.subdomain ? `\u200Fhttps://${project.subdomain}` : ""}`, "📄"),
              [[backButton(t, callbackData("pages"))]]);
          } catch (err) {
            if (!["invalid", "generic", "not_found"].includes(err?.kind)) {
              await showWriteError(ctx, chatId, null, lang, "pages_create", err, callbackData("pages"));
            } else {
              const ok = await sendText(ctx, chatId, lang,
                titledScreen(t.pages, t.pagesCreateFailed + apiErrorDetail(t, err), ICONS.error),
                [[backButton(t, callbackData("pages"))]]);
              await safeAudit(ctx, "pages_create", ok ? `fail:${err?.kind ?? "generic"}` : "fail:send_failed");
            }
          }
          return true;
        }
        if (!validDnsName(trimmed)) {
          return fail(t.access, ICONS.error, t.badInput, "access_create", callbackData("access"));
        }
        await ctx.cf.createAccessApp(d.name, trimmed);
        await safeAudit(ctx, "access_create", "ok");
        await sendText(ctx, chatId, lang,
          titledScreen(t.access, `${t.createdDone}\n${t.accessNote}`, "🛡️"),
          [[backButton(t, callbackData("access"))]]);
        return true;
      }
      case "zone_add": {
        const name = normalizeZoneName(trimmed);
        if (!name) {
          return fail(t.addZoneBtn, ICONS.error, t.zoneBadName, "zone_create", callbackData("zones", 0));
        }
        try {
          const existing = await ctx.cf.listZones().catch(() => null);
          if (existing?.items?.some((z) => String(z.name).toLowerCase() === name)) {
            const ok = await sendText(ctx, chatId, lang,
              titledScreen(t.addZoneBtn, t.zoneExists, ICONS.zones),
              [[backButton(t, callbackData("zones", 0))]]);
            await safeAudit(ctx, "zone_create", ok ? "fail:exists" : "fail:exists_send_failed");
            return true;
          }
          const zone = await ctx.cf.createZone(name);
          await safeAudit(ctx, "zone_create", "ok");
          const rows = [
            [t.domainLabel, { code: zone.name }],
            [t.zoneStatus, zone.status === "active" ? t.zoneActive : t.zonePending],
            [t.nameServers, zone.nameServers.length
              ? zone.nameServers.map((ns) => ({ code: ns })) : "-"],
          ];
          const keyboard = [
            ...(isZoneId(zone.id)
              ? [[{ text: `${ICONS.zones} ${zone.name}`, callback_data: callbackData("zone", zone.id.toLowerCase()) }]]
              : []),
            [backButton(t, callbackData("zones", 0))],
          ];
          await sendText(ctx, chatId, lang,
            detailScreen(t, lang, t.addZoneBtn.replace(/^➕\s*/u, ""), ICONS.zones, rows, t.zoneAddedNote),
            keyboard);
          return true;
        } catch (err) {
          const codes = Array.isArray(err?.codes) ? err.codes : [];
          if (err?.kind === "permission" || err?.kind === "auth_invalid") {
            await showWriteError(ctx, chatId, null, lang, "zone_create", err, callbackData("zones", 0));
            return true;
          }
          const body = err?.kind === "other_account" || codes.includes(1097) ? t.zoneOtherAccount
            : err?.kind === "already_exists" || codes.includes(1061) ? t.zoneExists
            : err?.kind === "plan_limit" ? t.errPlanLimit
            : err?.kind === "invalid" ? t.zoneBadName
            : t.zoneAddFailed;
          const ok = await sendText(ctx, chatId, lang,
            titledScreen(t.addZoneBtn, body + apiErrorDetail(t, err), ICONS.error),
            [[backButton(t, callbackData("zones", 0))]]);
          await safeAudit(ctx, "zone_create",
            ok ? `fail:${codes[0] ?? err?.kind ?? "generic"}` : "fail:send_failed");
          return true;
        }
      }
      case "zone_delete": {
        if (!isConfirmWord(trimmed)) {
          const ok = await sendText(ctx, chatId, lang,
            titledScreen(t.zoneDeleteBtn, t.confirmMismatch, ICONS.error),
            [[backButton(t, callbackData("zones", 0))]]);
          await safeAudit(ctx, "zone_delete", "fail:mismatch");
          return true;
        }
        try {
          await ctx.cf.deleteZone(d.zoneId);
        } catch (err) {
          await showWriteError(ctx, chatId, null, lang, "zone_delete", err, callbackData("zones", 0));
          return true;
        }
        await safeAudit(ctx, "zone_delete", "ok");
        await sendText(ctx, chatId, lang,
          titledScreen(t.zoneDeleteBtn, t.zoneDeleted, "🗑️"),
          [[backButton(t, callbackData("zones", 0))]]);
        return true;
      }
      case "cdom_add": {
        const sub = trimmed.toLowerCase();
        const validSub = sub === "@" ||
          (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(sub) &&
            sub.length <= 63);
        if (!validSub) {
          return fail(t.cdomBtn, ICONS.error, t.cdomBadSub, "cdom_add",
            callbackData(d.kind === "pages" ? "pdomains" : "wdomains"));
        }
        const hostname = sub === "@" ? d.zoneName : `${sub}.${d.zoneName}`;
        try {
          if (d.kind === "pages") await ctx.cf.addPagesDomain(d.target, hostname);
          else await ctx.cf.attachWorkerDomain(hostname, d.target, d.zoneId);
        } catch (err) {
          if (!["invalid", "generic", "not_found"].includes(err?.kind)) {
            await showWriteError(ctx, chatId, null, lang, "cdom_add", err,
              callbackData(d.kind === "pages" ? "pdomains" : "wdomains"));
          } else {
            const ok = await sendText(ctx, chatId, lang,
              titledScreen(t.cdomBtn, t.cdomAddFailed + apiErrorDetail(t, err), ICONS.error),
              [[backButton(t, callbackData(d.kind === "pages" ? "pdomains" : "wdomains"))]]);
            await safeAudit(ctx, "cdom_add", ok ? `fail:${err?.kind ?? "generic"}` : "fail:send_failed");
          }
          return true;
        }
        await safeAudit(ctx, "cdom_add", "ok");
        await sendText(ctx, chatId, lang,
          titledScreen(t.cdomBtn, `${t.cdomAdded}\n\u200Fhttps://${hostname}`, "🌐"),
          [[backButton(t, callbackData(d.kind === "pages" ? "pdomains" : "wdomains"))]]);
        return true;
      }
      case "cont_delete": {
        if (!isConfirmWord(trimmed)) {
          const ok = await sendText(ctx, chatId, lang,
            titledScreen(t.deleteBtn, t.confirmMismatch, ICONS.error),
            [[backButton(t)]]);
          await safeAudit(ctx, `${d.kind}_delete`, "fail:mismatch");
          return true;
        }
        if (d.kind === "d1" && String(d.name).toLowerCase() === selfDbName(ctx)) {
          await safeAudit(ctx, "d1_delete", "blocked_self");
          return true;
        }
        if (d.kind === "d1") await ctx.cf.deleteD1Database(d.id);
        else if (d.kind === "kv") await ctx.cf.deleteKvNamespace(d.id);
        else if (d.kind === "r2") await ctx.cf.deleteR2Bucket(d.id);
        await safeAudit(ctx, `${d.kind}_delete`, "ok");
        await sendText(ctx, chatId, lang, titledScreen(t.deleteBtn, t.deletedDone, "🗑️"),
          [[backButton(t)]]);
        return true;
      }
      case "kv_put": {
        if (flow.step === "key") {
          if (!trimmed || trimmed.length > 512) {
            return fail(t.kv, ICONS.error, t.badInput, "kv_put", callbackData("kv", 0));
          }
          return advance("value", { ...d, key: trimmed },
            `${t.kvAddKeyBtn}: ${trimmed}`, ICONS.kv, t.askKeyValue);
        }
        if (text.length > 100000) {
          return fail(t.kv, ICONS.error, t.fileTooBig, "kv_put", callbackData("kv", 0));
        }
        let oldKv = null, kvReadOk = true;
        try { oldKv = await ctx.cf.getKvValue(d.nsId, d.key); }
        catch (e) { if (e?.kind !== "not_found") kvReadOk = false; }
        await ctx.cf.putKvValue(d.nsId, d.key, text);
        const kvUndo = kvReadOk && (oldKv === null ||
          (typeof oldKv === "string" && oldKv.length <= 20000))
          ? { kind: "kv_put", nsId: d.nsId, key: d.key, value: oldKv } : null;
        await saveUndoOrClear(ctx, kvUndo);
        await safeAudit(ctx, "kv_put", "ok");
        await sendText(ctx, chatId, lang,
          titledScreen(t.kv, kvUndo ? `${t.keySaved}\n${t.undoHint}` : t.keySaved, ICONS.kv),
          [...(kvUndo ? [[undoButton(t)]] : []), [backButton(t, callbackData("kv", 0))]]);
        return true;
      }
      case "r2_upload":
        return handleR2File(ctx, chatId, messageId, lang, message, d.bucket);
      case "restore":
        return handleRestoreFile(ctx, chatId, messageId, lang, message);
      case "sql_write": {
        if (flow.step === "confirm") return confirmReminder(ctx, chatId, lang, t, flow);
        const sql = validWriteSql(trimmed);
        if (!sql) return fail(t.sqlWriteBtn, ICONS.error, t.sqlRejected, "d1_write_query", callbackData("d1", 0));
        const sqlFlow = await inputFlow(ctx, "sql_write", "confirm", { ...d, sql });
        await sendText(ctx, chatId, lang,
          titledScreen(t.sqlWriteBtn, `${t.sqlWriteConfirm}\n\u200F${truncate(sql, 1900)}`, "⚠️"),
          [
            [{ text: t.confirmSaveBtn, callback_data: callbackData("fok", sqlFlow.nonce) }],
            [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
          ]);
        return true;
      }
      case "fw_rule": {
        if (flow.step === "action") return confirmReminder(ctx, chatId, lang, t, flow);
        if (!trimmed || trimmed.length > 1000 || /[\r\n]/.test(trimmed)) {
          return fail(t.firewall, ICONS.error, t.badInput, "firewall_rule_save", callbackData("fw"));
        }
        await inputFlow(ctx, "fw_rule", "action", { ...d, expression: trimmed });
        const actions = ["block", "challenge", "js_challenge", "managed_challenge", "log"];
        await sendText(ctx, chatId, lang,
          titledScreen(t.firewall, `${t.askAction}\n\u200F${truncate(trimmed, 500)}`, "🧱"),
          [
            ...actions.map((a) => [{ text: a, callback_data: callbackData("fwaction", a) }]),
            [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
          ]);
        return true;
      }
      case "redir": {
        if (flow.step === "status") return confirmReminder(ctx, chatId, lang, t, flow);
        if (flow.step === "source") {
          if (!/^[A-Za-z0-9.*_-]+(\/[^\s]*)?$/.test(trimmed) || trimmed.length > 300) {
            return fail(t.redirects, ICONS.error, t.badInput, "redirect_save", callbackData("redir"));
          }
          return advance("dest", { ...d, source: trimmed }, t.redirects, "↪️", t.askRedirDest);
        }
        let destOk = /^https?:\/\/[^\s]+$/.test(trimmed) && trimmed.length <= 1000;
        if (destOk) {
          try {
            const u = new URL(trimmed.replace("$1", "x").replace("$2", "x"));
            destOk = !u.username && !u.password;
          } catch { destOk = false; }
        }
        if (!destOk) {
          return fail(t.redirects, ICONS.error, t.badInput, "redirect_save", callbackData("redir"));
        }
        await inputFlow(ctx, "redir", "status", { ...d, dest: trimmed });
        await sendText(ctx, chatId, lang,
          titledScreen(t.redirects,
            `${t.askRedirStatus}\n\u200F${truncate(d.source ?? "", 200)} -> ${truncate(trimmed, 300)}`, "↪️"),
          [
            [{ text: "301", callback_data: callbackData("redirstatus", 301) },
             { text: "302", callback_data: callbackData("redirstatus", 302) }],
            [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
          ]);
        return true;
      }
      default:
        return false;
    }
  } catch (err) {
    await showWriteError(ctx, chatId, null, lang, `flow_${flow.purpose}`, err, callbackData("menu"));
    return true;
  }
}

async function handleCodeFile(ctx, chatId, messageId, lang, message, worker, isNew) {
  const t = strings(lang);
  const doc = message.document;
  const bad = async (body, audit = "worker_upload") => {
    await sendText(ctx, chatId, lang,
      titledScreen(`${t.uploadCodeBtn}: ${worker}`, body, ICONS.error),
      [[backButton(t, callbackData("workers", 0))]]);
    await safeAudit(ctx, audit, "fail:file");
    return true;
  };
  if (worker.toLowerCase() === selfWorkerName(ctx)) {
    await safeAudit(ctx, "worker_upload", "blocked_self");
    return true;
  }
  if (!doc || !/\.(js|mjs)$/i.test(String(doc.file_name ?? ""))) return bad(t.badFile);
  if (!Number.isFinite(Number(doc.file_size)) || Number(doc.file_size) > MAX_UPLOAD_CODE_BYTES) {
    return bad(t.fileTooBig);
  }
  const bytes = await ctx.tg.downloadFile(doc.file_id, MAX_UPLOAD_CODE_BYTES);
  if (!bytes || bytes.byteLength > MAX_UPLOAD_CODE_BYTES) return bad(t.badFile);
  let code;
  try {
    code = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return bad(t.badFile);
  }
  if (!code.trim()) return bad(t.badFile);
  // Confirm AFTER seeing the actual file: name + size + target.
  const flow = await setFlow(ctx, {
    kind: "input", purpose: isNew ? "new_worker" : "upload_code",
    step: "file_confirm",
    data: { worker, fileId: doc.file_id, fileName: String(doc.file_name).slice(0, 120),
      size: bytes.byteLength },
    until: ctx.now() + CONFIRM_MS,
  });
  const ok = await sendText(ctx, chatId, lang,
    titledScreen(`${t.uploadCodeBtn}: ${worker}`,
      t.uploadFileConfirm(flow.data.fileName, humanSize(bytes.byteLength, lang), worker), "⬆️"),
    [
      [{ text: t.confirmSaveBtn, callback_data: callbackData("fok", flow.nonce) }],
      [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
    ]);
  await safeAudit(ctx, "worker_upload_wait", auditResult(ctx, ok));
  return true;
}

async function deployCodeFile(ctx, chatId, messageId, lang, flow) {
  const t = strings(lang);
  const d = flow.data ?? {};
  const worker = String(d.worker ?? "");
  const isNew = flow.purpose === "new_worker";
  const bad = async (body, audit = "worker_upload") => {
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(`${t.uploadCodeBtn}: ${worker}`, body, ICONS.error),
      [[backButton(t, callbackData("workers", 0))]]);
    await safeAudit(ctx, audit, "fail:file");
    return sent;
  };
  if (!worker || worker.toLowerCase() === selfWorkerName(ctx)) {
    await safeAudit(ctx, "worker_upload", "blocked_self");
    return bad(t.selfProtect);
  }
  const bytes = await ctx.tg.downloadFile(d.fileId, MAX_UPLOAD_CODE_BYTES);
  if (!bytes || bytes.byteLength > MAX_UPLOAD_CODE_BYTES) return bad(t.badFile);
  let code;
  try {
    code = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return bad(t.badFile);
  }
  if (!code.trim()) return bad(t.badFile);
  let compatibilityDate;
  let keepBindings;
  let compatibilityFlags;
  let keepAssets = false;
  if (!isNew) {
    let settings;
    try { settings = await ctx.cf.getWorkerSettings(worker); }
    catch { return bad(t.badInput); }
    if (!settings.compatibilityDate) return bad(t.badInput);
    const sel = await getSel(ctx);
    if (sel.worker === worker && Number(sel.bindingCount) > 0 &&
        settings.bindings.length < Number(sel.bindingCount)) {
      return bad(t.badInput);
    }
    compatibilityDate = settings.compatibilityDate;
    compatibilityFlags = settings.compatibilityFlags;
    const types = new Set(settings.bindings.map((b) => b.type).filter(Boolean));
    types.add("secret_text");
    keepBindings = [...types];
    keepAssets = types.has("assets");
  } else {
    // Fail closed: a "new" worker that already exists (created in
    // the meantime, or the earlier list check failed) must not be
    // overwritten with its bindings dropped.
    let existing;
    try { existing = await ctx.cf.listWorkers(); }
    catch { return bad(t.badInput); }
    if (existing.some((w) => w.id.toLowerCase() === worker.toLowerCase())) {
      return bad(t.badInput, "worker_create");
    }
    compatibilityDate = new Date(ctx.now()).toISOString().slice(0, 10);
  }
  await ctx.cf.uploadWorkerScript(worker, code,
    { compatibilityDate, keepBindings, compatibilityFlags, keepAssets });
  await safeAudit(ctx, isNew ? "worker_create" : "worker_upload", "ok");
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(`${t.workerSingular}: ${worker}`, t.uploadDone, "⬆️"),
    [[backButton(t, callbackData("workers", 0))]]);
  return sent;
}

async function handleR2File(ctx, chatId, messageId, lang, message, bucket) {
  const t = strings(lang);
  const doc = message.document;
  const bad = async (body) => {
    await setFlow(ctx, null);
    await sendText(ctx, chatId, lang, titledScreen(t.r2UploadBtn, body, ICONS.error),
      [[backButton(t, callbackData("r2", 0))]]);
    await safeAudit(ctx, "r2_upload", "fail:file");
    return true;
  };
  if (!doc || !doc.file_name) return bad(t.badFile);
  if (Number(doc.file_size) > MAX_R2_UPLOAD_BYTES) return bad(t.fileTooBig);
  const bytes = await ctx.tg.downloadFile(doc.file_id);
  if (!bytes || bytes.byteLength > MAX_R2_UPLOAD_BYTES) return bad(t.badFile);
  const key = String(doc.file_name).split("/").pop().slice(0, 200);
  await setFlow(ctx, null);
  await ctx.cf.putR2Object(bucket, key, bytes);
  await safeAudit(ctx, "r2_upload", "ok");
  await sendText(ctx, chatId, lang,
    titledScreen(`${t.bucketSingular}: ${bucket}`, t.r2Uploaded, "⬆️"),
    [[backButton(t, callbackData("r2", 0))]]);
  return true;
}

// ------------------------------------------------------- pages deploys

async function showPagesDeployments(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const sel = await getSel(ctx);
  await showItemList(ctx, chatId, messageId, lang, {
    title: `${t.deploymentsBtn}: ${sel.extraName ?? ""}`, icon: "🚀", page: 0,
    listAction: "pagedeps",
    noPagination: true, action: "depidx", audit: "pages_deployments", searchKey: "pagedeps",
    backTo: callbackData("pages"),
    load: () => ctx.cf.listPagesDeployments(sel.extraName),
    label: (d) => `${d.environment || "-"} ${formatDate(d.createdOn, lang)}`,
  });
}

async function showDeploymentDetail(ctx, chatId, messageId, lang, index) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  try {
    const { items } = await ctx.cf.listPagesDeployments(sel.extraName);
    const dep = items[index];
    if (!dep) throw new CloudflareError("not_found");
    await setSel(ctx, { depId: dep.id });
    const depLink = linkValue(dep.url);
    const rows = [
      [t.statusLabel, dep.status || "-"],
      [t.typeLabel, dep.environment || "-"],
      [t.linkLabel, depLink ?? (dep.url || "-")],
      [t.idLabel, { code: dep.id }],
      [t.createdOn, dep.createdOn || "-"],
    ];
    const keyboard = [
      ...(depLink ? [[{ text: `🔗 ${t.openDeploymentBtn}`, url: depLink.link }]] : []),
      [{ text: `🗑️ ${t.deleteBtn}`, callback_data: callbackData("depdel") }],
      [backButton(t, callbackData("pagedeps"))],
    ];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t.deploymentSingular}: ${sel.extraName}`, "🚀", rows), keyboard);
    await safeAudit(ctx, "pages_deployment_detail", auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "pages_deployment_detail", err);
  }
}

async function deploymentDelete(ctx, chatId, messageId, lang, action) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  if (action === "depdel") {
    await armConfirm(ctx, "depdelok");
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.deploymentSingular, t.depDeleteAsk, "🗑️"),
      [
        [{ text: `🗑️ ${t.deleteYes}`, callback_data: callbackData("depdelok") }],
        [backButton(t, callbackData("pagedeps"))],
      ]);
    await safeAudit(ctx, "pages_deployment_delete_wait", auditResult(ctx, sent));
    return sent;
  }
  if (!(await confirmGate(ctx, chatId, messageId, lang, "depdelok"))) return;
  try {
    await ctx.cf.deletePagesDeployment(sel.extraName, sel.depId);
    await safeAudit(ctx, "pages_deployment_delete", "ok");
    return doneScreen(ctx, chatId, messageId, lang, t.deploymentsBtn, "🚀",
      t.deletedDone, callbackData("pagedeps"));
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, "pages_deployment_delete", err,
      callbackData("pagedeps"));
  }
}

// ---------------------------------------------- firewall / redirect edit

async function startRuleFlow(ctx, chatId, messageId, lang, action) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  if (!sel.zoneId) return needZone(ctx, chatId, messageId, lang);
  try {
    if (action === "fwnew") {
      const { items } = await ctx.cf.listZoneRulesets(sel.zoneId);
      const custom = items.find((r) => r.phase === "http_request_firewall_custom");
      await inputFlow(ctx, "fw_rule", "expression",
        { zoneId: sel.zoneId, rulesetId: custom?.id ?? null, mode: "create" });
      return askScreen(ctx, chatId, messageId, lang, t.fwNewBtn, "🧱", t.askExpression);
    }
    if (action === "fwedit") {
      await inputFlow(ctx, "fw_rule", "expression",
        { zoneId: sel.zoneId, rulesetId: sel.rulesetId, ruleId: sel.ruleId, mode: "edit" });
      return askScreen(ctx, chatId, messageId, lang, t.fwEditBtn, "🧱", t.askExpression);
    }
    if (action === "redirnew") {
      await inputFlow(ctx, "redir", "source", { zoneId: sel.zoneId, mode: "create" });
      return askScreen(ctx, chatId, messageId, lang, t.redirNewBtn, "↪️", t.askRedirSource);
    }
    await inputFlow(ctx, "redir", "source",
      { zoneId: sel.zoneId, ruleId: sel.extraId, mode: "edit" });
    return askScreen(ctx, chatId, messageId, lang, t.redirEditBtn, "↪️", t.askRedirSource);
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, action, err, callbackData("more"));
  }
}

async function ruleFlowCallback(ctx, chatId, messageId, lang, parsed) {
  const t = strings(lang);
  const flow = await claimFlow(ctx);
  if (!flow || flow.kind !== "input" || ctx.now() > flow.until ||
      !(await flowAccountOk(ctx, flow))) {
    return showError(ctx, chatId, messageId, lang, "rule_flow", new CloudflareError("not_found"));
  }
  await ensureCfToken(ctx);
  const d = flow.data ?? {};
  try {
    if (parsed.action === "fwaction" && flow.purpose === "fw_rule" && flow.step === "action" && d.expression) {
      const rule = {
        action: parsed.fwAction, expression: d.expression,
        description: "CAB", enabled: true,
      };
      if (d.mode === "edit") await ctx.cf.updateZoneRule(d.zoneId, d.rulesetId, d.ruleId, rule);
      else if (d.rulesetId) await ctx.cf.createZoneRule(d.zoneId, d.rulesetId, rule);
      else await ctx.cf.createZoneRulesetWithRule(d.zoneId, rule);
      await safeAudit(ctx, d.mode === "edit" ? "firewall_rule_update" : "firewall_rule_create", "ok");
      return doneScreen(ctx, chatId, messageId, lang, t.firewall, "🧱",
        t.ruleSaved, callbackData("fw"));
    }
    if (parsed.action === "redirstatus" && flow.purpose === "redir" && flow.step === "status" && d.source && d.dest) {
      if (d.mode === "edit") {
        await ctx.cf.updatePageRule(d.zoneId, d.ruleId, d.source, d.dest, parsed.statusCode);
      } else {
        await ctx.cf.createPageRule(d.zoneId, d.source, d.dest, parsed.statusCode);
      }
      await safeAudit(ctx, d.mode === "edit" ? "redirect_update" : "redirect_create", "ok");
      return doneScreen(ctx, chatId, messageId, lang, t.redirects, "↪️",
        t.redirSaved, callbackData("redir"));
    }
    await setFlow(ctx, null);
    return showError(ctx, chatId, messageId, lang, "rule_flow", new CloudflareError("not_found"));
  } catch (err) {
    await setFlow(ctx, null);
    await showWriteError(ctx, chatId, messageId, lang, "rule_save", err, callbackData("more"));
  }
}

// ------------------------------------------------------- zone settings

const ZONE_TOGGLES = [
  ["always_use_https", "setAlwaysHttps"],
  ["http3", "setHttp3"],
  ["brotli", "setBrotli"],
  ["rocket_loader", "setRocket"],
];

async function zoneSettingsAction(ctx, chatId, messageId, lang, parsed) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  const sel = await getSel(ctx);
  if (!sel.zoneId) return needZone(ctx, chatId, messageId, lang);
  try {
    if (parsed.action === "zset") {
      const current = await ctx.cf.getZoneSetting(sel.zoneId, parsed.setting);
      await ctx.cf.setZoneSetting(sel.zoneId, parsed.setting, current === "on" ? "off" : "on");
      await safeAudit(ctx, "zone_setting", "ok");
    } else if (parsed.action === "ztls") {
      await ctx.cf.setZoneSetting(sel.zoneId, "min_tls_version", parsed.mode);
      await safeAudit(ctx, "zone_setting_tls", "ok");
    }
    const values = {};
    await Promise.all([...ZONE_TOGGLES.map(([id]) => id), "min_tls_version"].map(async (id) => {
      values[id] = await ctx.cf.getZoneSetting(sel.zoneId, id).catch(() => "");
    }));
    const rows = [
      ...ZONE_TOGGLES.map(([id, label]) => [t[label], values[id] === "on" ? t.on : t.off]),
      [t.setMinTls, values.min_tls_version || "-"],
    ];
    const keyboard = [
      ...ZONE_TOGGLES.map(([id, label]) => [
        { text: `🔀 ${t[label]}: ${values[id] === "on" ? t.on : t.off}`,
          callback_data: callbackData("zset", id) },
      ]),
      ["1.0", "1.1", "1.2", "1.3"].map((v) => ({
        text: `${values.min_tls_version === v ? "✅" : "🔒"} TLS ${v}`,
        callback_data: callbackData("ztls", v),
      })),
      [backButton(t, callbackData("zone", sel.zoneId))],
    ];
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, `${t.zoneSettingsTitle}: ${sel.zoneName ?? ""}`, "⚙️", rows),
      keyboard);
    await safeAudit(ctx, "zone_settings", auditResult(ctx, sent));
    return sent;
  } catch (err) {
    await showWriteError(ctx, chatId, messageId, lang, "zone_settings", err,
      callbackData("zone", sel.zoneId));
  }
}

// ------------------------------------------------- search / favorites
// Global search, favorites, history, undo, usage chart, DNS-change
// watch, read-only guest and update check. Same rules as the core:
// owner-only (guest read-only), index buttons with server-side
// resolution, no secrets in snapshots, fa/en, Persian direction.

const FAV_KINDS = ["worker", "zone", "d1", "kv", "r2", "pages", "queues", "tunnels", "access"];
const FAV_ICONS = { worker: "⚙️", zone: "🌐", d1: "🛢️", kv: "🗝️", r2: "🪣",
  pages: "📄", queues: "📬", tunnels: "🚇", access: "🛡️", dns: "🧭" };

async function loadFavorites(ctx) {
  try {
    const raw = JSON.parse((await ctx.store.getSetting("favorites")) ?? "[]");
    if (!Array.isArray(raw)) return [];
    const account = await currentAccountKey(ctx);
    return raw.filter((f) => f && FAV_KINDS.includes(f.kind) &&
      typeof f.id === "string" && f.id && typeof f.name === "string" &&
      (!f.account || f.account === account))
      .slice(0, 30)
      .map((f) => ({ kind: f.kind, id: f.id.slice(0, 200), name: f.name.slice(0, 120),
        ...(f.account ? { account: f.account } : {}) }));
  } catch {
    return [];
  }
}

async function favButton(ctx, t, fav) {
  const favs = await loadFavorites(ctx);
  const pinned = favs.some((f) => f.kind === fav.kind && f.id === fav.id);
  return { text: pinned ? t.favUnpinBtn : t.favPinBtn, callback_data: callbackData("favtoggle") };
}

async function toggleFavorite(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const sel = await getSel(ctx);
  const cur = sel.currentFav;
  if (!cur || !FAV_KINDS.includes(cur.kind) || !cur.id) {
    return showError(ctx, chatId, messageId, lang, "favorite", new CloudflareError("not_found"));
  }
  // Keep other accounts' favorites; only this account's list changes.
  let all = [];
  try { all = JSON.parse((await ctx.store.getSetting("favorites")) ?? "[]"); } catch { all = []; }
  if (!Array.isArray(all)) all = [];
  const account = await currentAccountKey(ctx);
  const exists = all.some((f) => f.kind === cur.kind && f.id === cur.id &&
    (!f.account || f.account === account));
  let favs;
  if (exists) {
    favs = all.filter((f) => !(f.kind === cur.kind && f.id === cur.id &&
      (!f.account || f.account === account)));
  } else {
    if (all.length >= 60) {
      return showError(ctx, chatId, messageId, lang, "favorite",
        new CloudflareError("invalid"));
    }
    favs = [{ kind: cur.kind, id: String(cur.id).slice(0, 200),
      name: String(cur.name || cur.id).slice(0, 120), account }, ...all];
  }
  await ctx.store.setSetting("favorites", JSON.stringify(favs));
  await safeAudit(ctx, "favorite_toggle", exists ? "unpinned" : "pinned");
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.favTitle, exists ? t.favUnpinned : t.favPinned, "📌"),
    [
      [{ text: `📌 ${t.favBtn}`, callback_data: callbackData("fav") }],
      [backButton(t)],
    ]);
  return sent;
}

async function showFavorites(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const favs = await loadFavorites(ctx);
  const keyboard = favs.slice(0, 30).map((f, i) => [
    { text: `${FAV_ICONS[f.kind] ?? "📌"} ${truncate(f.name, 30)}`, callback_data: callbackData("favopen", i) },
    { text: "✖️", callback_data: callbackData("favdel", i) },
  ]);
  keyboard.push([backButton(t)]);
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.favTitle, favs.length ? t.tapHint : t.favEmpty, "📌"), keyboard);
  await safeAudit(ctx, "favorites", auditResult(ctx, sent));
}

/** Open a resource reference (favorite or search result) detail. */
async function openRef(ctx, chatId, messageId, lang, ref) {
  await ensureCfToken(ctx);
  try {
    switch (ref.kind) {
      case "worker":
        await setSel(ctx, { worker: ref.id });
        return showWorkerDetail(ctx, chatId, messageId, lang, ref.id);
      case "zone":
        return showZoneDetail(ctx, chatId, messageId, lang, ref.id);
      case "dns": {
        await setSel(ctx, { zoneId: ref.zoneId });
        const { items } = await ctx.cf.listDnsRecords(ref.zoneId);
        const record = items.find((r) => r.id === ref.id);
        if (!record) throw new CloudflareError("not_found");
        return showRecordDetail(ctx, chatId, messageId, lang, record);
      }
      case "d1": {
        const { items } = await ctx.cf.listD1Databases();
        const db = items.find((d) => d.uuid === ref.id || d.name === ref.id);
        if (!db) throw new CloudflareError("not_found");
        return showD1Detail(ctx, chatId, messageId, lang, db);
      }
      case "kv": {
        const { items } = await ctx.cf.listKvNamespaces();
        const ns = items.find((n) => n.id === ref.id);
        if (!ns) throw new CloudflareError("not_found");
        return showKvDetail(ctx, chatId, messageId, lang, ns);
      }
      case "r2": {
        const { items } = await ctx.cf.listR2Buckets();
        const bucket = items.find((b) => b.name === ref.id);
        if (!bucket) throw new CloudflareError("not_found");
        return showR2Detail(ctx, chatId, messageId, lang, bucket);
      }
      case "pages": case "queues": case "tunnels": case "access": {
        const { items } = await EXTRA[ref.kind].list(ctx.cf);
        const index = items.findIndex((i) => i.id === ref.id || i.name === ref.id);
        if (index < 0) throw new CloudflareError("not_found");
        return showExtraDetail(ctx, chatId, messageId, lang, ref.kind, index);
      }
      default:
        throw new CloudflareError("not_found");
    }
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "open_ref", err);
  }
}

async function openFavorite(ctx, chatId, messageId, lang, index) {
  const favs = await loadFavorites(ctx);
  const fav = favs[index];
  if (!fav) return showError(ctx, chatId, messageId, lang, "favorite", new CloudflareError("not_found"));
  return openRef(ctx, chatId, messageId, lang, fav);
}

async function askGlobalSearch(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  await setFlow(ctx, { kind: "gsearch", until: ctx.now() + CONFIRM_MS });
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.gsearchBtn, t.gsearchAsk, "🔍"),
    [[{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }]]);
  await safeAudit(ctx, "gsearch_wait", auditResult(ctx, sent));
}

const GSEARCH_CAP = 30;
const GSEARCH_ZONES = 20;

async function runGlobalSearch(ctx, chatId, lang, queryRaw) {
  const t = strings(lang);
  const norm = (v) => String(v ?? "").toLowerCase()
    .replace(/ي/g, "ی").replace(/ك/g, "ک").replace(/\u200C/g, " ");
  const query = norm(queryRaw).trim().slice(0, 80);
  await ensureCfToken(ctx);
  const match = (...values) => values.some((v) => norm(v).includes(query));
  let firstError = null;
  const settled = (p) => p.then((v) => v).catch((e) => { firstError ??= e; return null; });
  // Everything in parallel; one failing section never sinks search.
  const [workers, zones, d1, kv, r2, pages, queues, tunnels, access] =
    await Promise.all([
      settled(ctx.cf.listWorkers()),
      settled(ctx.cf.listZones()),
      settled(ctx.cf.listD1Databases()),
      settled(ctx.cf.listKvNamespaces()),
      settled(ctx.cf.listR2Buckets()),
      settled(ctx.cf.listPagesProjects()),
      settled(ctx.cf.listQueues()),
      settled(ctx.cf.listTunnels()),
      settled(ctx.cf.listAccessApps()),
    ]);
  const sections = [workers, zones, d1, kv, r2, pages, queues, tunnels, access];
  const failedSections = sections.filter((x) => x === null).length;
  if (failedSections === sections.length) {
    // Every section failed: report the real classified cause, not a
    // blanket permission guess.
    await showError(ctx, chatId, null, lang, "gsearch", firstError);
    return true;
  }
  const results = [];
  let truncated = false;
  const add = (kind, id, name, extra = {}) => {
    if (!id) return;
    if (results.length >= GSEARCH_CAP) { truncated = true; return; }
    results.push({ kind, id: String(id).slice(0, 200),
      name: String(name || id).slice(0, 120), ...extra });
  };
  for (const w of workers ?? []) if (match(w.id)) add("worker", w.id, w.id);
  const zoneItems = zones?.items ?? [];
  for (const z of zoneItems) if (match(z.name)) add("zone", z.id, z.name);
  for (const d of d1?.items ?? []) if (match(d.name)) add("d1", d.uuid, d.name);
  for (const n of kv?.items ?? []) if (match(n.title)) add("kv", n.id, n.title);
  for (const b of r2?.items ?? []) if (match(b.name)) add("r2", b.name, b.name);
  for (const p of pages?.items ?? []) if (match(p.name, p.subdomain)) add("pages", p.id ?? p.name, p.name);
  for (const q of queues?.items ?? []) if (match(q.name)) add("queues", q.id, q.name);
  for (const tn of tunnels?.items ?? []) if (match(tn.name)) add("tunnels", tn.id, tn.name);
  for (const a of access?.items ?? []) if (match(a.name, a.domain)) add("access", a.id, a.name);
  // DNS records across zones, capped and parallel.
  if (results.length < GSEARCH_CAP && zoneItems.length) {
    const perZone = await Promise.all(zoneItems.slice(0, GSEARCH_ZONES).map(async (z) => {
      const recs = await settled(ctx.cf.listDnsRecords(z.id));
      return { zone: z, items: recs?.items ?? [] };
    }));
    for (const { zone, items } of perZone) {
      for (const r of items) {
        if (match(r.name, r.content, r.type)) {
          add("dns", r.id, `${r.type} ${r.name} (${zone.name})`, { zoneId: zone.id });
        }
      }
    }
  }
  await ctx.store.setSetting(
    `gsearch_results${ctx.isGuest ? "_guest" : ""}`, JSON.stringify(results));
  const keyboard = results.map((r, i) => [
    { text: `${FAV_ICONS[r.kind] ?? "🔍"} ${truncate(r.name, 34)}`, callback_data: callbackData("gopen", i) },
  ]);
  keyboard.push([
    { text: `🔍 ${t.gsearchBtn}`, callback_data: callbackData("gsearch") },
    backButton(t),
  ]);
  const note = (results.length ? t.gsearchNote(results.length) : t.gsearchNone) +
    (truncated ? `\n${t.gsearchTruncated}` : "") +
    (failedSections ? `\n${t.gsearchPartial}` : "");
  const ok = await sendText(ctx, chatId, lang,
    titledScreen(t.gsearchTitle, note, "🔍"), keyboard);
  await safeAudit(ctx, "gsearch", ok ? `ok:${results.length}` : "send_failed");
  return true;
}

async function openGlobalResult(ctx, chatId, messageId, lang, index) {
  let results = [];
  try {
    results = JSON.parse(
      (await ctx.store.getSetting(`gsearch_results${ctx.isGuest ? "_guest" : ""}`)) ?? "[]");
  } catch { results = []; }
  const ref = Array.isArray(results) ? results[index] : null;
  if (!ref || typeof ref.kind !== "string" || !ref.id) {
    return showError(ctx, chatId, messageId, lang, "gsearch_open", new CloudflareError("not_found"));
  }
  return openRef(ctx, chatId, messageId, lang, ref);
}

// ------------------------------------------------------------- history
// Repeat is offered only for safe, idempotent navigation/reads and
// backup creation — never for deletes or other destructive actions.
const HISTORY_REDO = {
  status: "status", workers: "workers", zones: "zones", storage: "storage",
  usage: "usage", more: "more", pages: "pages", queues: "queues",
  tunnels: "tunnels", access: "access", audit_log: "auditlog",
  bot_settings: "feat", favorites: "fav",
  gsearch: "gsearch", chart: "chart", history: "history",
};
const HISTORY_LABELS = {
  fa: { status: "وضعیت", workers: "ورکرها", zones: "دامنه‌ها", storage: "ذخیره‌سازی",
    usage: "مصرف", menu: "منو", dns_create: "ساخت رکورد", dns_update: "ویرایش رکورد",
    dns_delete: "حذف رکورد", worker_delete: "حذف ورکر", worker_var_add: "افزودن متغیر",
    worker_var_edit: "ویرایش متغیر", worker_var_delete: "حذف متغیر", kv_put: "نوشتن KV",
    kv_delete: "حذف کلید KV", backup_create: "پشتیبان‌گیری", restore: "بازگردانی",
    lock_on: "قفل روشن", lock_off: "قفل خاموش", undo: "برگرداندن", gsearch: "جست‌وجو",
    chart: "نمودار مصرف", favorite_toggle: "سنجاق", guest_add: "افزودن مهمان",
    guest_delete: "حذف مهمان", dns_watch: "هشدار DNS", update_check: "بررسی نسخه" },
  en: { status: "Status", workers: "Workers", zones: "Zones", storage: "Storage",
    usage: "Usage", menu: "Menu", dns_create: "DNS create", dns_update: "DNS edit",
    dns_delete: "DNS delete", worker_delete: "Worker delete", worker_var_add: "Variable add",
    worker_var_edit: "Variable edit", worker_var_delete: "Variable delete", kv_put: "KV write",
    kv_delete: "KV delete", backup_create: "Backup", restore: "Restore",
    lock_on: "Lock on", lock_off: "Lock off", undo: "Undo", gsearch: "Search",
    chart: "Usage chart", favorite_toggle: "Pin", guest_add: "Guest add",
    guest_delete: "Guest remove", dns_watch: "DNS alert", update_check: "Update check" },
};

async function showHistory(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const rows = (await ctx.store.auditRecent(60))
    .filter((r) => r.action !== "history" && !r.action.startsWith("guest_"))
    .slice(0, 20);
  const labels = HISTORY_LABELS[lang] ?? HISTORY_LABELS.fa;
  // Snapshot the shown actions server-side: redo buttons resolve
  // against this list, so new audit rows cannot shift their meaning.
  await ctx.store.setSetting("hist_results",
    JSON.stringify(rows.map((r) => ({ action: r.action, result: r.result }))));
  const keyboard = [];
  rows.forEach((row, i) => {
    const redo = HISTORY_REDO[row.action];
    if (redo && (row.result === "ok" || row.result.startsWith("ok:"))) {
      keyboard.push([{
        text: `↻ ${t.redoBtn}: ${truncate(labels[row.action] ?? row.action, 30)}`,
        callback_data: callbackData("histredo", i),
      }]);
    }
  });
  keyboard.push([backButton(t)]);
  const detailRows = rows.length
    ? rows.map((row, i) => [
        `${i + 1}. ${labels[row.action] ?? row.action}`,
        `${row.result} — ${formatDate(new Date(row.created_at * 1000).toISOString(), lang)}`,
      ])
    : [[t.colName, t.historyEmpty]];
  const sent = await render(ctx, chatId, messageId, lang,
    detailScreen(t, lang, t.historyTitle, "🧾", detailRows, t.historyHint), keyboard);
  await safeAudit(ctx, "history", auditResult(ctx, sent));
}

async function redoHistory(ctx, chatId, messageId, lang, index) {
  let rows = [];
  try { rows = JSON.parse((await ctx.store.getSetting("hist_results")) ?? "[]"); }
  catch { rows = []; }
  const row = Array.isArray(rows) ? rows[index] : null;
  const redo = row && (row.result === "ok" || String(row.result).startsWith("ok:"))
    ? HISTORY_REDO[row.action] : null;
  if (!redo) {
    return showError(ctx, chatId, messageId, lang, "history_redo", new CloudflareError("not_found"));
  }
  switch (redo) {
    case "status": return showStatus(ctx, chatId, messageId, lang);
    case "workers": return showWorkersList(ctx, chatId, messageId, lang, 0);
    case "zones": return showZones(ctx, chatId, messageId, lang, 0);
    case "storage": return showStorage(ctx, chatId, messageId, lang);
    case "usage": return showUsage(ctx, chatId, messageId, lang);
    case "more": return showMore(ctx, chatId, messageId, lang);
    case "pages": case "queues": case "tunnels": case "access":
      return showExtraList(ctx, chatId, messageId, lang, redo);
    case "auditlog": return showAuditLog(ctx, chatId, messageId, lang);
    case "feat": return showFeatures(ctx, chatId, messageId, lang);
    case "backupgo": return makeBackup(ctx, chatId, messageId, lang);
    case "fav": return showFavorites(ctx, chatId, messageId, lang);
    case "gsearch": return askGlobalSearch(ctx, chatId, messageId, lang);
    case "chart": return showChart(ctx, chatId, messageId, lang);
    case "history": return showHistory(ctx, chatId, messageId, lang);
    default: return showError(ctx, chatId, messageId, lang, "history_redo", new CloudflareError("not_found"));
  }
}

// ---------------------------------------------------------------- undo
// One pending undo, snapshot taken BEFORE the change, secret-free
// (plain variables and DNS/KV values only), bound to the account and
// expiring in minutes. The read-only lock blocks the undo write in
// the client like every other write.
/** Save an undo snapshot, or clear any older one when this change
 *  has none — a stale undo button must never fire an older change. */
async function saveUndoOrClear(ctx, data) {
  if (data) return saveUndo(ctx, data);
  await ctx.store.deleteSetting("undo_pending");
  return false;
}
async function saveUndo(ctx, data) {
  await ctx.store.setSetting("undo_pending", JSON.stringify({
    ...data, until: ctx.now() + UNDO_MS, account: await currentAccountKey(ctx),
  }));
}
function undoButton(t) {
  return { text: t.undoBtn, callback_data: callbackData("undo") };
}

async function applyUndo(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const raw = await ctx.store.getSetting("undo_pending");
  let undo = null;
  try { undo = raw ? JSON.parse(raw) : null; } catch { undo = null; }
  const expired = !undo || ctx.now() > Number(undo.until ?? 0);
  if (expired) {
    if (raw) await ctx.store.deleteSetting("undo_pending");
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.undoBtn, t.undoExpired, ICONS.error), [[backButton(t)]]);
    await safeAudit(ctx, "undo", "fail:expired");
    return sent;
  }
  // Wrong account or locked: keep the snapshot for its own account /
  // for after unlocking, instead of destroying it.
  if (undo.account !== (await currentAccountKey(ctx))) {
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.undoBtn, t.undoExpired, ICONS.error), [[backButton(t)]]);
    await safeAudit(ctx, "undo", "fail:account");
    return sent;
  }
  if ((await ctx.store.getSetting("readonly_lock")) === "on") {
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.undoBtn, t.lockBlocked, ICONS.lock), [[backButton(t)]]);
    await safeAudit(ctx, "undo", "fail:locked");
    return sent;
  }
  await ensureCfToken(ctx);
  // Claim atomically: a double tap cannot undo twice.
  if (!(await ctx.store.claimSetting("undo_pending", raw))) return;
  try {
    switch (undo.kind) {
      case "dns_delete":
        await ctx.cf.createDnsRecord(undo.zoneId, undo.record);
        await refreshDnsSnapshot(ctx, undo.zoneId);
        break;
      case "dns_create":
        await ctx.cf.deleteDnsRecord(undo.zoneId, undo.recordId);
        await refreshDnsSnapshot(ctx, undo.zoneId);
        break;
      case "dns_edit":
        await ctx.cf.updateDnsRecord(undo.zoneId, undo.recordId, undo.record);
        await refreshDnsSnapshot(ctx, undo.zoneId);
        break;
      case "var":
        if (String(undo.worker).toLowerCase() === selfWorkerName(ctx)) {
          throw new CloudflareError("permission");
        }
        await mutatePlainVar(ctx, undo.worker, undo.varName, undo.value ?? null);
        break;
      case "kv_delete":
        await ctx.cf.putKvValue(undo.nsId, undo.key, undo.value);
        break;
      case "kv_put":
        if (undo.value === null || undo.value === undefined) {
          await ctx.cf.deleteKvKey(undo.nsId, undo.key);
        } else {
          await ctx.cf.putKvValue(undo.nsId, undo.key, undo.value);
        }
        break;
      default:
        throw new CloudflareError("not_found");
    }
    await safeAudit(ctx, "undo", "ok");
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.undoBtn, t.undoDone, "↩️"), [[backButton(t)]]);
    return sent;
  } catch (err) {
    // A failed undo restores its snapshot (unless a newer change
    // already replaced it) so it can be retried inside the window.
    if (ctx.now() <= Number(undo.until ?? 0) &&
        !(await ctx.store.getSetting("undo_pending"))) {
      await ctx.store.setSetting("undo_pending", raw);
    }
    await safeAudit(ctx, "undo", "fail");
    await showWriteError(ctx, chatId, messageId, lang, "undo", err, callbackData("menu"));
  }
}

// --------------------------------------------------------------- chart
async function showChart(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  await ensureCfToken(ctx);
  try {
    const days = await ctx.cf.workerRequestsDaily(ctx.now(), 7);
    const max = Math.max(1, ...days.map((d) => d.requests));
    const bar = (n) => "█".repeat(Math.max(n > 0 ? 1 : 0, Math.round((n / max) * 12)));
    const rows = days.map((d) => [
      formatDate(d.date, lang),
      `${bar(d.requests)} ${d.requests}`,
    ]);
    const sent = await render(ctx, chatId, messageId, lang,
      detailScreen(t, lang, t.chartTitle, "📊", rows, t.chartHint),
      [
        [{ text: `🔄 ${t.refreshBtn}`, callback_data: callbackData("chart") }],
        [backButton(t, callbackData("usage"))],
      ]);
    await safeAudit(ctx, "chart", auditResult(ctx, sent));
  } catch (err) {
    if (err instanceof CloudflareError && (err.kind === "permission" || err.kind === "auth_invalid")) {
      const sent = await render(ctx, chatId, messageId, lang,
        titledScreen(t.chartTitle, t.chartNoPerm, ICONS.lock),
        [
          [{ text: t.editTokenBtn, url: editTokenUrl(ctx.cf.accountId) }],
          [backButton(t, callbackData("usage"))],
        ]);
      await safeAudit(ctx, "chart", "error_permission");
      return sent;
    }
    await showError(ctx, chatId, messageId, lang, "chart", err);
  }
}

// ---------------------------------------------------------- DNS watch
function dnsSnapshotHash(records) {
  const canonRecs = records
    .map((r) => [r.type, r.name, r.content, r.proxied === true, r.ttl ?? 1, r.priority ?? ""].join("|"))
    .sort()
    .join("\n");
  // Small stable hash; this only detects change, it is not security.
  let h = 5381;
  for (let i = 0; i < canonRecs.length; i++) h = ((h << 5) + h + canonRecs.charCodeAt(i)) >>> 0;
  return `${records.length}:${h.toString(36)}`;
}

async function loadDnsSnapshot(ctx) {
  try {
    const raw = JSON.parse((await ctx.store.getSetting("dns_snapshot")) ?? "{}");
    return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  } catch {
    return {};
  }
}

/** After the bot itself changes DNS, refresh that zone's baseline so
 *  the hourly watch only reports changes made outside the bot. */
async function refreshDnsSnapshot(ctx, zoneId) {
  try {
    if (!featureOn(await ctx.store.getSetting("feat_dns_watch"))) return;
    const { items } = await ctx.cf.listDnsRecords(zoneId);
    const snap = await loadDnsSnapshot(ctx);
    snap[zoneId] = dnsSnapshotHash(items);
    await ctx.store.setSetting("dns_snapshot", JSON.stringify(snap));
  } catch { /* best effort */ }
}

async function dnsWatchCron(ctx, chatId, lang) {
  const t = strings(lang);
  const snap = await loadDnsSnapshot(ctx);
  const { items: zones } = await ctx.cf.listZones();
  let changed = false;
  for (const zone of zones.slice(0, GSEARCH_ZONES)) {
    let records;
    try {
      records = (await ctx.cf.listDnsRecords(zone.id)).items;
    } catch {
      continue; // unreadable zone: keep old baseline, stay silent
    }
    const hash = dnsSnapshotHash(records);
    const prev = snap[zone.id];
    if (prev !== undefined && prev !== hash) {
      const sent = await sendText(ctx, chatId, lang,
        notifyScreen(t, {
          title: t.dnsWatchTitle, icon: "🧭", intro: t.dnsWatchIntro,
          rows: [
            [t.dnsWatchZone, zone.name],
            [t.dnsWatchNext, t.dnsWatchNextBody],
          ],
          footerText: t.dnsWatchFooter,
        }),
        [[backButton(t)]]);
      await safeAudit(ctx, "dns_watch", sent ? "changed" : "send_failed");
      if (!sent) continue; // keep old baseline: retry next hour
      changed = true;
    }
    snap[zone.id] = hash;
  }
  // Drop baselines for zones that no longer exist.
  const live = new Set(zones.map((z) => z.id));
  for (const id of Object.keys(snap)) if (!live.has(id)) delete snap[id];
  await ctx.store.setSetting("dns_snapshot", JSON.stringify(snap));
  return changed;
}

// --------------------------------------------------------------- guest
async function showGuestPage(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const guestId = await ctx.store.getSetting("guest_id");
  const keyboard = guestId
    ? [[{ text: t.guestDelBtn, callback_data: callbackData("guestdel") }]]
    : [[{ text: t.guestAddBtn, callback_data: callbackData("guestadd") }]];
  keyboard.push([backButton(t, callbackData("feat"))]);
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.guestTitle, guestId ? t.guestCurrent(guestId) : t.guestNone, "👀"),
    keyboard);
  await safeAudit(ctx, "guest_page", auditResult(ctx, sent));
}

async function askGuestId(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  await setFlow(ctx, { kind: "guest_add", until: ctx.now() + CONFIRM_MS });
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.guestTitle, t.guestAskId, "👀"),
    [[{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }]]);
  await safeAudit(ctx, "guest_wait", auditResult(ctx, sent));
}

async function guestDelete(ctx, chatId, messageId, lang, action) {
  const t = strings(lang);
  if (action === "guestdel") {
    await armConfirm(ctx, "guestdelok");
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.guestTitle, t.guestDeleteAsk, "🗑️"),
      [
        [{ text: `🗑️ ${t.deleteYes}`, callback_data: callbackData("guestdelok") }],
        [backButton(t, callbackData("guest"))],
      ]);
    await safeAudit(ctx, "guest_delete_wait", auditResult(ctx, sent));
    return sent;
  }
  if (!(await confirmGate(ctx, chatId, messageId, lang, "guestdelok"))) return;
  await ctx.store.deleteSettings(["guest_id", "sel_guest", "flow_guest",
    "confirm_guest", "gsearch_results_guest"]);
  await ctx.store.deleteSettingsLike("search_");
  await safeAudit(ctx, "guest_delete", "ok");
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.guestTitle, t.guestDeleted, "👀"),
    [[backButton(t, callbackData("feat"))]]);
  return sent;
}

// -------------------------------------------------------------- update
function validHttpsUrl(raw) {
  try {
    const u = new URL(String(raw ?? ""));
    return u.protocol === "https:" && u.hostname.includes(".") &&
      !u.username && !u.password && !u.port ? u.href : null;
  } catch {
    return null;
  }
}
function versionParts(v) {
  const m = String(v ?? "").trim().replace(/^v/i, "").match(/^(\d+)\.(\d+)\.(\d+)$/);
  return m ? m.slice(1).map(Number) : null;
}
function isNewerVersion(candidate, current) {
  const a = versionParts(candidate);
  const b = versionParts(current);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] > b[i];
  }
  return false;
}

/**
 * Update check against a fixed, operator-configured https address
 * (UPDATE_CHECK_URL; empty = off until public release). It only
 * reads {version, url?} JSON and notifies. The bot never downloads
 * or runs new code by itself.
 */
async function fetchLatestVersion(ctx) {
  const url = validHttpsUrl(ctx.env.UPDATE_CHECK_URL);
  if (!url) return { state: "off" };
  let res;
  try {
    res = await ctx.fetchImpl(url, {
      method: "GET", redirect: "manual", signal: AbortSignal.timeout(8000),
      headers: { Accept: "application/json" },
    });
  } catch {
    return { state: "fail" };
  }
  if (!res.ok) return { state: "fail" };
  let data = null;
  try {
    const text = typeof res.text === "function" ? await res.text() : "";
    if (text.length > 20000) return { state: "fail" };
    data = JSON.parse(text);
  } catch {
    return { state: "fail" };
  }
  const version = String(data?.version ?? "").trim().replace(/^v/i, "");
  if (!versionParts(version)) return { state: "fail" };
  return {
    state: isNewerVersion(version, CAB_VERSION) ? "new" : "latest",
    version,
    guideUrl: validHttpsUrl(ctx.env.UPDATE_GUIDE_URL),
  };
}

async function showUpdatePage(ctx, chatId, messageId, lang, apply = false) {
  const t = strings(lang);
  const guideUrl = validHttpsUrl(ctx.env.UPDATE_GUIDE_URL);
  const configured = Boolean(validHttpsUrl(ctx.env.UPDATE_CHECK_URL));
  const body = [
    `${t.versionLabel}: ${CAB_VERSION}`,
    configured ? "" : t.updateOff,
    apply ? t.updateHonest : "",
  ].filter(Boolean).join("\n");
  const keyboard = [
    ...(configured
      ? [[{ text: t.updateCheckBtn, callback_data: callbackData("updatecheck") }]] : []),
    ...(guideUrl ? [[{ text: `🔗 ${t.updateGuideBtn}`, url: guideUrl }]] : []),
    [backButton(t, callbackData("feat"))],
  ];
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.updateTitle, body, "⬆️"), keyboard);
  await safeAudit(ctx, "update_page", auditResult(ctx, sent));
}

async function checkUpdate(ctx, chatId, messageId, lang, manual = false) {
  const t = strings(lang);
  const result = await fetchLatestVersion(ctx);
  await safeAudit(ctx, "update_check", result.state);
  if (!manual && result.state !== "new") return result;
  if (result.state === "new") {
    const keyboard = [
      ...(result.guideUrl ? [[{ text: `🔗 ${t.updateGuideBtn}`, url: result.guideUrl }]] : []),
      [{ text: t.updateApplyBtn, callback_data: callbackData("updateapply") }],
      [backButton(t, callbackData("feat"))],
    ];
    await render(ctx, chatId, messageId, lang,
      titledScreen(t.updateTitle, `${t.updateNew(result.version)}\n${t.updateHonest}`, "⬆️"),
      keyboard);
    return result;
  }
  const body = result.state === "off" ? t.updateOff
    : result.state === "latest" ? `${t.versionLabel}: ${CAB_VERSION}\n${t.updateLatest}`
    : t.updateFail;
  await render(ctx, chatId, messageId, lang,
    titledScreen(t.updateTitle, body, "⬆️"),
    [[backButton(t, callbackData("feat"))]]);
  return result;
}

// ------------------------------------------------------- bot features
// Settings page: usage alert, worker health, daily report (cron),
// backup/restore, read-only lock, fixed Telegram commands, and the
// one-time setup page. Cron work is light: one hourly trigger, a few
// reads, messages only on threshold/transition/schedule.

const FREE_WORKER_REQUESTS_PER_DAY = 100000;
const USAGE_THRESHOLDS = [80, 95, 100];
const COMMANDS_VERSION = "3";

async function applyLock(ctx) {
  ctx.cf.readOnly = (await ctx.store.getSetting("readonly_lock")) === "on";
  // Fresh check before every write: a lock switched on (or guest
  // revoked) mid-flight binds this request too.
  ctx.cf.lockCheck = async () =>
    ctx.isGuest ||
    (await ctx.store.getSettingFresh("readonly_lock")) === "on";
}

async function showWorkersList(ctx, chatId, messageId, lang, page) {
  const t = strings(lang);
  await showItemList(ctx, chatId, messageId, lang, {
    title: t.workersTitle, icon: ICONS.workers, page,
    listAction: "workers", action: "wk", audit: "workers", searchKey: "workers",
    load: async () => {
      const items = await ctx.cf.listWorkers();
      return { items, total: items.length };
    },
    label: (w) => w.id,
    extraButtons: [[{ text: t.newWorkerBtn, callback_data: callbackData("wnew") }]],
  });
}

async function showStorage(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const sent = await render(
    ctx, chatId, messageId, lang,
    titledScreen(t.storageTitle, t.storageHint, ICONS.storage),
    [
      [{ text: `${ICONS.d1} ${t.d1}`, callback_data: callbackData("d1", 0) }],
      [{ text: `${ICONS.kv} ${t.kv}`, callback_data: callbackData("kv", 0) }],
      [{ text: `${ICONS.r2} ${t.r2}`, callback_data: callbackData("r2", 0) }],
      [backButton(t)],
    ],
  );
  await safeAudit(ctx, "storage", auditResult(ctx, sent));
}

function featureOn(value) {
  return value === "on";
}

async function showFeatures(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const [usage, health, daily, hourRaw, locked, dnsWatch, guestId] = await Promise.all([
    ctx.store.getSetting("feat_usage_alert"),
    ctx.store.getSetting("feat_health"),
    ctx.store.getSetting("feat_daily"),
    ctx.store.getSetting("daily_hour"),
    ctx.store.getSetting("readonly_lock"),
    ctx.store.getSetting("feat_dns_watch"),
    ctx.store.getSetting("guest_id"),
  ]);
  const hour = dailyHourValue(hourRaw);
  const mark = (on) => (on ? "✅" : "⚪");
  const keyboard = [
    [{ text: `${mark(featureOn(usage))} ${t.featUsageAlert}: ${featureOn(usage) ? t.on : t.off}`,
       callback_data: callbackData("featusage") }],
    [{ text: `${mark(featureOn(health))} ${t.featHealth}: ${featureOn(health) ? t.on : t.off}`,
       callback_data: callbackData("feathealth") }],
    [{ text: `${mark(featureOn(dnsWatch))} ${t.featDnsWatch}: ${featureOn(dnsWatch) ? t.on : t.off}`,
       callback_data: callbackData("featdnswatch") }],
    [{ text: `${mark(featureOn(daily))} ${t.featDaily}: ${featureOn(daily) ? t.on : t.off}`,
       callback_data: callbackData("featdaily") }],
    [{ text: `🕗 ${t.featDailyHour}: ${hour}:00`, callback_data: callbackData("feathour") }],
    [{ text: `💾 ${t.backupBtn}`, callback_data: callbackData("backup") },
     { text: `♻️ ${t.restoreBtn}`, callback_data: callbackData("restore") }],
    [{ text: `${locked === "on" ? "🔒" : "🔓"} ${t.lockBtn}: ${locked === "on" ? t.on : t.off}`,
       callback_data: callbackData("lock") }],
    [
      { text: `👀 ${t.guestBtn}${guestId ? " ✅" : ""}`, callback_data: callbackData("guest") },
      { text: `🧾 ${t.historyBtn}`, callback_data: callbackData("history") },
    ],
    [{ text: `⬆️ ${t.updateBtn} — ${CAB_VERSION}`, callback_data: callbackData("update") }],
    [backButton(t)],
  ];
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.settingsTitle, t.settingsHint, "⚙️"), keyboard);
  await safeAudit(ctx, "bot_settings", auditResult(ctx, sent));
}

function dailyHourValue(raw) {
  if (raw === null || raw === undefined || raw === "") return 8;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 0 && n <= 23 ? n : 8;
}

async function featureToggle(ctx, chatId, messageId, lang, action) {
  const key = {
    featusage: "feat_usage_alert",
    feathealth: "feat_health",
    featdaily: "feat_daily",
    featdnswatch: "feat_dns_watch",
  }[action];
  if (action === "feathour") {
    const next = (dailyHourValue(await ctx.store.getSetting("daily_hour")) + 1) % 24;
    await ctx.store.setSetting("daily_hour", String(next));
    const { date } = tehranParts(ctx.now());
    await ctx.store.deleteSetting(`daily_sent:${date}`);
  } else if (key) {
    const on = featureOn(await ctx.store.getSetting(key));
    await ctx.store.setSetting(key, on ? "off" : "on");
    if (action === "feathealth") await ctx.store.deleteSetting("health_state");
    if (action === "featdnswatch") {
      // Any toggle drops the baseline: turning on re-baselines
      // silently on the next cron run, never alerting on old state.
      await ctx.store.deleteSetting("dns_snapshot");
    }
  }
  await safeAudit(ctx, "bot_settings_toggle", "ok");
  await showFeatures(ctx, chatId, messageId, lang);
}

// ------------------------------------------------------------- lock
/** Under the read-only lock, security changes are blocked too. */
async function lockBlocksSecurity(ctx, chatId, messageId, lang) {
  if ((await ctx.store.getSettingFresh("readonly_lock")) !== "on") return false;
  const t = strings(lang);
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.lockBtn, t.lockBlocked, ICONS.lock),
    [[backButton(t, callbackData("feat"))]]);
  await safeAudit(ctx, "lock_blocked_security", auditResult(ctx, sent));
  return true;
}
async function showLockPage(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const locked = (await ctx.store.getSetting("readonly_lock")) === "on";
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.lockBtn, locked ? t.lockOn : t.lockOff, locked ? "🔒" : "🔓"),
    [
      [locked
        ? { text: t.lockDisableBtn, callback_data: callbackData("lockoff") }
        : { text: t.lockEnableBtn, callback_data: callbackData("lockon") }],
      [backButton(t, callbackData("feat"))],
    ]);
  await safeAudit(ctx, "lock_page", auditResult(ctx, sent));
}

async function setLock(ctx, chatId, messageId, lang, on) {
  const t = strings(lang);
  if (!on && !(await consumeConfirm(ctx, "lockoffok"))) {
    await askUnlock(ctx, chatId, messageId, lang);
    return;
  }
  if (on) await ctx.store.setSetting("readonly_lock", "on");
  else await ctx.store.deleteSetting("readonly_lock");
  ctx.cf.readOnly = on;
  await setFlow(ctx, null);
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.lockBtn, on ? t.lockEnabled : t.lockDisabled, on ? "🔒" : "🔓"),
    [[backButton(t, callbackData("feat"))]]);
  await safeAudit(ctx, on ? "lock_on" : "lock_off", auditResult(ctx, sent));
}

async function askUnlock(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  if ((await ctx.store.getSetting("readonly_lock")) !== "on") {
    await showLockPage(ctx, chatId, messageId, lang);
    return;
  }
  await armConfirm(ctx, "lockoffok");
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.lockBtn, t.lockDisableAsk, "🔓"),
    [
      [{ text: t.lockDisableBtn, callback_data: callbackData("lockoffok") }],
      [backButton(t, callbackData("feat"))],
    ]);
  await safeAudit(ctx, "lock_off_wait", auditResult(ctx, sent));
}

// ------------------------------------------------- fixed commands
function botCommands(t) {
  return [
    ["start", t.cmdStart], ["menu", t.cmdMenu], ["status", t.cmdStatus],
    ["workers", t.cmdWorkers], ["zones", t.cmdZones],
    ["storage", t.cmdStorage], ["usage", t.cmdUsage],
    ["accounts", t.cmdAccounts], ["settings", t.cmdSettings],
    ["lock", t.cmdLock], ["unlock", t.cmdUnlock],
    ["backup", t.cmdBackup], ["search", t.cmdSearch],
    ["chart", t.cmdChart], ["history", t.cmdHistory],
    ["token", t.cmdToken], ["favorites", t.cmdFavorites],
    ["cancel", t.cmdCancel], ["help", t.cmdHelp],
  ].map(([command, description]) => ({ command, description }));
}

/** Register the fixed / menu once (fa + en descriptions). */
async function registerCommands(ctx) {
  if ((await ctx.store.getSetting("commands_registered")) === COMMANDS_VERSION) return;
  const fa = await ctx.tg.setMyCommands(botCommands(strings("fa")), "fa");
  const en = await ctx.tg.setMyCommands(botCommands(strings("en")), "en");
  const plain = await ctx.tg.setMyCommands(botCommands(strings("en")));
  if (fa && en && plain) {
    await ctx.store.setSetting("commands_registered", COMMANDS_VERSION);
    await safeAudit(ctx, "commands_register", "ok");
  }
}

// -------------------------------------------------------- backup
async function showBackupPage(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.backupBtn, t.backupAsk, "💾"),
    [
      [{ text: t.backupMakeBtn, callback_data: callbackData("backupgo") }],
      [{ text: `♻️ ${t.restoreBtn}`, callback_data: callbackData("restore") }],
      [backButton(t, callbackData("feat"))],
    ]);
  await safeAudit(ctx, "backup_page", auditResult(ctx, sent));
}

/**
 * Backup payload. Deliberately secret-free: no tokens (env or stored,
 * encrypted or not), no secret values, no owner id. Plain variables
 * and DNS records are the owner's own config, restored on confirm.
 */
async function buildBackup(ctx) {
  await ensureCfToken(ctx);
  const [language, usage, health, daily, hour, accounts] = await Promise.all([
    ctx.store.getLanguage(),
    ctx.store.getSetting("feat_usage_alert"),
    ctx.store.getSetting("feat_health"),
    ctx.store.getSetting("feat_daily"),
    ctx.store.getSetting("daily_hour"),
    loadAccounts(ctx),
  ]);
  let incomplete = false;
  const allWorkers = await ctx.cf.listWorkers();
  if (allWorkers.length > 20) incomplete = true;
  const workers = [];
  for (const w of allWorkers.slice(0, 20)) {
    if (w.id.toLowerCase() === selfWorkerName(ctx)) continue;
    const vars = Object.create(null);
    try {
      const settings = await ctx.cf.getWorkerSettings(w.id);
      for (const b of settings.bindings) {
        if (b.type === "plain_text") vars[b.name] = b.text ?? "";
      }
    } catch { incomplete = true; }
    workers.push({ name: w.id, vars });
  }
  const zoneList = await ctx.cf.listZones();
  if (zoneList.total > zoneList.items.length || zoneList.items.length > 20) {
    incomplete = true;
  }
  const zones = [];
  for (const z of zoneList.items.slice(0, 20)) {
    let records = [];
    try {
      const dns = await ctx.cf.listDnsRecords(z.id);
      if (dns.total > dns.items.length) incomplete = true;
      records = dns.items.map((r) => ({
        type: r.type, name: r.name, content: r.content,
        proxied: r.proxied === true, ttl: r.ttl ?? 1,
        ...(r.priority != null ? { priority: r.priority } : {}),
      }));
    } catch { incomplete = true; }
    zones.push({ id: z.id, name: z.name, records });
  }
  return {
    app: "cab-backup",
    version: 1,
    incomplete,
    sourceAccountId: ctx.cf.accountId || "",
    createdAt: new Date(ctx.now()).toISOString(),
    settings: {
      language,
      featUsageAlert: featureOn(usage),
      featHealth: featureOn(health),
      featDaily: featureOn(daily),
      dailyHour: dailyHourValue(hour),
    },
    workers,
    zones,
  };
}

async function makeBackup(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  try {
    const backup = await buildBackup(ctx);
    const stamp = new Date(ctx.now()).toISOString().slice(0, 10);
    const sentFile = await ctx.tg.sendDocument(
      chatId, `cab-backup-${stamp}.json`,
      JSON.stringify(backup, null, 2), t.backupCaption);
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.backupBtn,
        !sentFile ? t.errGeneric
          : backup.incomplete ? `${t.backupDone}\n${t.backupIncomplete}` : t.backupDone,
        "💾"),
      [[backButton(t, callbackData("feat"))]]);
    await safeAudit(ctx, "backup_create",
      !sentFile ? "send_failed" : backup.incomplete ? "partial" : auditResult(ctx, sent));
  } catch (err) {
    await showError(ctx, chatId, messageId, lang, "backup_create", err);
  }
}

async function startRestore(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  await inputFlow(ctx, "restore", "file", {});
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.restoreBtn, t.restoreAsk, "♻️"),
    [[{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }]]);
  await safeAudit(ctx, "restore_wait", auditResult(ctx, sent));
}

const MAX_BACKUP_BYTES = 1024 * 1024;

function validBackup(data) {
  if (!data || data.app !== "cab-backup" || data.version !== 1 ||
      !Array.isArray(data.workers) || data.workers.length > 50 ||
      !Array.isArray(data.zones) || data.zones.length > 50) return false;
  const clean = (v) => typeof v === "string" && !/[\r\n\u202A-\u202E]/.test(v);
  let total = 0;
  for (const w of data.workers) {
    if (!w || !clean(w.name) || !w.vars || typeof w.vars !== "object" ||
        Array.isArray(w.vars)) return false;
    total += Object.keys(w.vars).length;
    if (!Object.keys(w.vars).every(clean)) return false;
  }
  for (const z of data.zones) {
    if (!z || !clean(z.name) || !Array.isArray(z.records) ||
        z.records.length > 200) return false;
    total += z.records.length;
  }
  return total <= 2000;
}

async function handleRestoreFile(ctx, chatId, messageId, lang, message) {
  const t = strings(lang);
  const bad = async () => {
    await setFlow(ctx, null);
    const ok = await sendText(ctx, chatId, lang,
      titledScreen(t.restoreBtn, t.restoreBad, ICONS.error),
      [[backButton(t, callbackData("feat"))]]);
    await safeAudit(ctx, "restore", "fail:invalid");
    return true;
  };
  const doc = message.document;
  if (!doc || Number(doc.file_size) > MAX_BACKUP_BYTES) return bad();
  const bytes = await ctx.tg.downloadFile(doc.file_id);
  if (!bytes || bytes.byteLength > MAX_BACKUP_BYTES) return bad();
  let data;
  try { data = JSON.parse(new TextDecoder().decode(bytes)); } catch { return bad(); }
  if (!validBackup(data)) return bad();
  await setFlow(ctx, null);
  const pendingRaw = JSON.stringify(data);
  await ctx.store.setSetting("restore_pending", pendingRaw);
  await ctx.store.setSetting("restore_pending_at", String(ctx.now()));
  await armConfirm(ctx, "restoreok", await shortHash(pendingRaw));
  const varCount = data.workers.reduce((n, w) => n + Object.keys(w.vars).length, 0);
  const recCount = data.zones.reduce((n, z) => n + z.records.length, 0);
  await ensureCfToken(ctx);
  const mismatch = !data.sourceAccountId
    ? `\n${t.restoreNoSource}`
    : ctx.cf.accountId &&
      String(data.sourceAccountId).toLowerCase() !== ctx.cf.accountId.toLowerCase()
      ? `\n${t.restoreMismatch(maskId(String(data.sourceAccountId)), maskId(ctx.cf.accountId))}`
      : "";
  const warn = (data.incomplete ? `\n${t.backupIncomplete}` : "") +
    (data.createdAt ? `\n${t.restoreCreatedAt(String(data.createdAt).slice(0, 10))}` : "");
  const varLines = data.workers
    .flatMap((w) => Object.entries(w.vars)
      .map(([k, v]) => `\u200F${w.name}.${k} = ${truncate(String(v), 60)}`))
    .slice(0, 12);
  const dnsLines = data.zones
    .flatMap((z) => z.records.map((r) =>
      `\u200F${r.type} ${r.name} -> ${truncate(String(r.content), 60)}`))
    .slice(0, 12);
  const detail = [...varLines, ...dnsLines].join("\n");
  const ok = await sendText(ctx, chatId, lang,
    titledScreen(t.restoreBtn,
      t.restoreConfirm(data.workers.filter((w) => Object.keys(w.vars).length).length, varCount, recCount) +
      `\n${t.restoreSettingsNote}` + (detail ? `\n${detail}` : "") + warn + mismatch,
      "♻️"),
    [
      [{ text: t.confirmSaveBtn, callback_data: callbackData("restoreok") }],
      [{ text: `✖️ ${t.cancelBtn}`, callback_data: callbackData("flowcancel") }],
    ]);
  await safeAudit(ctx, "restore_wait_confirm", auditResult(ctx, ok));
  return true;
}

async function applyRestore(ctx, chatId, messageId, lang) {
  const t = strings(lang);
  const raw = await ctx.store.getSetting("restore_pending");
  if (!raw) return confirmGate(ctx, chatId, messageId, lang, "restoreok", "");
  if ((await ctx.store.getSettingFresh("readonly_lock")) === "on") {
    // Lock checked BEFORE consuming the confirm: unlock, tap again.
    const sent = await render(ctx, chatId, messageId, lang,
      titledScreen(t.restoreBtn, t.lockBlocked, ICONS.lock),
      [[backButton(t, callbackData("feat"))]]);
    await safeAudit(ctx, "restore", "fail:locked");
    return sent;
  }
  if (!(await confirmGate(ctx, chatId, messageId, lang, "restoreok", await shortHash(raw)))) return;
  await ctx.store.deleteSettings(["restore_pending", "restore_pending_at"]);
  let data = null;
  try { data = raw ? JSON.parse(raw) : null; } catch { data = null; }
  if (!validBackup(data)) {
    await render(ctx, chatId, messageId, lang,
      titledScreen(t.restoreBtn, t.restoreBad, ICONS.error),
      [[backButton(t, callbackData("feat"))]]);
    return;
  }
  await ensureCfToken(ctx);
  let varsSaved = 0, recCreated = 0, skipped = 0, errors = 0;
  // Settings first (bot-local, no Cloudflare write).
  const st = data.settings && typeof data.settings === "object" ? data.settings : null;
  if (st) {
    if (st.language === "fa" || st.language === "en") await ctx.store.setLanguage(st.language);
    if ("featUsageAlert" in st) await ctx.store.setSetting("feat_usage_alert", st.featUsageAlert ? "on" : "off");
    if ("featHealth" in st) await ctx.store.setSetting("feat_health", st.featHealth ? "on" : "off");
    if ("featDaily" in st) await ctx.store.setSetting("feat_daily", st.featDaily ? "on" : "off");
    if ("dailyHour" in st) await ctx.store.setSetting("daily_hour", String(dailyHourValue(st.dailyHour)));
  }
  await ctx.store.deleteSetting("undo_pending");
  // Plain variables: set what the backup carries, delete nothing,
  // never touch CAB itself. The read-only lock blocks this in the
  // client, so a locked restore reports errors instead of writing.
  for (const w of data.workers) {
    if (String(w.name).toLowerCase() === selfWorkerName(ctx) ||
        !WORKER_NAME_RE.test(String(w.name))) {
      skipped += Object.keys(w.vars).length;
      continue;
    }
    // Never let a backup var shadow an existing secret of same name.
    let secretNames = null;
    try {
      secretNames = new Set((await ctx.cf.getWorkerSettings(w.name)).bindings
        .filter((b) => b.type === "secret_text").map((b) => b.name));
    } catch { secretNames = null; }
    const entries = Object.entries(w.vars);
    if (entries.length > 100) skipped += entries.length - 100;
    for (const [name, value] of entries.slice(0, 100)) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) || typeof value !== "string" ||
          value.length > 5000 || !secretNames || secretNames.has(name)) {
        skipped++;
        continue;
      }
      try {
        await mutatePlainVar(ctx, w.name, name, value, { allowEmpty: true });
        varsSaved++;
      } catch { errors++; }
    }
  }
  // DNS: create only records that are not already there.
  let liveZones = [];
  try { liveZones = (await ctx.cf.listZones()).items; } catch { errors++; }
  for (const z of data.zones) {
    const live = liveZones.find((lz) => lz.id === z.id || lz.name === z.name);
    if (!live) { skipped += z.records.length; continue; }
    let existing = [];
    try { existing = (await ctx.cf.listDnsRecords(live.id)).items; } catch { errors++; continue; }
    for (const r of z.records) {
      const dup = existing.some((e) =>
        e.type === r.type && e.name === r.name && e.content === r.content &&
        (e.proxied === true) === (r.proxied === true));
      if (dup) { skipped++; continue; }
      if (!DNS_TYPES.includes(String(r.type ?? "")) ||
          !validDnsName(String(r.name ?? "")) ||
          !validDnsContent(String(r.type ?? ""), String(r.content ?? ""))) {
        skipped++;
        continue;
      }
      const ttl = Number.isInteger(r.ttl) && (r.ttl === 1 || (r.ttl >= 60 && r.ttl <= 86400))
        ? r.ttl : 1;
      const priority = Number.isInteger(r.priority) && r.priority >= 0 && r.priority <= 65535
        ? r.priority : null;
      try {
        await ctx.cf.createDnsRecord(live.id, {
          type: r.type, name: r.name, content: r.content,
          proxied: PROXIABLE.includes(r.type) && r.proxied === true, ttl,
          ...(priority !== null ? { priority } : {}),
        });
        recCreated++;
        existing.push({ type: r.type, name: r.name, content: r.content,
          proxied: r.proxied === true });
      } catch { errors++; }
    }
  }
  const sent = await render(ctx, chatId, messageId, lang,
    titledScreen(t.restoreBtn, t.restoreDone(varsSaved, recCreated, skipped, errors), "♻️"),
    [[backButton(t, callbackData("feat"))]]);
  await safeAudit(ctx, "restore", auditResult(ctx, sent));
}

// ------------------------------------------------- setup page
async function resolveBotToken(ctx) {
  if (ctx.env.BOT_TOKEN) return;
  try {
    const stored = await ctx.store.getSetting("setup_bot_token_enc");
    if (!stored) return;
    const token = await decryptToken(stored, tokenKeySecret(ctx));
    if (token) ctx.tg.token = token.replace(/\s+/g, "");
  } catch { /* no stored token: sends fail closed */ }
}

const SETUP_TEXT = {
  fa: {
    title: "CAB — راه‌اندازی", heading: "🚕 راه‌اندازی CAB",
    intro: "توکن ربات تلگرام و کد راه‌اندازی را وارد کن. بعد از ثبت، این صفحه قفل می‌شود و وب‌هوک خودکار وصل می‌شود. توکن رمزنگاری‌شده ذخیره می‌شود و در هیچ لاگی نمی‌آید.",
    botToken: "توکن ربات", setupCode: "کد راه‌اندازی", submit: "ثبت و قفل‌کردن",
    doneTitle: "✅ راه‌اندازی تمام شد",
    doneBody: "حالا در تلگرام به ربات پیام بده و کد راه‌اندازی را بفرست تا صاحب ربات ثبت شود. این صفحه دیگر باز نمی‌شود.",
    switchLabel: "English", switchLang: "en",
  },
  en: {
    title: "CAB — Setup", heading: "🚕 CAB setup",
    intro: "Enter the Telegram bot token and the setup code. After saving, this page locks and the webhook is connected automatically. The token is stored encrypted and never logged.",
    botToken: "Bot token", setupCode: "Setup code", submit: "Save and lock",
    doneTitle: "✅ Setup complete",
    doneBody: "Now message the bot in Telegram and send the setup code to register as its owner. This page will not open again.",
    switchLabel: "فارسی", switchLang: "fa",
  },
};
const SETUP_ERRORS = {
  hookSecret: ["تنظیمات سرور کامل نیست: رمز وب‌هوک باید دست‌کم ۱۶ نویسهٔ ساده باشد.", "Server settings are incomplete: the webhook secret must be at least 16 simple characters."],
  formUnreadable: ["فرم خوانده نشد.", "The form could not be read."],
  tokenMismatch: ["توکن واردشده با توکن تنظیم‌شدهٔ سرور یکی نیست.", "The entered token does not match the token configured on the server."],
  formInvalid: ["فرم درست نیست.", "The form is invalid."],
  codeWrong: ["کد راه‌اندازی درست نیست.", "The setup code is wrong."],
  tokenInvalid: ["توکن ربات درست نیست.", "The bot token is invalid."],
  tokenRejected: ["تلگرام این توکن را قبول نکرد.", "Telegram rejected this token."],
  webhookFailed: ["وصل‌کردن وب‌هوک نشد؛ دوباره امتحان کن.", "Connecting the webhook failed; try again."],
  temporary: ["خطای موقت؛ دوباره امتحان کن.", "Temporary error; try again."],
};
function setupLang(request) {
  const q = new URL(request.url).searchParams.get("lang");
  if (q === "en" || q === "fa") return q;
  const accept = String(request.headers.get("accept-language") ?? "").toLowerCase();
  return accept.startsWith("fa") ? "fa" : "en";
}
function setupHtml(lang = "en", errorKey = "") {
  const t = SETUP_TEXT[lang] ?? SETUP_TEXT.en;
  const errText = errorKey ? SETUP_ERRORS[errorKey]?.[lang === "fa" ? 0 : 1] ?? "" : "";
  const err = errText ? `<p class="err">${escapeHtml(errText)}</p>` : "";
  const dir = lang === "fa" ? "rtl" : "ltr";
  return `<!doctype html><html lang="${lang}" dir="${dir}"><head><meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<title>${t.title}</title><style>body{font-family:system-ui,sans-serif;` +
    `max-width:28rem;margin:2rem auto;padding:1rem;line-height:1.9}` +
    `input{width:100%;padding:.6rem;margin:.3rem 0 1rem;box-sizing:border-box}` +
    `button{width:100%;padding:.7rem}.err{color:#b00020}</style></head><body>` +
    `<p><a href="/setup?lang=${t.switchLang}">${t.switchLabel}</a></p>` +
    `<h1>${t.heading}</h1>${err}<p>${t.intro}</p>` +
    `<form method="post" action="/setup?lang=${lang}">` +
    `<label>${t.botToken}<input name="bot_token" type="password" autocomplete="off" required></label>` +
    `<label>${t.setupCode}<input name="setup_code" type="password" autocomplete="off" required></label>` +
    `<button type="submit">${t.submit}</button></form></body></html>`;
}

function setupDoneHtml(lang = "en") {
  const t = SETUP_TEXT[lang] ?? SETUP_TEXT.en;
  const dir = lang === "fa" ? "rtl" : "ltr";
  return `<!doctype html><html lang="${lang}" dir="${dir}"><head><meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<title>CAB</title></head><body style="font-family:system-ui,sans-serif;` +
    `max-width:28rem;margin:2rem auto;padding:1rem;line-height:1.9">` +
    `<h1>${t.doneTitle}</h1><p>${t.doneBody}</p></body></html>`;
}

/**
 * One-time setup page. Only while setup is unfinished and a setup
 * code exists; afterwards it is a silent 404 forever. The bot token
 * is validated with getMe, stored AES-GCM-encrypted, the webhook is
 * registered, and the page locks. Wrong codes hit the claim brake.
 */
async function handleSetupPage(request, env, deps = {}) {
  const fetchImpl = deps.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const now = deps.now ?? (() => Date.now());
  const store = new Store(env.DB);
  const code = typeof env.SETUP_CODE === "string" ? env.SETUP_CODE.trim() : "";
  if (code.length < MIN_SETUP_CODE_LENGTH) return silent(404);
  if ((await store.getSetting("setup_done")) === "1") return silent(404);
  // An instance whose owner already claimed it (e.g. set up manually
  // before this page existed) must not keep a live setup door: the
  // setup code is burned for claiming, so it must not work here either.
  if (await store.getOwnerId()) return silent(404);
  const lang = setupLang(request);
  const html = (body, status = 200) => new Response(body, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
    },
  });
  // A missing/short/invalid webhook secret would register a webhook
  // that then rejects everything and locks the owner out; refuse
  // before anything is stored or registered.
  const hookSecret = typeof env.WEBHOOK_SECRET === "string" ? env.WEBHOOK_SECRET.trim() : "";
  if (!/^[A-Za-z0-9_-]{16,256}$/.test(hookSecret)) {
    return html(setupHtml(lang, "hookSecret"), 500);
  }
  if (request.method === "GET") return html(setupHtml(lang));
  const originHeader = request.headers.get("origin");
  if (originHeader && originHeader !== new URL(request.url).origin) {
    return silent(403);
  }
  const declared = Number(request.headers.get("content-length") ?? 0);
  if (declared > 16384) return silent(413);
  // Per-IP brake BEFORE comparing the code: online guessing is
  // capped, and a flood from one address cannot lock the owner out.
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  if (!(await store.allowRequest(`setup:${ip}`, now(), { limit: 10, windowMs: 60_000 }))) {
    return silent(429);
  }
  let form;
  try { form = await request.formData(); } catch { return html(setupHtml(lang, "formUnreadable"), 400); }
  const givenCode = String(form.get("setup_code") ?? "").trim();
  const envBotToken = String(env.BOT_TOKEN ?? "").replace(/\s+/g, "");
  const formBotToken = String(form.get("bot_token") ?? "").replace(/\s+/g, "");
  if (envBotToken && formBotToken && formBotToken !== envBotToken) {
    return html(setupHtml(lang, "tokenMismatch"), 400);
  }
  const botToken = formBotToken || envBotToken;
  if (givenCode.length > 256 || botToken.length > 256) {
    return html(setupHtml(lang, "formInvalid"), 400);
  }
  if (!timingSafeEqual(givenCode, code)) {
    return html(setupHtml(lang, "codeWrong"), 403);
  }
  if (!/^\d+:[A-Za-z0-9_-]{20,}$/.test(botToken)) {
    return html(setupHtml(lang, "tokenInvalid"), 400);
  }
  const tg = new TelegramClient({ token: botToken, fetchImpl });
  const meOk = await tg.call("getMe", {});
  if (!meOk) return html(setupHtml(lang, "tokenRejected"), 400);
  // Atomic one-time claim: concurrent POSTs / Telegram claim race
  // cannot replace the bot token after setup. Any failure rolls the
  // claim and the stored token back, so the page stays retryable.
  if (await store.getSettingFresh("owner_id")) return silent(404);
  if (!(await store.insertSettingIfAbsent("setup_done", "1"))) return silent(404);
  try {
    const keySecret = env.TOKEN_KEY || env.WEBHOOK_SECRET || code;
    const enc = await encryptToken(botToken, keySecret);
    await store.setSetting("setup_bot_token_enc", enc);
    if (await store.getSettingFresh("owner_id")) {
      await store.deleteSettings(["setup_done", "setup_bot_token_enc"]);
      return silent(404);
    }
    const origin = new URL(request.url).origin;
    const hookOk = await tg.call("setWebhook", {
      url: `${origin}/webhook`,
      secret_token: hookSecret,
      allowed_updates: ["message", "callback_query", "edited_message"],
    });
    if (!hookOk) {
      await store.deleteSettings(["setup_done", "setup_bot_token_enc"]);
      return html(setupHtml(lang, "webhookFailed"), 502);
    }
  } catch {
    await store.deleteSettings(["setup_done", "setup_bot_token_enc"]).catch(() => {});
    return html(setupHtml(lang, "temporary"), 502);
  }
  await store.audit("setup_page", "ok", now()).catch(() => {});
  return html(setupDoneHtml(lang));
}

// ---------------------------------------------------------- cron
function tehranParts(nowMs) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Tehran", year: "numeric", month: "2-digit",
    day: "2-digit", hour: "2-digit", hour12: false,
  }).formatToParts(new Date(nowMs));
  const get = (type) => parts.find((p) => p.type === type)?.value ?? "";
  return {
    date: `${get("year")}-${get("month")}-${get("day")}`,
    hour: Number(get("hour")) % 24,
  };
}

/**
 * Hourly cron: usage alert (80/95/100% of the free daily cap, each
 * threshold once per day), worker health transitions, and the daily
 * report at the chosen Tehran hour. Everything is opt-in and silent
 * when the token cannot read analytics.
 */
export async function handleScheduled(env, deps = {}) {
  const fetchImpl = deps.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const now = deps.now ?? (() => Date.now());
  const ctx = {
    env,
    updateId: null,
    now,
    waitUntil: typeof deps.waitUntil === "function" ? deps.waitUntil : null,
    store: new Store(env.DB),
    tg: new TelegramClient({ token: env.BOT_TOKEN, fetchImpl }),
    cf: new CloudflareClient({ token: null, accountId: env.CF_ACCOUNT_ID, fetchImpl }),
    fetchImpl,
  };
  await resolveBotToken(ctx);
  await ctx.store.prefetchSettings(PREFETCH_KEYS, PREFETCH_PREFIXES);
  await applyLock(ctx);
  const ownerId = await ctx.store.getOwnerId();
  if (!ownerId) return;
  const lang = await ctx.store.getLanguage();
  const t = strings(lang);
  const chatId = Number(ownerId);
  await ensureCfToken(ctx);
  const cfReady = ctx.cf.configured;

  // Usage alert.
  if (cfReady && featureOn(await ctx.store.getSetting("feat_usage_alert"))) {
    try {
      const requests = await ctx.cf.workerRequestsToday(now());
      if (requests !== null) {
        const pct = Math.floor((requests / FREE_WORKER_REQUESTS_PER_DAY) * 100);
        const crossed = USAGE_THRESHOLDS.filter((th) => pct >= th).pop();
        if (crossed) {
          const day = new Date(now()).toISOString().slice(0, 10);
          const key = `usage_alert:${ctx.cf.accountId}:${day}:${crossed}`;
          if (await ctx.store.insertSettingIfAbsent(key, "1")) {
            const sent = await sendText(ctx, chatId, lang,
              notifyScreen(t, {
                title: t.usageAlertTitle, icon: "📈", intro: t.usageIntro,
                rows: [
                  [t.usagePct, lang === "fa" ? `${pct}٪` : `${pct}%`],
                  [t.usageReq, requests],
                  [t.usageCap, FREE_WORKER_REQUESTS_PER_DAY],
                ],
                footerText: t.usageFooter,
              }),
              [[backButton(t)]]);
            if (!sent) await ctx.store.deleteSetting(key);
            await safeAudit(ctx, "usage_alert", sent ? `sent:${crossed}` : "send_failed");
          }
        }
      }
    } catch {
      await safeAudit(ctx, "usage_alert", "fail");
    }
  }

  // Worker health: only transitions notify, first sight is baseline.
  // One run per hour bucket wins the claim; overlapping crons cannot
  // double-send or overwrite each other's state.
  const cronBucket = Math.floor(now() / 3600000);
  const cronClaim = async (name) =>
    ctx.store.insertSettingIfAbsent(`cron:${name}:${cronBucket}`, "1");
  if (cfReady && featureOn(await ctx.store.getSetting("feat_health")) &&
      await cronClaim("health")) {
    try {
      const subdomain = await accountSubdomainCached(ctx);
      if (subdomain) {
        let state = {};
        try { state = JSON.parse((await ctx.store.getSetting("health_state")) ?? "{}"); } catch { state = {}; }
        const workers = (await ctx.cf.listWorkers()).slice(0, 20);
        for (const w of workers) {
          let enabled = false;
          try { enabled = (await ctx.cf.getWorkerSubdomain(w.id)).enabled; } catch { continue; }
          if (!enabled) continue;
          if (!WORKER_NAME_RE.test(w.id) ||
              !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(subdomain)) continue;
          const url = `https://${w.id}.${subdomain}.workers.dev`;
          let up = false;
          try {
            const res = await fetchImpl(url, {
              method: "GET", redirect: "manual",
              signal: AbortSignal.timeout(5000),
            });
            up = res.status < 500;
          } catch { up = false; }
          const stateKey = `${ctx.cf.accountId ?? ""}:${w.id}`;
          const prev = state[stateKey];
          const nowState = up ? "up" : "down";
          if (prev && prev !== nowState) {
            const sent = await sendText(ctx, chatId, lang,
              notifyScreen(t, {
                title: up ? t.healthUpTitle : t.healthDownTitle,
                icon: up ? "✅" : "🚨",
                intro: up ? t.healthIntroUp : t.healthIntroDown,
                rows: [
                  [t.healthWorker, w.id],
                  [t.healthState, up ? t.healthUpState : t.healthDownState],
                  [t.healthLink, url],
                ],
                footerText: t.healthFooter,
              }),
              [[backButton(t)]]);
            await safeAudit(ctx, "health_alert",
              sent ? (up ? "up" : "down") : "send_failed");
            if (!sent) continue; // keep old state: retry next hour
          }
          state[stateKey] = nowState;
        }
        await ctx.store.setSetting("health_state", JSON.stringify(state));
      }
    } catch {
      await safeAudit(ctx, "health_alert", "fail");
    }
  }

  // Daily report at/after the chosen Tehran hour, once per day
  // (catch-up: a missed hour still reports later the same day).
  if (cfReady && featureOn(await ctx.store.getSetting("feat_daily"))) {
   try {
    const { date, hour } = tehranParts(now());
    const wanted = dailyHourValue(await ctx.store.getSetting("daily_hour"));
    if (hour >= wanted &&
        await ctx.store.insertSettingIfAbsent(`daily_sent:${date}`, "1")) {
      const [workers, zones, audit] = await Promise.allSettled([
        ctx.cf.listWorkers(),
        ctx.cf.listZones(),
        ctx.store.auditSince(now() / 1000 - 24 * 60 * 60),
      ]);
      const okRows = audit.status === "fulfilled"
        ? audit.value.filter((r) => r.result === "ok") : [];
      const labels = HISTORY_LABELS[lang] ?? HISTORY_LABELS.fa;
      const recent = okRows.slice(0, 5).map((r) =>
        `${labels[r.action] ?? r.action} — ${formatDate(new Date(r.created_at * 1000).toISOString(), lang)}`);
      const sentDaily = await sendText(ctx, chatId, lang,
        notifyScreen(t, {
          title: t.dailyTitle, icon: "🗞️", intro: t.dailyIntro,
          rows: [
            [t.dailyWorkers, workers.status === "fulfilled" ? workers.value.length : t.unavailable],
            [t.dailyZones, zones.status === "fulfilled" ? zones.value.total : t.unavailable],
            [t.dailyChanges, okRows.length],
          ],
          listTitle: t.dailyRecent, listItems: recent,
          footerText: t.dailyFooter,
        }),
        [[backButton(t)]]);
      if (!sentDaily) await ctx.store.deleteSetting(`daily_sent:${date}`);
      await safeAudit(ctx, "daily_report", sentDaily ? "sent" : "send_failed");
    }
   } catch {
     await safeAudit(ctx, "daily_report", "fail");
   }
  }

  // Expired undo/restore snapshots hold plain values; drop them.
  try {
    const undoRaw = await ctx.store.getSetting("undo_pending");
    if (undoRaw) {
      let until = 0;
      try { until = Number(JSON.parse(undoRaw).until ?? 0); } catch { until = 0; }
      if (now() > until) await ctx.store.deleteSettingIf("undo_pending", undoRaw);
    }
    const pendingAt = Number(await ctx.store.getSetting("restore_pending_at") ?? 0);
    if (pendingAt && now() - pendingAt > 24 * 3600000) {
      await ctx.store.deleteSettings(["restore_pending", "restore_pending_at"]);
    }
    // Prune dated claim keys older than 3 days.
    const cutoff = new Date(now() - 3 * 86400000).toISOString().slice(0, 10);
    await ctx.store.pruneDatedKeys("daily_sent:", cutoff);
    await ctx.store.pruneDatedKeys("usage_alert:", cutoff);
    const bucketCutoff = String(Math.floor(now() / 3600000) - 48);
    await ctx.store.pruneDatedKeys("cron:health:", bucketCutoff);
    await ctx.store.pruneDatedKeys("cron:dns:", bucketCutoff);
  } catch { /* best effort */ }

  // DNS-change watch: baseline first, then one message per change.
  if (cfReady && featureOn(await ctx.store.getSetting("feat_dns_watch")) &&
      await cronClaim("dns")) {
    try {
      await dnsWatchCron(ctx, chatId, lang);
    } catch {
      await safeAudit(ctx, "dns_watch", "fail");
    }
  }

  // Update check (only when an address is configured): notify once
  // per new version, never download or run code.
  if (validHttpsUrl(env.UPDATE_CHECK_URL)) {
    try {
      const result = await fetchLatestVersion(ctx);
      if (result.state === "new" &&
          await ctx.store.insertSettingIfAbsent(`update_notified:${result.version}`, "1")) {
        const keyboard = [
          ...(result.guideUrl ? [[{ text: `🔗 ${t.updateGuideBtn}`, url: result.guideUrl }]] : []),
          [{ text: t.updateApplyBtn, callback_data: callbackData("updateapply") }],
          [backButton(t)],
        ];
        const sentUpdate = await sendText(ctx, chatId, lang,
          notifyScreen(t, {
            title: t.updateTitle, icon: "⬆️", intro: t.updateIntro,
            rows: [
              [t.updateCurrentVersion, CAB_VERSION],
              [t.updateNewVersion, result.version],
            ],
            listTitle: null, footerText: `${t.updateHonest} ${t.updateFooter}`,
          }),
          keyboard);
        if (!sentUpdate) {
          await ctx.store.deleteSetting(`update_notified:${result.version}`);
        }
        await safeAudit(ctx, "update_check",
          sentUpdate ? `notified:${result.version}` : "send_failed");
      }
    } catch {
      await safeAudit(ctx, "update_check", "fail");
    }
  }
}
