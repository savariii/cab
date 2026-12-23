// Minimal Telegram Bot API client. The bot token appears only in the
// request URL to api.telegram.org; it is never logged and never put in a
// message. Failures are swallowed (return false) so a Telegram hiccup
// cannot crash the webhook or leak internals into the chat.

function inlineKeyboard(keyboard) {
  if (!keyboard) return undefined;
  return {
    inline_keyboard: keyboard.map((row) =>
      row.map((b) =>
        b.url
          ? { text: b.text, url: b.url }
          : { text: b.text, callback_data: b.callback_data },
      ),
    ),
  };
}

function richMessage(html, rtl) {
  const rich = { html };
  if (rtl) rich.is_rtl = true;
  return rich;
}

export class TelegramClient {
  constructor({ token, fetchImpl }) {
    // Dashboard pastes often add stray whitespace/newlines; a token never
    // contains any, so strip them all instead of failing every send.
    this.token = typeof token === "string" ? token.replace(/\s+/g, "") : token;
    this.fetchImpl = fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  async call(method, payload) {
    if (!this.token) {
      this.lastError = "no_token";
      return false;
    }
    try {
      const res = await this.fetchImpl(
        `https://api.telegram.org/bot${this.token}/${method}`,
        {
          method: "POST", signal: AbortSignal.timeout(10000),
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        },
      );
      if (res.ok === true) {
        // A 200 with a broken body is NOT success: token deletion,
        // getMe and setWebhook must never be assumed done.
        let body = null;
        try { body = await res.clone().json(); } catch { body = null; }
        if (!body || (body.ok !== true && body.result === undefined)) {
          this.lastError = body
            ? `${body.error_code ?? res.status}:${body.description ?? "error"}`.slice(0, 120)
            : `bad_body:${res.status}`;
          return false;
        }
        this.lastError = null;
        return true;
      }
      // Record only Telegram's error code/description, never the token.
      let detail = `http_${res.status}`;
      try {
        const body = await res.json();
        if (body && typeof body.description === "string") {
          // Editing to identical content is not a failure: the screen
          // is already exactly as requested. Succeed silently so the
          // caller never falls back to sending a duplicate message.
          if (body.description.includes("message is not modified")) {
            this.lastError = null;
            return true;
          }
          detail = `${body.error_code ?? res.status}:${body.description}`
            .slice(0, 120);
        }
      } catch { /* keep http status */ }
      this.lastError = detail;
      return false;
    } catch (err) {
      const msg = err && err.message ? String(err.message) : "network";
      // Never record anything that could contain the token itself.
      this.lastError = this.token && msg.includes(this.token)
        ? "network"
        : `network:${msg}`.slice(0, 120);
      return false;
    }
  }

  // Buttons always live under the message (inline keyboard).
  // Only text/callback_data go out.
  sendMessage(chatId, text, keyboard) {
    return this.call("sendMessage", {
      chat_id: chatId,
      text,
      parse_mode: "HTML",
      disable_web_page_preview: true,
      reply_markup: inlineKeyboard(keyboard),
    });
  }

  editMessage(chatId, messageId, text, keyboard) {
    return this.call("editMessageText", {
      chat_id: chatId,
      message_id: messageId,
      text,
      parse_mode: "HTML",
      disable_web_page_preview: true,
      reply_markup: inlineKeyboard(keyboard),
    });
  }

  // Rich Messages (Bot API 10.3): sendRichMessage for new messages,
  // rich_message parameter of editMessageText for edits. The inline
  // keyboard rides along as reply_markup, under the message.
  sendRich(chatId, html, rtl, keyboard) {
    return this.call("sendRichMessage", {
      chat_id: chatId,
      rich_message: richMessage(html, rtl),
      reply_markup: inlineKeyboard(keyboard),
    });
  }

  editRich(chatId, messageId, html, rtl, keyboard) {
    return this.call("editMessageText", {
      chat_id: chatId,
      message_id: messageId,
      rich_message: richMessage(html, rtl),
      reply_markup: inlineKeyboard(keyboard),
    });
  }

  /** Resolve a Telegram file_id to its download path (getFile). */
  async getFilePath(fileId) {
    if (!this.token) return null;
    try {
      const res = await this.fetchImpl(
        `https://api.telegram.org/bot${this.token}/getFile`,
        {
          method: "POST", signal: AbortSignal.timeout(10000),
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ file_id: fileId }),
        },
      );
      if (res.ok !== true) return null;
      const body = await res.json();
      const path = body?.result?.file_path;
      return typeof path === "string" && path && !path.includes("..") ? path : null;
    } catch {
      return null;
    }
  }

  /** Download a user-sent file's bytes, capped. Null on any failure. */
  async downloadFile(fileId, maxBytes = 10 * 1024 * 1024) {
    const path = await this.getFilePath(fileId);
    if (!path) return null;
    try {
      const res = await this.fetchImpl(
        `https://api.telegram.org/file/bot${this.token}/${path}`,
        { method: "GET", signal: AbortSignal.timeout(15000) },
      );
      if (res.ok !== true || typeof res.arrayBuffer !== "function") return null;
      const declared = Number(res.headers?.get?.("content-length") ?? 0);
      if (declared > maxBytes) return null;
      const bytes = await res.arrayBuffer();
      return bytes.byteLength > maxBytes ? null : bytes;
    } catch {
      return null;
    }
  }

  /** Send a file (text or bytes, e.g. a Worker script or R2 object). */
  async sendDocument(chatId, filename, content, caption) {
    if (!this.token) {
      this.lastError = "no_token";
      return false;
    }
    try {
      const form = new FormData();
      form.append("chat_id", String(chatId));
      if (caption) form.append("caption", caption);
      form.append(
        "document",
        content instanceof ArrayBuffer || ArrayBuffer.isView(content)
          ? new Blob([content], { type: "application/octet-stream" })
          : new Blob([String(content)], { type: "text/javascript" }),
        filename,
      );
      const res = await this.fetchImpl(
        `https://api.telegram.org/bot${this.token}/sendDocument`,
        { method: "POST", signal: AbortSignal.timeout(10000), body: form },
      );
      if (res.ok !== true) {
        this.lastError = `http_${res.status}`;
        return false;
      }
      let body = null;
      try { body = await res.clone().json(); } catch { body = null; }
      if (!body || (body.ok !== true && body.result === undefined)) {
        this.lastError = `bad_body:${res.status}`;
        return false;
      }
      this.lastError = null;
      return true;
    } catch {
      this.lastError = "network";
      return false;
    }
  }

  deleteMessage(chatId, messageId) {
    return this.call("deleteMessage", { chat_id: chatId, message_id: messageId });
  }

  setMyCommands(commands, languageCode) {
    return this.call("setMyCommands", {
      commands,
      ...(languageCode ? { language_code: languageCode } : {}),
    });
  }

  answerCallback(callbackQueryId) {
    return this.call("answerCallbackQuery", { callback_query_id: callbackQueryId });
  }
}
