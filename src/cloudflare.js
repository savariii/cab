// Cloudflare API client — controlled-write phase.
//
// The guard is structural, not a convention: `request()` throws before
// any fetch is constructed unless the method+path pair matches the
// explicit whitelist below (the exact actions the bot's menus expose).
// There is no raw-API mode and no way to reach token/billing/member
// endpoints through this client.
//
// Errors are classified into kinds and the raw API body is dropped, so a
// raw error dump (or anything echoing the token) can never reach the chat
// or the audit log.

export class GuardError extends Error {
  constructor(method, path) {
    super(`guard: ${method} ${path} is not whitelisted`);
    this.name = "GuardError";
  }
}
// Backwards-compatible alias (phase-1 name).
export const ReadOnlyGuardError = GuardError;

export class CloudflareError extends Error {
  // kind: "permission" | "auth_invalid" | "access_not_enabled" |
  // "not_enabled" | "already_exists" | "other_account" | "plan_limit" |
  // "not_found" | "rate_limit" | "invalid" | "config" | "locked" | "generic"
  constructor(kind, status = 0) {
    super(`cloudflare error: ${kind}`);
    this.name = "CloudflareError";
    this.kind = kind;
    this.status = status;
  }
}

const API_BASE = "https://api.cloudflare.com/client/v4";
const LIST_PER_PAGE = 50;
const ID = "[A-Za-z0-9._~%+!*'()-]+"; // one encoded path segment
const HEX = "[a-f0-9]{32}";

// method + path-template whitelist. Query strings are stripped before
// matching. Anything else is refused before fetch.
const WHITELIST = [
  ["GET", /^\/accounts$/],
  ["GET", new RegExp(`^/accounts/${HEX}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/workers/scripts$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/workers/scripts/${ID}$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/workers/scripts/${ID}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/workers/scripts/${ID}/settings$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/workers/subdomain$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/workers/scripts/${ID}/subdomain$`)],
  ["POST", new RegExp(`^/accounts/${HEX}/workers/scripts/${ID}/subdomain$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/workers/routes$`)],
  ["GET", /^\/zones$/],
  ["POST", /^\/zones$/],
  ["GET", new RegExp(`^/zones/${HEX}$`)],
  ["PATCH", new RegExp(`^/zones/${HEX}$`)],
  ["DELETE", new RegExp(`^/zones/${HEX}$`)],
  ["GET", new RegExp(`^/zones/${HEX}/dns_records$`)],
  ["POST", new RegExp(`^/zones/${HEX}/dns_records$`)],
  ["GET", new RegExp(`^/zones/${HEX}/dns_records/${HEX}$`)],
  ["PUT", new RegExp(`^/zones/${HEX}/dns_records/${HEX}$`)],
  ["DELETE", new RegExp(`^/zones/${HEX}/dns_records/${HEX}$`)],
  ["POST", new RegExp(`^/zones/${HEX}/purge_cache$`)],
  ["GET", new RegExp(`^/zones/${HEX}/settings/(development_mode|ssl|always_use_https|min_tls_version|http3|brotli|rocket_loader)$`)],
  ["PATCH", new RegExp(`^/zones/${HEX}/settings/(development_mode|ssl|always_use_https|min_tls_version|http3|brotli|rocket_loader)$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/d1/database$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/d1/database/${ID}$`)],
  ["POST", new RegExp(`^/accounts/${HEX}/d1/database/${ID}/query$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/storage/kv/namespaces$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/storage/kv/namespaces/${HEX}/keys$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/storage/kv/namespaces/${HEX}/values/${ID}$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/storage/kv/namespaces/${HEX}/values/${ID}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/r2/buckets$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/r2/buckets/${ID}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/r2/buckets/${ID}/objects$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/r2/buckets/${ID}/objects/${ID}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/pages/projects$`)],
  ["POST", new RegExp(`^/accounts/${HEX}/pages/projects$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/pages/projects/${ID}/domains$`)],
  ["POST", new RegExp(`^/accounts/${HEX}/pages/projects/${ID}/domains$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/pages/projects/${ID}/domains/${ID}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/workers/domains$`)],
  ["PUT", new RegExp(`^/accounts/${HEX}/workers/domains$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/workers/domains/${ID}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/pages/projects/${ID}$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/pages/projects/${ID}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/pages/projects/${ID}/deployments$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/queues$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/queues/${ID}$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/queues/${ID}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/cfd_tunnel$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/cfd_tunnel/${ID}$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/cfd_tunnel/${ID}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/access/apps$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/access/apps/${ID}$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/access/apps/${ID}$`)],
  ["GET", new RegExp(`^/zones/${HEX}/rulesets$`)],
  ["GET", new RegExp(`^/zones/${HEX}/rulesets/${HEX}$`)],
  ["PATCH", new RegExp(`^/zones/${HEX}/rulesets/${HEX}/rules/${HEX}$`)],
  ["DELETE", new RegExp(`^/zones/${HEX}/rulesets/${HEX}/rules/${HEX}$`)],
  ["GET", new RegExp(`^/zones/${HEX}/pagerules$`)],
  ["PATCH", new RegExp(`^/zones/${HEX}/pagerules/${HEX}$`)],
  ["DELETE", new RegExp(`^/zones/${HEX}/pagerules/${HEX}$`)],
  ["GET", new RegExp(`^/zones/${HEX}/analytics/dashboard$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/audit_logs$`)],
  ["PUT", new RegExp(`^/accounts/${HEX}/workers/scripts/${ID}$`)],
  ["PATCH", new RegExp(`^/accounts/${HEX}/workers/scripts/${ID}/settings$`)],
  ["PUT", new RegExp(`^/accounts/${HEX}/workers/scripts/${ID}/secrets$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/workers/scripts/${ID}/secrets/${ID}$`)],
  ["POST", new RegExp(`^/accounts/${HEX}/workers/routes$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/workers/routes/${ID}$`)],
  ["POST", new RegExp(`^/accounts/${HEX}/d1/database$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/d1/database/${ID}$`)],
  ["POST", new RegExp(`^/accounts/${HEX}/storage/kv/namespaces$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/storage/kv/namespaces/${HEX}$`)],
  ["PUT", new RegExp(`^/accounts/${HEX}/storage/kv/namespaces/${HEX}/values/${ID}$`)],
  ["POST", new RegExp(`^/accounts/${HEX}/r2/buckets$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/r2/buckets/${ID}$`)],
  ["PUT", new RegExp(`^/accounts/${HEX}/r2/buckets/${ID}/objects/${ID}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/r2/buckets/${ID}/objects/${ID}$`)],
  ["GET", new RegExp(`^/accounts/${HEX}/pages/projects/${ID}/deployments/${ID}$`)],
  ["DELETE", new RegExp(`^/accounts/${HEX}/pages/projects/${ID}/deployments/${ID}$`)],
  ["POST", new RegExp(`^/accounts/${HEX}/queues$`)],
  ["POST", new RegExp(`^/accounts/${HEX}/cfd_tunnel$`)],
  ["POST", new RegExp(`^/accounts/${HEX}/access/apps$`)],
  ["POST", new RegExp(`^/zones/${HEX}/rulesets$`)],
  ["POST", new RegExp(`^/zones/${HEX}/rulesets/${HEX}/rules$`)],
  ["POST", new RegExp(`^/zones/${HEX}/pagerules$`)],
  ["PUT", new RegExp(`^/zones/${HEX}/pagerules/${HEX}$`)],
  ["POST", /^\/graphql$/],
];

export function isWhitelisted(method, path) {
  const clean = String(path).split("?")[0];
  // Encoded dot segments (%2e) normalize away in URL parsing and
  // must never match an ID slot.
  if (/%2e/i.test(clean)) return false;
  return WHITELIST.some(([m, re]) => m === method && re.test(clean));
}

/** Clean an API error message for display: redact secrets/ids, cap length. */
export function sanitizeApiMessage(message) {
  let s = String(message ?? "")
    .replace(/[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, " ")
    .replace(/Bearer\s+\S+/gi, "Bearer …")
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "…")
    .replace(/\b[a-f0-9]{32,}\b/gi, "…")
    .replace(/\b[A-Za-z0-9_-]{40,}\b/g, "…")
    .replace(/\s+/g, " ").trim();
  if (s.length > 240) s = `${s.slice(0, 239)}…`;
  return s;
}

export class CloudflareClient {
  constructor({ token, accountId, fetchImpl }) {
    this.token = token;
    this.accountId = accountId;
    // Read-only lock: when true, every non-GET request is refused
    // here in the client, so no menu/flow/raw path can write. The
    // one exception is a D1 SELECT/WITH query (a read wearing POST).
    this.readOnly = false;
    this.lockCheck = null; // async () => boolean, fresh revocation check
    this.fetchImpl = fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  get configured() {
    return Boolean(this.token && this.accountId);
  }

  async request(method, path, { body, raw = false, form = null, rawBody = null, contentType = null, bytes = false } = {}) {
    if (typeof path !== "string" || !path.startsWith("/") ||
        path.split("/").some((seg) => seg === ".." || seg === ".")) {
      throw new GuardError(method, String(path));
    }
    if (!isWhitelisted(method, path)) throw new GuardError(method, path);
    if (method !== "GET" && !isReadOnlyQuery(path, body)) {
      if (this.readOnly || (this.lockCheck && await this.lockCheck())) {
        throw new CloudflareError("locked");
      }
    }
    if (!this.token || (!this.accountId && !(method === "GET" && path.split("?")[0] === "/accounts"))) throw new CloudflareError("config");
    let res;
    try {
      res = await this.fetchImpl(`${API_BASE}${path}`, {
        method, signal: AbortSignal.timeout(15000),
        // Never follow a redirect with the Authorization header attached.
        // Workers rejects redirect:"error" without a compat flag, so use
        // "manual" and treat any 3xx as an error below.
        redirect: "manual",
        headers: {
          Authorization: `Bearer ${this.token}`,
          Accept: raw || bytes ? "*/*" : "application/json",
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
          ...(contentType ? { "Content-Type": contentType } : {}),
        },
        ...(form ? { body: form } : rawBody !== null ? { body: rawBody } : body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
    } catch (err) {
      const e = new CloudflareError("generic");
      e.detail = String(err?.message ?? "fetch failed").slice(0, 120);
      throw e;
    }
    if (res.status >= 300 && res.status < 400) {
      throw new CloudflareError("generic", res.status);
    }
    if (raw || bytes) {
      if (!res.ok) throw await apiErrorFromBody(res, this.token);
      if (bytes) return typeof res.arrayBuffer === "function" ? await res.arrayBuffer() : new ArrayBuffer(0);
      return typeof res.text === "function" ? await res.text() : "";
    }
    let parsed = null;
    try {
      parsed = await res.json();
    } catch {
      parsed = null;
    }
    // GraphQL answers {data:...} / {errors:[...]} instead of the
    // REST {success,result} envelope.
    if (path === "/graphql") {
      if (!res.ok || !parsed || parsed.errors?.length || !parsed.data) {
        const first = asArray(parsed?.errors)[0] ?? {};
        const codes = asArray(parsed?.errors)
          .map((x) => Number(x?.extensions?.code ?? x?.code))
          .filter((c) => Number.isInteger(c));
        const message = String(first?.message ?? "");
        const e = new CloudflareError(
          classifyError(res.status, codes, message), res.status);
        e.codes = codes;
        e.apiMessage = sanitizeApiMessage(message);
        if (this.token) e.apiMessage = e.apiMessage.split(this.token).join("…");
        throw e;
      }
      return parsed;
    }
    if (!res.ok || !parsed || parsed.success !== true) {
      const codes = asArray(parsed?.errors)
        .map((x) => Number(x?.code)).filter((c) => Number.isInteger(c));
      const rawMessage = String(asArray(parsed?.errors)[0]?.message ?? "");
      const e = new CloudflareError(
        classifyError(res.status, codes, rawMessage), res.status);
      e.codes = codes;
      // Sanitized first API message for display under the friendly
      // text: no tokens, ids, emails or control/bidi characters.
      e.apiMessage = sanitizeApiMessage(asArray(parsed?.errors)[0]?.message);
      if (this.token) e.apiMessage = e.apiMessage.split(this.token).join("…");
      throw e;
    }
    return parsed;
  }

  acct(path) {
    return `/accounts/${enc(this.accountId)}${path}`;
  }

  /** Accounts this token can reach (token-only account discovery). */
  async listAccounts() {
    const body = await this.request("GET", "/accounts?per_page=50");
    return asArray(body.result)
      .filter((a) => a && typeof a === "object" && /^[a-f0-9]{32}$/i.test(String(a.id ?? "")))
      .map((a) => ({ id: String(a.id).toLowerCase(), name: String(a.name ?? "") }));
  }

  async getAccount() {
    const body = await this.request("GET", this.acct(""));
    return body.result ?? {};
  }

  // -------------------------------------------------------------- workers
  async listWorkers() {
    const body = await this.request("GET", this.acct("/workers/scripts"));
    return asArray(body.result).filter((w) => w && typeof w === "object").map((w) => ({
      id: String(w.id ?? ""),
      createdOn: String(w.created_on ?? ""),
      modifiedOn: String(w.modified_on ?? ""),
    }));
  }

  async getWorkerSettings(name) {
    const body = await this.request(
      "GET",
      this.acct(`/workers/scripts/${enc(name)}/settings`),
    );
    const r = body.result ?? {};
    // Names and types for display. Secret values are never returned by
    // the API; plain_text values ride along ONLY so the edit screen can
    // show/edit them (the detail screen never renders them).
    return {
      compatibilityDate: String(r.compatibility_date ?? ""),
      compatibilityFlags: asArray(r.compatibility_flags).map(String),
      bindings: asArray(r.bindings).filter((b) => b && typeof b === "object").map((b) => ({
        type: String(b.type ?? ""),
        name: String(b.name ?? ""),
        ...(b.type === "plain_text" ? { text: String(b.text ?? "") } : {}),
      })),
    };
  }

  async getWorkerSubdomain(name) {
    const body = await this.request(
      "GET",
      this.acct(`/workers/scripts/${enc(name)}/subdomain`),
    );
    return {
      enabled: body.result?.enabled === true,
      previewsEnabled: body.result?.previews_enabled === true,
    };
  }

  /** Account workers.dev subdomain label, or "" when none is set. */
  async getAccountSubdomain() {
    const body = await this.request("GET", this.acct("/workers/subdomain"));
    return String(body.result?.subdomain ?? "");
  }

  async setWorkerSubdomain(name, enabled) {
    await this.request("POST", this.acct(`/workers/scripts/${enc(name)}/subdomain`), {
      body: { enabled: enabled === true },
    });
  }

  async listWorkerRoutes(name) {
    try {
      const body = await this.request("GET", this.acct("/workers/routes"));
      return asArray(body.result)
        .filter((r) => String(r.script ?? "") === name)
        .map((r) => String(r.pattern ?? ""));
    } catch {
      return []; // routes are best-effort detail, never fatal
    }
  }

  async downloadWorkerScript(name) {
    return this.request("GET", this.acct(`/workers/scripts/${enc(name)}`), { raw: true });
  }

  async deleteWorker(name) {
    await this.request("DELETE", this.acct(`/workers/scripts/${enc(name)}`));
  }

  /**
   * Full current bindings, verbatim, for a settings PATCH that must
   * preserve everything it does not change. Secret entries are reduced
   * to {type,name} (the API never returns their values; sending the
   * name keeps the secret). Never rendered to chat as-is.
   */
  async getWorkerBindingsRaw(name) {
    const body = await this.request(
      "GET",
      this.acct(`/workers/scripts/${enc(name)}/settings`),
    );
    return asArray(body.result?.bindings).map((b) =>
      b && b.type === "secret_text"
        ? { type: "secret_text", name: String(b.name ?? "") }
        : b,
    );
  }

  /** Replace the binding set (caller passes the FULL preserved set). */
  async patchWorkerBindings(name, bindings) {
    const form = new FormData();
    form.append(
      "settings",
      new Blob([JSON.stringify({ bindings })], { type: "application/json" }),
      "settings.json",
    );
    await this.request("PATCH", this.acct(`/workers/scripts/${enc(name)}/settings`), { form });
  }

  async putWorkerSecret(name, secretName, value) {
    await this.request("PUT", this.acct(`/workers/scripts/${enc(name)}/secrets`), {
      body: { name: secretName, text: value, type: "secret_text" },
    });
  }

  async deleteWorkerSecret(name, secretName) {
    await this.request(
      "DELETE",
      this.acct(`/workers/scripts/${enc(name)}/secrets/${enc(secretName)}`),
    );
  }

  /**
   * Deploy single-file module code. keepBindings lists binding TYPES
   * to retain from the previous version (all of them, for an edit), so
   * variables, secrets and resource bindings survive a code upload.
   */
  async uploadWorkerScript(name, code, { compatibilityDate, keepBindings, compatibilityFlags, keepAssets } = {}) {
    const metadata = { main_module: "worker.js" };
    if (compatibilityDate) metadata.compatibility_date = compatibilityDate;
    if (compatibilityFlags?.length) metadata.compatibility_flags = compatibilityFlags;
    if (keepBindings?.length) metadata.keep_bindings = keepBindings;
    if (keepAssets) metadata.keep_assets = true;
    const form = new FormData();
    form.append(
      "metadata",
      new Blob([JSON.stringify(metadata)], { type: "application/json" }),
      "metadata.json",
    );
    form.append(
      "worker.js",
      new Blob([String(code)], { type: "application/javascript+module" }),
      "worker.js",
    );
    await this.request("PUT", this.acct(`/workers/scripts/${enc(name)}`), { form });
  }

  async listRoutesForWorker(name) {
    const body = await this.request("GET", this.acct("/workers/routes"));
    return asArray(body.result)
      .filter((r) => String(r.script ?? "") === name)
      .map((r) => ({ id: String(r.id ?? ""), pattern: String(r.pattern ?? "") }));
  }

  async listAllRoutes() {
    const body = await this.request("GET", this.acct("/workers/routes"));
    return asArray(body.result)
      .filter((r) => r && typeof r === "object")
      .map((r) => ({ id: String(r.id ?? ""), pattern: String(r.pattern ?? ""),
        script: String(r.script ?? "") }));
  }

  async createWorkerRoute(pattern, script) {
    await this.request("POST", this.acct("/workers/routes"), {
      body: { pattern, script },
    });
  }

  async deleteWorkerRoute(routeId) {
    await this.request("DELETE", this.acct(`/workers/routes/${enc(routeId)}`));
  }

  // ---------------------------------------------------------------- zones
  async listZones() {
    const body = await this.request(
      "GET",
      `/zones?account.id=${enc(this.accountId)}&per_page=${LIST_PER_PAGE}&page=1`,
    );
    return {
      items: asArray(body.result).filter((z) => z && typeof z === "object").map((z) => ({
        id: String(z.id ?? ""),
        name: String(z.name ?? ""),
        status: String(z.status ?? ""),
      })),
      total: totalOf(body),
    };
  }

  /** Add a domain (full zone, free plan by default) to this account. */
  async createZone(name) {
    const body = await this.request("POST", "/zones", {
      body: { name, account: { id: this.accountId }, type: "full" },
    });
    const z = body.result ?? {};
    return {
      id: String(z.id ?? ""),
      name: String(z.name ?? name),
      status: String(z.status ?? "pending"),
      plan: String(z.plan?.name ?? ""),
      nameServers: asArray(z.name_servers).map(String),
    };
  }

  async getZone(zoneId) {
    const body = await this.request("GET", `/zones/${enc(zoneId)}`);
    const z = body.result ?? {};
    return {
      id: String(z.id ?? zoneId),
      name: String(z.name ?? ""),
      status: String(z.status ?? ""),
      plan: String(z.plan?.name ?? ""),
      nameServers: asArray(z.name_servers).map(String),
      createdOn: String(z.created_on ?? ""),
      paused: z.paused === true,
    };
  }

  /** Pause/unpause a zone (PATCH {paused}); reversible. */
  async setZonePaused(zoneId, paused) {
    await this.request("PATCH", `/zones/${enc(zoneId)}`, {
      body: { paused: paused === true },
    });
  }

  /** Delete a zone and all its DNS/settings. Irreversible. */
  async deleteZone(zoneId) {
    await this.request("DELETE", `/zones/${enc(zoneId)}`);
  }

  async getZoneSetting(zoneId, setting) {
    const body = await this.request("GET", `/zones/${enc(zoneId)}/settings/${setting}`);
    return String(body.result?.value ?? "");
  }

  async setZoneSetting(zoneId, setting, value) {
    await this.request("PATCH", `/zones/${enc(zoneId)}/settings/${setting}`, {
      body: { value },
    });
  }

  async purgeZoneCache(zoneId) {
    await this.request("POST", `/zones/${enc(zoneId)}/purge_cache`, {
      body: { purge_everything: true },
    });
  }

  // ------------------------------------------------------------------ DNS
  async listDnsRecords(zoneId) {
    const body = await this.request(
      "GET",
      `/zones/${enc(zoneId)}/dns_records?per_page=${LIST_PER_PAGE}&page=1`,
    );
    return {
      items: asArray(body.result).filter((r) => r && typeof r === "object").map(dnsRecord),
      total: totalOf(body),
    };
  }

  async createDnsRecord(zoneId, record) {
    const body = await this.request("POST", `/zones/${enc(zoneId)}/dns_records`, {
      body: record,
    });
    return dnsRecord(body.result ?? {});
  }

  async updateDnsRecord(zoneId, recordId, record) {
    const body = await this.request(
      "PUT",
      `/zones/${enc(zoneId)}/dns_records/${enc(recordId)}`,
      { body: record },
    );
    return dnsRecord(body.result ?? {});
  }

  async deleteDnsRecord(zoneId, recordId) {
    await this.request("DELETE", `/zones/${enc(zoneId)}/dns_records/${enc(recordId)}`);
  }

  // ------------------------------------------------------------------- D1
  async listD1Databases() {
    const body = await this.request(
      "GET",
      this.acct(`/d1/database?per_page=${LIST_PER_PAGE}&page=1`),
    );
    return {
      items: asArray(body.result).filter((d) => d && typeof d === "object").map((d) => ({
        uuid: String(d.uuid ?? ""),
        name: String(d.name ?? ""),
      })),
      total: totalOf(body),
    };
  }

  async getD1Database(uuid) {
    const body = await this.request("GET", this.acct(`/d1/database/${enc(uuid)}`));
    const d = body.result ?? {};
    return {
      uuid: String(d.uuid ?? uuid),
      name: String(d.name ?? ""),
      createdAt: String(d.created_at ?? ""),
      numTables: Number.isInteger(d.num_tables) ? d.num_tables : null,
      fileSize: Number.isInteger(d.file_size) ? d.file_size : null,
    };
  }

  async createD1Database(name) {
    await this.request("POST", this.acct("/d1/database"), { body: { name } });
  }
  async deleteD1Database(uuid) {
    await this.request("DELETE", this.acct(`/d1/database/${enc(uuid)}`));
  }
  async queryD1(uuid, sql) {
    const body = await this.request("POST", this.acct(`/d1/database/${enc(uuid)}/query`), {
      body: { sql },
    });
    const first = asArray(body.result)[0] ?? {};
    return asArray(first.results);
  }

  // ------------------------------------------------------------------- KV
  async listKvNamespaces() {
    const body = await this.request(
      "GET",
      this.acct(`/storage/kv/namespaces?per_page=${LIST_PER_PAGE}&page=1`),
    );
    return {
      items: asArray(body.result).filter((n) => n && typeof n === "object").map((n) => ({
        id: String(n.id ?? ""),
        title: String(n.title ?? ""),
      })),
      total: totalOf(body),
    };
  }

  async createKvNamespace(title) {
    await this.request("POST", this.acct("/storage/kv/namespaces"), { body: { title } });
  }
  async deleteKvNamespace(namespaceId) {
    await this.request("DELETE", this.acct(`/storage/kv/namespaces/${enc(namespaceId)}`));
  }
  async putKvValue(namespaceId, key, value) {
    await this.request(
      "PUT",
      this.acct(`/storage/kv/namespaces/${enc(namespaceId)}/values/${enc(key)}`),
      { rawBody: String(value), contentType: "text/plain" },
    );
  }
  async listKvKeys(namespaceId) {
    const body = await this.request(
      "GET",
      this.acct(`/storage/kv/namespaces/${enc(namespaceId)}/keys?limit=${LIST_PER_PAGE}`),
    );
    return {
      items: asArray(body.result).filter((k) => k && typeof k === "object").map((k) => ({ name: String(k.name ?? "") })),
      total: asArray(body.result).length,
    };
  }

  async getKvValue(namespaceId, key) {
    return this.request(
      "GET",
      this.acct(`/storage/kv/namespaces/${enc(namespaceId)}/values/${enc(key)}`),
      { raw: true },
    );
  }

  async deleteKvKey(namespaceId, key) {
    await this.request(
      "DELETE",
      this.acct(`/storage/kv/namespaces/${enc(namespaceId)}/values/${enc(key)}`),
    );
  }

  // ------------------------------------------------------------------- R2
  async listR2Buckets() {
    const body = await this.request("GET", this.acct("/r2/buckets"));
    const buckets = asArray(body.result?.buckets).filter((b) => b && typeof b === "object");
    return {
      items: buckets.map((b) => ({
        name: String(b.name ?? ""),
        creationDate: String(b.creation_date ?? ""),
      })),
      total: buckets.length,
    };
  }

  async createR2Bucket(name) {
    await this.request("POST", this.acct("/r2/buckets"), { body: { name } });
  }
  async deleteR2Bucket(name) {
    await this.request("DELETE", this.acct(`/r2/buckets/${enc(name)}`));
  }
  async putR2Object(bucket, key, bytes) {
    await this.request(
      "PUT",
      this.acct(`/r2/buckets/${enc(bucket)}/objects/${enc(key)}`),
      { rawBody: bytes, contentType: "application/octet-stream" },
    );
  }
  async getR2Object(bucket, key) {
    return this.request(
      "GET",
      this.acct(`/r2/buckets/${enc(bucket)}/objects/${enc(key)}`),
      { bytes: true },
    );
  }
  async listR2Objects(bucket) {
    const body = await this.request(
      "GET",
      this.acct(`/r2/buckets/${enc(bucket)}/objects?per_page=${LIST_PER_PAGE}`),
    );
    return {
      items: asArray(body.result).filter((o) => o && typeof o === "object").map((o) => ({
        key: String(o.key ?? ""),
        size: Number.isInteger(o.size) ? o.size : null,
      })),
      total: asArray(body.result).length,
    };
  }

  async deleteR2Object(bucket, key) {
    await this.request(
      "DELETE",
      this.acct(`/r2/buckets/${enc(bucket)}/objects/${enc(key)}`),
    );
  }
  // ---------------------------------------------------------- extra areas
  async listPagesProjects() {
    const body = await this.request("GET", this.acct("/pages/projects"));
    return { items: asArray(body.result).filter((p) => p && typeof p === "object").map((p) => ({
      id: String(p.name ?? ""), name: String(p.name ?? ""),
      subdomain: String(p.subdomain ?? ""), createdOn: String(p.created_on ?? ""),
    })), total: asArray(body.result).length };
  }
  async createPagesProject(name, productionBranch) {
    const body = await this.request("POST", this.acct("/pages/projects"), {
      body: { name, production_branch: productionBranch },
    });
    const p = body.result ?? {};
    return { name: String(p.name ?? name), subdomain: String(p.subdomain ?? "") };
  }
  async listPagesDomains(project) {
    const body = await this.request("GET", this.acct(`/pages/projects/${enc(project)}/domains`));
    return asArray(body.result).filter((d) => d && typeof d === "object").map((d) => ({
      name: String(d.name ?? ""), status: String(d.status ?? ""),
    }));
  }
  async addPagesDomain(project, domain) {
    await this.request("POST", this.acct(`/pages/projects/${enc(project)}/domains`),
      { body: { name: domain } });
  }
  async deletePagesDomain(project, domain) {
    await this.request("DELETE",
      this.acct(`/pages/projects/${enc(project)}/domains/${enc(domain)}`));
  }
  async listWorkerDomains() {
    const body = await this.request("GET", this.acct("/workers/domains"));
    return asArray(body.result).filter((d) => d && typeof d === "object").map((d) => ({
      id: String(d.id ?? ""), hostname: String(d.hostname ?? ""),
      service: String(d.service ?? ""), zoneName: String(d.zone_name ?? ""),
    }));
  }
  async attachWorkerDomain(hostname, service, zoneId) {
    await this.request("PUT", this.acct("/workers/domains"), {
      body: { hostname, service, zone_id: zoneId, environment: "production" },
    });
  }
  async deleteWorkerDomain(domainId) {
    await this.request("DELETE", this.acct(`/workers/domains/${enc(domainId)}`));
  }
  async deletePagesProject(name) {
    await this.request("DELETE", this.acct(`/pages/projects/${enc(name)}`));
  }
  async listPagesDeployments(project) {
    const body = await this.request("GET", this.acct(`/pages/projects/${enc(project)}/deployments`));
    return { items: asArray(body.result).filter((d) => d && typeof d === "object").map((d) => ({
      id: String(d.id ?? ""), environment: String(d.environment ?? ""),
      url: String(d.url ?? ""), createdOn: String(d.created_on ?? ""),
      status: String(d.latest_stage?.status ?? d.deployment_trigger?.type ?? ""),
      branch: String(d.deployment_trigger?.metadata?.branch ?? ""),
    })), total: asArray(body.result).length };
  }
  async deletePagesDeployment(project, deploymentId) {
    await this.request("DELETE",
      this.acct(`/pages/projects/${enc(project)}/deployments/${enc(deploymentId)}`));
  }
  async createQueue(name) {
    await this.request("POST", this.acct("/queues"), { body: { queue_name: name } });
  }
  async createTunnel(name) {
    // Remotely-managed tunnel: no local secret needed to create it.
    await this.request("POST", this.acct("/cfd_tunnel"),
      { body: { name, config_src: "cloudflare" } });
  }
  async createAccessApp(name, domain) {
    await this.request("POST", this.acct("/access/apps"), {
      body: { name, domain, type: "self_hosted", session_duration: "24h" },
    });
  }
  async listQueues() {
    const body = await this.request("GET", this.acct("/queues"));
    return { items: asArray(body.result).filter((q) => q && typeof q === "object").map((q) => ({
      id: String(q.queue_id ?? ""), name: String(q.queue_name ?? ""),
      createdOn: String(q.created_on ?? ""),
    })), total: asArray(body.result).length };
  }
  async deleteQueue(id) {
    await this.request("DELETE", this.acct(`/queues/${enc(id)}`));
  }
  async listTunnels() {
    const body = await this.request("GET", this.acct("/cfd_tunnel?is_deleted=false"));
    return { items: asArray(body.result).filter((t) => t && typeof t === "object").map((t) => ({
      id: String(t.id ?? ""), name: String(t.name ?? ""),
      status: String(t.status ?? ""), createdOn: String(t.created_at ?? ""),
    })), total: asArray(body.result).length };
  }
  async deleteTunnel(id) {
    await this.request("DELETE", this.acct(`/cfd_tunnel/${enc(id)}`));
  }
  async listAccessApps() {
    const body = await this.request("GET", this.acct("/access/apps"));
    return { items: asArray(body.result).filter((a) => a && typeof a === "object").map((a) => ({
      id: String(a.id ?? ""), name: String(a.name ?? ""),
      domain: String(a.domain ?? ""), type: String(a.type ?? ""),
    })), total: asArray(body.result).length };
  }
  async deleteAccessApp(id) {
    await this.request("DELETE", this.acct(`/access/apps/${enc(id)}`));
  }
  async listZoneRulesets(zoneId) {
    const body = await this.request("GET", `/zones/${enc(zoneId)}/rulesets`);
    return { items: asArray(body.result).filter((r) => r && typeof r === "object").map((r) => ({
      id: String(r.id ?? ""), name: String(r.name ?? ""),
      phase: String(r.phase ?? ""), kind: String(r.kind ?? ""),
    })), total: asArray(body.result).length };
  }
  async getZoneRuleset(zoneId, rulesetId) {
    const body = await this.request("GET", `/zones/${enc(zoneId)}/rulesets/${enc(rulesetId)}`);
    const r = body.result ?? {};
    return {
      id: String(r.id ?? rulesetId), name: String(r.name ?? ""), phase: String(r.phase ?? ""),
      rules: asArray(r.rules).filter((rule) => rule && typeof rule === "object").map((rule) => ({
        id: String(rule.id ?? ""), action: String(rule.action ?? ""),
        expression: String(rule.expression ?? ""), enabled: rule.enabled !== false,
        description: String(rule.description ?? ""),
      })),
    };
  }
  async createZoneRulesetWithRule(zoneId, rule) {
    await this.request("POST", `/zones/${enc(zoneId)}/rulesets`, {
      body: {
        name: "CAB custom rules", kind: "zone",
        phase: "http_request_firewall_custom", rules: [rule],
      },
    });
  }
  async createZoneRule(zoneId, rulesetId, rule) {
    await this.request("POST", `/zones/${enc(zoneId)}/rulesets/${enc(rulesetId)}/rules`,
      { body: rule });
  }
  async updateZoneRule(zoneId, rulesetId, ruleId, rule) {
    await this.request("PATCH",
      `/zones/${enc(zoneId)}/rulesets/${enc(rulesetId)}/rules/${enc(ruleId)}`,
      { body: rule });
  }
  async deleteZoneRule(zoneId, rulesetId, ruleId) {
    await this.request("DELETE",
      `/zones/${enc(zoneId)}/rulesets/${enc(rulesetId)}/rules/${enc(ruleId)}`);
  }
  async setRuleEnabled(zoneId, rulesetId, ruleId, enabled) {
    await this.request("PATCH", `/zones/${enc(zoneId)}/rulesets/${enc(rulesetId)}/rules/${enc(ruleId)}`,
      { body: { enabled: enabled === true } });
  }
  async listPageRules(zoneId) {
    const body = await this.request("GET", `/zones/${enc(zoneId)}/pagerules`);
    return { items: asArray(body.result).filter((r) => r && typeof r === "object").map((r) => ({
      id: String(r.id ?? ""), status: String(r.status ?? ""),
      target: String(asArray(r.targets)[0]?.constraint?.value ?? ""),
      actions: asArray(r.actions).map((a) => String(a.id ?? "")).join(", "),
      forwardUrl: String(asArray(r.actions).find((a) => a.id === "forwarding_url")?.value?.url ?? ""),
      forwardStatus: Number(asArray(r.actions).find((a) => a.id === "forwarding_url")?.value?.status_code ?? 0) || null,
    })), total: asArray(body.result).length };
  }
  async setPageRuleStatus(zoneId, ruleId, status) {
    await this.request("PATCH", `/zones/${enc(zoneId)}/pagerules/${enc(ruleId)}`,
      { body: { status } });
  }
  async createPageRule(zoneId, source, destUrl, statusCode) {
    await this.request("POST", `/zones/${enc(zoneId)}/pagerules`, {
      body: pageRuleBody(source, destUrl, statusCode),
    });
  }
  async updatePageRule(zoneId, ruleId, source, destUrl, statusCode) {
    await this.request("PUT", `/zones/${enc(zoneId)}/pagerules/${enc(ruleId)}`,
      { body: pageRuleBody(source, destUrl, statusCode) });
  }
  async deletePageRule(zoneId, ruleId) {
    await this.request("DELETE", `/zones/${enc(zoneId)}/pagerules/${enc(ruleId)}`);
  }
  async zoneAnalytics(zoneId) {
    const body = await this.request("GET",
      `/zones/${enc(zoneId)}/analytics/dashboard?since=-1440&until=0`);
    const totals = body.result?.totals ?? {};
    return {
      requests: totals.requests?.all ?? null,
      bandwidth: totals.bandwidth?.all ?? null,
      threats: totals.threats?.all ?? null,
      uniques: totals.uniques?.all ?? null,
    };
  }
  async listAuditLogs() {
    const body = await this.request("GET", this.acct("/audit_logs?per_page=10&direction=desc"));
    return { items: asArray(body.result).filter((a) => a && typeof a === "object").map((a) => ({
      action: String(a.action?.type ?? a.action ?? ""),
      actor: String(a.actor?.email ?? a.actor?.type ?? ""),
      when: String(a.when ?? ""),
    })), total: asArray(body.result).length };
  }
  /**
   * Worker requests today (UTC) via the GraphQL analytics API.
   * Needs an analytics-read permission on the token; without it this
   * throws a classified permission error and callers stay silent.
   */
  async workerRequestsToday(nowMs) {
    const dayStart = new Date(nowMs);
    dayStart.setUTCHours(0, 0, 0, 0);
    const query =
      "query($tag:String!,$since:Time!){viewer{accounts(filter:{accountTag:$tag})" +
      "{workersInvocationsAdaptive(limit:1,filter:{datetime_geq:$since}){sum{requests}}}}}";
    const body = await this.request("POST", "/graphql", {
      body: { query, variables: { tag: this.accountId, since: dayStart.toISOString() } },
    });
    const sum = body?.data?.viewer?.accounts?.[0]?.workersInvocationsAdaptive?.[0]?.sum;
    const requests = Number(sum?.requests);
    return Number.isFinite(requests) ? requests : null;
  }

  /**
   * Worker requests per UTC day for the last `days` days (chart).
   * Same analytics permission as workerRequestsToday; throws a
   * classified permission error without it. Missing days read as 0.
   */
  async workerRequestsDaily(nowMs, days = 7) {
    const n = Math.min(31, Math.max(1, Math.floor(days) || 7));
    const start = new Date(nowMs);
    start.setUTCHours(0, 0, 0, 0);
    start.setUTCDate(start.getUTCDate() - (n - 1));
    const query =
      "query($tag:String!,$since:Time!){viewer{accounts(filter:{accountTag:$tag})" +
      "{workersInvocationsAdaptive(limit:100,filter:{datetime_geq:$since})" +
      "{dimensions{date} sum{requests}}}}}";
    const body = await this.request("POST", "/graphql", {
      body: { query, variables: { tag: this.accountId, since: start.toISOString() } },
    });
    const groups = asArray(
      body?.data?.viewer?.accounts?.[0]?.workersInvocationsAdaptive);
    const byDate = new Map();
    for (const g of groups) {
      const date = String(g?.dimensions?.date ?? "");
      const req = Number(g?.sum?.requests);
      if (/^\d{4}-\d{2}-\d{2}$/.test(date) && Number.isFinite(req)) {
        byDate.set(date, (byDate.get(date) ?? 0) + req);
      }
    }
    const out = [];
    for (let i = 0; i < n; i++) {
      const d = new Date(start);
      d.setUTCDate(start.getUTCDate() + i);
      const date = d.toISOString().slice(0, 10);
      out.push({ date, requests: byDate.get(date) ?? 0 });
    }
    return out;
  }

  /** Raw advanced-mode call; deny-list enforced here, not just in UI. */
  async rawRequest(method, path, body) {
    if (method !== "GET" &&
        (this.readOnly || (this.lockCheck && await this.lockCheck()))) {
      throw new CloudflareError("locked");
    }
    if (!rawApiAllowed(method, path, this.accountId)) throw new GuardError(method, path);
    if (!this.configured) throw new CloudflareError("config");
    // Zone creation names its account in the body: pin it to the
    // active account so raw mode cannot create zones elsewhere.
    if (method === "POST" && String(path).split("?")[0] === "/zones" &&
        body && typeof body === "object" && !Array.isArray(body)) {
      body = { ...body, account: { id: this.accountId } };
    }
    let res;
    try {
      res = await this.fetchImpl(`${API_BASE}${path}`, {
        method, redirect: "manual", signal: AbortSignal.timeout(10000),
        headers: {
          Authorization: `Bearer ${this.token}`, Accept: "application/json",
          ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
    } catch (err) {
      const e = new CloudflareError("generic");
      e.detail = String(err?.message ?? "fetch failed").slice(0, 120);
      throw e;
    }
    if (res.status >= 300 && res.status < 400) throw new CloudflareError("generic", res.status);
    const text = typeof res.text === "function" ? await res.text() : "";
    if (!res.ok) throw apiErrorFromText(res.status, text, this.token);
    return text;
  }
}

// ------------------------------------------------------------ raw API
// Opt-in advanced mode only. Ownership endpoints stay denied even
// there: tokens, members, billing, user profile, subscriptions,
// registrar. Everything else must still be a clean /path.
const RAW_DENY_SEGMENTS = new Set([
  "tokens", "api_tokens", "members", "memberships", "invites", "roles",
  "billing", "subscriptions", "registrar", "user",
  // Credential-minting/reading endpoints are ownership too:
  "service_tokens", "token", "temp-access-credentials",
  "credentials", "secrets", "keys",
]);
/** Canonical decoded path segments, or null for any tricky shape. */
export function canonicalSegments(path) {
  if (typeof path !== "string" || !path.startsWith("/") || path.length > 500) return null;
  if (/[#\\;\s\u0000-\u001f]/.test(path)) return null;
  const clean = path.split("?")[0];
  const segments = [];
  for (const raw of clean.split("/").slice(1)) {
    if (!raw) return null;
    let seg;
    try { seg = decodeURIComponent(raw); } catch { return null; }
    if (seg === "." || seg === ".." || seg.includes("/") || seg.includes("\\")) return null;
    // Decoded segment must be clean too: no controls, spaces, or
    // trailing dots that a server might normalize into a deny word.
    if (/[#;\s\u0000-\u001f\u007f]/.test(seg) || seg.endsWith(".")) return null;
    segments.push(seg.toLowerCase());
  }
  return segments;
}
export function rawApiAllowed(method, path, accountId = null) {
  if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(method)) return false;
  const segments = canonicalSegments(path);
  if (!segments) return false;
  if (segments.some((s) => RAW_DENY_SEGMENTS.has(s))) return false;
  if (accountId && segments[0] === "accounts" && segments[1] !== String(accountId).toLowerCase()) return false;
  // Raw GraphQL could query another account via variables; the
  // bot's own analytics calls do not go through raw mode.
  if (segments[0] === "graphql") return false;
  // A zones list filtered to another account is out of scope.
  if (accountId && segments[0] === "zones" && segments.length === 1) {
    const q = String(path).split("?")[1] ?? "";
    const m = q.match(/(?:^|&)account\.id=([^&]+)/);
    if (m && decodeURIComponent(m[1]).toLowerCase() !== String(accountId).toLowerCase()) return false;
  }
  return true;
}

function pageRuleBody(source, destUrl, statusCode) {
  return {
    targets: [{ target: "url", constraint: { operator: "matches", value: source } }],
    actions: [{ id: "forwarding_url", value: { url: destUrl, status_code: statusCode } }],
    status: "active",
    priority: 1,
  };
}

function dnsRecord(r) {
  return {
    id: String(r.id ?? ""),
    type: String(r.type ?? ""),
    name: String(r.name ?? ""),
    content: String(r.content ?? ""),
    proxied: r.proxied === true,
    ttl: Number.isInteger(r.ttl) ? r.ttl : null,
    priority: Number.isInteger(r.priority) ? r.priority : null,
  };
}

function enc(value) {
  const v = String(value);
  // A lone dot segment must stay a segment, not normalize away.
  if (v === "." || v === "..") return v.replace(/\./g, "%2E");
  return encodeURIComponent(v);
}

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function totalOf(body) {
  const total = body?.result_info?.total_count;
  return Number.isInteger(total) ? total : asArray(body?.result).length;
}

/** D1 read query: POST, but only SELECT/WITH single statements. */
function isReadOnlyQuery(path, body) {
  // Analytics GraphQL is a read wearing POST; only the bot's own
  // fixed query shape passes, never a mutation.
  if (String(path).split("?")[0] === "/graphql") {
    const q = String(body?.query ?? "");
    // Only the bot's two exact fixed query shapes pass.
    const shapes = [
      "query($tag:String!,$since:Time!){viewer{accounts(filter:{accountTag:$tag}){workersInvocationsAdaptive(limit:1,filter:{datetime_geq:$since}){sum{requests}}}}}",
      "query($tag:String!,$since:Time!){viewer{accounts(filter:{accountTag:$tag}){workersInvocationsAdaptive(limit:100,filter:{datetime_geq:$since}){dimensions{date} sum{requests}}}}}",
    ];
    return shapes.includes(q.trim());
  }
  if (!/\/d1\/database\/[^/]+\/query$/.test(String(path).split("?")[0])) return false;
  const sql = String(body?.sql ?? "").trim().replace(/;\s*$/, "");
  if (!/^(select|with)\b/i.test(sql) || sql.includes(";")) return false;
  // WITH ... DELETE/UPDATE/INSERT is a write wearing a read's coat.
  return !/\b(insert|update|delete|drop|create|alter|replace|pragma|attach|vacuum|reindex|load_extension|readfile|writefile)\b/i.test(sql);
}

function classify(status) {
  if (status === 401 || status === 403) return "permission";
  if (status === 404) return "not_found";
  if (status === 429) return "rate_limit";
  if (status === 400 || status === 409 || status === 422) return "invalid";
  return "generic";
}

/**
 * Classify by Cloudflare error code/message first, HTTP status last.
 * Status alone lies: e.g. 403 code 9999 "Access is not enabled" is a
 * dashboard bootstrap step, not a missing token permission, and a
 * fresh token cannot fix it.
 */
export function classifyError(status, codes = [], message = "") {
  const msg = String(message ?? "");
  const has = (...list) => list.some((c) => codes.includes(c));
  if (has(9999) || /access\.api\.error\.not_enabled|access is not enabled/i.test(msg)) {
    return "access_not_enabled";
  }
  if (/is not enabled|not enabled.*dashboard|enable [^.]*in the [^.]*dashboard/i.test(msg)) {
    return "not_enabled";
  }
  if (has(1097) || /another (cloudflare )?account|different account/i.test(msg)) {
    return "other_account";
  }
  if (has(1061, 81057, 81058) ||
      /already exists|already taken|identical record|duplicate/i.test(msg)) {
    return "already_exists";
  }
  if (/quota|limit exceeded|exceeded[^.]*limit|not entitled|plan[^.]*(upgrade|required)|subscription[^.]*required|maximum number|too many (zones|workers|buckets|namespaces|databases|projects|queues|tunnels|applications)/i.test(msg)) {
    return "plan_limit";
  }
  if (has(9109, 9106, 9107, 6003, 6111) ||
      /unauthorized to access requested resource|invalid access token|missing authorization|malformed authorization/i.test(msg)) {
    return "auth_invalid";
  }
  if (has(10000) || /authentication error/i.test(msg)) return "permission";
  return classify(status);
}

/** Build a classified error from a raw/bytes response body. */
async function apiErrorFromBody(res, token) {
  let text = "";
  try { text = typeof res.text === "function" ? await res.text() : ""; } catch { text = ""; }
  return apiErrorFromText(res.status, text, token);
}

function apiErrorFromText(status, text, token) {
  let parsed = null;
  try { parsed = JSON.parse(String(text ?? "")); } catch { parsed = null; }
  const codes = asArray(parsed?.errors)
    .map((x) => Number(x?.code)).filter((c) => Number.isInteger(c));
  const rawMessage = String(asArray(parsed?.errors)[0]?.message ?? "");
  const e = new CloudflareError(classifyError(status, codes, rawMessage), status);
  e.codes = codes;
  e.apiMessage = sanitizeApiMessage(rawMessage);
  if (token) e.apiMessage = e.apiMessage.split(token).join("…");
  return e;
}
