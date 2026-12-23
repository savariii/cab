// Small security helpers. Zero dependencies, Worker-compatible.

/**
 * Constant-time string comparison.
 * The loop always runs over the longer input so the running time does not
 * reveal the position of the first difference. Length itself is not secret
 * here (webhook secret / setup code lengths are operator-chosen).
 */
export function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  const len = Math.max(ba.length, bb.length);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ba[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export function escapeHtml(value) {
  return String(value ?? "")
    // Strip bidi overrides/isolates and C0 controls (keep \n, \t):
    // a hostile name must not fake a success line or flip direction.
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

const PAGE_RE = /^(0|[1-9][0-9]{0,2})$/; // 0..999
const ZONE_ID_RE = /^[a-f0-9]{32}$/i;

/**
 * A zone id is only ever put into callback data if it has the exact
 * shape parseCallback accepts; otherwise the button would be dead
 * (or worse, break the whole keyboard). Non-conforming zones are
 * shown as plain text without a button.
 */
export function isZoneId(value) {
  return typeof value === "string" && ZONE_ID_RE.test(value);
}

/**
 * Strict whitelist parser for inline-button callback data.
 * Anything not exactly matching a known shape returns null and the update
 * is ignored silently. Mutating actions exist now, but every one of
 * them still requires the authenticated owner, a whitelisted callback
 * shape, and (for deletes) a separate confirmation step; resource
 * names never ride in callback data — buttons carry list indexes and
 * the selection is re-resolved server-side from the live list.
 */
export function parseCallback(data) {
  if (typeof data !== "string" || data.length > 64) return null;
  const parts = data.split(":");
  if (parts[0] !== "v1") return null;
  const [, action, arg1, arg2] = parts;

  const page = (raw) => (PAGE_RE.test(raw ?? "") ? Number(raw) : null);

  switch (action) {
    case "menu":
    case "status":
    case "token":
    case "acctadd":
    case "acctmanual":
    case "tokenset":
    case "tokendel":
    case "tokendelok":
    case "storage":
    case "usage":
    case "lang":
    case "help":
      return parts.length === 2 ? { action } : null;
    case "workers":
    case "zones":
    case "d1":
    case "kv":
    case "r2":
    case "zdnslist":
    case "kvkeys":
    case "r2objs": {
      if (parts.length !== 3) return null;
      const p = page(arg1);
      return p === null ? null : { action, page: p };
    }
    case "dns": {
      if (parts.length !== 4 || !ZONE_ID_RE.test(arg1 ?? "")) return null;
      const p = page(arg2);
      return p === null ? null : { action, zoneId: arg1.toLowerCase(), page: p };
    }
    case "acctpick":
    case "accttoken":
    case "acctsel":
    case "acctdel":
    case "acctdelok": {
      if (parts.length !== 3 || !ZONE_ID_RE.test(arg1 ?? "")) return null;
      return { action, accountId: arg1.toLowerCase() };
    }
    case "search":
    case "searchclear":
    case "list": {
      const keys = ["workers", "d1", "kv", "r2", "pages", "queues", "tunnels", "access", "dns", "kvkeys", "r2objs", "pagedeps", "zones"];
      if (parts.length !== 3 || !keys.includes(arg1)) return null;
      return { action, key: arg1 };
    }
    case "langset": {
      if (parts.length !== 3 || (arg1 !== "fa" && arg1 !== "en")) return null;
      return { action, lang: arg1 };
    }
    // Detail screens selected by list index (0..49, the list cap).
    case "wk":
    case "rec":
    case "pageidx":
    case "queueidx":
    case "tunidx":
    case "accidx":
    case "fwrs":
    case "fwrule":
    case "rediridx":
    case "d1sel":
    case "kvsel":
    case "r2sel":
    case "kvkey":
    case "r2obj":
    case "wvari":
    case "wseci":
    case "wroutei":
    case "wdomdel":
    case "pdomdel":
    case "wdomzone":
    case "pdomzone":
    case "depidx": {
      if (parts.length !== 3 || !/^(0|[1-9][0-9]?)$/.test(arg1 ?? "")) return null;
      return { action, index: Number(arg1) };
    }
    case "zone": {
      if (parts.length !== 3 || !ZONE_ID_RE.test(arg1 ?? "")) return null;
      return { action, zoneId: arg1.toLowerCase() };
    }
    // No-argument actions on the currently selected resource.
    case "wsub":
    case "wcode":
    case "wdel":
    case "zdns":
    case "znew":
    case "zpurge":
    case "zpurgeok":
    case "zpause":
    case "zpauseok":
    case "zdel":
    case "fwdel":
    case "fwdelok":
    case "pagenew":
    case "wdomains":
    case "wdomadd":
    case "wdomdelok":
    case "pdomains":
    case "pdomadd":
    case "pdomdelok":
    case "zdev":
    case "zssl":
    case "radd":
    case "redit":
    case "rdel":
    case "rdelok":
    case "d1sql":
    case "kvdel":
    case "kvdelok":
    case "r2del":
    case "r2delok":
    case "flowcancel":
    case "more":
    case "pages":
    case "queues":
    case "tunnels":
    case "access":
    case "fw":
    case "redir":
    case "analytics":
    case "auditlog":
    case "raw":
    case "rawon":
    case "rawoff":
    case "rawgo":
    case "xdel":
    case "xdelok":
    case "fwtoggle":
    case "redirtoggle":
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
    case "d1new":
    case "kvnew":
    case "r2new":
    case "contdel":
    case "kvaddkey":
    case "kveditval":
    case "r2upload":
    case "r2download":
    case "d1write":
    case "pagedeps":
    case "depdel":
    case "depdelok":
    case "qnew":
    case "tunnew":
    case "accnew":
    case "fwnew":
    case "fwedit":
    case "redirnew":
    case "rediredit":
    case "zsettings":
    case "feat":
    case "featusage":
    case "feathealth":
    case "featdaily":
    case "feathour":
    case "backup":
    case "backupgo":
    case "restore":
    case "restoreok":
    case "lock":
    case "lockon":
    case "lockoff":
    case "lockoffok":
    case "gsearch":
    case "fav":
    case "favtoggle":
    case "history":
    case "undo":
    case "chart":
    case "featdnswatch":
    case "guest":
    case "guestadd":
    case "guestdel":
    case "guestdelok":
    case "update":
    case "updatecheck":
    case "updateapply":
      return parts.length === 2 ? { action } : null;
    case "fok":
    case "flowok": {
      if (parts.length === 2) return { action, nonce: "" };
      if (parts.length === 3 && /^[a-f0-9]{8}$/.test(arg1 ?? "")) {
        return { action, nonce: arg1 };
      }
      return null;
    }
    case "gopen":
    case "favopen":
    case "favdel":
    case "histredo": {
      if (parts.length !== 3 || !/^(0|[1-9][0-9]?)$/.test(arg1 ?? "")) return null;
      return { action, index: Number(arg1) };
    }
    case "dnstype": {
      if (parts.length !== 3) return null;
      if (!["A", "AAAA", "CNAME", "TXT", "MX", "NS"].includes(arg1 ?? "")) return null;
      return { action, type: arg1 };
    }
    case "dnsproxy": {
      if (parts.length !== 3 || (arg1 !== "0" && arg1 !== "1")) return null;
      return { action, proxied: arg1 === "1" };
    }
    case "fwaction": {
      if (parts.length !== 3) return null;
      if (!["block", "challenge", "js_challenge", "managed_challenge", "log"].includes(arg1 ?? "")) return null;
      return { action, fwAction: arg1 };
    }
    case "redirstatus": {
      if (parts.length !== 3 || !["301", "302"].includes(arg1 ?? "")) return null;
      return { action, statusCode: Number(arg1) };
    }
    case "zset": {
      if (parts.length !== 3) return null;
      if (!["always_use_https", "http3", "brotli", "rocket_loader"].includes(arg1 ?? "")) return null;
      return { action, setting: arg1 };
    }
    case "ztls": {
      if (parts.length !== 3 || !["1.0", "1.1", "1.2", "1.3"].includes(arg1 ?? "")) return null;
      return { action, mode: arg1 };
    }
    case "sslset": {
      if (parts.length !== 3) return null;
      if (!["off", "flexible", "full", "strict"].includes(arg1 ?? "")) return null;
      return { action, mode: arg1 };
    }
    default:
      return null;
  }
}

export function callbackData(action, ...args) {
  return ["v1", action, ...args].join(":");
}

// ------------------------------------------------------- token encryption
// AES-GCM with a key derived (HKDF-SHA256) from a Worker secret. The
// caller passes TOKEN_KEY when set, else WEBHOOK_SECRET, so existing
// deploys work without a new secret; TOKEN_KEY is preferred because it
// can be rotated independently of the webhook secret. Stored format:
// "v1:<base64 iv>:<base64 ciphertext>". Plaintext never touches D1.

const TOKEN_CRYPTO_SALT = "cab-token-v1";

function bytesToBase64(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function base64ToBytes(text) {
  const bin = atob(text);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function deriveTokenKey(secret) {
  const material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(secret)),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new TextEncoder().encode(TOKEN_CRYPTO_SALT),
      info: new TextEncoder().encode("cloudflare-api-token"),
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function encryptToken(token, secret) {
  const key = await deriveTokenKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(token),
  );
  return `v1:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(cipher))}`;
}

export async function decryptToken(stored, secret) {
  const parts = String(stored ?? "").split(":");
  if (parts.length !== 3 || parts[0] !== "v1") return null;
  try {
    const key = await deriveTokenKey(secret);
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(parts[1]) },
      key,
      base64ToBytes(parts[2]),
    );
    return new TextDecoder().decode(plain);
  } catch {
    return null; // wrong key / corrupted row: treat as no token
  }
}
