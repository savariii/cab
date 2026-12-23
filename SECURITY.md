# Security Policy

## Reporting a vulnerability

Please report security issues privately through GitHub's private
vulnerability reporting on this repository (Security tab → Report a
vulnerability), not in a public issue. You will get an acknowledgement
and, once a fix is ready, a coordinated disclosure.

## Threat model

CAB holds a Cloudflare API token, so it is designed as a small vault
with a chat window:

| Threat | Defense |
|---|---|
| Forged Telegram updates | Webhook secret header checked in constant time; failures get a silent 403 and no reply |
| Strangers using the bot | Owner-only, private chat only; everyone else gets complete silence (no oracle) |
| Read-only guest overreach | One optional guest (off by default, nobody); the Cloudflare client is forced read-only for the guest, write/settings/raw callbacks are refused, guest state is separate, and the owner removes the guest with one confirmed tap. The guest can see everything the token can read — the bot warns about this before adding one |
| Cron alerts / update check | Hourly cron only reads (usage, health, DNS snapshot, version JSON from the fixed operator-configured `UPDATE_CHECK_URL`, off by default); alerts notify once per threshold/transition; the bot never downloads or executes code |
| Setup-code replay | Claim is an atomic insert; after the first claim the code is burned for everyone, owner included |
| Setup-code guessing | Long random code required (claims disabled below 16 chars; generate at least 32 random characters, e.g. `openssl rand -hex 16`), wrong guesses get silence, per-user rate limit plus a global wrong-guess brake (10/minute across everyone) in D1. The exact code is checked before the brake, so a guessing flood cannot lock the real owner out of claiming |
| Tampered inline buttons | Callback data is strictly whitelisted; tampered owner callbacks are answered (spinner stops) but render nothing and consume no rate-limit budget |
| Accidental mutation while locked | The read-only lock is enforced inside the Cloudflare client: every non-GET request (raw API included, D1 SELECT/WITH excepted) is refused before fetch until the owner unlocks with a confirmation |
| Setup page abuse | `/setup` exists only until setup finishes, then it is a silent 404; wrong codes hit the same global brake as owner claiming; the bot token is validated with getMe and stored AES-GCM-encrypted, never logged |
| Backup leakage | Backup files contain bot settings, plain variables and DNS records only — never tokens (env or stored), secret values, or the owner id; restore needs a confirmation, creates only missing records, deletes nothing, and cannot write into CAB itself |
| Accidental or malicious mutation | The Cloudflare client throws before building any request whose method+path is not on the explicit whitelist of menu actions; deletes need a separate confirmation (worker/domain/D1/KV/R2 deletes: «تأیید»/confirm typed within 2 minutes); the bot's own worker is self-protected; the opt-in raw-API mode (off by default) still denies ownership endpoints (tokens, members, billing, user, subscriptions, registrar) |
| Token leakage via errors | Raw API errors are dropped and classified; replies and audit rows never contain tokens |
| Token leakage via repo | Secrets live only in Worker secrets; the repo ships placeholders only |
| Token entered in chat | Owner-only token entry (asked on first `/start`/claim, `/token` afterwards; extra accounts via Add account: ID then token) with a 15-minute one-time window; sensitive messages are deleted before validation, the token is probe-tested read-only, then stored AES-GCM-encrypted in D1 (key derived from `TOKEN_KEY`, else `WEBHOOK_SECRET`); audit records only `token_set` ok/fail. Telegram still sees the token in transit — the dashboard secret route avoids chat entirely and an env `CF_API_TOKEN` always takes priority |
| Oversized / malformed updates | 64 KiB body cap, JSON and shape validation, silent rejection |
| Spam / abuse | Atomic D1-backed fixed-window rate limit (single upsert statement, shared across Worker isolates); once an owner exists, strangers are rejected before any D1 write, and requests past the limit write nothing |

## Operator responsibilities

- Use a **dedicated** Cloudflare API token for CAB, scoped to the one
  account, with only the permissions you intend. Never use the Global
  API Key, and never grant token-management or billing permissions.
- Enable two-step verification on the Telegram account that owns the
  bot: whoever holds that account effectively holds the bot.
- Keep `WEBHOOK_SECRET` and `SETUP_CODE` long and random (at least 32
  characters from a generator such as `openssl rand -hex 16`; claiming
  is disabled below 16), and enter all secrets directly into Worker
  secrets — never into issues or commits. The in-bot `/token` entry
  exists for convenience; the dashboard route keeps the token out of
  chat entirely. After claiming,
  delete the Telegram message that contained the setup code.
- Emergency stop: revoke the bot token in BotFather or the Cloudflare
  token in the dashboard; the bot dies immediately.

## Honest limits

- The bot runs on the Cloudflare account it reads. A full compromise of
  that account compromises the bot too; CAB adds no protection there.
- A setup-code guessing flood cannot block the real owner's claim:
  the exact code is checked (constant-time) before the global brake,
  and only wrong guesses are braked and rate-limited, silently.
- Audit rows are kept for 90 days and pruned opportunistically; a
  failed Telegram send is recorded as `send_failed`, never `ok`.

## Known issues

- **Fixed-window rate-limit edge burst.** The limiter is a fixed
  one-minute window, so up to twice the budget can pass across a
  window boundary (end of one window plus start of the next). This
  is inherent to fixed windows and accepted: it is an abuse brake,
  not a quota.
- **Redelivered updates are deduplicated** by an atomic `update_id`
  claim, so Telegram retries never repeat a delete or toggle. An
  update that crashes mid-processing stays deduped (poison-update
  protection); see KNOWN-ISSUES.md.
- **Lists show the first 50 entries** from Cloudflare, paginated
  10 per page, with an honest in-bot note when truncated.
- **Manual database corruption can brick claiming.** If `owner_id` is
  manually set to an empty string in D1, no one can claim and no one
  is owner; recovery is deleting that row in the dashboard. The bot
  itself never writes an empty owner.
- **Webhook HTTP status is a small oracle.** Forged secrets get 403,
  oversized bodies 413, malformed JSON 400, valid updates 200. This
  is inherent to webhook handling; no Telegram reply is ever sent to
  non-owners, and the statuses reveal nothing about the owner or the
  setup code.
- No software is flawless. CAB's promise is process: automated tests,
  adversarial review, secret scanning, and a public known-issues list.
