<p align="center"><img src="assets/logo.svg" alt="CAB logo" width="128"></p>

# CAB — Cloudflare Account Bot

Control your Cloudflare account from Telegram. CAB runs as a single
Cloudflare Worker with a small D1 database, has **zero runtime
dependencies**, is **self-hosted** (your token never leaves your own
account), and sends **no telemetry** anywhere.

> CAB is an independent open-source project. It is not affiliated with,
> endorsed by, or sponsored by Cloudflare, Inc.

Persian documentation: [README-fa.md](README-fa.md)

## Built entirely with AI

This project was built from zero to finish with artificial
intelligence — design, code, tests and documentation — commissioned
and supervised by the project owner and tested on the owner's phone.

## Status: full control

Every resource opens its own detail/settings screen and is controlled
from inside the bot: Workers (edit plain variables and secrets, upload
new code from a .js file, create a worker from a file, routes,
subdomain toggle, code download, delete), zones (add a domain with its nameservers shown for the registrar, DNS add/edit/delete,
cache purge, development mode, SSL mode, Always Use HTTPS, minimum
TLS, HTTP/3, Brotli, Rocket Loader), storage (create/delete D1/KV/R2
containers, D1 read and confirmed write queries, KV value write, R2
upload/download), plus Pages deployments, Queues, Tunnels and Access
apps (create/delete), zone firewall rules and page-rule redirects
(create/edit/toggle/delete), zone analytics and the account audit log. An opt-in raw-API advanced
mode (off by default) covers anything without a menu; ownership
endpoints (tokens, members, billing) stay denied even there.

Everyday helpers: global search across workers, zones, DNS records
and storage (one word, parallel, tap to open), favorites pinned from
any detail screen and shown on top of the main menu, an action
history with safe repeat buttons (never deletes), a few-minutes
undo after reversible DNS/variable/KV changes (snapshot taken before
the change, never secrets), a 7-day usage chart from analytics, an
hourly DNS-change alert for changes made outside the bot, an
optional read-only guest (one person, viewing only — no writes, no
raw API, no settings; off by default), and a version page with an
opt-in update check against a fixed address you configure
(`UPDATE_CHECK_URL`, empty/off until public release). The bot never
downloads or runs new code by itself; updating stays a guided,
owner-confirmed step.

Safety rails: the Cloudflare client only builds whitelisted
method+path pairs, deletes always need a separate confirmation
(worker, domain and D1/KV/R2 deletes need «تأیید»/confirm typed within 2 minutes), the
bot's own worker cannot be deleted, disabled or edited from inside
the bot, and its own D1 database cannot be deleted there either,
secret values are never shown, and a read-only token's 403 becomes a
plain explanation with a prefilled edit-token template link. Login
password, payment, domain purchase and token creation deliberately
stay outside the bot forever.

## Security model in one paragraph

Only the owner can use the bot, only in a private chat, plus one
optional read-only guest the owner adds and can remove with one tap. Ownership is
claimed once with a long one-time setup code; after the first successful
claim the code is burned and everyone else — including anyone replaying
the code — gets complete silence. The webhook validates Telegram's
secret-token header in constant time, callback data is strictly
whitelisted, requests are rate-limited in D1, and an audit log records
action + result + time (never tokens, never personal data). API errors
are translated into plain language; raw error dumps are never shown.
See [SECURITY.md](SECURITY.md) for the full model and its honest limits.

## Self-hosting (summary)

You need: a Telegram bot from BotFather, a Cloudflare account, and a
**dedicated** Cloudflare API token for this bot (never the Global API
Key, no token-management or billing permissions).

### One-click install

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/SPARKY-CR/cab)

Prefer a guided walkthrough? Open the [online install wizard](https://sparky-cr.github.io/cab/)
(Persian/English, dark mode; it never asks for a token and makes no
network requests). The same file is in [`wizard/index.html`](wizard/index.html)
for offline use.

The button provisions the Worker, the D1 database and the hourly cron
from `wrangler.toml`, and asks for the secrets. Keep the Worker name `cab` (or set `CAB_WORKER_NAME` to the
real name) so self-protection protects the right worker. After deploying, open `https://<your-worker>.workers.dev/setup`
once, enter the bot token and setup code, and the page registers the
webhook and locks itself. Then send the setup code to the bot in a
private chat to claim ownership.

### Manual install

1. Create a D1 database named `cab-db` and add its ID locally in
   `wrangler.toml` under the `[[d1_databases]]` block, e.g.
   `database_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"` (never commit
   a real ID).
2. Apply the schema: `wrangler d1 migrations apply cab-db`.
3. Set the secrets (never commit them, never paste them into chat):
   `BOT_TOKEN`, `WEBHOOK_SECRET`, `SETUP_CODE`, `CF_ACCOUNT_ID` — each
   via `wrangler secret put <NAME>`. `CF_API_TOKEN` is optional here:
   either set it the same way, or leave it unset: on first `/start`
   (and right after the owner claim) the bot asks for the token, and
   more accounts can be added in the bot with `/token` → Add account
   (account ID, then token; each tested, then stored encrypted in D1;
   set the optional `TOKEN_KEY` secret to derive that encryption key
   independently of `WEBHOOK_SECRET`).
   Make `WEBHOOK_SECRET` and `SETUP_CODE` long random strings of at
   least 32 characters from a generator (e.g. `openssl rand -hex 16`);
   claiming is disabled if `SETUP_CODE` is under 16 characters.
4. Deploy: `wrangler deploy`.
5. Point Telegram at the Worker (skip if you used the `/setup` page,
   which does this for you):

   ```
   curl "https://api.telegram.org/bot<BOT_TOKEN>/setWebhook" \
     -d "url=https://<your-worker>.workers.dev/webhook" \
     -d "secret_token=<WEBHOOK_SECRET>" \
     -d 'allowed_updates=["message","callback_query"]'
   ```
6. Open your bot in a private chat and send the `SETUP_CODE` once.
   You become the owner; the code burns. Delete that message from the
   chat afterwards so the code does not stay in the history.

## Bot settings, alerts and backup

Under **More → Bot settings** (or `/settings`): a usage alert when
today's worker requests cross 80/95/100% of the free daily cap (needs
an analytics-read permission on the token; silent without it), a
worker-health check that only reports down/back transitions, a daily
report at a chosen Tehran hour, backup/restore as a JSON file (bot
settings, plain variables, DNS records — never tokens or secrets;
restore confirms first, creates only what is missing, deletes
nothing), and a read-only lock that blocks every write in the
Cloudflare client itself, raw API included, until unlocked with a
confirmation. Fixed Telegram commands (`/workers`, `/zones`,
`/storage`, `/usage`, `/accounts`, `/settings`, `/lock`, `/unlock`,
`/backup`) register themselves on first `/start`, in Persian and
English. The hourly cron behind the alerts is declared in
`wrangler.toml`.

## Known limitations

- Lists fetch the first 50 entries from Cloudflare and paginate those
  10 per page in the bot. Accounts with more than 50 zones/records/
  namespaces see a note that the list is truncated.
- If `owner_id` is manually corrupted to an empty string in D1,
  claiming bricks until that row is deleted in the dashboard; the bot
  itself never writes an empty owner.
- Webhook HTTP statuses (403/413/400/200) inherently reveal whether a
  request was well-formed; non-owners still never receive a reply.
- The bot lives on the account it reads; if that account is locked, the
  dashboard is the way back.
- Worker code upload is single-file only; Access entry policies are
  created in the dashboard; R2 objects download directly (no
  temporary links without S3 keys). See
  [KNOWN-ISSUES.md](KNOWN-ISSUES.md) for the full honest list.

## Development

```bash
bash ci/build.sh   # syntax check + full test suite
```

Tests use `node:test` with mocked Telegram and Cloudflare APIs and an
in-memory fake D1. All sample data in code and tests is invented.

## License

MIT — see [LICENSE](LICENSE).

## Updating

Update in place on the same Worker and the same D1 database:
keep your local `database_id`, keep `TOKEN_KEY`/`WEBHOOK_SECRET`
unchanged (changing them makes stored tokens unreadable until
re-entered; add `TOKEN_KEY` only before the first token is stored),
apply migrations first (`wrangler d1 migrations apply cab-db --remote`),
then `wrangler deploy`, then send `/start` once so commands re-register.
