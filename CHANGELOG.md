# Changelog

All notable changes to CAB are documented here.
The format follows Keep a Changelog and the project uses semantic versioning.

## [Unreleased]

### Fixed

- Error classification now uses the Cloudflare error code/message,
  not just the HTTP status: "Access is not enabled" (9999) and other
  not-enabled services, already-exists, other-account, plan-limit
  and invalid-token errors each get their own explanation and the
  right remedy (dashboard enablement vs a fresh token); the
  edit-token button no longer appears for errors a token cannot
  fix. The Cloudflare error code renders readably as [9999] in
  Persian. Global search reports the real failure cause instead of
  a blanket permission guess. Persian "file sent" message fixed
  (duplicate i18n key), and the one-time setup page is bilingual
  (English default, Persian via ?lang=fa or Accept-Language).
- Token template audited against every API path the bot calls and
  Cloudflare's official template reference: removed four unneeded
  keys (account_logs, audit_logs, logs, ssl_and_certificates) —
  audit logs accept Account Settings Read, already requested, and
  SSL mode rides on Zone Settings Edit. 18 keys remain, identical
  in the bot and both wizard copies, guarded by a coverage test.

### Changed

- Typed delete confirmations (worker, domain, D1/KV/R2) now accept
  «تأیید» / «تایید» / "confirm" instead of the exact resource name;
  the confirmation screen still shows the target name and warning,
  stays one-time, target+account-bound, and expires in 2 minutes.
  Navigating away abandons a pending typed flow, and a typed flow
  and a button confirmation replace each other, so a stale flow can
  never consume a later message.

### Added

- Add-domain button in the zones list: validates the name, creates
  a full zone on the active account, and shows the assigned name
  servers with the registrar next step (status pending until the
  change). Honest errors for an existing domain, a domain in
  another account, and insufficient token permission (ready-made
  token template button). The token template now requests Zone
  Edit instead of Zone Read (zone creation permission), in the bot
  and the install wizard.
- Pages project creation (name + production branch), zone
  pause/resume and zone deletion (typed «تأیید»/confirm with a
  clear warning), firewall-rule deletion, worker and Pages custom
  domains (list, add by picking a zone then a subdomain, detach
  with confirmation), and search in the zones list.
- A clear "Replace token" button under every account on the
  accounts page: opens the fresh-token entry for that exact
  account (template locked to it), tests and swaps the token,
  and never changes which account is active.

## [1.0.0] - 2026-12-20

### Fixed (20 adversarial review rounds)

- Token-shaped secret/DNS/KV values inside their own flows are no
  longer eaten by the stray-token guard; stray tokens (including in
  sentences and edited messages) are deleted.
- Binding-loss guards on variable edits, secret overwrite rechecks,
  code-upload file confirmation with compatibility flags preserved,
  route-hijack checks, hostile-backup sanitization.
- Telegram malformed-200 is no longer success; cron alerts are
  claim-then-send with retry, account-scoped usage alerts, daily
  catch-up at Tehran time (cron at :30 UTC).
- Setup page atomic claim with rollback; token window atomic claim;
  raw-API self-protection fails closed; read-only lock also blocks
  security changes (raw API on, guest add, token/account delete).
- Search failure honesty, history guest filtering, favorites unpin,
  backup incomplete flag and coverage caps, restore merge confirm
  listing values/destinations.
- Prefetch uses index ranges instead of LIKE scans; dated claim
  keys are pruned; date formatters are cached.

### Added

- Project logo (geometric taxi, neo-brutalism) in `assets/` and an
  offline install wizard in `wizard/index.html` (Persian/English,
  dark mode, no token input, no network requests).
- In-bot token guide on every token-entry screen: step-by-step text
  plus a prefilled template link granting exactly the permissions
  the menus need (R2 key fixed to the official `workers_r2`).
- Global search (`/search`): one word across workers, zones, DNS
  records, D1/KV/R2 and Pages/Queues/Tunnels/Access, fetched in
  parallel with a result cap; every result opens its detail screen.
- Favorites: pin a worker/zone/storage/extra item from its detail
  screen; pinned items sit on top of the main menu.
- Action history (`/history`) from the audit log, with repeat
  buttons only for safe, idempotent actions — never deletes.
- Undo: after reversible DNS create/edit/delete, plain-variable
  add/edit/delete and KV put/delete, a few-minutes undo button
  restores the pre-change snapshot. Secrets are never snapshotted;
  the read-only lock blocks undo writes like any other write.
- 7-day usage chart (`/chart`): table plus text bars from analytics,
  with an honest message when the token lacks analytics permission.
- DNS-change alert (bot settings, off by default): the hourly cron
  snapshots zone records and notifies once when records change
  outside the bot; the bot refreshes its own baseline after its
  own DNS changes.
- Read-only guest (bot settings, off by default, nobody): the owner
  adds one guest by numeric Telegram id; the guest can only view —
  the Cloudflare client is forced read-only and write/settings/raw
  callbacks are refused — and is removed with one confirmed tap.
  Guest navigation state is kept separate from the owner's.
- Version & update page: current version in Status/Settings, an
  update check against the fixed `UPDATE_CHECK_URL` address (empty
  and off until public release) with hourly notify-once, and an
  honest guided-update flow. The bot never downloads or executes
  code from the network.

- Bot settings page (`/settings`): opt-in usage alert at 80/95/100%
  of the free daily worker-request cap (hourly cron, once per
  threshold per day), worker-health down/back notifications, daily
  report at a chosen Tehran hour, backup/restore as a secret-free
  JSON file (confirm first, create only what is missing, delete
  nothing), and a read-only lock enforced inside the Cloudflare
  client (raw API included) with a confirmed unlock.
- Fixed Telegram commands register themselves on first `/start`
  (Persian and English descriptions).
- One-time `/setup` page: enter the bot token and setup code once;
  the token is validated, stored encrypted, the webhook registered,
  and the page locks forever.
- Easy install: `wrangler.toml` is Deploy-to-Cloudflare ready (D1
  binding without a committed id, hourly cron, self-protection
  vars) with step-by-step guides in both READMEs and a
  `RELEASE-CHECKLIST.md`. The button itself works once the
  repository is public.

### Fixed

- Full screen-by-screen UI audit (710 rendered screens: full, empty,
  permission-error, plain-fallback and null-data variants, now a
  permanent test): Persian direction on zone-setting labels, TTL,
  SQL result/confirmation lines and unknown binding types; shorter
  item buttons for long names; singular detail titles; correct
  item-name label on delete confirmations; no duplicated heading
  icons; stale/empty selections show a friendly not-found screen
  instead of "undefined"; typing during a confirmation step gets a
  reminder with confirm/cancel buttons instead of silence.

### Added

- Worker editing: plain variables and secrets (secret values never
  shown; entry message deleted), single-file code upload with
  confirmation and all bindings kept, create worker from file, route
  add/delete. Detail screens polished: Persian-first titles, readable
  Jalali/Tehran dates, clean per-binding lines, no repetitive lead-in
  words in table cells.
- Remaining menus: create/delete D1/KV/R2 containers (typed-name
  confirmation, the bot's own database protected), KV value write,
  R2 upload/download, confirmed D1 write queries, Pages deployments
  list/detail/delete, Queue/Tunnel/Access creation, firewall rule and
  redirect creation/editing, extra zone settings (Always Use HTTPS,
  minimum TLS, HTTP/3, Brotli, Rocket Loader).

- Full control: per-resource detail/settings for Workers, zones/DNS,
  D1/KV/R2, Pages, Queues, Tunnels, Access, firewall rulesets,
  page-rule redirects, zone analytics and audit log; opt-in raw-API
  mode with ownership endpoints denied; read-only-token 403s explain
  themselves with a prefilled edit-token template link.


### Fixed

- Adversarial-review round on phase 1: atomic rate limiting that
  concurrency cannot bypass, strangers and over-limit requests no
  longer cost D1 writes, a global setup-code guessing brake, message
  length caps so huge Cloudflare names cannot stale the screen,
  stricter actor validation (safe-integer ids, private chat matching
  the sender, no bots), setup-code minimum raised to 16 characters
  with whitespace trimming, byte-accurate body cap, audit rows that
  record `send_failed` honestly with 90-day retention, `/command@Bot`
  support, redirect refusal on Cloudflare fetches, zone-id validation
  before building buttons, and a welcome message that tells the owner
  to delete the setup-code message. Known issues are documented in
  SECURITY.md.

## [0.1.0] - 2026-12-19

### Added

- Phase 1: read-only Telegram bot for a Cloudflare account, running as a
  single Worker with a D1 database and zero runtime dependencies.
- Owner claim with a one-time setup code; the code burns after the first
  successful claim and strangers get complete silence.
- Persian and English button menus with persisted language choice:
  status, workers, zones and DNS records, storage (D1/KV/R2 lists),
  usage overview, language, help. Lists paginate 10 per page and every
  screen has a Back button.
- Hard read-only guard in the Cloudflare client: only GET requests can be
  constructed in this phase.
- Friendly localized error messages for missing token permissions and
  other API failures; raw API errors are never shown.
- D1-backed rate limiting and an audit log (action, result, time only).
- Automated tests with mocked Telegram and Cloudflare APIs and an
  in-memory fake D1.
