# Known issues

Recorded during the 10-round trace/debug/attack pass (2026-12-19).
Small or owner-only issues accepted for now, with reasons, instead of
chasing them endlessly. Anything that could delete the wrong thing,
leak a token, or break the owner lock was fixed, not listed here.

- Stale-button toggles act on the current selection (owner-only;
  destructive confirms are target-bound, toggles are reversible).
- Concurrent duplicate flow messages can execute twice in rare races
  (confirm consumption is atomic; flow claim is not yet).
- Account list read-modify-write can lose an update under true
  concurrency (single owner, rare).
- Ambiguous write errors (applied but 500) can mislead a retry;
  toggles especially. No verify-after-write yet.
- Lists are capped at the first 50 API entries; worker vars/routes
  show 25. No pagination on those sub-lists yet.
- Edit flows reset some existing state (firewall enabled/description,
  redirect status/priority, DNS TTL; MX priority not asked).
- Confirm screens for record/key/object/deployment deletes do not
  name the target (execution is still bound to the armed target).
- Back buttons sometimes return to page 1 or the main menu instead
  of the exact previous list.
- Access policy creation, single-file code upload, and R2 temporary
  download links remain platform limits (documented in README).
- Global search covers the first 50 entries per section and DNS
  records of the first 20 zones; results are capped at 30.
- Undo keeps one pending change (the latest reversible one) for
  5 minutes; KV values over 20k chars are not snapshotted, and
  container deletes (D1/KV/R2/worker) have no undo.
- DNS-change watch compares record sets hourly for the first 20
  zones; a change made and reverted within the hour is not seen.
- The read-only guest shares the owner's language setting and sees
  the same account data the token can read; there is one guest slot.
- Update check only notifies; applying an update is a guided manual
  step by design (the bot never downloads or runs new code).
- Token template grants edit on all zones of the account (zoneId=all)
  so DNS works without re-issuing; no expiry/IP limit in the link.
  Ownership permissions are never requested.
- A short operator-chosen TOKEN_KEY is accepted (HKDF still applies);
  use a long random value. Rotating the key makes stored tokens
  unreadable until re-entered.
- Undo restores the pre-change value even if the resource was edited
  again in between (owner-only, 5-minute window).
- Telegram setup-code claim checks the exact code before the guess
  brake so a flood cannot lock the owner out; the web /setup page
  brakes per IP before comparing. Use a 32+ char random code.
- An update that crashes mid-processing stays deduped; Telegram's
  retry is dropped (poison-update protection).
- Worker code download of a multi-module worker returns the raw
  multipart bundle as one file; it is not round-trippable through
  the single-file upload (platform shape, owner-only).
- Two simultaneous variable edits on the same worker can lose one
  (read-modify-write of the binding set; single owner, rare).
- Index buttons on an old search/history screen open whatever the
  latest snapshot holds at that index; the detail/confirm screen
  always names the actual target before any write.
- Setup page and first claim are Persian-first; language can be
  switched from the main menu right after claiming.
- Done screens return to their section list, not always the exact
  item page.
- Index buttons (search/favorites/history) resolve against the
  latest snapshot; an old message's button can open a newer item.
  The detail screen always names the actual target before writes.
- Alerts watch the active account only; inactive stored accounts
  are not monitored. Usage thresholds assume the free plan cap.
- Worker health probes GET / hourly (max 20 workers); any status
  under 500 counts as up. DNS watch covers first 20 zones / 50
  records per zone. Search covers first 50 per section.
- Restore is a merge (nothing deleted, changed records are not
  repaired); the confirm screen lists variable values and DNS
  destinations so a hostile file can be spotted before applying.
- Backup covers settings, plain variables (not CAB's own) and DNS
  records only — not worker code, routes, bindings, secret names
  or KV/D1/R2 data. The file says so via incomplete flag + caption.
- Rotating TOKEN_KEY/WEBHOOK_SECRET makes stored tokens unreadable
  until re-entered; there is no key-version migration yet.
- The setup page is Persian-only; language switches in the bot.
- Free-plan subrequest budget: backup covers 20 workers + 20 zones
  per file (incomplete flag beyond that); a very large restore can
  still hit the per-invocation limit and apply partially with an
  honest count report. Cron health/DNS caps keep one run in budget.
- Keep the Worker name `cab` (or set CAB_WORKER_NAME to the real
  name) so self-protection protects the right worker.
