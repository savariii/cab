# CAB release checklist

Status updated 2026-12-20 for v1.0.0 preparation. Nothing here is sent anywhere automatically. Work through it before
the repository goes public; the independent external review is a
separate, deliberate step by the maintainer.

## Privacy and secrets

- [x] Scan the full tree and full git history for real names, chat
      ids, account ids, domains, tokens and screenshots. Sample data
      must stay invented.
- [x] `wrangler.toml` carries no real database id and no secrets.
- [ ] Deploy button URL names the real repository owner
      (SPARKY-CR/cab).
- [x] No `.env`, deploy-secret files or local scripts are tracked.
- [x] Tests use fake tokens/ids only.

## Code and tests

- [x] `bash ci/build.sh` green from a clean checkout.
- [x] UI audit, attack rounds and feature tests all pass.
- [x] `KNOWN-ISSUES.md` is current and honest.
- [x] `SECURITY.md` matches the shipped behaviour (lock, setup page,
      cron alerts, backup contents).
- [x] `CHANGELOG.md` has the release entry; version bumped.

## Install path

- [ ] Fresh-account test: Deploy button provisions Worker + D1 +
      cron, `/setup` registers the webhook and locks, owner claim
      burns the code, first `/start` asks for the Cloudflare token.
- [x] Manual wrangler path in both READMEs still accurate.
- [x] Token template link in the bot matches the permissions the
      menus need (including analytics read for the usage alert).

## Product honesty

- [x] README states CAB is not affiliated with Cloudflare.
- [x] Limitations are stated, not hidden: 50-item lists, single-file
      code upload, Access policies in the dashboard, no R2 temporary
      links without S3 keys.
- [x] License file present (MIT).

## After publishing

- [ ] Tag the release, watch the first issues, keep the audit and
      attack tests in CI on every push.
