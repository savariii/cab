// Regression tests for attack rounds 11-15 (search/favorites/history,
// alerts/cron, backup/restore/undo, lock/guest, setup/token).
// Invented data only.

import { test } from "node:test";
import assert from "node:assert/strict";

import { CloudflareClient } from "../src/cloudflare.js";

test("r14: raw API honors fresh lock check", async () => {
  let fetched = 0;
  const cf = new CloudflareClient({
    token: "fake", accountId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    fetchImpl: async () => { fetched++; return { ok: true, status: 200,
      async json() { return { success: true, result: {} }; },
      async text() { return "{}"; } }; },
  });
  cf.readOnly = false;
  cf.lockCheck = async () => true;
  await assert.rejects(
    cf.rawRequest("DELETE", "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/workers/scripts/alpha"),
    (e) => e.kind === "locked");
  assert.equal(fetched, 0);
});

test("r14: graphql lock exception only for exact bot shapes", async () => {
  let fetched = 0;
  const cf = new CloudflareClient({
    token: "fake", accountId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    fetchImpl: async () => { fetched++; return { ok: true, status: 200,
      async json() { return { data: {} }; } }; },
  });
  cf.readOnly = true;
  await assert.rejects(
    cf.request("POST", "/graphql", { body: { query:
      "query{viewer{accounts{workersInvocationsAdaptive{sum{requests}} extra}}}" } }),
    (e) => e.kind === "locked");
  assert.equal(fetched, 0);
  const ok = await cf.request("POST", "/graphql", { body: { query:
    "query($tag:String!,$since:Time!){viewer{accounts(filter:{accountTag:$tag}){workersInvocationsAdaptive(limit:1,filter:{datetime_geq:$since}){sum{requests}}}}}",
    variables: { tag: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", since: "2026-01-01T00:00:00Z" } } });
  assert.ok(ok.data);
});
