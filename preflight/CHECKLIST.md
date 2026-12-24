# Kancil Preflight — Audit Checklist

The checklist behind every Preflight report. Each item names the evidence
sought, so a finding (or a pass) can be shown, not just claimed.

How to read it:

- **P0** — fix before launch: exploitable now, money/data at risk, or no way back.
- **P1** — fix before or immediately after launch: real risk, narrower blast radius.
- **P2** — worth fixing: hardening, hygiene, or recovery gaps that bite later.
- Severity is judged per app; the tags below are the usual starting point.
- "Evidence" means what the reviewer asks to see or reproduces in staging:
  a policy, a config, a log line, a test request and its response.

Scope reminder: one app, one environment per audit. Production is touched only
with the owner's approval and a rollback plan.

---

## 1. Auth and tenant isolation

- [ ] Every data endpoint checks the caller's identity **and** ownership of the
  requested object — no IDOR by swapping an ID in the URL or body. (P0)
  *Evidence: two test accounts from different tenants; cross-tenant read/update
  attempts and their responses.*
- [ ] Row-level security / security rules are enabled on **every** table and
  storage bucket, with policies for select, insert, update, **and** delete —
  not just reads. (P0)
  *Evidence: policy listing per table/bucket; anonymous and wrong-tenant CRUD
  attempts against each.*
- [ ] No service-role / admin key reaches the client: not in the JS bundle,
  mobile app, public env vars, or source maps. (P0)
  *Evidence: bundle and repo search for the key name/value pattern; list of
  client-exposed env vars.*
- [ ] Privileged actions (role changes, impersonation, admin routes) re-check
  the role on the server for every request, not only in the UI. (P0)
  *Evidence: direct API call to an admin action with a normal user token.*
- [ ] Session handling is sane: tokens expire, logout invalidates, password
  reset links are single-use and time-limited. (P1)
  *Evidence: reset-link reuse test; token lifetime config.*
- [ ] Sign-up cannot self-assign a privileged role or join another tenant by
  editing a request field. (P0)
  *Evidence: sign-up/profile update request with injected role/tenant fields.*
- [ ] Rate limits or lockout exist on login, sign-up, and password reset. (P1)
  *Evidence: repeated-attempt test or provider rate-limit config.*
- [ ] File uploads check type/size server-side and are served so one tenant
  cannot fetch another tenant's files by guessing a URL. (P1)
  *Evidence: upload of a disallowed type; cross-tenant file URL attempt.*

## 2. Payments

- [ ] Webhook signatures are verified against the **raw request body** before
  any processing; unsigned or badly signed events are rejected. (P0)
  *Evidence: webhook handler code path; a forged event sent to staging and rejected.*
- [ ] Webhook handling is idempotent: replaying the same event does not grant
  credits, ship twice, or double-charge state. (P0)
  *Evidence: same event delivered twice in test mode; resulting account state.*
- [ ] Fulfillment is driven by server-side payment state (verified webhook or
  provider API lookup), never by a client "payment succeeded" callback or a
  success-page visit. (P0)
  *Evidence: completing the success flow without paying; account state after.*
- [ ] Amounts, prices, and plan entitlements are decided on the server; a
  tampered client amount cannot buy a higher tier for less. (P0)
  *Evidence: checkout request with a modified amount/price ID.*
- [ ] Refunds, disputes/chargebacks, failed renewals, and cancellations revoke
  or downgrade access in a defined way. (P1)
  *Evidence: test-mode refund/dispute event; resulting entitlement state.*
- [ ] Test mode and live mode are fully separated; live keys never appear in
  staging, and staging cannot charge real cards. (P1)
  *Evidence: env var names per environment (values not shared); key prefixes.*
- [ ] A payment record can be reconciled: order, provider event ID, amount,
  and user are stored and searchable. (P2)
  *Evidence: one test payment traced end to end in the database/admin view.*

## 3. Data loss and destructive operations

- [ ] Backups exist **and a restore has actually been tested** into a scratch
  environment, with the date of the last successful restore known. (P0/P1)
  *Evidence: backup schedule/config; restore log or a fresh restore walkthrough.*
- [ ] Destructive operations (delete account, bulk delete, drop/truncate,
  mass update) require authentication, authorization, and an explicit
  confirmation step. (P0)
  *Evidence: destructive call attempted without auth and without confirmation.*
- [ ] Deletes are soft or recoverable where the business needs it, and hard
  deletes are limited to the owner/admin. (P1)
  *Evidence: delete flow for a normal user vs. admin; recovery path described.*
- [ ] Migrations are reversible or have a written rollback step, and are not
  run automatically against production without review. (P1)
  *Evidence: latest migration files; deploy pipeline steps.*
- [ ] Exports of user data are authorized per tenant and logged. (P1)
  *Evidence: export request for another tenant's data; audit log entry.*
- [ ] Retention is defined: what is kept, for how long, and how a user-data
  deletion request is honored. (P2)
  *Evidence: written retention note; deletion procedure, even if manual.*

## 4. Secrets and deployment

- [ ] No secrets in git history, client bundles, build logs, error messages,
  or public repos — including old commits and example files. (P0)
  *Evidence: history/bundle secret scan results; `.env` handling and ignore rules.*
- [ ] Any secret that was ever exposed has been rotated, not just deleted. (P0)
  *Evidence: rotation confirmation for each previously exposed credential.*
- [ ] Production and development are separated: different databases, keys,
  and buckets; a dev mistake cannot write to production data. (P1)
  *Evidence: environment list with distinct resource names per environment.*
- [ ] Debug/admin endpoints, seed routes, and verbose error pages are off in
  production. (P0/P1)
  *Evidence: requests to common debug paths on the staging/prod-like build.*
- [ ] Dependencies are pinned (lockfile committed) and known-critical
  advisories are addressed or explicitly accepted. (P1)
  *Evidence: lockfile presence; dependency audit output summary.*
- [ ] HTTPS everywhere, with secure cookie flags and basic security headers on
  the app's own pages. (P2)
  *Evidence: response headers from the deployed build.*
- [ ] Least privilege for deploy and CI credentials; one leaked token cannot
  delete the project or its data. (P1)
  *Evidence: role/permission summary for CI and deploy tokens (names, not values).*

## 5. Webhooks and integrations

- [ ] Every inbound webhook (payments, email, chat, automation tools) verifies
  authenticity: signature, shared secret, or provider verification. (P0)
  *Evidence: unsigned request to each webhook endpoint and its rejection.*
- [ ] Replay is handled: timestamps/nonces or event IDs are checked so an old
  captured event cannot be resent for effect. (P1)
  *Evidence: replayed event test; dedup store or timestamp window config.*
- [ ] Retries are safe: handlers are idempotent and return quickly, with slow
  work queued rather than done inside the webhook request. (P1)
  *Evidence: duplicate delivery test; handler timing/queue design.*
- [ ] Queues and background jobs deduplicate work (unique job keys or
  processed-event records) so a redelivery cannot double-send or double-charge. (P1)
  *Evidence: job definition; duplicate enqueue test result.*
- [ ] Outbound integrations use scoped tokens, and a failure in one integration
  (email, CRM, storage) does not corrupt core state or block sign-up/payment. (P1)
  *Evidence: token scopes; failure behavior described or simulated in staging.*
- [ ] Integration errors are visible: failed webhooks/jobs land somewhere a
  human will see, with enough context to retry safely. (P2)
  *Evidence: dead-letter/failed-jobs view or alert rule.*

## 6. Agents, tools, and MCP

- [ ] The agent's tool list is an allowlist: only the tools the job needs are
  exposed, each with the narrowest permissions available. (P0/P1)
  *Evidence: tool manifest/config; a tool the agent should not have, confirmed absent.*
- [ ] MCP servers and skills are pinned to exact versions (lockfile with
  hashes where supported) — no `@latest` or unpinned `npx -y` in production. (P1)
  *Evidence: MCP/skill config and lockfile; version pins shown.*
- [ ] Money, delete, publish, and email/send actions require explicit human
  approval of the exact action before execution. (P0)
  *Evidence: agent run that reaches such an action and stops for approval;
  approval record/log.*
- [ ] Prompt injection cannot bypass approval or policy: instructions inside
  user content, web pages, files, or tool output are treated as data, and the
  approval/budget checks live outside the model. (P0)
  *Evidence: injection test in staging content; the gated action still requires approval.*
- [ ] Spend is capped server-side per run, per user, and per day, including
  retries — a loop or a hostile user cannot burn unbounded budget. (P0/P1)
  *Evidence: budget config; a run that hits the cap and stops; retry accounting.*
- [ ] Every agent action that changes state is in an audit log: who/what,
  which tool, what parameters, what result, what it cost. (P1)
  *Evidence: audit log sample from a staging run, secrets redacted.*
- [ ] Agent credentials are scoped and revocable per integration; one leaked
  agent token does not unlock the whole product. (P1)
  *Evidence: token scope list per integration; revocation path.*
- [ ] Runaway protection exists: max steps/turns, timeouts, and a kill switch
  that stops the agent without a deploy. (P1)
  *Evidence: step/time limits in config; kill switch demonstrated or documented.*
- [ ] User data sent to model/tool providers is known and minimized; secrets
  and other tenants' data never enter prompts or tool calls. (P1)
  *Evidence: data-flow note per provider; prompt/tool-call sample with redaction.*

## 7. Launch and recovery readiness

- [ ] Errors and downtime alert a human: uptime check plus error reporting on
  the production build, tested with a deliberate staging error. (P1)
  *Evidence: alert rule config; test alert received.*
- [ ] Rollback is a known, rehearsed step: previous build can be restored and
  the database implications are understood. (P1)
  *Evidence: rollback procedure; last deploy/rollback timestamps if any.*
- [ ] The full money path works end to end in staging with test payments:
  sign up → pay → entitlement → refund/cancel → access change. (P0)
  *Evidence: walkthrough notes or recording of the staging run.*
- [ ] Launch order is written down: what ships first, what stays behind a
  flag, and what would trigger a rollback. (P2)
  *Evidence: launch checklist in the report or the client's own runbook.*
- [ ] Support basics exist: a contact channel, a way to look up a user/order,
  and a manual fix path for the top expected failures. (P2)
  *Evidence: support address/page; admin lookup demonstrated.*
- [ ] Legal/launch surface is present where required: terms, privacy policy,
  and pricing that matches what checkout actually charges. (P2)
  *Evidence: live pages compared against checkout amounts.*
- [ ] Someone owns the first 48 hours: who watches alerts, who can roll back,
  and how users are told if something breaks. (P2)
  *Evidence: named owner and contact path in the launch plan.*

---

## Report outcome

Every audit ends in one of three verdicts:

- **Ready** — no open or awaiting-retest P0/P1, no accepted P0, and every
  agreed scope area fully tested (or not applicable with a reason).
- **Ready after fixes** — no open or accepted P0; P1 fixes and retests are
  listed and must land before launch. Partially tested areas are named.
- **Hold** — a P0 is open, accepted, or awaiting retest, or agreed scope was
  not tested: launching now is the expensive option.
- Accepted risk needs the owner's name, a reason, and an expiry date; an
  expired acceptance is open again. Severity is risk, not patch effort: a P0
  can be cheap to fix and still block launch until it is.

The report states what was checked, what was not, and the evidence behind each
finding. It is a focused pre-launch audit — not a penetration test, not a
compliance certification, and not a guarantee that the app is free of flaws.
