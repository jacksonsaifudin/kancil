# Kancil Preflight report — LoopCart (fictional sample)

> **Sample report.** The application, findings, and results below are fictional and shown only to illustrate the report format.

> **Plain terms:** P0 means fix before launch, P1 means fix before or
> immediately after launch, and P2 means worth fixing before it bites
> later. A tenant is one separate customer or account inside the same
> app, a webhook is an automatic message between systems (for example
> a payment notification), and a rollback is the way back to the
> previous version if a release goes wrong.

| | |
| --- | --- |
| **Application** | LoopCart (fictional sample) |
| **Environment** | staging (test payments) |
| **Build** | staging build 2026.12.24-2 |
| **Date** | 2026-12-24 |
| **Verdict** | **Ready after fixes** |

## Checked scope

| Area | Status | Note |
| --- | --- | --- |
| Auth and tenant isolation | Partially tested | Two-account cross-tenant read checks in staging; write paths not retested in this sample. |
| Payments and webhooks | Tested | Test-mode checkout, duplicate webhook delivery, refund path. |
| Agents, tools, and MCP | Tested | MCP config pinning, approval gates, budget caps. |
| Data loss and recovery | Partially tested | Backup schedule reviewed; restore not rehearsed in this sample. |
| Secrets and deployment | Tested | Bundle and repo secret scan; staging/live key separation. |
| Webhooks and integrations | Partially tested | Payment webhook only; other integrations not reviewed in this sample. |
| Launch and recovery | Partially tested | Alerts and rollback not rehearsed in this sample. |

## Summary

LoopCart is a small subscription shop with an AI support agent, built quickly and close to launch. The core flows work, but four issues would have hurt on day one: any signed-in user could read every customer's orders, a replayed payment webhook granted credits twice, the agent's MCP server was unpinned, and the agent had no spend cap. All four were fixed and retested in staging. This verdict is bound to the staging build above, not a production approval: launch is reasonable once the fixes are deployed to production with the order below and the production checks pass. Four fixes were made in this fictional sample, which is Premium scope; the standard package covers up to three agreed fixes.

## Top risks

1. Cross-tenant order exposure: names, emails, and totals of every customer readable by any signed-in user (F-01).
2. Duplicate fulfillment: replayed payment webhooks grant subscription credits more than once (F-02).
3. Unbounded agent cost: no per-run or per-user budget cap, so a loop or hostile user can burn the model budget (F-04).

## Findings

| ID | Severity | Finding | Evidence | Impact | Fix | Status |
| --- | --- | --- | --- | --- | --- | --- |
| F-01 | P0 | Orders table policy allows any signed-in user to read all orders | Row-level security was enabled, but the select policy on orders was effectively 'true' for authenticated users. A second test account listed the first account's orders, including customer email and total. | Any customer account can harvest every other customer's order history. This is a privacy incident waiting for the first curious user. | Scope the policy to the owning tenant (for example, tenant\_id = the caller's tenant claim) on select, insert, update, and delete; add a cross-tenant regression test with two test accounts. | Fixed — retest passed |
| F-02 | P0 | Payment webhook is not idempotent: replay grants credits twice | Signature verification against the raw body was correct, but the handler never recorded processed event IDs. Delivering the same checkout-completed event twice in test mode added subscription credits twice. | Normal provider retries (or a deliberate replay) create free credits and corrupt billing state; refunds then no longer reconcile. | Store each processed event ID with a unique constraint and skip already-processed events; drive fulfillment from server-side payment state only. | Fixed — retest passed |
| F-03 | P1 | Agent MCP server is unpinned (latest on every start) | The agent config started its file/tools MCP server with an unpinned 'latest' package reference and no lockfile, so the code that runs can change without a deploy or review. | A compromised or breaking upstream release silently gains the agent's tool permissions in production. | Pin the exact version, commit a lockfile with hashes, and review version bumps like dependency updates. | Fixed — retest passed |
| F-04 | P1 | No budget cap on the support agent (per run, per user, or per day) | The agent loop had a step limit but no spend limit; retrying a failing tool call kept consuming model tokens, and nothing stopped one user from starting unlimited runs. | A loop, a bug, or one hostile user can exhaust the monthly model budget and take the support agent down for everyone. | Enforce server-side caps per run, per user, and per day, counting retries; stop the run and log it when a cap is hit. Require human approval for send/publish/delete tools. | Fixed — retest passed |

## Before / after retest

| Finding | Before | After |
| --- | --- | --- |
| F-01 | Second test account listed first account's orders (email + total visible). | Same request returns zero rows; own orders still list normally. |
| F-02 | Same checkout event delivered twice granted credits twice. | Second delivery is acknowledged and skipped; credits granted once. |
| F-03 | MCP server resolved to 'latest' at every start; no lockfile. | Exact version pinned with a committed lockfile; agent starts on the pinned build. |
| F-04 | Retrying agent run consumed tokens with no spend stop. | Run stops at the per-run cap and is logged; per-user daily cap blocks further runs. |

## Recommended launch order

1. Deploy the F-01 policy fix first and re-run the two-account cross-tenant check on the production build.
2. Deploy the F-02 idempotency fix, then send one test-mode payment end to end (pay, entitlement, refund, access change).
3. Ship the pinned MCP config (F-03) and budget caps (F-04) together; watch agent spend and audit logs for the first day.
4. Rehearse a database restore into a scratch environment and record the date before opening sign-ups.
5. Enable error and uptime alerts, confirm the rollback step, then open sign-ups.

## Retest

- **Scope:** One retest round in staging: cross-tenant order reads (F-01), duplicate webhook delivery (F-02), pinned MCP startup (F-03), and budget-cap stop behavior (F-04).
- **Result:** All four fixes verified in staging. Production still needs the deploy order above; no production data was touched during the review.
- **Retested build:** staging build 2026.12.24-2; findings observed on staging build 2026.12.24-1 (staging (test payments), 2026-12-24)

## Disclaimer

This is a focused pre-launch audit of the scope listed above. It is not a penetration test, not a compliance certification, and not a guarantee that the application is free of vulnerabilities. Findings are based on the access and evidence available during the review; areas outside the stated scope were not checked.
