# PHASE REPORT — PB2: alerts, incidents, evidence, threat-intel and AI adapters

**Reconstructed historical report.** Source: [original PR #2](https://github.com/arlok7k/policy_agent_work/pull/2), its description and Git history. The PR head was `84217d411e57b3d0912ae849f994ac783ea469a4`, its base was `fa8b7268cfc3fc016deb13e290d168861200b81e`, and the actual merge commit is `e11c1f06a68e3410e9bbcf4d0f945dd3c655783e`. The Git diff confirms 66 created files and 14 modified files. GitHub reports the historical final-head CI runs below as successful. The local test counts and commands are transcribed from the original PR description; they were not independently rerun as historical runs.

**Evidence not recoverable:** Original local stdout/stderr, exact full execution environment and per-test timings are not recoverable from the PR description or Git history. The exact owner messages approving DR-002, DR-006, DR-009 and DR-013 are not recoverable from these sources; their approval remains unconfirmed. No PR review or issue comments were returned by the GitHub API, which does not establish what may have been said elsewhere.

**Newly identified process deviation:** Commit `bc79955` contains migrations 004–005 together with tests and documentation. This was not a dedicated migration-only commit as R-17 requires; [DR-054](../adr/DR-054.md) records it without a waiver or history rewrite.

Everything below is the original PR description's historical account, not a current approval or a claim that its original next step is still pending. PB4 is **not approved** or frozen, and P0 remains unauthorized.

## Tasks completed

PB2-T01–PB2-T09 and PB2-PB4-FU01, one task per commit. Base: `fa8b7268cfc3fc016deb13e290d168861200b81e`. This PR deliberately excludes PB3 response actions, real provider/LLM calls, the frontend and governance tables.

## Files created / modified

<details><summary>Created files (66)</summary>

```text
backend/app/ai/__init__.py
backend/app/ai/providers.py
backend/app/ai/router.py
backend/app/ai/schemas.py
backend/app/ai/service.py
backend/app/alerts/__init__.py
backend/app/alerts/models.py
backend/app/alerts/normalize.py
backend/app/alerts/router.py
backend/app/alerts/schemas.py
backend/app/alerts/validation.py
backend/app/alerts/webhook.py
backend/app/core/openapi.py
backend/app/core/pagination.py
backend/app/core/pb2_config.py
backend/app/incidents/__init__.py
backend/app/incidents/models.py
backend/app/incidents/router.py
backend/app/incidents/schemas.py
backend/app/incidents/service.py
backend/app/jobs/__init__.py
backend/app/jobs/celery_app.py
backend/app/jobs/tasks.py
backend/app/jobs/worker.py
backend/app/threat_intel/__init__.py
backend/app/threat_intel/models.py
backend/app/threat_intel/providers.py
backend/app/threat_intel/router.py
backend/app/threat_intel/schemas.py
backend/app/threat_intel/service.py
backend/migrations/versions/004_alerts_incidents.py
backend/migrations/versions/005_ioc_cache.py
backend/tests/contract/assertions.py
backend/tests/contract/conftest.py
backend/tests/contract/test_legacy_matrix.py
backend/tests/contract/test_openapi_contract.py
backend/tests/contract/test_policy_fail_closed.py
backend/tests/integration/conftest.py
backend/tests/integration/test_ai_api.py
backend/tests/integration/test_alert_storage.py
backend/tests/integration/test_alerts_api.py
backend/tests/integration/test_incidents_api.py
backend/tests/integration/test_investigation_races.py
backend/tests/integration/test_pb2_migrations.py
backend/tests/integration/test_threat_intel_api.py
backend/tests/integration/test_throttle_cleanup.py
backend/tests/integration/test_webhook.py
backend/tests/unit/test_alert_normalization.py
backend/tests/unit/test_ci_isolation.py
backend/tests/unit/test_mock_ai.py
backend/tests/unit/test_pagination.py
backend/tests/unit/test_pb2_config.py
backend/tests/unit/test_threat_intel_provider.py
backend/tests/unit/test_throttle_schedule.py
docs/adr/DR-015.md
docs/adr/DR-016.md
docs/adr/DR-017.md
docs/adr/DR-018.md
docs/adr/DR-019.md
docs/adr/DR-020.md
docs/adr/DR-021.md
docs/adr/DR-022.md
docs/adr/DR-023.md
openapi.host.json
scripts/ci_isolated_checks.py
scripts/export_openapi.py
```
</details>

Pre-existing files modified (reason for each):

- `.env.example` — Add required PB2 webhook, Redis, intel, incident and cleanup settings without secret values.
- `.github/workflows/ci.yml` — Add disposable Redis broker/cache and run application checks in a no-IP network namespace.
- `Makefile` — Add deterministic OpenAPI export and drift checking to the normal check target.
- `backend/app/auth/legacy_roles.json` — Declare the §3.4 legacy operations for PB2 routes.
- `backend/app/auth/throttle.py` — Add row-locked, database-time, bounded expired-bucket cleanup.
- `backend/app/core/exceptions.py` — Represent additional generic host error statuses needed by PB2.
- `backend/app/core/http.py` — Share private JSON response headers and pagination/request helpers.
- `backend/app/main.py` — Register PB2 routers, mock adapters, Redis/Celery lifecycle and accurate host OpenAPI.
- `backend/tests/conftest.py` — Supply nonsecret disposable PB2 test configuration and startup settings.
- `backend/tests/integration/test_host_migrations.py` — Update the head revision expectations for PB2 migrations.
- `docs/governance/PROGRESS.md` — Track task results, acceptance evidence, follow-up status, failures and outstanding gates.
- `docs/governance/config.md` — Document PB2 settings, webhook protocol, worker/Beat operation and isolated test requirements.
- `pyproject.toml` — Pin Celery/Redis and the dev-only schema/OpenAPI validators.
- `requirements.lock` — Hash-lock the new runtime and development dependency graphs.

The two reference documents are unchanged.

## Tests run

- **Final local CI-equivalent check:** `CI_DISPOSABLE_SERVICES=1 .venv/bin/python scripts/ci_isolated_checks.py --database-user pb2_test_owner --database smart_soc_pb2_test --postgres-port 35432 --broker-port 36379 --cache-port 36380` → **235 passed**, plus Ruff, format, mypy and exact OpenAPI drift checks. The runner verified that neither IPv4 nor IPv6 loopback/external routes were available; only Unix bridges to genuinely disposable PostgreSQL 18.6 and two Redis 8.2.11 instances remained.
- `make audit PYTHON=.venv/bin/python` → no known vulnerabilities, no unknown licenses, secret scan clean across 178 tracked files. LGPL-3.0-only psycopg legal review remains open.
- `PATH="$PWD/.venv/bin:$PATH" .venv/bin/python -m pre_commit run --all-files` → all three hooks passed.
- Focused isolated suites recorded in `docs/governance/PROGRESS.md`: T01 17, T02 22, T03 23, T04 26, T05 31, T06 18, T07 46, T08 42, throttle cleanup 65, T09 contract/affected endpoints 26 passed. Counts overlap and are not added together.
- Earlier full isolated checks: PB1 baseline 131; after T01 136; after T02 158; after T03 166. Initial lint/type/test failures and their fixes are retained in the progress log. In T07, the owner selected **“Fix and continue”** after two E501 reports; in T08 an initial Starlette `State` patch-restoration failure was fixed without weakening tests.
- **GitHub CI on final head `84217d411e57b3d0912ae849f994ac783ea469a4`: PASS** — [pull-request run 43549798608](https://github.com/arlok7k/policy_agent_work/actions/runs/43549798608) and [push run 43549789138](https://github.com/arlok7k/policy_agent_work/actions/runs/43549789138) both succeeded, including the no-IP test and audit steps.

## Acceptance criteria

| Criterion | Evidence |
|---|---|
| AC-B2.1 — PB2 route schemas and legacy matrix | `openapi.host.json` covers the registered host API; `backend/tests/contract/` validates OpenAPI, actual success/error schemas, the full route inventory, active-role allow/deny, anonymous, inactive, service and unlisted-role denial, and CSRF. Local suite passed; GitHub CI is tracked separately. |
| AC-B2.2 — bad/missing HMAC no side effects | `backend/tests/integration/test_webhook.py` checks generic 401s and unchanged DB/broker/Redis, plus replay, malformed and oversized input. |
| AC-B2.3 — duplicate alerts deduplicate | `test_alert_storage.py` tests concurrent inserts; `test_webhook.py` runs signed webhook → real Celery worker → PostgreSQL twice and observes one alert. |
| AC-B2.4 — mocks only; CI network disabled | Runtime installs `MockProvider` and `MockLLM`; real intel classes only raise `NotConfigured`. `scripts/ci_isolated_checks.py` verifies no IP routes for application tests; only fixed service bridges are permitted. |
| Security/edges | HTML/SQL-injection payloads remain JSON data; IPv6/no-agent cases, provider timeout degraded unknown/no fabricated verdict, bounded bulk, incident/evidence scoping, unknown IDs, audit rollback, role revocation and concurrency are tested. Shared-tenant access for all three active roles is intentional. |
| PB2-PB4-FU01 | Configured Beat task deletes one bounded database-clock batch with `FOR UPDATE SKIP LOCKED` and an initiator; real worker dispatch, active-limit preservation and both login/cleanup lock orders are tested. |

## Deviations / decision records

- [DR-015](../adr/DR-015.md): UUID/shared-tenant data model and selected PB2 contract.
- [DR-016](../adr/DR-016.md): selected timestamp/UUID HMAC replay protocol and initiated worker.
- [DR-017](../adr/DR-017.md), [DR-018](../adr/DR-018.md), [DR-019](../adr/DR-019.md): pagination, mock intel/cache and minimized mock AI contracts.
- [DR-020](../adr/DR-020.md), [DR-021](../adr/DR-021.md): transactional investigation/evidence and characterized authorization matrix.
- [DR-022](../adr/DR-022.md), [DR-023](../adr/DR-023.md): scheduled cleanup and accurate OpenAPI/network-isolated CI.
- Owner approval evidence for PB1 DR-002, DR-006, DR-009 and DR-013 is **to be confirmed**; no exact approval message is available. Future governance gates remain pending under DR-002, not represented as passed.

## Open risks

- Redis eviction/restart can erase replay reservations; the PostgreSQL fingerprint still deduplicates stored alerts. A 202 means queued, not persisted; ambiguous publication retains its reservation.
- All API/worker replicas must use the same login window and Beat must run for cleanup; source-IP throttles require the PB4 trusted-proxy boundary and upstream volumetric controls.
- Mock intel/AI output is synthetic, not a real verdict or response action. The single shared tenant deliberately does not enforce per-user incident ownership.
- Legal review of the LGPL-3.0-only psycopg packages and the public-readiness approval evidence remain outstanding.

## Gate status

- PB2 local acceptance/checks: **PASS locally**; final-head GitHub CI: **PASS** (PR and push runs above).
- PB2 has no spec human exit gate, but this request explicitly stops for owner review and merge. PB4/P0 approvals and later G-A–G-M governance gates: **PENDING**, not claimed passed.

## Original next step (historical)

Await owner review and merge. Do not merge this PR or start PB3 without the owner's next instruction.

## Git history cross-check added during reconstruction

The original PR contains 10 commits:

- `bc79955ec5` — PB2-T01: add alert incident evidence and IOC migrations
- `5ea1e550ae` — PB2-T02: authenticate and enqueue bounded alert webhooks
- `dba12df34b` — PB2-T03: normalize deduplicate and store initiated alert tasks
- `aec603272d` — PB2-T04: expose filtered cursor-paginated alert reads
- `7bcaff7882` — PB2-T05: add mock threat intelligence and dual caching
- `63ab3d5259` — PB2-T06: add deterministic mock AI endpoints
- `7aa02ac855` — PB2-T07: implement scoped incident investigations
- `732ea830f6` — PB2-T08: characterize legacy authorization matrix
- `26c6beb5f4` — PB2-PB4-FU01: schedule bounded throttle cleanup
- `84217d411e` — PB2-T09: publish host contract and isolate CI tests

The PR subsequently merged as `e11c1f06a68e3410e9bbcf4d0f945dd3c655783e`. The next current action is owner review of the PB4-FIX PR and decisions, not the historical next step above. PB4 remains **not approved** and P0 is not authorized.
