# PHASE REPORT — PB1: HPB backend skeleton, database core, authentication

**Reconstructed historical report.** Source: [original PR #1](https://github.com/arlok7k/policy_agent_work/pull/1), its description and Git history. The PR head was `31de5b9b93b0fb94c81d19735a0b2e9dcd88ed44`, its base was `accf6c06e15752817e86069c803044398c437785`, and the actual merge commit is `fa8b7268cfc3fc016deb13e290d168861200b81e`. The Git diff confirms 109 created files and one modified file (`README.md`). GitHub reports the historical final-head CI runs below as successful. The local test counts and commands are transcribed from the original PR description; they were not independently rerun as historical runs.

**Evidence not recoverable:** Original local stdout/stderr, exact full execution environment and per-test timings are not recoverable from the PR description or Git history. The exact owner messages approving DR-002, DR-006, DR-009 and DR-013 are not recoverable from these sources; their approval remains unconfirmed. No PR review or issue comments were returned by the GitHub API, which does not establish what may have been said elsewhere.

**Newly identified process deviation:** Commit `85be3b2` contains migrations 001–003 together with application code, tests and documentation. This was not a dedicated migration-only commit as R-17 requires; [DR-054](../adr/DR-054.md) records it without a waiver or history rewrite.

Everything below is the original PR description's historical account, not a current approval or a claim that its original next step is still pending. PB4 is **not approved** or frozen, and P0 remains unauthorized.

## Tasks completed

- **PB1-T01–T11:** monorepo/tooling and CI; typed configuration; PostgreSQL and Alembic; roles/users/session/API-key/activity schema; authentication, CSRF and step-up; current-user and legacy-role checks; user management; API-key lifecycle and service principals; problem responses and safe logging; readiness; development-only seed.
- **PB1-R01:** restored normal short pytest tracebacks and captured output; wrapped generated test credentials and retained an expanded failure-output regression.
- **PB1-R02:** marked approval evidence for DR-002, DR-006, DR-009 and DR-013 **to be confirmed** because the exact owner messages are unavailable in the current context.
- **PB1-R03:** recorded the requested future proxy, development-cookie, throttle-cleanup and Cedar compatibility tasks in `docs/governance/PROGRESS.md` without implementing later phases.

No PB2+ functionality was implemented.

## Files created / modified

- **Pre-existing file modified:** `README.md` — replaced its placeholder heading with the required reference links, progress links and PB1 run instructions. The initial README exception was recorded in the session summary.
- The two pre-existing files under `policy_agent_work/` were not modified.
- **Created paths (109):**

<details><summary>Complete created-file list</summary>

```text
.env.example
.github/workflows/ci.yml
.gitignore
.pre-commit-config.yaml
.python-version
Makefile
alembic.ini
backend/app/__init__.py
backend/app/ai/.gitkeep
backend/app/alerts/.gitkeep
backend/app/auth/__init__.py
backend/app/auth/csrf.py
backend/app/auth/dependencies.py
backend/app/auth/key_credentials.py
backend/app/auth/key_router.py
backend/app/auth/key_schemas.py
backend/app/auth/key_service.py
backend/app/auth/legacy_policy.py
backend/app/auth/legacy_roles.json
backend/app/auth/models.py
backend/app/auth/roles.py
backend/app/auth/router.py
backend/app/auth/schemas.py
backend/app/auth/service.py
backend/app/auth/session.py
backend/app/auth/step_up.py
backend/app/auth/throttle.py
backend/app/auth/transactions.py
backend/app/connectors/.gitkeep
backend/app/core/__init__.py
backend/app/core/activity.py
backend/app/core/config.py
backend/app/core/context.py
backend/app/core/db.py
backend/app/core/errors.py
backend/app/core/exceptions.py
backend/app/core/health.py
backend/app/core/http.py
backend/app/core/logging.py
backend/app/core/models.py
backend/app/core/security.py
backend/app/governance/.gitkeep
backend/app/incidents/.gitkeep
backend/app/jobs/.gitkeep
backend/app/main.py
backend/app/response/.gitkeep
backend/app/threat_intel/.gitkeep
backend/app/users/__init__.py
backend/app/users/models.py
backend/app/users/router.py
backend/app/users/schemas.py
backend/app/users/service.py
backend/app/users/validation.py
backend/migrations/env.py
backend/migrations/script.py.mako
backend/migrations/versions/.gitkeep
backend/migrations/versions/001_roles_users.py
backend/migrations/versions/002_auth_sessions_keys.py
backend/migrations/versions/003_case_activities.py
backend/tests/__init__.py
backend/tests/conftest.py
backend/tests/contract/.gitkeep
backend/tests/integration/.gitkeep
backend/tests/integration/test_api_keys.py
backend/tests/integration/test_authentication.py
backend/tests/integration/test_database.py
backend/tests/integration/test_health.py
backend/tests/integration/test_host_migrations.py
backend/tests/integration/test_observability.py
backend/tests/integration/test_seed_dev.py
backend/tests/integration/test_users.py
backend/tests/security/.gitkeep
backend/tests/sensitive.py
backend/tests/unit/.gitkeep
backend/tests/unit/test_config.py
backend/tests/unit/test_csrf.py
backend/tests/unit/test_errors.py
backend/tests/unit/test_pytest_output.py
backend/tests/unit/test_roles.py
backend/tests/unit/test_scaffold.py
backend/tests/unit/test_security.py
docs/adr/DR-001.md
docs/adr/DR-002.md
docs/adr/DR-003.md
docs/adr/DR-004.md
docs/adr/DR-005.md
docs/adr/DR-006.md
docs/adr/DR-007.md
docs/adr/DR-008.md
docs/adr/DR-009.md
docs/adr/DR-010.md
docs/adr/DR-011.md
docs/adr/DR-012.md
docs/adr/DR-013.md
docs/adr/DR-014.md
docs/governance/PROGRESS.md
docs/governance/config.md
frontend/src/api/.gitkeep
frontend/src/app/.gitkeep
frontend/src/components/.gitkeep
frontend/src/i18n/.gitkeep
frontend/src/pages/.gitkeep
infra/nginx/.gitkeep
infra/secrets/README.md
pyproject.toml
requirements.lock
scripts/.gitkeep
scripts/check_secrets.py
scripts/seed_dev.py
```
</details>

## Tests run

Database commands used an explicitly marked disposable PostgreSQL database and cluster.

- `make check PYTHON=.venv/bin/python` → **131 passed** (79 integration and 52 unit), plus Ruff and mypy (39 source files).
- `.venv/bin/python -m pytest -q backend/tests/unit/test_pytest_output.py` → **4 passed**. The regression verifies visible traceback/exception/assertion details and captured output, while wrapped password/hash canaries remain absent.
- `.venv/bin/python -m pytest -q backend/tests/integration/test_authentication.py` → **22 passed**; `test_users.py` → **14 passed**; `test_api_keys.py` → **12 passed**; `test_seed_dev.py` → **9 passed**; `test_observability.py` → **6 passed**.
- Earlier PB1 verification on a separately preflighted disposable PostgreSQL database: `PYTHONPATH=backend python -m alembic upgrade head`, then `... alembic downgrade base` → revision 003 and roles verified, then no host tables/functions and only empty Alembic metadata. The final suite also tests migration up/down. The shared cluster-wide `hpb_app` role is intentionally not dropped.
- `make audit PYTHON=.venv/bin/python` → no known vulnerabilities; license inventory produced; no secret findings across **112 tracked files**.
- `PATH="$PWD/.venv/bin:$PATH" .venv/bin/python -m pre_commit run --all-files` → Ruff lint, Ruff format and mypy passed.
- **Updated-head CI:** PR run [43509533090](https://github.com/arlok7k/policy_agent_work/actions/runs/43509533090) and push run [43509521846](https://github.com/arlok7k/policy_agent_work/actions/runs/43509521846) **passed** for `31de5b9`. Both completed the lint/type-check/test and dependency/license/secret-scan steps.

### Reported failures and evidence limits

The initial PB1-R01 audit flagged two nonsecret expected-value literals in the regression probe as secret-keyword false positives; the assertions were rewritten to use named expected values, and the regression and repeat audit passed. Earlier T04 Ruff E501 failures were corrected with owner authorization; an initial T05 pre-commit invocation selected system Python without pinned tools, and rerunning with the virtual environment on `PATH` passed. A T07 malformed-Unicode test failed in the HTTP client's encoder before reaching the app and exposed a throwaway test password/hash in failure output; the test was corrected. DR-010's earlier output suppression has now been superseded by source-level wrapping and normal diagnostics.

A previous push attempt used a mistyped local ref and failed before transmitting; retrying the actual branch succeeded. `gh pr edit` encountered a Projects Classic GraphQL deprecation error, so the PR description is updated through GitHub's REST API. An optional GitHub actions-permissions lookup returned 403. GitHub reported an earlier push run successful, but sandbox networking prevented downloading its log archive; no test count is inferred from that inaccessible archive.

## Acceptance criteria

| Criterion | Evidence |
|---|---|
| AC-B1.1: login/logout/me/reauth; revoked or expired sessions denied | `test_authentication.py`: real PostgreSQL flows, database-clock expiry, fixation/rotation, step-up, concurrency and revocation. |
| AC-B1.2: Argon2id; no password/hash in logs or responses | `test_security.py` and authentication, user, seed and observability integration tests; an API-key secret is intentionally returned once at issuance. |
| AC-B1.3: activity UPDATE/DELETE rejected | `test_host_migrations.py`: trigger and runtime/owner privilege tests on PostgreSQL; TRUNCATE is also rejected. |
| AC-B1.4: CSRF on state-changing cookie requests | Central middleware and `test_csrf.py`, `test_authentication.py`, `test_users.py` and `test_api_keys.py`. |
| AC-B1.5: clean down-migration | Actual Alembic CLI upgrade/down and `test_down_to_base_removes_all_host_objects`. |

Additional security coverage includes per-account and per-IP credential-stuffing limits, cookie flags, role bypass, admin demotion/disable races, password-change session revocation, API-key IDOR/expiry/revocation and audit-failure rollback.

## Deviations / DRs

[DR-001–DR-014](https://github.com/arlok7k/policy_agent_work/tree/31de5b9b93b0fb94c81d19735a0b2e9dcd88ed44/docs/adr). The available session summary records option A selections for DR-002, DR-006, DR-009 and DR-013, but does not preserve the exact owner messages. Their **owner approvals are marked to be confirmed**, rather than presenting reconstructed quotations. The Arena-fixed working branch replaces the requested `phase/...` name. No reference document was edited. Future-only governance gates are pending, not reported as passed.

## Tracked follow-ups (not started)

- **PB4-FU01:** trusted-proxy/Nginx client-IP handling; strip or overwrite untrusted incoming `X-Forwarded-For` at Nginx, trust only configured proxy hops, and test spoofing both directly and through Nginx.
- **PB4-FU02:** local HTTP development cookie behavior with production security preserved and tested.
- **PB2-PB4-FU01:** scheduled cleanup of expired `auth_login_throttle` rows, with active-limit and concurrency tests.
- **P1-FU01:** if the Cedar binding does not support CPython 3.15, report options before changing versions.

## Open risks

- Source-IP quotas behind a proxy, local HTTP cookies, and expired throttle-row cleanup need the tracked follow-ups above; upstream volumetric controls are also needed.
- LGPL-3.0-only psycopg packages need owner/legal suitability review.
- Public health exposes one bit of database readiness. Runtime DB role, secrets and TLS proxy must be provisioned by the operator.
- Test wrappers protect representations, not explicitly revealed values or arbitrary third-party exception/log output. Tests must use throwaway credentials and must not print them.
- Governance/registry/compiler/privilege/corpus gates and PB4 Compose/frontend checks remain unimplemented and pending.

## Gate status

| Exit condition | Status |
|---|---|
| PB1 AC-B1.1–AC-B1.5 and phase security tests | **PASS locally**, with evidence above. |
| Updated-head PR CI | **PASS** for `31de5b9` ([PR run](https://github.com/arlok7k/policy_agent_work/actions/runs/43509533090); [push run](https://github.com/arlok7k/policy_agent_work/actions/runs/43509521846)). |
| Migration up/down on disposable PostgreSQL | **PASS locally and in the test suite.** |
| Phase report, decisions, config documentation | **PRESENT**; approval evidence noted separately. |
| DR-002, DR-006, DR-009, DR-013 owner approval evidence | **TO BE CONFIRMED**; verbatim messages unavailable in current context. |
| Future-only governance gates and PB4 frontend/Compose | **NOT RUN / PENDING**; remain mandatory in their roadmap phases. |

## Original next step (historical)

Updated PR checks have passed. Wait for the owner's review and merge; do not merge on the agent's behalf or start PB2.

## Git history cross-check added during reconstruction

The original PR contains 20 commits:

- `d627111c3e` — PB1-T01: scaffold monorepo and pinned quality tooling
- `8167d726d3` — PB1-T02: validate typed settings and secret files at startup
- `5bb11217df` — PB1-T03: add PostgreSQL sessions and Alembic
- `85be3b2e4c` — PB1-T04: add host authentication schema and append-only audit
- `bd95b9bbe7` — PB1-T05: implement cookie authentication and step-up
- `2f7429fff3` — PB1-T06: add current-user and legacy role guards
- `2fa9568b0b` — PB1-T07: add audited administrative user management
- `f750d9d8ce` — PB1-T08: add owned API keys and service identity
- `62c946b4a5` — PB1-T09: add correlated problem responses and JSON logs
- `0bec91d773` — PB1-T10: expose minimal database readiness
- `e712676465` — PB1-T05: strengthen CSRF and distributed throttle tests
- `91c552bf4a` — PB1-T11: add guarded development seed and runbook
- `697305dd01` — PB1-T11: record owner clarification of phase gates
- `174d99fea9` — PB1-T01: complete empty host package layout
- `9007fe1e44` — PB1-T11: use virtualenv Python in migration instructions
- `2165960396` — PB1-R01: restore pytest diagnostics and redact fixture credentials
- `45baa3d711` — PB1-R02: mark unquoted owner approvals for confirmation
- `5cc99a0744` — PB1-R03: track deferred proxy cookie cleanup and Cedar work
- `aa8087e053` — PB1-R03: clarify untrusted proxy header handling
- `31de5b9b93` — PB1-R01: link review verification to PR checks

The PR subsequently merged as `fa8b7268cfc3fc016deb13e290d168861200b81e`. The next current action is owner review of the PB4-FIX PR and decisions, not the historical next step above. PB4 remains **not approved** and P0 is not authorized.
