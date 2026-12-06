# PHASE REPORT — PB4-FIX: remediation before baseline review

**Gate status: NOT PASSED.** PB4 was merged, but the owner explicitly did not
approve or freeze the baseline. P0 has not been authorized. Post-fix Compose
passed on `a53de9f`; final PR-head checks must be inspected separately. A green
CI run or this report does not constitute owner approval.

## Tasks completed

- **PB4-FIX-01:** Add an independent representative response role/level/
  transition matrix and exact legacy response-operation role checks.
- **PB4-FIX-02:** Reject ambiguous numeric, boolean and scoped response IPs and
  scoped safeguard networks, without weakening the mandatory protected ranges.
- **PB4-FIX-03:** Revalidate API-key owner activity and role; revoke keys
  transactionally on application-managed role changes.
- **PB4-FIX-04:** Test well-formed incorrect HMACs, exact signed fields,
  canonical event identifiers and constant-time HMAC/CSRF comparison calls.
- **PB4-FIX-05:** Apply the owner's chosen per-source plus username/source
  throttling; preserve the per-IP protection and replace the obsolete global
  username-lock assertion with the owner's explicit authorization.
- **PB4-FIX-06–08:** Strengthen simulated-connector no-network tests, test
  missing-operation failure, and add an isolated, independently curated
  mutation gate with checks on its own result classification and safety.
- **PB4-FIX-09–11:** Add consumer reconnection and Compose restart/recovery
  checks; separate runtime dependencies from the development image; replace a
  test UUID spelling that triggered a secret-scanner false positive.
- **PB4-FIX-12:** Record decisions, implementation evidence, deviations,
  remaining risks and the unchanged human gate.
- **PB4-FIX-13:** Keep throwaway CSRF tokens and HMAC signatures out of failing
  pytest assertion diagnostics, and force the actual crypto tests to fail in
  subprocesses to verify the failure output.
- **PB4-FIX-14:** Measure the full backend and enforce an overall pytest-cov
  threshold plus exact, branch-weighted auth, response and webhook floors.
- **PB4-FIX-15:** Reconstruct PB1 and PB2 phase reports from their original PR
  descriptions and Git history, label unavailable evidence, and disclose the
  additional historical migration-commit deviations found during that review.
- **PB4-FIX-16:** Make the development-secret bootstrap and its unit tests
  portable to Windows, add a real Windows CI job and document ACL limitations.
- **PB4-FIX-17:** With owner authorization after repeated CI failures, update
  the affected development-only dependency pins without disabling audits.

## Tests run and results

- **Clean starting point:** PB4 merge `168e5df929b38c0aff69c4da1b51e5aef70593ec`
  passed the post-merge [CI run 46167405253](https://github.com/arlok7k/policy_agent_work/actions/runs/46167405253).
  The initial local `scripts/ci_isolated_checks.py` run with explicitly
  disposable PostgreSQL and two Redis services passed Ruff, formatting, mypy,
  OpenAPI and **413 tests** with no loopback or external IPv4/IPv6 route.
- **Throttling:** The new cross-source regression first blocked a legitimate
  login after failures from unrelated IPs. After the owner's pair-plus-IP
  choice and authorized replacement of the old global-lock assertion, the
  focused authentication, throttle, cleanup and concurrent-attempt suites
  passed **30 tests**. Distributed guessing is a separately monitored risk.
- **Response and keys:** IP regression tests first produced **24 failures and
  69 passes**; after the fix, six focused response/contract files passed
  **109 tests**. API-key regressions first produced **4 failures and 2 passes**;
  after the fix, the API-key and user suites passed **32 tests**. The
  representative role matrix and fail-closed policy tests also passed.
- **HMAC and CSRF:** The webhook unit/integration and CSRF files passed
  **28 tests** with IP networking disabled. The later UUID fixture-only change
  passed **7 focused tests**. Forced failures in the actual CSRF and HMAC tests
  then exposed throwaway values in three of four diagnostic probes. After moving
  unwrapping outside assertions, the crypto and output suites passed **17
  tests** without disclosure. An intermediate probe expectation assumed every
  pytest assertion prints `AssertionError`; accepting its actual `assert False`
  diagnostic corrected that separate test-format issue. Spies verify use of
  `compare_digest`; they are not empirical timing measurements or a proof of
  hardware timing behavior.
- **Connector/test isolation:** The original socket guard missed direct
  `_socket` and asyncio paths: the three new guard tests failed first and
  passed after the fix. The expanded connector/guard suite passed **21 tests**.
  It covers the enumerated simulated execution and reverse operations, not
  arbitrary native system calls, previously retained native sockets or Unix
  sockets outside the guard. The CI namespace independently blocks IP routing.
- **Mutation-runner controls:** The initial new runner/CI unit tests exposed
  **6 failures** for empty/skipped selections, missing disposable-cluster and
  network checks, and the missing CI invocation; afterward **22 tests passed**.
  A lint check for the runner reported the same remaining `E501` twice after
  formatting; work stopped and the owner chose **fix and continue**. Splitting
  the line fixed Ruff, formatting and mypy without relaxing the rule.
- **Independent mutation comparison:** The same 15 explicit source/data
  mutations and group selections were run from a disposable copy of the clean
  PB4 merge and then from the fixed tree, using explicitly disposable services
  and a no-IP namespace. The fixed tree includes new regression tests, so the
  selections exercise the expanded suite. This is **not** the reviewer's
  unpublished 43-mutant set; no result is claimed for that set.

  | Group | Clean merge killed | Fixed tree killed |
  |---|---:|---:|
  | HMAC | 2/5 | 5/5 |
  | CSRF | 1/3 | 3/3 |
  | Safeguards | 4/4 | 4/4 |
  | Authorization | 1/3 | 3/3 |
  | **Total** | **8/15** | **15/15** |

  The seven initial survivors were HMAC bypass, HMAC non-constant-time,
  noncanonical event ID, two CSRF non-constant-time mutations, missing
  authorization operation, and expanded rollback role. The final curated run
  reported **0 survivors and 0 errors**. Expected failing pytest assertions in
  the mutation log are killed mutants, not failures of the unmodified suite.
- **Startup/recovery:** Two initial static tests failed for absent restart and
  retry settings; the local recovery/configuration and infrastructure tests
  later passed **17 tests**. A real unavailable-broker webhook test and the
  ambiguous-publication regression passed alongside those settings (**4
  focused tests**). Its first attempt accidentally used the live test broker
  because Celery prioritizes the `CELERY_BROKER_URL` environment variable;
  explicitly overriding that variable to a missing Unix socket corrected the
  fixture. The test checks a bounded 503 and retained replay reservation.
- **Runtime image:** Two initial tests failed because the runtime lock and image
  separation were missing; the focused runtime/infrastructure suite passed
  **7 tests** afterward. A fresh Python 3.15 venv installed all **43** runtime
  packages with `--require-hashes`, passed `pip check`, imported the application,
  Celery and Gunicorn entry points, and lacked the selected developer modules.
  This venv is not a Docker image; the real image check is in Compose CI.
- **Full backend gate:** `CI_DISPOSABLE_SERVICES=1 <python315>
  scripts/ci_isolated_checks.py --postgres-port 15432 --broker-port 16379
  --cache-port 16380` passed Ruff, formatting, mypy, OpenAPI and **542 tests**,
  then killed **15/15** curated mutations in the same no-IP namespace. The
  local run included the UUID and output-redaction follow-ups.
- **Coverage follow-up:** On clean `b7049f5`, `pytest --cov=app --cov-branch`
  measured **93.17%** overall (3735/4009 opportunities), **95.53%** auth
  (684/716), **90.36%** response (1012/1120) and **93.81%** webhook (91/97).
  The numerator and denominator combine covered/executable statements and
  covered/possible branches. The respective rounded-down floors are **93%, 95%,
  90% and 93%**. `make test`, invoked inside `scripts/ci_isolated_checks.py`,
  now uses `--cov-fail-under=93` and verifies all application source files and
  each area using exact integer comparisons. The first checker/wiring tests
  failed before implementation; afterward **12 passed**. The full isolated
  coverage-gated run passed **554 tests**, all four floors and **15/15** curated
  mutations, along with Ruff, formatting, mypy and OpenAPI. Final PR CI remains
  required. Coverage is not a security proof and does not measure subprocess
  execution unless it is also exercised in the instrumented parent process.
- **Historical reports:** Both new report tests first failed because the files
  were missing, then passed. The reconstructed created-file lists were compared
  with their PR base-to-head Git diffs (PB1 **109**, PB2 **66** paths) and their
  relative links resolved. GitHub reported both historical PR and push runs as
  successful at their recorded heads; historical local test counts are quoted
  from the PR descriptions, not presented as a rerun. [DR-054](../adr/DR-054.md)
  records migration-commit deviations found during the history cross-check. The
  secret scanner twice flagged public Git IDs in a test; after the owner chose
  fix and continue, the full IDs were retained as integer literals instead of
  weakening the scanner, and the staged scan was rerun.
- **Windows bootstrap:** The first dependency-free test run failed when
  `os.fchmod` was unavailable; after the portability fix, **five tests passed**
  locally under both unittest and pytest. They retain the original development,
  non-overwrite, content and POSIX-mode assertions, and exercise a simulated
  Windows path, read-only attributes, LF output and redacted CLI output. A
  restrictive POSIX umask was also checked. The `windows-bootstrap` job passed
  on `464aefb` in [PR run 47687197881](https://github.com/arlok7k/policy_agent_work/actions/runs/47687197881)
  and [push run 47687192362](https://github.com/arlok7k/policy_agent_work/actions/runs/47687192362);
  inspect the final head separately. This does not test the full backend, Docker
  Desktop, or Windows ACL isolation.
- **New dependency-audit findings:** Both CI runs on `464aefb` passed Windows,
  Compose and the backend lint/type/coverage/test step, but failed the backend
  audit step and combined frontend step. Hosted job logs could not be retrieved
  in this sandbox, so their exact failure causes are not claimed from those logs.
  Local reproduction found 30 Python advisories for `filelock==4.2.10` and 8 npm
  findings (1 critical, 7 low) involving `cross-spawn` and `minimatch`. After
  the owner chose **fix and continue**, the development lock moved filelock to
  4.3.0, the frontend lock moved cross-spawn to 7.1.2, and its scoped minimatch
  override moved to 11.0.10. No audit was disabled and the runtime lock did not
  change. A fresh `pip-compile` verified the filelock hashes, a hash-required
  standalone install and `pip check` passed, and `pip-audit` reported no known
  vulnerabilities for the updated full lock. An initial manual compatibility
  probe incorrectly applied virtualenv's Python <3.10 requirement; evaluating
  the active Python 3.15 markers confirmed its three filelock consumers accept
  4.3.0. Ruff and **21 focused no-IP tests** passed. Fresh `npm ci`, lint,
  type-check, **23 tests**, build and `npm audit --audit-level=low` passed with
  zero vulnerabilities. The final PR CI must independently rerun all gates.
- **Earlier frontend and audits:** Local Node 22.22.3 passed `npm ci`, ESLint,
  type-check, **23 Vitest tests**, production build and `npm audit` with zero
  vulnerabilities. Vite retained a non-failing chunk-size warning. Local
  pre-commit Ruff/format/mypy hooks passed. `make audit` found no known Python
  vulnerabilities and no unknown licenses; its initial secret scan flagged a
  nonsecret fixed UUID literal, and the unchanged scanner then passed on 350
  tracked/staged files after constructing the fixture instead. Relative links in
  ten changed documents resolved, and five guide shell blocks passed `bash -n`.
  LGPL suitability remains a legal question.
- **Real Compose:** Docker is absent locally. The post-fix push
  [CI run 46196978238](https://github.com/arlok7k/policy_agent_work/actions/runs/46196978238)
  passed all three jobs on `a53de9f`. The Compose job passed the actual image
  inspection, host/internal isolation controls, disposable broker outage and
  in-place worker/Beat reconnection, and the unchanged Playwright smoke. Inspect
  the final PR head separately; local static or venv tests do not substitute
  for the real stack.

## Acceptance criteria and gate state

| Criterion | Evidence / state |
|---|---|
| Cross-source account lockout addressed without dropping per-IP protection | Owner selected pair plus IP; regression, source limits and concurrent tests passed. Separate distributed-guessing controls remain necessary. |
| Response authorization and safeguards | Representative L0–L3 role/operation matrix, fail-closed tests and ambiguous-IP regressions pass; this is not an exhaustive state-space proof. |
| API-key owner changes | Per-request active/admin revalidation and audited API role-change revocation tests pass; direct DB writes and already in-flight requests remain limited as described in DR-052. |
| HMAC, CSRF and test sensitivity | Forged-format, binding and primitive-use tests pass; curated mutants killed. Pytest redaction and disposable service/IP-namespace checks remain in force. |
| Simulated connectors | Guarded calls across the listed connector actions/reversals pass without socket/DNS attempts; guard and namespace limitations are explicit above. |
| Compose recovery and smaller runtime closure | Local checks and real Compose outage, image inspection and unchanged smoke passed on `a53de9f` in run 46196978238; final PR-head checks remain required. |
| Backend, frontend, dependency and secret gates | The earlier `464aefb` CI failed audit/frontend steps; targeted local audits now pass after approved dev-lock updates. Final PR CI must be inspected. |
| Backend coverage | Branch-weighted floors: overall 93%, auth 95%, response 90%, webhook 93%; the measured baseline and local gated run exceed each. Final PR CI must be inspected. |
| Windows bootstrap | Cross-platform unit suite and a Windows CI job cover bootstrap behavior; see final PR checks. ACL and Docker Desktop access still require operator verification. |
| Owner reviews legacy behavior and decisions, runs stack, and explicitly approves PB4 | **Not evidenced; not approved or frozen.** |
| P0 authorization | **Not given. Do not start P0.** |

## Deviations and decision records

- [DR-049](../adr/DR-049.md) and [DR-050](../adr/DR-050.md) record Compose
  recovery and the hash-pinned runtime dependency closure.
- [DR-051](../adr/DR-051.md) records the owner's username/IP choice and
  supersedes only the prior global-account rate-limit choice in DR-007.
  [DR-052](../adr/DR-052.md) and [DR-053](../adr/DR-053.md) document API-key
  revocation and stricter response IP inputs for owner review.
- No migration was added in PB4-FIX. The earlier migration `009_host_settings`
  was not committed separately from PB4-T03, contrary to R-17; [DR-047](../adr/DR-047.md)
  records that existing deviation, not a waiver. Approval evidence for
  DR-002, DR-006, DR-009 and DR-013 remains unconfirmed. The prior
  [PB1](PB1_PHASE_REPORT.md) and [PB2](PB2_PHASE_REPORT.md) reports are now
  explicitly reconstructed from the original PR descriptions and Git history;
  original local logs and exact owner messages are marked not recoverable.
- [DR-054](../adr/DR-054.md) records the newly identified PB1–PB3 R-17 migration
  commit-granularity deviations; like DR-047, it is not a waiver.

## Open risks and operational limits

- The reviewer's 43-mutant suite was not supplied or reproduced. The 15
  independent curated mutants demonstrate only their named cases; additional
  red-team review and the actual unpublished suite remain open.
- Distributed single-account guessing is not globally locked; shared IPs may
  still be throttled. IP attribution depends on correctly configured proxy
  trust. Old global-account buckets cease enforcement on deployment and are
  cleaned after expiry; existing per-IP buckets remain effective.
- Direct privileged database role/activity changes bypass transactional key
  revocation and can permit a previously unrevoked key to revive after a direct
  restoration. Authentication rereads the current owner on each request, but
  does not cancel an already authenticated request. See DR-052.
- Existing stored numeric or scoped response IPs and scoped safety rules may
  fail closed after deployment; inspect affected pending actions and rules
  before rollout rather than rewriting data automatically.
- Windows bootstrap does not configure or verify filesystem ACLs. Operators
  must provision and verify private directory ACLs and actual Docker Desktop
  access separately; the Windows unit job is not a Compose isolation test.
- Docker Engine 28+ host isolation does not protect against root, Docker
  administrators or compromised internal services; Redis remains unauthenticated
  on that internal network. Broker data is ephemeral, so retries and restart
  policies do not establish durable ingestion or a recovery SLA. Health and
  queue loss require monitoring; Docker does not restart merely unhealthy
  containers. TLS, secrets, backups and production hardening remain operator work.
- Test-level network monkeypatches do not interpose arbitrary native syscalls or
  preexisting native file descriptors. The CI IP namespace is not a Unix-socket
  sandbox and intentionally uses disposable local service bridges.
- `psycopg`/`psycopg-binary` LGPL-3.0-only suitability remains for legal review.
  Earlier unmerged PB3 development databases may need the reviewed migration
  approach in DR-033. Pending approvals have no default expiry.

## File inventory against the PB4 merge

### Created

- `backend/tests/integration/test_pb4_fix_ip_inputs.py`,
  `test_pb4_fix_lockout.py`, `test_pb4_fix_response_matrix.py` — IP, source
  lockout and independent role/level regressions.
- `backend/tests/network_guard.py`, `backend/tests/unit/test_network_guard.py`,
  `test_bootstrap_dev_secrets.py`, `test_coverage_gate.py`, `test_historical_phase_reports.py`,
  `test_pb4_fix_webhook.py`, `test_pb4_fix_output.py`, `test_compose_recovery.py`,
  `test_compose_recovery_check.py`, `test_runtime_dependencies.py`,
  `test_security_mutations.py` — socket, crypto and failure-output redaction,
  recovery, runtime-lock and mutation-runner regressions.
- `scripts/__init__.py`, `scripts/check_compose_recovery.py`,
  `scripts/check_coverage.py`, `scripts/security_mutations.py` — module entry
  points, disposable outage probe, coverage floors and curated mutation runner.
- `requirements-runtime.lock` — hash-pinned runtime-only dependency closure.
- `docs/adr/DR-049.md`–`DR-054.md`, `docs/governance/PB4_FIX_PHASE_REPORT.md`,
  `PB1_PHASE_REPORT.md`, `PB2_PHASE_REPORT.md` — decision records, this report
  and reconstructed historical phase reports.

### Pre-existing files modified and why

- `.github/workflows/ci.yml` — run the disposable real-broker recovery probe,
  inspect the built image for selected developer tools and test the bootstrap
  on Windows.
- `Makefile` — enforce measured pytest coverage, execute the isolated mutation
  target and regenerate both dependency locks.
- `requirements.lock`, `frontend/package.json`, `frontend/package-lock.json`,
  `docs/adr/DR-034.md` — update affected development-only dependency pins and
  integrity hashes after the newly reported audit findings.
- `backend/app/auth/throttle.py` — preserve source throttles while replacing the
  global username bucket with the owner-selected username/source pair.
- `backend/app/auth/key_credentials.py`, `backend/app/users/service.py` —
  revalidate current owners and revoke keys transactionally on role changes.
- `backend/app/response/catalog.py`, `backend/app/response/safeguards.py` —
  enforce unscoped textual targets and fail closed on scoped network rules.
- `backend/app/jobs/celery_app.py` — reconnect consumers while keeping HTTP
  publication retries disabled.
- `backend/tests/integration/test_authentication.py`, `test_throttle_cleanup.py`,
  `test_api_keys.py`, `test_webhook.py` — owner-authorized throttle assertion,
  cleanup seed and new key/HMAC/publication regressions.
- `backend/tests/unit/test_ci_isolation.py`, `test_csrf.py`, `test_roles.py`,
  `test_response_safeguards.py`, `test_simulated_connectors.py` — exercise the
  strengthened CI, cryptographic, authorization, IP and connector controls.
- `infra/docker-compose.yml`, `infra/Dockerfile.backend`, `pyproject.toml` —
  restart policies, runtime-only image, and host-compatible recovery-script
  formatting. The e2e and migration jobs remain one-shot.
- `scripts/ci_isolated_checks.py` — run curated mutations after normal checks
  inside the same no-IP namespace and disposable service bridges.
- `scripts/bootstrap_dev_secrets.py`, `backend/tests/unit/test_pb4_infra.py`,
  `infra/secrets/README.md` — port the bootstrap and move its test into the
  cross-platform suite; document Windows ACL preparation and its limitations.
- `docs/adr/DR-007.md`, `docs/governance/config.md`, `HPB_README.md`,
  `PROGRESS.md`, `PB3_PHASE_REPORT.md` — mark superseded throttle semantics,
  disclose the historical migration deviation and update operator guidance,
  progress and gate state.

## Next

Inspect the final PR checks and the real outage/smoke results. The owner must
run and review the baseline, legacy authorization, decision records, deviations
and risks before any explicit PB4 approval. Do not begin P0 without that
approval and a separate authorization to proceed.
