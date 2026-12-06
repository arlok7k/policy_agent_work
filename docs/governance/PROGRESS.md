# Implementation progress

**Current phase: PB4-FIX, before the PB4 human gate.** PB4 was merged to `main`
as `168e5df929b38c0aff69c4da1b51e5aef70593ec`; post-merge
[CI run 46167405253](https://github.com/arlok7k/policy_agent_work/actions/runs/46167405253)
passed. The owner explicitly did **not** approve or freeze the PB4 baseline.
P0 is not authorized. This branch starts at that merge, and the following fixes
require final PR checks and separate owner review; see the
[PB4-FIX Phase Report](PB4_FIX_PHASE_REPORT.md).

The clean PB4-FIX baseline passed 413 tests with no IP routing. The subsequent
coverage-gated local working tree passed 554 tests, Ruff, formatting, mypy and
OpenAPI drift checks, followed by 15/15 curated security mutants killed. The
same independent set killed 8/15 on the clean merge; it is **not** the
reviewer's unpublished 43-mutant set. The final local working-tree run included
the UUID and failure-output redaction follow-ups; final PR-head checks remain
necessary. The first post-fix push [CI run 46196978238](https://github.com/arlok7k/policy_agent_work/actions/runs/46196978238)
passed all three jobs on `a53de9f`, including actual Compose recovery, image
inspection and the unchanged browser smoke. Docker is unavailable locally;
final PR-head CI must still be inspected separately.

## PB4-FIX task list

| Task | Status | Evidence and remaining review |
|---|---|---|
| PB4-FIX-01 | Implemented | Independent representative role/level/transition matrix and exact legacy response-role assertions; focused role and policy tests passed. This is not every possible Cartesian combination. |
| PB4-FIX-02 | Implemented | Reject numeric, boolean and scoped response IPs and scoped safeguard networks; 24 pre-fix failures, 109 focused passes after correction. See [DR-053](../adr/DR-053.md). |
| PB4-FIX-03 | Implemented | Revalidate key owners and atomically revoke keys on API-managed role changes; 4 pre-fix failures, 32 focused passes. Direct database writes and in-flight requests have the limits in [DR-052](../adr/DR-052.md). |
| PB4-FIX-04 | Implemented | Correctly formatted bad HMAC, canonical UUID, binding and constant-time primitive regressions; HMAC/CSRF and webhook suites passed 28 tests. |
| PB4-FIX-05 | Owner-selected implementation | Per-IP plus username/IP buckets; cross-IP denial reproduced before the fix, 30 focused passes afterward. Owner authorized replacing the obsolete global-lock assertion; see [DR-051](../adr/DR-051.md) for distributed-guessing and shared-IP risks. |
| PB4-FIX-06 | Implemented | Common Python, native socket and asyncio guards, applied across simulated connector cases; 3 deliberately red guard tests, then 21 isolated passes. The guard and IP namespace are not a general syscall/Unix-socket sandbox. |
| PB4-FIX-07 | Implemented | Missing or empty operation rules explicitly return unavailable; unit and existing contract suite passed 20 tests. |
| PB4-FIX-08 | Implemented | Curated 15-mutant gate with explicit disposable services, no-IP preflight, invalid/skip/error handling and source-copy restoration; 22 runner/CI tests passed. |
| PB4-FIX-09 | Local and pre-final real CI passed | Restart long-running containers and reconnect worker/Beat; preserve fail-fast HTTP publication. The real disposable broker-outage probe and unchanged smoke passed in run 46196978238; final PR checks apply. See [DR-049](../adr/DR-049.md). |
| PB4-FIX-10 | Local and pre-final real CI passed | Separate hash-pinned runtime lock constrained to the full CI lock; clean venv install, `pip check`, imports and absence of selected dev modules passed. The real image check passed in run 46196978238; final PR checks apply. See [DR-050](../adr/DR-050.md). |
| PB4-FIX-11 | Implemented | Replace a secret-scanner false positive in a UUID fixture without removing any test case; 7 focused tests and repeat secret scan passed. |
| PB4-FIX-12 | Documented; final PR checks and review required | Decisions, phase evidence, deviations, remaining risks and gate state are recorded; do not start P0. |
| PB4-FIX-13 | Implemented | Forced failing crypto tests initially exposed throwaway token/signature values in pytest diagnostics (3 failures, 1 pass); after moving unwrapping outside assertions, the redaction and crypto suites passed 17 tests. |
| PB4-FIX-14 | Local gate passed; final CI required | The clean `b7049f5` baseline measured combined statement/branch coverage **93.17% overall, 95.53% auth, 90.36% response and 93.81% webhook**. Enforce exact floors 93%, 95%, 90%, 93% respectively; the isolated gated run passed 554 tests and 15/15 mutants. The 12 focused checker tests reject missing files, missing branch data, invalid counts and subfloor percentages. |
| PB4-FIX-15 | Reconstructed; owner review required | Added [PB1](PB1_PHASE_REPORT.md) and [PB2](PB2_PHASE_REPORT.md) reports from original PR descriptions and Git history, marking unavailable local logs and exact owner messages not recoverable. The history cross-check also found additional PB1–PB3 R-17 migration-commit deviations; see [DR-054](../adr/DR-054.md). The secret scanner twice flagged public Git IDs in the new test; the owner chose fix and continue, retaining full-ID checks without disabling the scanner. |
| PB4-FIX-16 | Implemented; verify final PR CI | The original bootstrap test was moved to a dependency-free cross-platform suite without dropping the non-overwrite, development-only, content and POSIX-mode checks. A simulated missing `fchmod` initially failed; afterward five tests passed locally under unittest and pytest, including a simulated Windows branch. The Windows job passed on `464aefb` in runs 47687197881 and 47687192362; the new head must also be checked. Windows chmod is not an ACL; operators must secure and verify the directory as described in [secrets guidance](../../infra/secrets/README.md). |
| PB4-FIX-17 | Local checks passed; final CI required | Both `464aefb` CI runs failed backend audit and the combined frontend step, although Windows, Compose and backend tests passed. Hosted logs were inaccessible; local audits reported 30 `filelock` advisories and 8 npm findings, including a critical `cross-spawn` advisory. The owner chose **fix and continue**. Updated the hash-pinned development `filelock` 4.2.10→4.3.0 and frontend dev-only `cross-spawn` 7.0.6→7.1.2 and scoped `minimatch` 11.0.8→11.0.10; the runtime lock is unchanged. Local Python and npm audits now report no known vulnerabilities, hash-verified `filelock` installation passes, and frontend lint, type-check, 23 tests and build pass. Audit gates remain enabled; final CI is required. |

## Historical PB4 task list

The original PB4 task and follow-up entries below describe their status and
branch at the time they were recorded. They do not supersede the current
PB4-FIX status above or imply present baseline approval.

| Task | Status | Notes |
|---|---|---|
| PB4-T01 | Done | Pinned React/Vite/TypeScript/Tailwind toolchain and hash-integrity lock; [DR-034](../adr/DR-034.md). On Node 26.13.1: ESLint, strict TypeScript, Vitest (1 test) and Vite build passed. The first npm audit identified React Router 6 and minimatch advisories; after moving to Router 7 and a scoped tested minimatch override, the repeat found zero vulnerabilities. |
| PB4-T02 | Done | Cookie/CSRF same-origin client, `/auth/me` guards, outage/session-expiry handling, RTL/LTR, English/Arabic shell scaffold, accessible navigation and error boundary; [DR-035](../adr/DR-035.md). Node 26 ESLint, strict TypeScript, build and 7 Vitest tests passed. The first lint run flagged unused boundary parameters and a navigation filename; the first type-check flagged an optional test adapter assignment. Both were corrected before the passing repeat. |
| PB4-T03 | Done | API-backed host pages, explicit placeholders and admin-only audited presentation settings; real command-log and Kill Switch reads plus the owner-authorized read-only presentation projection. [DR-036](../adr/DR-036.md), [DR-037](../adr/DR-037.md). Focused backend suites: 38 passed; full no-IP suite: 358 passed with Ruff, format, mypy and OpenAPI; frontend: 11 tests, lint, type-check and build passed. Vite reports a non-failing large-chunk warning. |
| PB4-T04 | Done | Reusable captioned table, textual badge, native modal dialog, labelled form field, dismissible toast and pagination primitives, used by host pages; [DR-038](../adr/DR-038.md). An initial type-check caught an unsupported Testing Library `fireEvent.cancel` helper; a real cancel event fixed the test. Later real Chromium testing against local Nginx and a mock upstream exposed focus escaping the native dialog on Tab; cyclic focus containment and a regression test fixed it. Frontend lint, strict type-check, 18 tests, build and the focused real-browser dialog/CSP/XSS checks passed. The latter is not the required Compose smoke. |
| PB4-FU01 | Implemented and exercised | Explicit exact-IP proxy trust and real-source audit/throttle attribution are implemented and covered by direct/trusted-peer integration tests; [DR-039](../adr/DR-039.md). Full no-IP backend checks passed: Ruff, format, mypy, OpenAPI and 360 tests. Local Nginx/mock-upstream checks verified overwrite; the real Compose smoke passed proxied HTTP traffic, but did not independently assert spoofed-header attribution through Nginx. The first Ruff check found four E501 long lines; formatting resolved three, but the second still failed on one SQL literal. Work halted under the stop rule; the owner selected **“Fix and continue (recommended)”**, and splitting that unchanged literal fixed the repeat. |
| PB4-FU02 | Implemented and exercised in Compose | Explicit development-only HTTP cookie namespace and domain-separated session digests; production/test reject the flag and retain Secure `__Host-` cookies; [DR-040](../adr/DR-040.md). Full no-IP backend run passed Ruff, format, mypy, OpenAPI and 362 tests, including dev HTTP login/CSRF/approval/logout and replay rejection. Frontend lint, type-check, 17 tests and build passed; development-cookie attributes also passed the real browser smoke in CI run 45632988120. Production Secure cookies are covered by backend tests, not that HTTP smoke. |
| PB4-T05 | Isolated Compose startup and smoke passed; final-head checks apply | Added pinned backend/frontend images, internal PostgreSQL/Redis networks, non-root services, health checks, restricted runtime-role provisioning and an explicit development-only secret bootstrap; [DR-041](../adr/DR-041.md). Seven focused unit/integration tests passed in a no-IP namespace; an initial full isolated run passed 367 tests but its parent bridge emitted asynchronous teardown diagnostics despite exit 0. PB4-T07 fixed relay lifetime and a later full no-IP run passed 375 tests without those diagnostics. Fresh `npm ci --ignore-scripts` and build passed (after correcting a local scratch-copy command). Real Compose startup and health passed in [CI run 45268323517](https://github.com/arlok7k/policy_agent_work/actions/runs/45268323517); the complete browser smoke later passed in run 45632988120. Isolated-gateway startup, health and the unchanged smoke also passed in run 45664281012. |
| PB4-T06 | HTTP Compose checks passed; TLS is operator-provisioned | Nginx serves the SPA, proxies `/api/`, overwrites forwarded headers, limits requests and applies CSP/frame/nosniff headers plus TLS-only HSTS; an inactive certificate-free TLS template is supplied. [DR-042](../adr/DR-042.md). Two isolated static tests passed. A locally built Nginx with path/port substitutions and a mock upstream passed syntax, SPA fallback, spoofed-header overwrite, 413 and test-TLS/HSTS checks; real Chromium additionally verified CSP execution blocking, inert hostile text, API-only data calls and dialog behavior. That local browser check is not the Compose smoke. Initial local verification failed on an unsupported OpenSSL option, then revealed non-root `/dev/stderr` reopening was denied; `error_log stderr` and disabled edge access logs corrected it. Real Compose `nginx -t`, health and the HTTP browser security smoke passed in CI run 45632988120. The inactive TLS template was not tested in the official-image Compose stack. |
| PB4-T07 | All CI jobs passed; final-head checks apply | The nonsecret password-label translation was renamed to resolve a secret-scanner false positive without disabling the scan. Added pinned frontend and Compose jobs while preserving isolated backend checks; [DR-043](../adr/DR-043.md). Fixed the previously observed bridge-task lifetime/teardown diagnostics; the first new exception-propagation test exposed an uncollected completed-task result, which was corrected. The full no-IP run then passed Ruff, formatting, mypy, OpenAPI and 375 tests without bridge diagnostics. A log-redaction test initially encountered the autouse webhook fixture's file; a dedicated empty directory fixed the fixture. In [GitHub CI run 43697058100](https://github.com/arlok7k/policy_agent_work/actions/runs/43697058100), backend and frontend passed and Compose configuration validated, but `docker compose up --build --wait` failed. After PB4-FU03, [run 45268323517](https://github.com/arlok7k/policy_agent_work/actions/runs/45268323517) passed all three jobs before PB4-T08 integrated the smoke. After the smoke and subsequent fixes, [run 45632988120](https://github.com/arlok7k/policy_agent_work/actions/runs/45632988120) passed backend, frontend and real Compose smoke; the PR's final-head checks remain authoritative. |
| PB4-FU03 | Compose startup verified | Reserve the approved Nginx IP outside Docker's dynamic address pool without changing proxy trust; [DR-044](../adr/DR-044.md). The first new config test failed on the missing allocation range, as expected; after adding the range, Ruff, formatting and seven focused tests passed, including IPv4/IPv6 collision and trust-mismatch mutations. Real Compose startup, Nginx configuration and health then passed in [CI run 45268323517](https://github.com/arlok7k/policy_agent_work/actions/runs/45268323517). |
| PB4-T08 | Unchanged isolated Compose smoke passed; final-head checks apply | The edge-only Playwright harness and full workflow are in [DR-045](../adr/DR-045.md). Local frontend lint, type-check, 20 Vitest tests and build passed. In [CI run 45272060611](https://github.com/arlok7k/policy_agent_work/actions/runs/45272060611), backend/frontend and Compose startup/health passed, but the smoke timed out after approval with zero matching simulated commands. CI worker logs could not be downloaded from this sandbox. A separate disposable local reproduction reported `NoReferencedTableError` for `response_actions.incident_id` because the standalone worker had not registered the `incidents` mapping; the action remained approved with no command, and Beat recovery reported errors. After PB4-FU04 the unchanged local diagnostic succeeded. In [CI run 45631218996](https://github.com/arlok7k/policy_agent_work/actions/runs/45631218996), the real smoke reached and passed the executed-command checks but failed later when focus was not restored after dismissing the Kill Switch dialog. This progression does not prove the inaccessible earlier CI worker log. PB4-FU05 fixed that separate focus defect; the complete unchanged smoke passed in [CI run 45632988120](https://github.com/arlok7k/policy_agent_work/actions/runs/45632988120), then again on the isolated gateway in [run 45664281012](https://github.com/arlok7k/policy_agent_work/actions/runs/45664281012). No smoke assertion was weakened; final-head PR checks remain authoritative. |
| PB4-FU04 | Full Compose smoke passed | The owner selected **“PB4-only bootstrap (recommended)”**. [DR-046](../adr/DR-046.md) records the narrow startup adapter and preserves PB3 response logic. The fresh-process metadata regression first failed on the missing incident mapping, then passed; a separate prefork-worker test passed direct L3 dispatch and reconciliation after simulated publication loss. The local API/worker reproduction also passed, and Beat recovered the previously stuck approval. The no-IP backend gate passed Ruff, format, mypy, OpenAPI and 387 tests. Ruff reported the same `E501` on a 101-character test tuple twice; work stopped and the owner selected **“Fix and continue (recommended)”**. Splitting the tuple fixed it. An initial pytest collection also found duplicate test basenames; renaming the new integration file fixed collection without changing assertions. |
| PB4-FU05 | Full Compose smoke passed | Real Compose smoke run 45631218996 passed command execution, then found that Escape did not restore focus to the Kill Switch trigger. The trigger was removed when the dialog opened, so the existing focus-restoration primitive could not restore it. A focused page regression reproduced the failure. Keeping the trigger mounted and exposing `aria-expanded` fixes the cause without changing the smoke or security logic; Escape, close and cancel regressions pass. Frontend lint, type-check, 23 tests, build and audit pass; the unchanged real-browser focus check passed in CI run 45632988120. Vite retains its non-failing large-chunk warning. |
| PB4-FU06 | Real isolated Compose checks passed; final-head checks apply | The earlier smoke proved data services unreachable from its edge-only container and reachable from the backend, but did not probe the Docker host. The owner selected **“Isolate host (recommended)”** in [DR-048](../adr/DR-048.md). The data bridge now uses Engine 28+ IPv4 isolated gateway mode with IPv6 disabled; non-destructive preflight rejects incompatible engines and stale mode/IPAM, and post-start checks use actual addresses, backend-positive controls, a published-Nginx host-positive control, and host-negative probes for PostgreSQL and both Redis instances. Existing Nginx trust, edge probe and browser assertions remain unchanged. A focused local run passed 37 tests; the full no-IP run passed 413 tests. An initial deliberately red config test established the missing mode; the first format check exposed Python 3.15-only `except` syntax for a host script documented as Python 3.10+, and a subsequent lint check found a test's deprecated timeout alias. The per-file formatter target and corrected alias resolved those distinct failures. Local Docker is unavailable, but real [CI run 45664281012](https://github.com/arlok7k/policy_agent_work/actions/runs/45664281012) passed engine preflight, isolated startup, host/internal controls, unchanged Playwright smoke and all jobs. Final-head PR checks and the owner gate remain separate. |
| PB4-FU07 | Deviation disclosed; owner review pending | Migration `009_host_settings` was committed together with PB4-T03 code, not in its own commit as R-17 requires. [DR-047](../adr/DR-047.md) records the error without rewriting pushed history, changing the migration or implying a waiver. The owner must review it at the PB4 gate. |
| PB4-T09 | Guide verified; final-head checks apply | The operator guide and root README cover disposable Compose startup, non-overwriting secrets, interactive seeding, signed webhook, simulated UI workflow, TLS preparation, tests, network trust and stubs. Configuration now documents the new proxy/cookie and Compose settings. The exact published webhook snippet returned HTTP 202 against a disposable local API and its separate worker stored the alert; it also passes four no-network verifier tests including newline variants. Relative document links resolve. Compose-specific commands and the end-to-end workflow remain subject to real CI, not inferred from the local example. |

### PB4 verification history and gate

The first real Compose attempt was [job 132759868502](https://github.com/arlok7k/policy_agent_work/actions/runs/43697058100/job/132759868502)
at commit `39c2a724ddd5cca6b609e8a8d0bc21457b08a02a`. The `Build and start the full stack` step failed; the
health check was skipped, while the redacted diagnostic and cleanup steps ran.
GitHub reported only exit code 1 through its job metadata. Fetching the detailed
logs with `gh run view --job 132759868502 --log-failed` returned EOF when the
sandbox attempted to reach GitHub's log-download host. The owner subsequently
provided the sanitized error: `failed to set up container networking: Address
already in use`, occurring when Nginx started. Docker documents reserving static
addresses outside the automatic IP range; the old configuration had no such
reservation, though the error alone does not establish which address conflicted.
PB4-FU03 added the selected reservation without changing proxy trust, and the
next [CI run 45268323517](https://github.com/arlok7k/policy_agent_work/actions/runs/45268323517)
passed Compose startup, Nginx configuration, health, backend and frontend jobs.
The subsequent [CI run 45272060611](https://github.com/arlok7k/policy_agent_work/actions/runs/45272060611)
started the stack but failed the real Playwright smoke after L3 approval. A
separate local worker reproduction identified a missing ORM mapping, addressed
by PB4-FU04; the CI worker log itself was inaccessible. The next
[run 45631218996](https://github.com/arlok7k/policy_agent_work/actions/runs/45631218996)
passed the executed-command checks but failed later on modal focus restoration.
PB4-FU05 addressed that separate UI defect. The next [CI run 45632988120](https://github.com/arlok7k/policy_agent_work/actions/runs/45632988120)
passed the complete unchanged real Compose smoke and all three jobs, but its
edge-client check did not prove the Docker-host boundary. The owner selected
host isolation in [DR-048](../adr/DR-048.md). Local Docker remains unavailable;
real [CI run 45664281012](https://github.com/arlok7k/policy_agent_work/actions/runs/45664281012)
subsequently passed isolated-network startup, host-negative and internal-positive
controls, and the unchanged browser smoke. Final-head CI must be tracked on the
PR rather than inferred from these earlier results. The owner must still run and
review the baseline, legacy authorization and open decisions; P0 is not authorized.

The owner selected **“Add minimal endpoints (recommended)”** for the missing
settings, command-log and Kill Switch read APIs, preserving existing behavior.
For settings the owner chose **“Presentation settings (recommended)”**:
admin-only audited display-name and default-direction changes in a new host-only
table, with no security-policy changes. The owner then selected **“Read-only
presentation endpoint (recommended)”** so all active users can receive just
those two presentation values while the administrative settings API remains
admin-only. For proxy attribution the owner chose
**“Explicit proxy IP (recommended)”**: only configured proxy addresses are
trusted and Nginx overwrites forwarded headers. For local cookies the owner chose
**“Explicit dev-only opt-in (recommended)”**: separate non-Secure cookie names
only with `ENV=development` and an explicit flag; production rejects the flag.
The selected visual direction is **“Dark SOC console (recommended)”**. For
clean-checkout secrets the owner chose **“Development bootstrap (recommended)”**:
an explicit development-only command will create ignored throwaway random files;
production secrets remain operator-provisioned. Exact choices and their
consequences will be recorded in the relevant task DRs. PB4-T03 initially
reported Ruff line lengths (resolved by formatting), then frontend lint and
type narrowing issues (corrected); its first full frontend test run failed two
shell tests because their old mock returned auth data for every newly added
endpoint. Route-specific mocks fixed the cause and all 11 tests passed.

## PB3 completion record

Current historical phase status: **PB3 — merged**.

PB2 was merged into `main` at `e11c1f0`. Before PB3 and its requested webhook
follow-up, the CI-equivalent isolated baseline passed **235 tests**, Ruff,
formatting, mypy and OpenAPI drift checking against disposable services.

## PB3 task list

| Task | Status | Notes |
|---|---|---|
| PB2-FIX01 | Done | Redis/publication 503 `Retry-After` follow-up; [DR-024](../adr/DR-024.md). The isolated affected suite passed 48 tests; Ruff, format, mypy and OpenAPI drift checks passed. |
| PB3-T01 | Done | Migrations 006–008, immutable requests, decision/log constraints, singleton and runtime grants; [DR-025](../adr/DR-025.md). Full isolated `make check` passed 253 tests before a rollback-recovery refinement; its affected isolated suite then passed 31 tests. |
| PB3-T02 | Done | Immutable action catalog, strict parameter/target schemas, role-protected route and OpenAPI; [DR-026](../adr/DR-026.md). The affected isolated suite passed 8 tests; Ruff, format, mypy and OpenAPI drift checks passed. |
| PB3-T03 | Done | Pure evaluator, additive rules and serialized safety snapshots; [DR-027](../adr/DR-027.md). The affected isolated suite passed 58 tests; Ruff, format, mypy and OpenAPI drift checks passed. |
| PB3-T04 | Done | Transactional, audited approval state machine with live-role checks, self-approval denial and race protection; [DR-028](../adr/DR-028.md). The affected isolated suite passed 27 tests; Ruff, format, mypy and OpenAPI drift checks passed. |
| PB3-T05 | Done | Simulation-only structured connectors and socket-level no-network test; [DR-029](../adr/DR-029.md). The affected isolated suite passed 61 tests; Ruff, format, mypy and OpenAPI drift checks passed. |
| PB3-T06 | Done | Celery execution, live approval/safeguard/switch revalidation and bounded Beat recovery; [DR-030](../adr/DR-030.md). The affected isolated suite passed 44 tests; Ruff, format, mypy and OpenAPI drift checks passed. |
| PB3-T07 | Done | Configurable mandatory L2 TTL, bounded Beat rollback, switch/safeguard rechecks and frozen-clock boundary tests; [DR-031](../adr/DR-031.md). The affected isolated suite passed 32 tests; Ruff, format, mypy and OpenAPI drift checks passed. |
| PB3-T08 | Done | Audited, senior/admin automation-only Kill Switch with real running-worker propagation; [DR-032](../adr/DR-032.md). The affected isolated suite passed 26 tests; Ruff, format, mypy and OpenAPI drift checks passed. |
| PB3-T09 | Done | Response action/decision/rollback/list APIs, optional idempotency and durable manual rollback recovery; [DR-033](../adr/DR-033.md). The affected isolated suite passed 47 tests; Ruff, format, mypy and OpenAPI drift checks passed. |
| PB3-T10 | Done locally | Independent ladder and security characterization, shared recovery bound and durable-publication regressions; the full isolated working-tree run passed 354 tests. Final-head CI and PR review remain pending; see [phase report](PB3_PHASE_REPORT.md). |

PB2-FIX01's initial pre-commit invocation used the system Python without the
locked tools on `PATH` and failed to import Ruff/mypy. With `.venv/bin` first
on `PATH`, all pre-commit hooks passed; the staged secret scan had no findings.
PB3-T01 had two Ruff E501 failures on long SQL literals, the second in a newly
added schema-preservation test. The owner selected **“Fix and continue”**;
those literals were split without changing SQL or assertions. Repeat lint,
format, mypy, OpenAPI drift, affected and full isolated tests passed.
PB3-T02's first affected pytest collection found unit and integration files with
the same basename. The new integration file was renamed without changing its
tests; the repeat collected and passed all 8 affected tests.
PB3-T03's first Ruff run interpreted a zero-address test fixture as a server
binding, so the same address is now constructed with `IPv4Address(0)`. Mypy
then identified unreachable defensive type checks against annotated fields;
checking them as untrusted objects retained the guards. Repeat checks passed.
PB3-T05's first mypy run flagged an optional reverse-action lookup assignment;
checking the lookup before assignment fixed the type, and repeat checks passed.
PB3-T06's first Ruff run found missing imports from overlapping edits and long
SQL literals; the imports were restored and strings split. The first isolated
run exposed an autoflush that tried to update an append-only command timestamp;
the timestamp is now set before insertion, retaining the append-only privilege.
The repeated checks and final affected 44-test suite passed.
PB3-T07's first Ruff run requested an unquoted return annotation; after the
annotation was corrected, repeat static checks and the affected suite passed.
PB3-T09's first mypy run found a variable reused for two distinct result types;
the manual result now has its own name, and repeat checks passed.
PB3-T10's characterization first expected 422 for a malformed action ID, but
central request validation returns 400. A later test expected 422 for an
overlong decision reason, but the gate explicitly returns 400; the latest
focused run had 15 passes and 1 failure. Under the stop rule, the owner selected
**“Preserve 400 (recommended)”**: the test now checks the existing contract and
that the refused decision does not mutate the action or approval table. The
mixed recovery-batch and unexpected-publication-failure regressions each
initially exposed a defect; the fixes passed an affected 37-test isolated run
before the latest test was added. An initial full isolated run passed 353 tests
and failed one because `token_urlsafe` can start with a character disallowed by
the idempotency-key contract. Test keys now use an alphanumeric prefix; invalid
prefix rejection remains explicitly tested. The repeat full isolated run passed
**354 tests**, Ruff, formatting, mypy and OpenAPI drift; the namespace had no IP
route. `make audit` found no known vulnerabilities or secret findings, and
pre-commit passed. Final-head CI remains a separate PR requirement.

### PB3 acceptance evidence

| Criterion | Evidence |
|---|---|
| AC-B3.1 | Database and API Four-Eyes checks, approval races and real-worker eligibility revalidation passed. |
| AC-B3.2 | Request and execution fixtures for Agent 000, protected IPs and shell injection passed. |
| AC-B3.3 | Frozen-clock L2 boundary, reverse-safety and real Beat/worker rollback tests passed. |
| AC-B3.4 | Audited switch, queued-worker pause/resume, manual execution and controlled propagation observation passed; no SLA is claimed under contention. |
| AC-B3.5 | Connector socket/DNS interception and full no-IP-routing suite passed. |

[PB3 phase report](PB3_PHASE_REPORT.md) lists changed files, full evidence and
open risks, including the unsupported earlier unmerged 006–008 development
schema, indefinite approvals, PB4 review and outstanding LGPL legal review.
The PB4 baseline and later governance gates are pending, not passed.

PB1 was merged into `main` at `fa8b726`. Before PB2 changes, the unchanged
baseline passed `make check PYTHON=.venv/bin/python` in a network-isolated
namespace: 131 tests, Ruff and mypy. `make audit` and pre-commit also passed.

## PB2 task list

| Task | Status | Notes |
|---|---|---|
| PB2-T01 | Done | Migrations 004–005, constraints, runtime grants and stepwise up/down on disposable PostgreSQL; [DR-015](../adr/DR-015.md). The affected suite passed 17 tests; full isolated `make check` passed 136 tests. |
| PB2-T02 | Done | File-only HMAC secret, streaming cap, schema validation, Redis replay reservations and Celery publication; [DR-016](../adr/DR-016.md). The affected suite passed 22 tests; full isolated `make check` passed 158 tests. |
| PB2-T03 | Done | JSON-only Celery worker, mandatory initiator headers, canonical normalization and atomic fingerprint deduplication; [DR-016](../adr/DR-016.md). Affected suite: 23 passed, including a real Redis worker; full isolated `make check`: 166 passed. |
| PB2-T04 | Done | Role-protected alert list/detail/summary, filters and stable keyset cursors; [DR-017](../adr/DR-017.md). The affected isolated suite passed 26 tests. |
| PB2-T05 | Done | Deterministic mock-only IP verdicts, deadline degradation, DB-authoritative Redis cache, bounded bulk and stats; [DR-018](../adr/DR-018.md). The affected isolated suite passed 31 tests. |
| PB2-T06 | Done | Three deterministic `mock=true` AI routes with minimized alert context and no governance data; [DR-019](../adr/DR-019.md). The affected isolated suite passed 18 tests. |
| PB2-T07 | Done | Bounded incident creation, scoped evidence and transactional investigation/audit with both mock adapters; [DR-020](../adr/DR-020.md). The affected isolated suite passed 46 tests. |
| PB2-T08 | Done | Every host operation is inventoried and exercised across active roles, service, inactive, unlisted and anonymous principals, including CSRF and fail-closed policy checks; [DR-021](../adr/DR-021.md). The affected isolated suite passed 42 tests. |
| PB2-T09 | Done locally | Reproducible OpenAPI 3.1 export, response/status schema contracts and network-isolated CI; [DR-023](../adr/DR-023.md). Full isolated `make check`: 235 passed; final-head CI is tracked in the PR checks. |

PB2-T02's first lint run found an unused import, and its first mypy run found a
third-party Redis type-parameter mismatch; both were corrected before the
successful checks. The dependency audit reported no known vulnerabilities and
the secret scan found no findings in 125 tracked files; pre-commit passed.
PB2-T03's first mypy run identified missing generic type arguments for the
Celery stubs; these were added, and the subsequent checks passed. The initial
focused run emitted a Celery startup-retry deprecation warning; explicit startup
configuration removed it, and the full run above passed without warnings.
PB2-T04's first lint run found four overlong SQL literals in test fixtures; the
strings were split without changing SQL, and the repeat lint and tests passed.
PB2-T05's first lint run found one overlong test SQL literal; the first mypy
run also flagged two unvalidated database-to-schema argument types. The SQL was
split, the DB row is now validated as data, and the repeat checks passed.
PB2-T06's first lint run requested Python's modern generic-function syntax;
the helper was updated and the repeat lint and type checks passed.
PB2-T07 had two consecutive Ruff E501 failures on three unchanged long SQL
literals; the owner selected **“Fix and continue”** when asked whether to split
those literals and continue. They were split without changing SQL or tests, and
subsequent Ruff, mypy and the affected network-isolated suite passed.
PB2-T08's first expanded suite had one test-fixture failure: pytest 9.2's
attribute patch restoration removed a dynamically stored Starlette `State`
attribute after the first loop iteration. Patching its backing mapping preserves
the original entry; the repeat run passed all 42 tests without reducing checks.
PB2-PB4-FU01's first Ruff check found one unsorted import; it was fixed and the
repeat checks passed. The affected isolated suite passed 65 tests, including a
real Beat dispatch, worker initiator enforcement, database-clock bounded cleanup,
active throttles and concurrent login/cleanup races.
PB2-T09's first Ruff check found an extra blank import separator; the first CI
runner check flagged a partial `make` path and an exec-process warning. The
imports were formatted and `make` is now resolved before a fixed-argument,
no-shell exec. Subsequent lint and mypy passed. The final local CI-equivalent
command, `CI_DISPOSABLE_SERVICES=1 .venv/bin/python scripts/ci_isolated_checks.py`
with the disposable local service ports and database explicitly supplied, verified
no IPv4/IPv6 loopback or external route and passed Ruff, formatting, mypy,
OpenAPI drift and **235 tests**. `make audit PYTHON=.venv/bin/python` found no
known vulnerabilities, unrecognized licenses or secrets across 178 tracked
files; all pre-commit hooks passed. LGPL legal review remains an open risk.
GitHub final-head CI is tracked separately in the PR checks and is not implied
by this local run.

### PB2 acceptance evidence

| Criterion | Evidence and status |
|---|---|
| AC-B2.1 | PB2 host operations are in `openapi.host.json`; real success/error responses and the complete legacy matrix are schema-checked by `backend/tests/contract/`. Local full suite passed; see PR checks for final-head CI. PB3 response routes are intentionally not claimed. |
| AC-B2.2 | `backend/tests/integration/test_webhook.py` verifies missing/bad HMAC produces a generic rejection with no DB, broker or Redis effects; replay, malformed and oversized cases are also exercised. |
| AC-B2.3 | `test_alert_storage.py` and the real webhook-to-worker integration test verify concurrent/queued fingerprint deduplication. |
| AC-B2.4 | The application registers only mock providers. The CI-equivalent runner verified absent IP routes before all application tests, using only fixed Unix bridges to disposable PostgreSQL and Redis. See PR checks for GitHub CI. |

Owner review/merge, PB4 baseline approval, and future-phase governance gates are
pending; none is represented as passed by these local results.

## PB1 completed tasks

| Task | Status | Notes |
|---|---|---|
| PB1-T01 | Done | Scaffold and empty future-package directories; initial checks passed |
| PB1-T02 | Done | 10 configuration/startup tests; settings and secret-file failures are closed |
| PB1-T03 | Done | PostgreSQL 18.6 session/transaction tests and Alembic up/down passed |
| PB1-T04 | Done | Revisions 001–003, audit trigger/privileges, real up/down; 27 tests passed |
| PB1-T05 | Done | Cookie authentication, CSRF and step-up; `make check` passed 52 tests |
| PB1-T06 | Done | Per-request current user and generic deny-by-default role guard; 62 tests passed |
| PB1-T07 | Done | Admin user APIs, race-safe role rechecks and revocation; 88 tests passed |
| PB1-T08 | Done | Owned API keys and service-principal auth; 100 tests passed |
| PB1-T09 | Done | Typed errors, problem responses, correlation and redacted JSON logs; 114 tests passed |
| PB1-T10 | Done | Public database readiness with real healthy/unreachable checks; 116 tests passed |
| PB1-T11 | Done | Atomic development-only seed and safe run instructions; 128 tests passed |

## PB1 review follow-ups

| Task | Status | Notes |
|---|---|---|
| PB1-R01 | Done locally | Normal short pytest diagnostics and captured output restored; test credentials wrapped; regression retained. Full suite: 131 passed; see the PR for CI status. |
| PB1-R02 | Done | DR-002, DR-006, DR-009 and DR-013 approval is marked to be confirmed because exact owner messages are unavailable in the current context. |
| PB1-R03 | Done | The four requested PB2/PB4/P1 follow-ups are tracked below; the scheduler follow-up is now completed in PB2. |

PB1-R01's focused output regression passed (4 tests). The first audit flagged two
nonsecret expected-value literals in its failure probes as secret-keyword false
positives; the assertions now use named expected values. The regression and a
repeat `make audit PYTHON=.venv/bin/python` passed, with no known vulnerabilities
or secret findings across 112 tracked files. Pre-commit passed.

**Review status:** Owner approval of DR-002, DR-006, DR-009 and DR-013 is
**to be confirmed**: the available session summary records option A selections,
but does not preserve the exact owner messages. The spec's literal DoD-common
requires all G-A–G-M gates in every phase, but the roadmap introduces several
only in P1/P8 and the owner restricted this request to PB1. Under the implemented
[DR-002](../adr/DR-002.md) interpretation, future-scope gates remain pending,
not passed, and mandatory in their roadmap phases. PB1's earlier GitHub Actions
workflow passed on commit `91c552b` (run 43372484803); later governance gates
did not run. The updated branch and PR must pass their own CI runs.

**Implemented:** [DR-013](../adr/DR-013.md) option A exposes minimal public
readiness; the owner-approval evidence is to be confirmed.

**Implemented:** [DR-009](../adr/DR-009.md) option A covers the user/API-key
wire contracts, key transport and administrative recovery protections; the
owner-approval evidence is to be confirmed. PB1-T06 passed
`make check PYTHON=.venv/bin/python` (62 tests, Ruff and mypy) and pre-commit.
PB1-T07 passed the same full check with 88 tests. An initial malformed-Unicode
security test failed in the HTTP test client's encoder before reaching the app;
the fixture's throwaway password/hash appeared in the default failure output.
The test was corrected and passed. Following PB1 review,
[DR-010](../adr/DR-010.md) supersedes the earlier suppressed-output policy with
normal short tracebacks, captured output and source-level test-value redaction.
The T07 audit reported
no known vulnerabilities or secret findings across 82 tracked files; all
pre-commit hooks passed. PB1-T08 passed `make check PYTHON=.venv/bin/python`
(100 tests, Ruff and mypy), including owned-key IDOR, revocation, service-role
isolation and mid-request demotion tests. The T08 audit found no known
vulnerabilities or secret findings across 88 tracked files; pre-commit passed.
PB1-T09 passed `make check PYTHON=.venv/bin/python` (114 tests, Ruff and mypy),
including correlated audit records and credential-safe success/failure logs.
The T09 audit found no known vulnerabilities or secrets across 95 tracked files;
pre-commit passed. PB1-T10's two focused health tests and the full
`make check PYTHON=.venv/bin/python` suite passed (116 tests, Ruff and mypy).
The T10 audit found no known vulnerabilities or secrets across 98 tracked files;
pre-commit passed. Final PB1 verification passed
`make check PYTHON=.venv/bin/python` (128 tests, Ruff, mypy including scripts).
The disposable database was separately preflighted, upgraded to revision 003,
and downgraded to base; only empty Alembic metadata remained. Final review also
added unit CSRF coverage, a distributed per-account throttle test, and bounded
writes for requests from an already-blocked source. The final local `make audit`
found no known vulnerabilities or secrets across 102 tracked files; all
pre-commit hooks passed.

**Resolved:** The original repository contained a root `README.md`
as well as the two reference files; the README was a single project-name heading.
PB1-T01 added the required reference links and PB1-T01–T04 were committed before
clarifying the initial-tree exception. Initial PB1-T05 code and tests were also
written. The owner subsequently approved treating that README as permitted
boilerplate, keeping the links and continuing PB1 on the current branch. The
T05 verification after review passed `make check PYTHON=.venv/bin/python` (52
tests, Ruff and mypy); this does not establish PB1 completion. T05's first
additional lint run reported two S105 false positives on numeric password-length
settings; the test was revised and the subsequent lint run passed. `make audit`
found no known vulnerabilities or secrets (67 tracked files). Pre-commit initially
failed because its system hooks selected `/usr/bin/python` instead of the virtual
environment; rerunning with `.venv/bin` on `PATH` passed all three hooks.

PB1-T04 previously hit two consecutive Ruff E501 line-length failures; the owner
authorized correcting the SQL string, and lint plus the full T04 suite passed.
The implemented data-model, security and public API contract is in
[DR-006](../adr/DR-006.md); its owner-approval evidence is to be confirmed.
PostgreSQL 18.6 runs locally in a disposable, Unix-socket-only test cluster.
Docker is not installed and is not required by
PB1. The initial mypy run failed because locally built Python lacked `_sqlite3`;
the runtime was rebuilt with SQLite support and the same check then passed. The
downloaded test PostgreSQL package did not include `psql` or `createdb`; the
disposable database was created through psycopg instead.

**Decisions:** [DR-001](../adr/DR-001.md), [DR-002](../adr/DR-002.md),
[DR-003](../adr/DR-003.md), [DR-004](../adr/DR-004.md),
[DR-005](../adr/DR-005.md), [DR-006](../adr/DR-006.md),
[DR-007 — authentication implementation details](../adr/DR-007.md),
[DR-008 — legacy role dependency](../adr/DR-008.md),
[DR-009 — user/API-key details](../adr/DR-009.md),
[DR-010 — test credential redaction](../adr/DR-010.md),
[DR-011 — key representation](../adr/DR-011.md),
[DR-012 — errors and logging](../adr/DR-012.md),
[DR-013 — public health access](../adr/DR-013.md), and
[DR-014 — development seed](../adr/DR-014.md). Owner approval for DR-002,
DR-006, DR-009 and DR-013 is to be confirmed; DR-007, DR-008, DR-010, DR-011,
DR-012 and DR-014 are implementation decisions.

**CI scope:** PB1 lint/type checks, unit/integration/security tests, migration
round trips, dependency and secret checks are implemented. The prior push run
passed on `91c552b`; the PR workflow must also pass before the PR is ready, and
its actual result will be recorded on the PR.
Governance coverage, import boundaries, registry, governance OpenAPI, compiler,
privilege and corpus gates have not been implemented and cannot pass until their
respective later phases. The spec's literal DoD-common calls for all G-A–G-M
at every phase, although the roadmap introduces several only in P1/P8; they are
not claimed as passing here (see DR-002). PB4 frontend/Compose checks are pending.

**Open risks:** Login-throttle cleanup requires Beat to run and all API/worker
replicas to share the same login window; source-IP quotas require a trusted
proxy boundary and upstream volumetric controls. Redis loss can lose webhook
replay reservations, and HTTP 202 means queued rather than persisted. Mock
intelligence/AI output is synthetic and must not be mistaken for real provider
results. Legal review of the LGPL-3.0-only psycopg packages is still needed. The implemented
public health endpoint reveals database readiness to callers who can reach it;
its approval evidence is to be confirmed.

**CI evidence limitation:** GitHub reported the push workflow's successful
conclusion, but the sandbox could not fetch its log archive from GitHub's log
host. The CLI error displayed a temporary signed download URL; it is not copied
here. An optional actions-permissions API lookup also returned HTTP 403; other
repository, push and workflow-status operations succeeded.

## Deferred phase follow-ups

These are tracked, not implemented, and do not authorize starting a later phase.
Security-boundary choices must follow the specification's owner-decision process.

| Task | Target | Status | Required outcome |
|---|---|---|---|
| PB4-FU01 | PB4 | Backend implemented; Compose verification pending | Exact-IP proxy trust and audit/throttle attribution passed the isolated backend suite; Nginx must overwrite forwarded headers and real Nginx spoofing verification remains in PB4-T06/T08. |
| PB4-FU02 | PB4 | Implemented; browser verification pending | Development-only HTTP cookies and production rejection are covered by isolated backend and frontend tests; real Compose browser verification remains PB4-T08. See [DR-040](../adr/DR-040.md). |
| PB2-PB4-FU01 | PB2/PB4 | Done | Celery Beat schedules bounded, database-time cleanup with a service initiator; active limits and both login/cleanup lock orders are tested. See [DR-022](../adr/DR-022.md). The affected isolated suite passed 65 tests. |
| P1-FU01 | P1 | Not started | Test the Cedar binding on the pinned CPython 3.15 runtime. If it is unsupported, stop and report options and consequences to the owner before changing Python or binding versions. |

**Historical PB1 handoff:** PB2 was completed and merged; the current PB3
handoff and its remaining PR review are recorded at the top of this file.
