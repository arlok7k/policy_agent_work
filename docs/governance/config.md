# Backend configuration

PB1 reads process environment variables at startup; it does not implicitly read
`.env`. Copy `.env.example` outside version control and export its settings, or
use Docker secret files. Missing or invalid settings prevent the service from
starting. Configuration failures do not print supplied values.

| Key | Required | Meaning |
|---|---|---|
| `ENV` | Yes | `development`, `test`, or `production`; Compose defaults to `development`. |
| `DEV_INSECURE_COOKIES` | No | Only `true` or `false`, only with `ENV=development`. `true` enables separate non-Secure development cookie names for local HTTP; when absent the Secure `__Host-` names are used. The flag's presence, even `false`, is rejected in test and production. See [DR-040](../adr/DR-040.md). |
| `TRUSTED_PROXY_IPS` | No | Comma-separated exact trusted peer IPs; empty or absent trusts none. No CIDRs, wildcards, duplicates, scoped, unspecified or multicast addresses. A trusted peer must provide exactly one valid `X-Forwarded-For` IP; headers from other peers are ignored. Compose fixes this to Nginx's internal IP. See [DR-039](../adr/DR-039.md). |
| `DATABASE_URL` / `DATABASE_URL_FILE` | Exactly one | SQLAlchemy PostgreSQL URL using `postgresql+psycopg`. The URL may contain credentials and is treated as secret. |
| `SESSION_SIGNING_SECRET` / `SESSION_SIGNING_SECRET_FILE` | Exactly one | Cryptographically random secret with at least 32 bytes of entropy, supplied by an operator. |
| `SESSION_TTL_SECONDS` | Yes | Positive session lifetime; example 28800. |
| `LOGIN_FAILURE_LIMIT`, `LOGIN_WINDOW_SECONDS` | Yes | Positive per-source-IP and per-normalized-username/IP failure limit and window; examples 5 and 60. There is no global username hard lock; see [DR-051](../adr/DR-051.md). |
| `PASSWORD_MIN_CHARS`, `PASSWORD_MAX_CHARS` | Yes | Positive password policy bounds; examples 14 and 1024, with minimum no greater than maximum. |
| `DEFAULT_PAGE_SIZE`, `MAX_PAGE_SIZE` | Yes | Positive pagination bounds; example 50 and 100, with default no greater than maximum. |
| `USERNAME_MAX_CHARS` | Yes | Positive upper bound for normalized usernames; example 128. |
| `API_KEY_NAME_MAX_CHARS` | Yes | Positive upper bound for API-key names; example 128. |
| `MAX_API_KEY_TTL_SECONDS` | Yes | Positive maximum API-key lifetime; example 2592000. |
| `WEBHOOK_SECRET_FILE` | Yes | Path to an operator-provisioned Docker secret containing at least 32 bytes; inline `WEBHOOK_SECRET` is rejected. |
| `WEBHOOK_INITIATOR` | Yes | Stable service identity, formatted `service:<name>`, attached to alert task headers. |
| `WEBHOOK_MAX_BODY_BYTES`, `WEBHOOK_MAX_FIELD_CHARS` | Yes | Positive webhook byte and text-field caps; examples 262144 and 512. |
| `WEBHOOK_MAX_CLOCK_SKEW_SECONDS` | Yes | Positive symmetric timestamp tolerance; example 300. |
| `WEBHOOK_RETRY_AFTER_SECONDS` | No | Positive `Retry-After` hint on webhook replay-store or publication failure; default 30. It does not guarantee recovery. |
| `REDIS_TIMEOUT_SECONDS` | Yes | Positive Redis connection and operation timeout; example 2. |
| `THREAT_INTEL_TIMEOUT_SECONDS` | Yes | Positive provider deadline; example 2. |
| `THREAT_INTEL_CACHE_TTL_SECONDS` | Yes | Positive cache lifetime; example 3600. |
| `THREAT_INTEL_BULK_MAX_ITEMS` | Yes | Positive maximum indicators per request; example 100. |
| `INCIDENT_MAX_ALERTS`, `INCIDENT_MAX_TEXT_CHARS` | Yes | Positive incident alert-count and text bounds; examples 100 and 4096. The text limit also applies to response target/parameter strings and approval reasons. |
| `RESPONSE_SWEEP_INTERVAL_SECONDS` | No | Response recovery and TTL sweep cadence, 1–3600 seconds; default 5. |
| `RESPONSE_SWEEP_BATCH_SIZE` | No | Maximum actions processed per response recovery or TTL sweep, 1–1000; default 100. Recovery's limit covers approved actions and manual rollbacks combined. |
| `RESPONSE_L2_TTL_DEFAULT_SECONDS`, `RESPONSE_L2_TTL_MAX_SECONDS` | No | Positive L2 TTL default and maximum, both at most 86400 seconds; defaults are 3600 and 86400. The default cannot exceed the configured maximum. |
| `THROTTLE_CLEANUP_INTERVAL_SECONDS`, `THROTTLE_CLEANUP_BATCH_SIZE` | Yes | Positive scheduler interval and maximum rows per cleanup; examples 300 and 500. |
| `THROTTLE_CLEANUP_INITIATOR` | Yes | Stable `service:<name>` identity attached to scheduled cleanup tasks. |
| `CELERY_BROKER_URL` / `CELERY_BROKER_URL_FILE` | Exactly one | Redis broker URL; treated as a secret because it may contain credentials. |
| `REDIS_CACHE_URL` / `REDIS_CACHE_URL_FILE` | Exactly one | URL of a separate Redis cache instance; treated as a secret. |

Compose also accepts `SOC_BIND_ADDRESS` (default `127.0.0.1`) and
`SOC_HTTP_PORT` (default `8080`) for the Nginx HTTP publication. The host-side
`SOC_POSTGRES_PASSWORD_FILE`, `SOC_MIGRATOR_DATABASE_URL_FILE`,
`SOC_RUNTIME_DATABASE_URL_FILE`, `SOC_WEBHOOK_SECRET_FILE`, and
`SOC_SESSION_SIGNING_SECRET_FILE` select the five file-backed Compose secrets;
their defaults are disposable files under `infra/secrets/dev/`. The internal
network is an IPv4-only Docker `isolated` bridge; before and after starting it,
run the host preflight and verification described in the
[operator guide](HPB_README.md). The checks require a local native Linux Docker
Engine 28+ and do not protect against root or Docker administrators. See also
[secret instructions](../../infra/secrets/README.md).
`SEED_ADMIN_PASSWORD`, `SEED_SENIOR_ANALYST_PASSWORD` and
`SEED_ANALYST_PASSWORD` are consumed only by the explicit development seed.
`SOC_E2E_DISPOSABLE`, `SOC_E2E_INTERNAL_ENDPOINTS` and `SOC_BASE_URL` are
configured by the disposable end-to-end harness for its test container, not
production application settings.

The two Redis instances must be provisioned separately; the loader rejects
identical endpoints but cannot identify every possible DNS alias. Normal
`redis://`/`rediss://` URLs are supported, as are `redis+socket:///...` for the
broker and `unix:///...` for the cache. The application validates PB2 settings
at startup but does not claim Redis readiness until a request actually uses it.
Compose starts a worker and Beat using the PB4 deployment entrypoint. For manual
startup, use the same entrypoint, required settings and restricted database login
as the API:
`PYTHONPATH=backend <venv>/bin/celery -A app.jobs.compose_worker:celery worker -Q default`.
Start one Beat process with the same configuration and a durable writable schedule
file, for example:

```sh
PYTHONPATH=backend <venv>/bin/celery -A app.jobs.compose_worker:celery beat \
  --schedule=/var/lib/smart-soc/celerybeat-schedule
```

Do not use the original `app.jobs.worker:celery` entrypoint for a standalone
worker: it does not register all response-action ORM foreign-key mappings.
The PB4 entrypoint registers the existing incident model without changing the
underlying response logic; see [DR-046](../adr/DR-046.md).

Provision that directory outside the repository. All API and worker replicas must share an identical
`LOGIN_WINDOW_SECONDS`; see [DR-022](../adr/DR-022.md) for the cleanup's locking,
bounds and configuration-drift risk. Stopping Beat leaves expired rows for later
cleanup but does not disable the login-time expiry check.
Broker access is a trust boundary: an initiator header is required, but is not
itself authenticated against a compromised broker. Tasks use late
acknowledgement and are redelivered on worker loss; other failures still require
operator monitoring and are not reported as successful persistence.

Response actions are durable in PostgreSQL before best-effort task publication.
Keep Beat, the broker and workers running so the bounded recovery and TTL sweeps
can retry outstanding work. All API and worker replicas must share the same
response settings. The Kill Switch pauses automation and TTL sweeps, not
human-approved execution or authorized manual rollback. Unsafe TTL reversals
remain executed for a later retry; a refused manual rollback requires a fresh
authorized request. Connectors only record simulated commands; they do not
contact Wazuh or perform real containment. See [DR-030](../adr/DR-030.md),
[DR-031](../adr/DR-031.md) and [DR-033](../adr/DR-033.md).

Webhook senders supply `X-Webhook-Timestamp` (Unix seconds), `X-Webhook-Id`
(canonical lowercase UUID) and `X-Webhook-Signature` (`sha256=` plus the HMAC
hex digest). The signed bytes are the timestamp, a dot, the UUID, a dot, then
the exact JSON body bytes. Event-ID replay reservations are volatile Redis
state; see [DR-016](../adr/DR-016.md) for the durability limitation, error
statuses and ambiguous publication behavior. Configure synchronized clocks.

For each pair, setting both is an error rather than choosing precedence. Secret
files are read as UTF-8; one terminal newline is stripped. Length validation
cannot establish entropy: operators must provision a random value. Do not commit
or log secret values. Test secrets are generated at runtime and discarded.

Alembic reads only `DATABASE_URL` or `DATABASE_URL_FILE`; it does not require the
session-signing secret. Run upgrades with `make migrate PYTHON=<venv-python>` after
provisioning the database URL. Never run a downgrade against a non-disposable
database. The supported PB3 upgrade starts at the released PB2 revision 005.
An older, unmerged development copy of revisions 006–008 may lack columns in
the final 006 and cannot be distinguished by Alembic's revision number. Do not
use such a persistent database with the final PB3 code without a separately
reviewed migration plan; see [DR-033](../adr/DR-033.md).

Database tests require `TEST_DATABASE_URL` to point to a genuinely disposable
PostgreSQL database named with an `_test` suffix, plus
`TEST_DATABASE_DISPOSABLE=1`. Tests create and drop a private schema there. The
flag and suffix alone do not make a database disposable. Tests that create and
drop temporary PostgreSQL login roles also require a genuinely disposable cluster
and `TEST_PG_CLUSTER_DISPOSABLE=1`, since roles are cluster-wide. PB2 integration
and contract tests also require two genuinely disposable Redis instances and
`TEST_REDIS_DISPOSABLE=1`; each uses database 15. Missing settings fail the tests
rather than skipping them. Never point them at shared services.

CI runs `python scripts/ci_isolated_checks.py` against its disposable PostgreSQL
and two Redis service containers. The script bridges only their loopback ports
to temporary Unix sockets, runs checks in a network namespace with IP routing
verified absent, and tears down the bridges. It requires passwordless `sudo`,
`unshare`, `runuser` and `CI_DISPOSABLE_SERVICES=1`, which operators may set
only after confirming all three services and the entire PostgreSQL cluster are
genuinely disposable. Local operators may set its service ports, database
user and database name with the documented command-line flags. Dependency
installation and auditing run outside this namespace. The application itself
installs only mock threat-intel and AI providers.

After changing a host route or schema, regenerate the committed artifact with
`make openapi PYTHON=<python>` and run `make openapi-check PYTHON=<python>`;
`make check` includes the drift check and schema/status contract tests.

Migrations must run with a DDL-capable PostgreSQL principal able to create or
validate the non-login `hpb_app` role. The service must instead use a separate,
unprivileged login that inherits `hpb_app`. At startup the service verifies that
its login and effective role cannot mutate the activity log or own its table,
schema or database; unsafe or unavailable database access aborts startup.

HTTP responses include a safe UUIDv4 `X-Correlation-Id`. Application request
logs are JSON and omit bodies, headers, query strings and raw principal IDs;
activity events include the correlation ID. Deploy the server with access logs
disabled (for Uvicorn, `--no-access-log`) unless the server and proxy log formats
have been independently configured not to record raw URLs or credentials. Do not
turn on SQLAlchemy statement/parameter echo in a deployment.

`GET /api/health` is intentionally public per DR-013. It reports only database
readiness and no configuration or error details. Restrict network reachability
if exposing even this readiness bit is undesirable. Startup itself fails if the
required database or its runtime privileges are unavailable.

For a development-only initial seed, set `ENV=development`, use the restricted
runtime database login, and securely supply `SEED_ADMIN_PASSWORD`,
`SEED_SENIOR_ANALYST_PASSWORD` and `SEED_ANALYST_PASSWORD` in the process
environment. Passwords must satisfy the configured policy. Then run
`make seed-dev PYTHON=<python>`. The script refuses every non-development
setting and any nonempty user table, and creates all role-named accounts or
none. Do not put real passwords into version control, shell history or logs;
never point the development environment at a production database.
