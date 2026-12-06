# Docker secrets and local development

Production secrets are provisioned by the operator; never commit them. The
Compose migration job receives the owner and runtime database URLs. The API,
worker and Beat receive only the restricted runtime URL, webhook HMAC and
session-signing secret. Postgres receives its owner password as a separate file;
the migration job also has that credential inside the owner database URL.

For disposable local development only, run the bootstrap from the repository
root. It refuses to overwrite any of its files, writes ignored files below
`infra/secrets/dev/` by default, and never prints their values.

## POSIX hosts

```sh
ENV=development python3 scripts/bootstrap_dev_secrets.py
```

The host directory has mode 0700. File-backed Compose secrets are bind mounts:
their UID/mode remapping is not honored by local Compose, so these
*development-only* files are mode 0444 inside a directory inaccessible to other
unprivileged host users. Docker administrators and root can still read them.

## Windows hosts

Windows `chmod` does **not** provide the POSIX 0700/0444 access guarantees:
it controls the file read-only attribute, not who may read the secrets. The
bootstrap does not configure or verify Windows ACLs. Before creating any
secrets, provision a private NTFS directory and review its effective ACLs;
ensure other unprivileged accounts cannot read or traverse it. The following
PowerShell example creates a **new**, user-restricted directory and removes
inherited entries; do not run it on an existing directory containing data:

```powershell
$dir = Join-Path (Get-Location) 'infra\secrets\dev'
if (Test-Path -LiteralPath $dir) { throw 'Directory already exists; review its ACL manually.' }
New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe $dir /inheritance:r /grant:r "*${sid}:(OI)(CI)F"
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict the directory ACL.' }
& icacls.exe $dir
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the directory ACL.' }
```

Verify the displayed ACL and effective access **before** continuing. An
operator may need to grant a reviewed, least-privilege Docker Desktop service
identity access for bind mounts; check access from the actual containers. Host
administrators or Docker administrators remain privileged. If the volume is
not NTFS or the ACL cannot be verified, do not generate secrets there. After
review, run:

```powershell
$env:ENV = 'development'
python scripts/bootstrap_dev_secrets.py --directory $dir
```

The Windows CI job tests bootstrap behavior and the read-only attribute; it
**does not** prove the operator's ACL or Docker Desktop bind-mount isolation.

## All hosts

Do not reuse development secrets in production. They are throwaway data, not
backup material. If they are lost or changed, existing PostgreSQL volumes will
not automatically change their credentials; never delete a persistent database
to make the bootstrap succeed.

Production operators must provide distinct files and set the corresponding
`SOC_*_FILE` Compose variables: `SOC_POSTGRES_PASSWORD_FILE`,
`SOC_MIGRATOR_DATABASE_URL_FILE`, `SOC_RUNTIME_DATABASE_URL_FILE`,
`SOC_WEBHOOK_SECRET_FILE` and `SOC_SESSION_SIGNING_SECRET_FILE`. The Postgres
password must match the owner URL; both database URLs must target the same
Postgres database, and the runtime URL must name a distinct unprivileged login.
Provision file permissions so the respective non-root container users can read
the bind mounts. Never use the development opt-in flag in production.
