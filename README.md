# VaultGate

Envelope-encrypted secrets and key-rotation service built with Python 3.12, FastAPI, and SQLAlchemy 2.0. Each secret version is sealed with a unique AES-256-GCM data encryption key (DEK). The DEK is wrapped by a versioned key encryption key (KEK) from the master key ring. Plaintext secrets are never stored in the database or written to logs.

## Architecture

```mermaid
flowchart TB
    Client["Client / operator"]
    API["VaultGate FastAPI"]
    Auth["Scoped lease auth<br/>SHA-256 token hashes"]
    Ring["Master key ring"]
    KEK["Active KEK version"]
    DEK["Random 256-bit DEK"]
    GCM["AES-256-GCM"]
    DB[("SQLite or PostgreSQL")]
    Audit["Hash-chained audit log"]

    Client -->|"Bearer lease token"| API
    API --> Auth
    API --> Ring
    Ring -->|"unwrap KEK with master key"| KEK
    API -->|"generate per version"| DEK
    DEK --> GCM
    API -->|"plaintext in memory only"| GCM
    GCM -->|"ciphertext + nonce"| DB
    KEK -->|"wrap DEK"| DB
    API --> Audit
    Audit --> DB
```

Write path:

1. Authenticate a bootstrap token or scoped lease.
2. Generate a random 256-bit DEK.
3. Encrypt the secret with AES-256-GCM using associated data that binds path and version.
4. Wrap the DEK with the active KEK.
5. Persist ciphertext, nonces, wrapped DEK, KEK version, tags, and an audit entry.

Read path reverses the wrap, decrypts in memory, and returns plaintext only to an authorized caller.

`POST /api/keys/rotate` activates KEK *n+1* and re-wraps every stored DEK. Secret ciphertext is left unchanged.

## Threat model

| Threat | Mitigation |
| --- | --- |
| Database theft | Only AES-256-GCM ciphertext and wrapped DEKs are stored. KEKs are themselves wrapped by the master key. |
| Ciphertext tampering | GCM authentication tags plus path/version AAD. Failed opens are treated as integrity errors. |
| Token database leak | Lease tokens are stored as SHA-256 hashes. Raw tokens are returned once at issuance. |
| Over-broad credentials | Leases are bound to a namespace prefix, permission set (`read`, `write`, `rotate`, `admin`), and TTL. |
| Stolen lease | Short TTL, explicit revocation (`DELETE /api/leases/{id}`), and renewal only while the lease is active. |
| Audit log edits | Each entry stores `SHA-256(prev_hash \|\| canonical_payload)`. `GET /api/audit/verify` recomputes the chain. |
| Secret leakage via logs | Application logs never include secret values or raw lease tokens. |
| Master key compromise | An attacker with the master key can unwrap KEKs. Protect `VAULTGATE_MASTER_KEY` as a root secret; rotate KEKs after suspected DEK-wrap exposure. |

VaultGate is an application-level vault. It does not replace host hardening, TLS termination, or an HSM. Run it behind TLS in production.

## Quickstart

Requirements: Python 3.12.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Zero-config local run uses SQLite and a generated development master key.
uvicorn vaultgate.main:create_app --factory --reload --port 8000
```

OpenAPI docs: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

Default development bootstrap token: `dev-bootstrap-token`.

### Docker Compose (PostgreSQL)

```bash
export VAULTGATE_MASTER_KEY="$(openssl rand -base64 32)"
export VAULTGATE_BOOTSTRAP_TOKEN="$(openssl rand -hex 24)"
docker compose up --build
```

### Production configuration

| Variable | Purpose |
| --- | --- |
| `VAULTGATE_MASTER_KEY` | Base64 or hex 32-byte master key |
| `VAULTGATE_BOOTSTRAP_TOKEN` | Root token used to mint the first admin leases |
| `VAULTGATE_DATABASE_URL` | `sqlite+aiosqlite:///./vaultgate.db` or `postgresql+asyncpg://...` |
| `VAULTGATE_ALLOW_DEV_DEFAULTS` | Set `false` in production |
| `VAULTGATE_DEFAULT_LEASE_TTL_SECONDS` | Default lease lifetime |
| `VAULTGATE_MAX_LEASE_TTL_SECONDS` | Maximum lease lifetime |

## curl walkthrough

```bash
export VG=http://127.0.0.1:8000
export BOOT=dev-bootstrap-token

# Health and metrics
curl -s "$VG/health"
curl -s "$VG/metrics"

# Write a namespaced secret
curl -s -X POST "$VG/api/secrets" \
  -H "Authorization: Bearer $BOOT" \
  -H "Content-Type: application/json" \
  -d '{"path":"prod/payments/stripe_key","value":"sk_live_example","tags":{"owner":"payments"}}'

# Read the current version
curl -s "$VG/api/secrets/value?path=prod/payments/stripe_key" \
  -H "Authorization: Bearer $BOOT"

# Issue a read-only lease scoped to prod/payments
curl -s -X POST "$VG/api/leases" \
  -H "Authorization: Bearer $BOOT" \
  -H "Content-Type: application/json" \
  -d '{"namespace_prefix":"prod/payments","permissions":["read"],"ttl_seconds":900}'

# Rotate the KEK and re-wrap every DEK
curl -s -X POST "$VG/api/keys/rotate" \
  -H "Authorization: Bearer $BOOT"

# Roll back to version 1 (creates a new version)
curl -s -X POST "$VG/api/secrets/rollback" \
  -H "Authorization: Bearer $BOOT" \
  -H "Content-Type: application/json" \
  -d '{"path":"prod/payments/stripe_key","version":1}'

# Verify the audit hash chain
curl -s "$VG/api/audit/verify" \
  -H "Authorization: Bearer $BOOT"
```

## API overview

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Liveness |
| `GET` | `/metrics` | Prometheus counters and gauges |
| `POST` | `/api/secrets` | Create a new secret version |
| `GET` | `/api/secrets` | List metadata in scope |
| `GET` | `/api/secrets/value` | Read a secret version |
| `GET` | `/api/secrets/versions` | List version metadata |
| `POST` | `/api/secrets/rollback` | Copy a prior version forward |
| `PATCH` | `/api/secrets/tags` | Replace metadata tags |
| `DELETE` | `/api/secrets` | Soft-delete a secret |
| `POST` | `/api/leases` | Issue a scoped TTL lease |
| `POST` | `/api/leases/{id}/renew` | Extend an active lease |
| `DELETE` | `/api/leases/{id}` | Revoke a lease |
| `POST` | `/api/keys/rotate` | Activate a new KEK and re-wrap DEKs |
| `GET` | `/api/audit` | Read audit entries |
| `GET` | `/api/audit/verify` | Verify hash-chain integrity |

Authenticate with `Authorization: Bearer <token>` or `X-VaultGate-Token`.

## Tests and quality

```bash
ruff check .
mypy src
pytest -v
```

The suite covers AES-256-GCM roundtrips, tamper detection, secret versioning and rollback, KEK rotation, lease RBAC/TTL/revocation, audit-chain verification, and async HTTP flows.

## License

MIT
