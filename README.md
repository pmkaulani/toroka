# Toroka 🏃‍♂️🇰🇪

> **Toroka** *(Swahili for "run away" / "escape")* is a Kenya-first, evidence-first digital safety, fraud investigation, and financial crime operations monorepo.

The repository hosts two security-isolated product planes built on a shared evidence and graph core (`packages/core`):

1. **Consumer Digital Safety & Scam Assistant** (`services/api`, `packages/rules`, `packages/connectors`): helps individuals, shoppers, and SMEs investigate suspicious SMS/WhatsApp messages, social shops, M-PESA requests, links, screenshots, and `.eml` headers with calm, dated, evidence-backed guidance in English and Kiswahili.
2. **Enterprise Financial Crime & Insider-Risk Operations Platform** (`packages/enterprise`, `services/enterprise_api`, `services/identity_vault`, `apps/enterprise-workbench`): bank-facing investigation engine, OIDC-protected operations API, isolated Identity Vault, and React Workbench for investigators, authorisers, auditors, and data stewards.

---

## 🏗️ Platform Architecture & Isolation Boundaries

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│                           Consumer Plane (services/api)                      │
│  PWA Shell (EN/SW) • FastAPI + scrypt/Bearer Auth • AI Agent (Gemini/Local)  │
│  Rules Engine (packages/rules) • OSINT Connectors (packages/connectors)      │
│  Email Forensics • Shop Intelligence • Phase 3–7 Correlation • TF-IDF ML     │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │ shared primitives only (no shared DB/users)
┌───────────────────────────────────────▼──────────────────────────────────────┐
│                        Shared Core (packages/core)                           │
│           Evidence • Entity Graph • Case Memory • Timeline • Forensics       │
└───────────────────────────────────────┬──────────────────────────────────────┘
                                        │
┌───────────────────────────────────────▼──────────────────────────────────────┐
│            Enterprise Plane (packages/enterprise + services/*)               │
│  apps/enterprise-workbench (React/TS SPA mounted at /workbench)              │
│  services/enterprise_api (OIDC JWT, RBAC, Casework, Governance, Audit Log)   │
│  services/identity_vault (Isolated KMS/Envelope PII Vault Service, port 8200)│
│  packages/enterprise (Data Contract v2.0.0, Scenarios, CoP, ISO 20022, ML)   │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Key Boundaries
- **Zero Consumer/Enterprise Bleed:** Consumer accounts, SQLite/PostgreSQL databases, sessions, and encryption keys are completely separated from the Enterprise operational database and Identity Vault.
- **No Raw Keys in Production Enterprise API:** In production (`TOROKA_ENT_ENV=production`), `enterprise_api` refuses raw Fernet keys and delegates unmasking over an internal service boundary to `services/identity_vault` using versioned envelope encryption (`TOROKA_VAULT_MASTER_KEK` + `kms_key_id`).
- **Fail-Closed Staging & Production Guards:** Both `staging` and `production` enforce OIDC-only authentication (`RS256`/`ES256`, `exp`/`azp`/`typ`/`inst` tenant scoping), HTTPS issuer/JWKS/CORS URLs, non-sample federation salts, and mandatory signed audit checkpoints.

---

## 🛡️ Consumer Platform (`services/api`, `packages/rules`, `packages/connectors`)

### Core Capabilities
- **Conversational Investigator & Action Menu:** Guides users through checking suspicious SMS/WhatsApp/Telegram messages, social media shops (Instagram, TikTok, Facebook, Jiji/Jumia/Kilimall/Masoko/Pigiame), M-PESA Paybill/Till/phone numbers, post-payment emergency triage, and full RFC 5322 email header forensics (SPF/DKIM/DMARC, display-name spoofing, `Return-Path` mismatches, IDN/punycode links).
- **SSRF-Hardened Connectors (`packages/connectors`):** DNS-pinned HTTP fetching, RDAP lookups, optional Google Web Risk, OpenStreetMap/Google Places shop corroboration, urlscan.io historical searches, PhishTank/VirusTotal adapters, and local Tesseract OCR with credential masking.
- **Phases 3–7 Intelligence & Autonomous ML:** Keyed HMAC entity hashing (`toroka-v3:{kind}:{digest}`), campaign clustering, threat feed ingestion, historical case memory, and a scikit-learn TF-IDF classifier (`packages/rules/ssi_rules/ml/`) with shadow evaluation and champion-challenger governance.
- **Channels & Localization:** Bilingual English and Kiswahili (`EN`/`SW`) PWA offline shell plus optional WhatsApp Cloud API and Africa's Talking SMS webhooks.
- **Auth & Rate Limiting:** `scrypt` password hashing at work factor $n = 2^{17}$ with transparent `needs_rehash()` upgrade on login from legacy $n = 2^{14}$ hashes; proxy-aware client keying (`TRUST_PROXY_HEADERS` / `TRUSTED_PROXY_HOPS`).

### Verdicts & Assessment Transparency
Every consumer assessment emits one of five outcomes (`high_risk`, `suspicious_verify_first`, `inconclusive`, `no_known_threats_found`, `verified_official`) alongside explicit **Checked**, **Not Checked**, **Could Not Check**, and **Official Sources Cited** coverage blocks. `no_known_threats_found` never guarantees safety, and `verified_official` confirms entity identity without vouching for unsolicited offers or PIN requests.

See [`docs/MARKETPLACE_INVESTIGATIONS.md`](docs/MARKETPLACE_INVESTIGATIONS.md) for marketplace extraction scope and limits.

---

## 🏦 Enterprise Operations Platform (`packages/enterprise`, `services/enterprise_api`, `services/identity_vault`, `apps/enterprise-workbench`)

For module-level reference, see [`packages/enterprise/README.md`](packages/enterprise/README.md) and [`services/enterprise_api/README.md`](services/enterprise_api/README.md).

### Capabilities
- **Canonical Data Contract v2.0.0 & Detector Readiness:** Defines 9 canonical bank feeds (`audit_log`, `system_accounts`, `portfolio`, `service_requests`, `instructions`, `payments`, `customers`, `postings`, `hr_roster`), evaluates per-detector readiness (`READY`, `DEGRADED`, `CHECK`, `BLIND`), tracks absent fields explicitly, and uses `Decimal` integer minor currency units.
- **RBAC Casework & Dual-Approval Identity Reveal:** Roles (`investigator`, `authoriser`, `auditor`, `data_steward`, `system_administrator`) partitioned by `installation_id`. Plaintext staff/customer identities remain sealed in the Identity Vault; identity reveals are **case-scoped**, require a written reason and separate `authoriser` approval (self-approval blocked), expire after 24h, and consume atomically via compare-and-set guards. All denials are audited under the case's installation.
- **Tamper-Evident Audit Chain & Write-Once Checkpoints:** Append-only hash-chained `AuditLog` (with optional HMAC signing) plus runtime checkpoint endpoints (`POST /api/enterprise/v1/audit/checkpoints`, `GET .../checkpoints`, `POST .../checkpoints/verify`). `DirectoryImmutableCheckpointStore` uses exclusive `os.link()` publishing to prevent silent POSIX overwrites. Required in `staging` and `production` via `TOROKA_ENT_AUDIT_CHECKPOINT_DIR` and `TOROKA_ENT_AUDIT_CHECKPOINT_KEY` (>= 32 bytes).
- **Banking Integrations & Real-Time Controls (`packages/enterprise/toroka_enterprise/integrations/` & `governance/`):**
  - Hardened ISO 20022 XML parsing (`defusedxml`), Confirmation of Payee (`cop.py`), and `sic5_parallel.py` parallel clearing.
  - Federated Mule Directory (fail-closed salt validation across `TOROKA_ENV`, `ENVIRONMENT`, `TOROKA_ENT_ENV`), Mule Cascade Tracing, Golden Hour intake, Precautionary Holds, MED2 Clawbacks, and Telecom Scam Signals.
  - Graduated account controls: Money Lock, SIM-binding checks, Customer Kill Switches, Designated Safe Accounts, ATM Delayed Withdrawals, Scameter Shield, and SRF Liability workflows.
- **Intelligence, Attack Reconstruction & Governance:** Behavioral baselines with baseline-poisoning protection, attack path reconstruction, competing scenarios & counterfactuals, contradiction detection, institutional memory, AI copilot, champion-challenger quantitative model risk, evidence passports, and forensic dossiers.
- **Enterprise Workbench (`apps/enterprise-workbench`):** React + TypeScript + Vite SPA built into the Enterprise API container and mounted at `/workbench`.

---

## 📁 Repository Structure

```text
smart-scam-identifier/
├── packages/
│   ├── core/                    # Shared evidence, graph, timeline, memory & email primitives
│   ├── rules/                   # Consumer fraud rules, Swahili cues, shop taxonomy & TF-IDF ML
│   ├── connectors/              # SSRF-hardened fetcher, DNS/RDAP, OCR, Web Risk, Places, urlscan
│   └── enterprise/              # Bank data contract, insider detectors, CoP, ISO 20022, governance, CLI
├── services/
│   ├── api/                     # Consumer FastAPI service, PWA static assets, Alembic migrations
│   ├── enterprise_api/          # Bank-facing Enterprise API, routers, persistence, Alembic + Vault migrations
│   └── identity_vault/          # Isolated KMS/envelope Identity Vault microservice (port 8200)
├── apps/
│   └── enterprise-workbench/    # Institutional React + TypeScript Workbench (Vite, served at /workbench)
├── deploy/
│   └── audit-checkpoint-cronjob.yaml  # K8s ServiceAccount + 15-min writer / 5-min verifier CronJobs
├── secrets/                     # Local templates & README for Compose/container file-mounted secrets
├── docs/
│   ├── adr/                     # Architecture Decision Records (incl. 001-pseudonym-nfkc-normalisation.md)
│   ├── enterprise/              # Pilot architecture, threat model, integrations, audit checkpoints & HMAC guides
│   ├── process/ & research/     # Process docs & Kenyan user research guides
│   ├── MARKETPLACE_INVESTIGATIONS.md
│   └── verification.md          # Authoring verification ledger & caveats
├── eval/                        # Benchmark evaluation harness (eval/run_eval.py)
├── scripts/                     # Live check & operational utilities
├── web-tests/                   # Playwright browser & axe-core accessibility suite
├── compose.enterprise.yaml      # Hardened Enterprise multi-network Compose stack (API + Vault + 2x Postgres)
├── docker-compose.yml           # Combined local production-like Compose stack
├── Dockerfile                   # Consumer API production container (uid 10001, port 8000)
├── render.yaml                  # Render blueprint for Consumer API
├── Makefile                     # Consumer dev, test, eval, live-check & CLI shortcuts
└── pyproject.toml               # Monorepo dependencies, pythonpath, testpaths & pytest markers
```

---

## 🚀 Quickstart

### Prerequisites
- Python **3.12+** (`requires-python = ">=3.12"`)
- [`uv`](https://docs.astral.sh/uv/) (recommended) or `pip`
- Node.js **20+** (only required for building `apps/enterprise-workbench` or running `web-tests`)
- Optional: `tesseract-ocr` for image/screenshot OCR

### 1. Install Dependencies
```bash
git clone https://github.com/pmkaulani/toroka.git
cd toroka/smart-scam-identifier

uv sync --extra dev
# Or with PostgreSQL driver:
uv sync --extra dev --extra postgres
```

### 2. Run the Consumer API (`http://127.0.0.1:8000`)
Copy `.env.example` to `.env` and fill in keys (`ENCRYPTION_KEY`, `HMAC_KEY`, `TOROKA_ENTITY_HASH_SECRET`, and optional AI/OSINT keys like `GEMINI_API_KEY`). In development mode, ephemeral Fernet/HMAC keys are auto-generated if omitted.

```bash
# Run Consumer database migrations
uv run alembic -c services/api/alembic.ini upgrade head

# Start Consumer API (PowerShell: set PYTHONPATH="packages/core;packages/enterprise;packages/rules;packages/connectors;services/api")
PYTHONPATH="packages/core:packages/enterprise:packages/rules:packages/connectors:services/api" \
  uv run uvicorn app.main:app --app-dir services/api --reload --host 127.0.0.1 --port 8000
```
Interactive OpenAPI docs (`/docs`, `/redoc`, `/openapi.json`) are enabled in dev and automatically disabled (`None`) when `SSI_ENV` is `production`/`prod`.

### 3. Run the Enterprise Engine CLI
```bash
PYTHONPATH="packages/core:packages/enterprise" uv run python -m toroka_enterprise demo
PYTHONPATH="packages/core:packages/enterprise" uv run python -m toroka_enterprise data-contract --format markdown
```

### 4. Run the Enterprise API & Workbench (`http://127.0.0.1:8101`)
```bash
# Run Operational & Vault migrations
uv run alembic -c services/enterprise_api/alembic.ini upgrade head
uv run alembic -c services/enterprise_api/vault_alembic.ini upgrade head
```

PowerShell:
```powershell
$env:TOROKA_ENT_ENV = "development"
$env:TOROKA_ENT_AUTH_MODE = "development"
$env:PYTHONPATH = "packages/core;packages/enterprise;services/enterprise_api"
uv run uvicorn toroka_enterprise_api.main:create_app_from_env --factory --app-dir services/enterprise_api --host 127.0.0.1 --port 8101
```

Linux/macOS:
```bash
TOROKA_ENT_ENV=development TOROKA_ENT_AUTH_MODE=development \
  PYTHONPATH="packages/core:packages/enterprise:services/enterprise_api" \
  uv run uvicorn toroka_enterprise_api.main:create_app_from_env --factory --app-dir services/enterprise_api --host 127.0.0.1 --port 8101
```

To build or run the Workbench UI:
```bash
cd apps/enterprise-workbench
npm ci
npm run build   # production bundle served at /workbench by Enterprise API; or `npm run dev` for Vite HMR
```

---

## 🐳 Container & Scheduled Operations

- **Render (Consumer API):** Managed via [`render.yaml`](render.yaml) (`SSI_ENV=prod`, `TRUST_PROXY_HEADERS=1`, `TRUSTED_PROXY_HOPS=1`, `/v1/health` probe, persistent `/data` disk).
- **Hardened Enterprise Compose Stack:** [`compose.enterprise.yaml`](compose.enterprise.yaml) isolates `enterprise-db`, `vault-db`, `identity-vault`, and `enterprise-api` across internal Docker networks using file-based secrets under [`secrets/`](secrets/README.md) (including `audit_checkpoint_key.txt`). Runs non-root as UID `10001`.
  - *Note:* In real deployments, back `/app/audit-checkpoints` with WORM / Object-Lock storage or off-host replication and keep the HMAC key in a KMS/HSM secret on separate infrastructure.
- **Scheduled Audit Checkpoints (Kubernetes):** [`deploy/audit-checkpoint-cronjob.yaml`](deploy/audit-checkpoint-cronjob.yaml) defines a `ServiceAccount` (`automountServiceAccountToken: false`) and two CronJobs:
  - `audit-checkpoint-writer` (every 15 min) — obtains a fresh OAuth2 `client_credentials` token (scoped to `auditor`) and calls `POST /api/enterprise/v1/audit/checkpoints`.
  - `audit-checkpoint-verifier` (5 min later) — calls `POST /api/enterprise/v1/audit/checkpoints/verify` and checks the JSON body for `"valid": true` (because tampered chains return HTTP 200 `{"valid": false}`).

---

## 🧪 Testing & CI

CI workflows live in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (`python-tests` and `frontend-workbench`).

```bash
# Run the full Python monorepo test suite (deselects hardware-sensitive @pytest.mark.performance tests via pyproject.toml)
uv run pytest -c pyproject.toml -q --tb=short

# Run hardware/wall-clock performance tests explicitly on target hardware
uv run pytest -c pyproject.toml -m performance -v

# Run Consumer benchmark evaluation
PYTHONPATH=packages/rules uv run python eval/run_eval.py

# Build & type-check the Enterprise Workbench
cd apps/enterprise-workbench && npm ci && npm run build
```

> [!NOTE]
> `services/enterprise_api/tests/test_checkpoint_cronjob.py` requires POSIX `sh` and `curl` and is skipped automatically on Windows hosts without `sh`.

---

## 📚 Security, Privacy & Operations Documentation

| Document | Topic |
|---|---|
| [`docs/enterprise/audit-checkpoints.md`](docs/enterprise/audit-checkpoints.md) | Audit checkpoint storage (WORM/Object Lock), OIDC CronJob setup, smoke tests, and single-key rotation caveats |
| [`docs/enterprise/enabling-audit-hmac.md`](docs/enterprise/enabling-audit-hmac.md) | Adding HMAC signing to an existing unkeyed `AuditLog` without rewriting audit history |
| [`docs/adr/001-pseudonym-nfkc-normalisation.md`](docs/adr/001-pseudonym-nfkc-normalisation.md) | Why `Pseudonymiser.ref()` applies `casefold()` but intentionally omits NFKC normalisation |
| [`docs/enterprise/pilot/THREAT_MODEL.md`](docs/enterprise/pilot/THREAT_MODEL.md) | Enterprise threat model, security control matrix, key management, and deployment runbooks (`docs/enterprise/pilot/`) |
| [`docs/enterprise/integrations/CANONICAL_DATA_CONTRACT.md`](docs/enterprise/integrations/CANONICAL_DATA_CONTRACT.md) | Bank integration feeds, SFTP/REST/DB/Event connectors, and reconciliation guides (`docs/enterprise/integrations/`) |
| [`docs/verification.md`](docs/verification.md) | Consumer verification report, browser/accessibility test scope, and known caveats |
| [`secrets/README.md`](secrets/README.md) | Generating local file-based container secrets (`.gitignore`d templates only) |

---

## 📄 License

Proprietary and confidential. Developed for digital safety and financial-crime protection in Kenya and East Africa.
