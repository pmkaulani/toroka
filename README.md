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

### Enterprise Core Capabilities
- **Canonical Data Contract v2.0.0 & Detector Readiness:** Defines 9 canonical bank feeds (`audit_log`, `system_accounts`, `portfolio`, `service_requests`, `instructions`, `payments`, `customers`, `postings`, `hr_roster`), evaluates per-detector readiness (`READY`, `DEGRADED`, `CHECK`, `BLIND`), tracks absent fields explicitly, and uses `Decimal` integer minor currency units.
- **RBAC Casework & Dual-Approval Identity Reveal:** Roles (`investigator`, `authoriser`, `auditor`, `data_steward`, `system_administrator`) partitioned by `installation_id`. Plaintext staff/customer identities remain sealed in the Identity Vault; identity reveals are **case-scoped**, require a written reason and separate `authoriser` approval (self-approval blocked), expire after 24h, and consume atomically via compare-and-set guards. All denials are audited under the case's installation.
- **Tamper-Evident Audit Chain & Write-Once Checkpoints:** Append-only hash-chained `AuditLog` (with optional HMAC signing) plus runtime checkpoint endpoints (`POST /api/enterprise/v1/audit/checkpoints`, `GET .../checkpoints`, `POST .../checkpoints/verify`). `DirectoryImmutableCheckpointStore` uses exclusive `os.link()` publishing to prevent silent POSIX overwrites. Required in `staging` and `production` via `TOROKA_ENT_AUDIT_CHECKPOINT_DIR` and `TOROKA_ENT_AUDIT_CHECKPOINT_KEY` (>= 32 bytes).
- **Enterprise Workbench (`apps/enterprise-workbench`):** React + TypeScript + Vite SPA built into the Enterprise API container and mounted at `/workbench`.

---

### Inside `packages/enterprise` (`toroka_enterprise`)

`packages/enterprise` is the core institutional library consumed by the Enterprise CLI (`python -m toroka_enterprise` / `toroka-verify`) and wrapped with OIDC, PostgreSQL persistence, and Vault isolation by `services/enterprise_api`. Rather than shipping vendor-specific core-banking code, it pairs declarative mapping with five domain layers:

```text
  Bank Exports / Streams (CSV, JSONL, REST, DB Views, HMAC Webhooks, ISO 20022 XML)
         │
         ▼
  [1. Core Contract, Pseudonymisation & Insider Engine]  (data_contract, mapping, ingest, pseudonym, scan)
         │
         ├──► [2. integrations/]   Real-time clearing (pacs.008/002, CoP, SIC5), Federated Mule, Holds, MED2
         ├──► [3. intelligence/]   MAD Baselines, Graph Motifs, Attack Reconstruction, Memory, Hardened Copilot
         ├──► [4. investigation/]  Scoped tokens, Money-Flow Reconstruction, Rules, Dual-Signed Referral Packs
         └──► [5. governance/]     PKI/HSM Proofs, Evidence Passports, Section 106B Dossiers, Model Risk, Kill Switch
```

#### 1. Core Ingestion, Insider Detectors & Casework (top-level modules)
- **Data Contract, Mapping & Readiness (`data_contract.py`, `mapping.py`, `discover.py`, `ingest.py`, `schema.py`, `coverage.py`):**
  - Central registry (`DETECTOR_DEPENDENCIES`) defines canonical fields, PII classifications, and deterministic `contract_fingerprint()` hashes (contract v2.0.0).
  - TOML mapping (`load_mapping`, `read_mapped`) and draft schema suggester (`suggest_mapping`) translate arbitrary vendor exports without per-bank code; unmapped action/GL codes and absent optional columns (`DataQuality.absent_fields`) cause dependent checks to stand down or report `DEGRADED`/`BLIND` instead of inferring guilt.
- **Keyed Pseudonymisation (`pseudonym.py`):**
  - `Pseudonymiser.ref()` applies Unicode `casefold()` before keyed HMAC-SHA256 so staff, system accounts, and customer IDs never enter detection logic or logs in clear; `Pseudonymiser.legacy_ref()` preserves pre-casefold matching for data migration. NFKC normalisation is intentionally omitted ([ADR-001](docs/adr/001-pseudonym-nfkc-normalisation.md)).
- **Insider Scenario Engine & Reporting (`scenarios.py`, `profile.py`, `scan.py`, `report.py`, `manifest.py`, `replay.py`, `foreign.py`):**
  - Eight evidence providers: `AccessJustification`, `BulkBrowsing`, `AuthChannelChange`, `AccountLifecycle` (dormant/deceased reactivation), `ChangeThenMoney` (debit-only correlation), suspense-posting integrity, payroll beneficiary integrity, and entitlement integrity.
  - `INSIDER_PROFILE` enforces zero time decay and blocks single-rule shortcuts to critical severity.
  - Every run records a verifiable manifest (`build_manifest`, `reproduce`, `result_digest`) and renders HTML-escaped single-file reports (`render_case`).
- **Workspace, Audit & Offline Verification (`casework.py`, `audit.py`, `cli.py`, `cli_verify.py`):**
  - Thread-safe (`RLock`) `CaseStore` with RBAC, case-scoped dual-approval reveal using SQL `UPDATE ... WHERE status=...` compare-and-set single-use guards, and mandatory disposition/alternative-explanations closing discipline.
  - Hash-chained `AuditLog` with optional `hmac_key` verification (`VerifyResult`).
  - `cli_verify.py` (`toroka-verify`) offline CLI independently validates exported Evidence Passports, Release Manifests, and Forensic Dossiers without touching the runtime database.

#### 2. Bank Connectors, Real-Time Clearing & Interbank Controls (`integrations/`)
- **Ingestion Connectors (`integrations/connectors/`):** Pluggable `BankFileConnector` (CSV/JSONL with SHA-256 hashing), `BankRestConnector`, `BankDatabaseConnector` (read-only approved reporting views), and `BankEventConnector` (HMAC webhook verification + replay protection), backed by SSRF guards (`SSRFProtectionError`), cursor leases, and idempotent batch ingestion (`ingestion.py`, `quality.py`, `models.py`).
- **Real-Time Payment & Clearing Engines:**
  - `iso20022.py`: `defusedxml`-hardened ISO 20022 `pacs.008` / `pacs.002` parser and Kenya real-time inflight payment risk evaluator.
  - `cop.py`: `ConfirmationOfPayeeEngine` pre-flight recipient-name verification.
  - `sic5_parallel.py`: parallel clearing orchestration (`SIC5ParallelClearingEngine`) splitting feed evaluation across independent latency budgets.
  - `federated_mule.py`: hash-linked interbank mule directory (`FederatedMuleEngine`); `get_federation_salt()` fails closed if any of `TOROKA_ENV`, `ENVIRONMENT`, or `TOROKA_ENT_ENV` indicates non-dev/test.
  - `golden_hour_intake.py`, `precautionary_hold.py` (clearing holds & statutory nighttime transfer limits), `med2_clawback.py` (5-layer cascading clawback tracing), and `telecom_signal.py` (active-call coercion & SIM-swap telemetry).

#### 3. Behavioral Intelligence, Graph Motifs, Reconstruction & Copilot (`intelligence/`)
- **Behavioral Baselines & Anomaly Detection (`baselines.py`, `baseline_guard.py`, `profiles.py`, `statistics.py`, `deviation.py`, `change_vector.py`, `behavioral_biometrics.py`):** Median Absolute Deviation (`calculate_deviation`) across rolling baseline windows, baseline-poisoning admission guards (`should_enter_baseline`), state-transition tracking (`transitions.py`), and Remote Access Trojan / session-biometric anomaly scoring (`BehavioralBiometricsEngine`).
- **Correlation, Hypotheses & Attack Reconstruction (`rules.py`, `detection.py`, `hypotheses.py`, `contradictions.py`, `evidence_completeness.py`, `sources.py`, `attack_path.py`, `reconstruction_engine.py`, `scenarios.py`, `prioritization.py`):** Temporal correlation rules, source-reliability weighting, Evidence Debt calculation, contradiction detection, deterministic chronological attack reconstruction, competing counterfactual scenarios, and `mule_cascade.py` graph tracing.
- **Network Graph & Cross-Bank Collaboration (`intelligence/network/`):** `EvidenceNetwork` + motif detectors (`detect_fan_patterns`, `detect_rapid_pass_through`, `detect_multi_hop_movement`, `detect_circular_movement`, `detect_common_beneficiaries`, `detect_shared_infrastructure`), risk-tiered entity resolution (`EntityResolutionEngine`), temporal graph diffs (`TemporalNetworkManager`), and governed indicator exchange (`CollaborativeIntelligenceGateway`).
- **Institutional Memory & Strategy Simulation (`intelligence/memory/`, `intelligence/simulation/`):** Privacy-preserving `CaseFingerprint` similarity retrieval, governed `InstitutionalPattern` review lifecycle, automated control-weakness flagging, and counterfactual strategy replay (`replay_strategy`, `compare_strategies`).
- **Security-Hardened AI Copilot (`intelligence/copilot/`):** Multi-layer anti-evasion (`strip_invisible_characters`, homoglyph normalization, Base64 smuggling scan, prompt-injection stripping), read-only `ReadOnlyToolRegistry`, strict quote grounding (`grounding.py`), and semantic number/polarity entailment verification (`semantic_grounding.py`).

#### 4. Investigation Workflows & Referral Assembly (`investigation/`)
- **Scoped Correlation & Custody (`tokens.py`, `evidence.py`, `rules.py`):** Generates `installation_id`-scoped entity correlation tokens (`make_installation_token`), verifies SHA-256 artifact integrity, and evaluates institution policy profiles.
- **Money-Flow & Referrals (`money_flow.py`, `referral_pack.py`):** Builds bounded temporal money-flow graphs (`reconstruct_money_flow`) and assembles cryptographically signed referral packages (`ReferralPackBuilder`) requiring dual-approver sign-off.

#### 5. Cryptographic Provenance, Model Risk & Statutory Defensive Controls (`governance/`)
- **PKI, Passports & Court Admissibility (`pki.py`, `evidence_passport.py`, `evidence_resolver.py`, `forensic_dossier.py`):** `SignerTrustRegistry`, `HSMAsymmetricSigner`, Merkle inclusion proof verification, Evidence Passports binding artifacts to runs, and `ForensicDossier` assembly with custody logs and Kenya Section 106B electronic-records certificates.
- **Model Risk & Deployment Control Plane (`registry.py`, `approval.py`, `validation.py`, `validation_executor.py`, `quantitative_risk.py`, `drift.py`, `champion_challenger.py`, `readiness.py`, `deployment.py`, `kill_switch.py`, `incidents.py`, `third_party.py`, `ai_evaluation.py`, `control_plane.py`):** Maker-checker component approval, trusted validation provenance digests, quantitative drift/fairness metrics (PSI, KS, Wasserstein, disparate impact), champion-challenger promotion gates, `ProductionReleaseManifest` verification, emergency `KillSwitch` suspension, and `GovernedAIProvider` compliance checks.
- **Defensive Banking Controls (`money_lock.py`, `sim_binding.py`, `safe_accounts_and_limits.py`, `scameter_shield.py`, `srf_liability.py`):** Protected Money Lock vault partitions, cryptographic SIM/hardware binding assertions, designated safe accounts & delayed ATM cashouts, Scameter high-risk proxy waivers, and Shared Responsibility Framework liability waterfall adjudication + 24/7 customer kill switch.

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
