# Kenya Data Protection Act (DPA 2019) Compliance Pack & Templates

> [!IMPORTANT]
> This document records Toroka's technical data flows, redaction controls, and statutory templates to support Data Protection Impact Assessments (DPIAs) and ODPC compliance. **It is not legal advice** — have Kenyan data-protection counsel review and sign off before operating in production.

---

## 1. ODPC Registration & Renewal Checklist

| Check | Requirement | Owner | Status / Evidence |
|---|---|---|---|
| Entity registration | Confirm whether operator meets mandatory registration thresholds or sector categories under ODPC regulations | Legal / Ops | [ ] Verified against current ODPC register |
| Certificate validity | ODPC certificates renew every **24 months**; calendar reminders set at **T-60 days** and **T-30 days** | Compliance Officer | [ ] Expiry date recorded: `YYYY-MM-DD` |
| Data Protection Officer | Designate and publish DPO / privacy contact point if required by scale or processing category | Management | [ ] Published |

---

## 2. Consumer App Cross-Border Transfer Record (External AI Providers)

When `GEMINI_API_KEY` (or `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`) is unset, all consumer checks run locally on the application host with **no external LLM transfer**.

When `GEMINI_API_KEY` is configured:
- **Destination endpoint:** `https://generativelanguage.googleapis.com` (Google LLC, outside Kenya).
- **Pre-send minimization (`services/api/app/ai_agent.py:redact_for_external_ai`):**
  - Strips PIN/OTP/password values (`mask_credential_values`), Kenya National ID / passport numbers (`[REDACTED_ID]`), email addresses (`[REDACTED_EMAIL]`), account/IBAN references (`[REDACTED_ACCOUNT]`), card PANs (`[REDACTED_CARD]`), and self-introduced names (`[REDACTED_NAME]`).
- **Residual data still transmitted when cloud AI is active:** redacted message body/follow-up question text and up to 3 user-attached screenshots (if uploaded).
- **User disclosure:** Consumer UI (`index.html` and `i18n-chat.js`, EN & SW) discloses in Settings -> Privacy & Security that external AI assistance (such as Google Gemini) may process redacted text and attached screenshots outside Kenya when enabled.

| Field | Record Entry |
|---|---|
| Transfer mechanism / safeguard | Standard Contractual Clauses / Google Cloud DPA + pre-send automated PII redaction |
| Purpose limitation | Fraud-explanation phrasing & multimodal OCR/scam pattern interpretation only |
| Retention at recipient | Verify zero-data-retention / non-training API tier terms on configured billing project |
| Cross-border DPIA & ODPC notification | [ ] Signed off by counsel prior to enabling `GEMINI_API_KEY` in production |

---

## 3. Standalone DPIA Template (Consumer AI + Enterprise Identity Vault)

### Processing Scope A — Consumer Digital Safety App (`services/api`)
1. **Data processed:** Submitted suspicious SMS/chat text, optional screenshots (ephemeral encrypted disk, default `RETENTION_DAYS=7`), optional reporter contact details, HMAC client IP keys (`Crypto.lookup`).
2. **Necessity & proportionality:** No user account required for checks; conversation history stored client-side (`localStorage`); `DELETE /v1/checks/{id}` supports early erasure.
3. **Identified risks & technical controls:**
   - Accidental credential/PIN submission -> `mask_credential_values` before storage & before AI calls.
   - Cross-border transfer to Gemini -> UI disclosure + `redact_for_external_ai()` + local offline fallback if key omitted.
   - Link-fetch SSRF -> DNS-pinned SSRF guard in `packages/connectors`.

### Processing Scope B — Enterprise Insider-Risk & Financial Crime Platform (`services/enterprise_api` + `services/identity_vault`)
1. **Data processed:** Bank audit logs, account/payment/customer/HR extracts pseudonymised at ingest via keyed HMAC-SHA256 (`Pseudonymiser.ref()`), isolated encrypted plaintext mappings in `services/identity_vault`.
2. **Risks & technical controls:**
   - Unauthorized unmasking -> Dual-approval (`authoriser` != `investigator`), case-scoped reveal requests, single-use 24h grants signed with dedicated `TOROKA_VAULT_APPROVAL_KEY` (separate from `vault_service_token`), composite PK single-use enforcement in vault DB.
   - Audit tampering -> Hash-chained `AuditLog` + mandatory staging/production signed checkpoints stored via exclusive `os.link()` to WORM/off-host storage.
   - Cross-tenant leakage -> OIDC `inst` claim enforcement (`resolve_installation_id`) + explicit RBAC on all governance and case-intelligence routes (`test_authz_matrix.py`).

---

## 4. ODPC AI Guidance Note (July 2026) Checklist

- [ ] Document human-in-the-loop guarantees: Toroka consumer assessments (`no_known_threats_found` is never a guarantee) and Enterprise `INSIDER_PROFILE` (never labels a person; blocks single-rule critical escalation).
- [ ] Review algorithmic bias & drift testing outputs (`quantitative_risk.py` PSI, KS, Wasserstein, disparate impact fairness).
- [ ] Complete formal legal review against the ODPC AI Guidance Note (July 2026) before pilot production sign-off.
