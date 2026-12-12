"""Inspect and safely migrate pre-casefold Enterprise pseudonyms without rewriting audit history.

Usage (dry-run by default):
    TOROKA_ENT_SECRET=... TOROKA_ENT_VAULT_KEY=... python scripts/migrate_pseudonyms.py \
        --op-db postgresql+psycopg://... --vault-db postgresql+psycopg://...

Pass ``--apply`` to update stored vault records, case focuses, and reveal requests in-place and
append a ``pseudonym.migrated`` audit event per affected installation. Existing audit rows are
never modified or deleted.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Callable

from sqlalchemy import select

ROOT = Path(__file__).resolve().parents[1]
for rel in ("packages/core", "packages/enterprise", "services/enterprise_api"):
    p = str(ROOT / rel)
    if p not in sys.path:
        sys.path.insert(0, p)

from toroka_enterprise.pseudonym import PREFIX, Pseudonymiser  # noqa: E402
from toroka_enterprise_api.persistence.audit import append_audit  # noqa: E402
from toroka_enterprise_api.persistence.database import build_engine, build_session_factory  # noqa: E402
from toroka_enterprise_api.persistence.models import EnterpriseCase, RevealRequest  # noqa: E402
from toroka_enterprise_api.persistence.vault import FernetVaultCipher, VaultRecord  # noqa: E402

PREFIX_TO_KIND = {tag: kind for kind, tag in PREFIX.items()}


def plan_and_migrate_pseudonyms(
    *,
    op_database_url: str,
    vault_database_url: str,
    pseudonym_secret: str,
    decrypt_fn: Callable[[bytes, str], str],
    encrypt_fn: Callable[[str, str], tuple[bytes, str]],
    apply: bool = False,
) -> dict[str, int]:
    """Compute legacy_ref -> ref remappings across the vault and optionally apply them."""
    ps = Pseudonymiser(pseudonym_secret)
    op_is_prod = not op_database_url.startswith("sqlite")
    vault_is_prod = not vault_database_url.startswith("sqlite")
    op_engine = build_engine(op_database_url, production=op_is_prod)
    vault_engine = build_engine(vault_database_url, production=vault_is_prod)
    op_sm = build_session_factory(op_engine)
    vault_sm = build_session_factory(vault_engine)

    remappings: dict[str, tuple[str, str, bytes, str]] = {}  # old_pseudo -> (new_pseudo, inst_id, ciphertext, key_ver)
    vault_rows = 0
    collisions = 0

    try:
        with vault_sm() as vdb:
            records = vdb.execute(select(VaultRecord)).scalars().all()
            vault_rows = len(records)
            existing_pseudos = {r.pseudonym for r in records}
            for rec in records:
                tag = rec.pseudonym.split("-", 1)[0] if "-" in rec.pseudonym else ""
                kind = PREFIX_TO_KIND.get(tag)
                if not kind:
                    continue
                plaintext = decrypt_fn(rec.ciphertext, rec.key_version)
                legacy = ps.legacy_ref(kind, plaintext)
                modern = ps.ref(kind, plaintext)
                if legacy == rec.pseudonym and modern and modern != legacy:
                    if modern in existing_pseudos:
                        collisions += 1
                        continue
                    ct, kv = encrypt_fn(plaintext, rec.key_version)
                    remappings[legacy] = (modern, rec.installation_id, ct, kv)

            if apply and remappings:
                for old_p, (new_p, inst_id, ct, kv) in remappings.items():
                    old_rec = vdb.get(VaultRecord, old_p)
                    if old_rec is not None:
                        vdb.delete(old_rec)
                        vdb.flush()
                        vdb.add(
                            VaultRecord(
                                pseudonym=new_p,
                                installation_id=inst_id,
                                ciphertext=ct,
                                key_version=kv,
                            )
                        )
                vdb.commit()

        cases_updated = 0
        reveals_updated = 0
        audit_events_appended = 0
        old_to_new = {old_p: vals[0] for old_p, vals in remappings.items()}

        with op_sm() as odb:
            affected_installations: dict[str, int] = {}
            if old_to_new:
                cases = odb.execute(select(EnterpriseCase)).scalars().all()
                for case in cases:
                    new_focus = old_to_new.get(case.focus)
                    if new_focus:
                        cases_updated += 1
                        affected_installations[case.installation_id] = affected_installations.get(case.installation_id, 0) + 1
                        if apply:
                            case.focus = new_focus

                reveals = odb.execute(select(RevealRequest)).scalars().all()
                for req in reveals:
                    new_p = old_to_new.get(req.pseudonym)
                    if new_p:
                        reveals_updated += 1
                        if apply:
                            req.pseudonym = new_p

                if apply:
                    for old_p, (new_p, inst_id, _, _) in remappings.items():
                        affected_installations.setdefault(inst_id, 0)
                    for inst_id, count in sorted(affected_installations.items()):
                        append_audit(
                            odb,
                            installation_id=inst_id,
                            actor_subject="system:pseudonym-migration",
                            actor_role="system_administrator",
                            action="pseudonym_migrated",
                            target_type="installation",
                            target_id=inst_id,
                            safe_metadata={
                                "installation_id": inst_id,
                                "count": sum(1 for _, (_, iid, _, _) in remappings.items() if iid == inst_id),
                            },
                        )
                        audit_events_appended += 1
                    odb.commit()
    finally:
        op_engine.dispose()
        vault_engine.dispose()

    return {
        "vault_rows_scanned": vault_rows,
        "pseudonyms_needing_migration": len(remappings),
        "collisions_skipped": collisions,
        "cases_matched": cases_updated,
        "reveals_matched": reveals_updated,
        "audit_events_appended": audit_events_appended,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect/migrate pre-casefold Enterprise pseudonyms.")
    parser.add_argument("--op-db", default=os.getenv("TOROKA_ENT_DATABASE_URL", "sqlite:///./enterprise_operational.db"))
    parser.add_argument("--vault-db", default=os.getenv("TOROKA_ENT_VAULT_DATABASE_URL", "sqlite:///./enterprise_vault.db"))
    parser.add_argument("--secret", default=os.getenv("TOROKA_ENT_SECRET", ""))
    parser.add_argument("--vault-key", default=os.getenv("TOROKA_ENT_VAULT_KEY", ""))
    parser.add_argument("--key-version", default=os.getenv("TOROKA_ENT_VAULT_KEY_VERSION", "v1"))
    parser.add_argument("--apply", action="store_true", help="Apply updates in-place (default is read-only dry-run)")
    args = parser.parse_args(argv)

    if not args.secret or len(args.secret.encode("utf-8")) < 32:
        raise SystemExit("TOROKA_ENT_SECRET (--secret) of at least 32 bytes is required")
    if not args.vault_key:
        raise SystemExit("TOROKA_ENT_VAULT_KEY (--vault-key) is required to decrypt vault rows")

    cipher = FernetVaultCipher({args.key_version: args.vault_key}, current_version=args.key_version)
    summary = plan_and_migrate_pseudonyms(
        op_database_url=args.op_db,
        vault_database_url=args.vault_db,
        pseudonym_secret=args.secret,
        decrypt_fn=lambda ct, kv: cipher.decrypt(ct, kv),
        encrypt_fn=lambda pt, kv: cipher.encrypt(pt, kv),
        apply=args.apply,
    )
    mode = "APPLIED" if args.apply else "DRY_RUN"
    print(f"[{mode}] {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
