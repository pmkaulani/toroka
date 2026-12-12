"""Align enterprise_audit_records, integration cursors, and model risk primary keys with ORM models.

Revision ID: 024_schema_alignment_audit_and_cursors
Revises: 023_investigation_intelligence_and_security_hardening
"""
from alembic import op
import sqlalchemy as sa

revision = "024_schema_alignment_audit_and_cursors"
down_revision = "023_investigation_intelligence_and_security_hardening"
branch_labels = None
depends_on = None


def _rebuild_sqlite_composite_pk_table(
    table_name: str,
    columns: list[sa.Column],
    pk_columns: list[str],
    indexes: list[tuple[str, list[str], bool]],
    unique_constraints: list[tuple[str, list[str]]] = (),
    column_select_map: dict[str, str] | None = None,
) -> None:
    """Safely rebuild a SQLite table with updated primary keys without relying on constraint names."""
    tmp_name = f"_{table_name}_024_new"
    op.create_table(
        tmp_name,
        *columns,
        sa.PrimaryKeyConstraint(*pk_columns, name=f"pk_{table_name}"),
        *(sa.UniqueConstraint(*cols, name=name) for name, cols in unique_constraints),
    )
    select_exprs = []
    dest_cols = []
    for col in columns:
        dest_cols.append(col.name)
        select_exprs.append((column_select_map or {}).get(col.name, col.name))
    op.execute(
        sa.text(
            f"INSERT INTO {tmp_name} ({', '.join(dest_cols)}) "
            f"SELECT {', '.join(select_exprs)} FROM {table_name}"
        )
    )
    op.drop_table(table_name)
    op.rename_table(tmp_name, table_name)
    for idx_name, idx_cols, is_unique in indexes:
        op.create_index(idx_name, table_name, idx_cols, unique=is_unique)


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    dialect = bind.dialect.name

    # 1. enterprise_audit_records: add non-hash-covered `id` PK, scope sequence uniqueness per installation
    audit_cols = {c["name"] for c in insp.get_columns("enterprise_audit_records")}
    audit_pk = insp.get_pk_constraint("enterprise_audit_records")
    audit_pk_cols = audit_pk.get("constrained_columns") or []
    audit_uqs = {u["name"] for u in insp.get_unique_constraints("enterprise_audit_records")}
    audit_idxs = {ix["name"] for ix in insp.get_indexes("enterprise_audit_records")}

    if dialect == "sqlite":
        if "id" not in audit_cols or audit_pk_cols != ["id"] or "uq_audit_installation_sequence" not in audit_uqs:
            _rebuild_sqlite_composite_pk_table(
                "enterprise_audit_records",
                columns=[
                    sa.Column("id", sa.String(36), nullable=False),
                    sa.Column("sequence", sa.Integer(), nullable=False),
                    sa.Column("installation_id", sa.String(100), nullable=False),
                    sa.Column("event_id", sa.String(36), nullable=False),
                    sa.Column("actor_subject", sa.String(255), nullable=False),
                    sa.Column("actor_role", sa.String(40), nullable=False),
                    sa.Column("action", sa.String(100), nullable=False),
                    sa.Column("target_type", sa.String(64), nullable=False),
                    sa.Column("target_id", sa.String(100), nullable=True),
                    sa.Column("safe_metadata", sa.JSON(), nullable=False),
                    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
                    sa.Column("previous_hash", sa.String(64), nullable=False),
                    sa.Column("event_hash", sa.String(64), nullable=False),
                ],
                pk_columns=["id"],
                unique_constraints=[
                    ("uq_audit_installation_sequence", ["installation_id", "sequence"]),
                    ("uq_enterprise_audit_records_event_id", ["event_id"]),
                    ("uq_enterprise_audit_records_event_hash", ["event_hash"]),
                ],
                indexes=[
                    ("ix_enterprise_audit_records_sequence", ["sequence"], False),
                    ("ix_enterprise_audit_records_installation_id", ["installation_id"], False),
                ],
                column_select_map={"id": "event_id" if "id" not in audit_cols else "COALESCE(id, event_id)"},
            )
    else:
        if "id" not in audit_cols:
            op.add_column("enterprise_audit_records", sa.Column("id", sa.String(36), nullable=True))
            op.execute(sa.text("UPDATE enterprise_audit_records SET id = event_id WHERE id IS NULL"))
        op.alter_column("enterprise_audit_records", "id", existing_type=sa.String(36), nullable=False)
        if audit_pk_cols != ["id"]:
            if audit_pk.get("name"):
                op.drop_constraint(audit_pk["name"], "enterprise_audit_records", type_="primary")
            op.create_primary_key("pk_enterprise_audit_records", "enterprise_audit_records", ["id"])
        if "uq_audit_installation_sequence" not in audit_uqs:
            op.create_unique_constraint(
                "uq_audit_installation_sequence",
                "enterprise_audit_records",
                ["installation_id", "sequence"],
            )
        if "ix_enterprise_audit_records_sequence" not in audit_idxs:
            op.create_index("ix_enterprise_audit_records_sequence", "enterprise_audit_records", ["sequence"])

    # 2. enterprise_integration_cursors: align connector lease columns
    cursor_cols = {c["name"] for c in insp.get_columns("enterprise_integration_cursors")}
    if "lease_holder" not in cursor_cols:
        op.add_column("enterprise_integration_cursors", sa.Column("lease_holder", sa.String(255), nullable=True))
    if "lease_expires_at" not in cursor_cols:
        op.add_column(
            "enterprise_integration_cursors",
            sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        )

    # 3. Align composite primary keys with ORM models for drift evaluations & champion-challenger runs
    drift_pk = insp.get_pk_constraint("enterprise_quantitative_drift_evaluations")
    if (drift_pk.get("constrained_columns") or []) != ["evaluation_id", "installation_id"]:
        if dialect == "sqlite":
            _rebuild_sqlite_composite_pk_table(
                "enterprise_quantitative_drift_evaluations",
                columns=[
                    sa.Column("evaluation_id", sa.String(100), nullable=False),
                    sa.Column("installation_id", sa.String(100), nullable=False),
                    sa.Column("component_id", sa.String(100), nullable=False),
                    sa.Column("component_version", sa.String(50), nullable=False),
                    sa.Column("psi_score", sa.Float(), nullable=False),
                    sa.Column("psi_severity", sa.String(30), nullable=False),
                    sa.Column("requires_mitigation", sa.Boolean(), nullable=False, server_default=sa.false()),
                    sa.Column("ks_statistic", sa.Float(), nullable=False),
                    sa.Column("ks_p_value", sa.Float(), nullable=False),
                    sa.Column("ks_drift_detected", sa.Boolean(), nullable=False, server_default=sa.false()),
                    sa.Column("wasserstein_distance", sa.Float(), nullable=False),
                    sa.Column("fairness_compliant", sa.Boolean(), nullable=False, server_default=sa.true()),
                    sa.Column("is_compliant", sa.Boolean(), nullable=False, server_default=sa.true()),
                    sa.Column("governance_findings", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
                    sa.Column("evaluation_details", sa.JSON(), nullable=False, server_default=sa.text("'{}'")),
                    sa.Column("evaluated_by", sa.String(255), nullable=False),
                    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
                ],
                pk_columns=["evaluation_id", "installation_id"],
                indexes=[
                    ("ix_enterprise_quantitative_drift_evaluations_installation_id", ["installation_id"], False),
                    ("ix_enterprise_quantitative_drift_evaluations_component_id", ["component_id"], False),
                    ("ix_enterprise_quantitative_drift_evaluations_psi_severity", ["psi_severity"], False),
                    ("ix_enterprise_quantitative_drift_evaluations_requires_mitigation", ["requires_mitigation"], False),
                    ("ix_enterprise_quantitative_drift_evaluations_is_compliant", ["is_compliant"], False),
                ],
            )
        else:
            if drift_pk.get("name"):
                op.drop_constraint(drift_pk["name"], "enterprise_quantitative_drift_evaluations", type_="primary")
            op.create_primary_key(
                "pk_enterprise_quantitative_drift_evaluations",
                "enterprise_quantitative_drift_evaluations",
                ["evaluation_id", "installation_id"],
            )

    cc_pk = insp.get_pk_constraint("enterprise_champion_challenger_runs")
    if (cc_pk.get("constrained_columns") or []) != ["run_id", "installation_id"]:
        if dialect == "sqlite":
            _rebuild_sqlite_composite_pk_table(
                "enterprise_champion_challenger_runs",
                columns=[
                    sa.Column("run_id", sa.String(100), nullable=False),
                    sa.Column("installation_id", sa.String(100), nullable=False),
                    sa.Column("component_id", sa.String(100), nullable=False),
                    sa.Column("champion_version", sa.String(50), nullable=False),
                    sa.Column("challenger_version", sa.String(50), nullable=False),
                    sa.Column("decision", sa.String(50), nullable=False),
                    sa.Column("is_promotable", sa.Boolean(), nullable=False, server_default=sa.false()),
                    sa.Column("fdr_delta", sa.Float(), nullable=False),
                    sa.Column("f1_ratio", sa.Float(), nullable=False),
                    sa.Column("latency_p95_delta_ms", sa.Float(), nullable=False),
                    sa.Column("reasons", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
                    sa.Column("champion_metrics", sa.JSON(), nullable=False, server_default=sa.text("'{}'")),
                    sa.Column("challenger_metrics", sa.JSON(), nullable=False, server_default=sa.text("'{}'")),
                    sa.Column("evaluated_by", sa.String(255), nullable=False),
                    sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
                ],
                pk_columns=["run_id", "installation_id"],
                indexes=[
                    ("ix_enterprise_champion_challenger_runs_installation_id", ["installation_id"], False),
                    ("ix_enterprise_champion_challenger_runs_component_id", ["component_id"], False),
                    ("ix_enterprise_champion_challenger_runs_decision", ["decision"], False),
                    ("ix_enterprise_champion_challenger_runs_is_promotable", ["is_promotable"], False),
                ],
            )
        else:
            if cc_pk.get("name"):
                op.drop_constraint(cc_pk["name"], "enterprise_champion_challenger_runs", type_="primary")
            op.create_primary_key(
                "pk_enterprise_champion_challenger_runs",
                "enterprise_champion_challenger_runs",
                ["run_id", "installation_id"],
            )


def downgrade() -> None:
    with op.batch_alter_table("enterprise_integration_cursors") as batch_op:
        batch_op.drop_column("lease_expires_at")
        batch_op.drop_column("lease_holder")
