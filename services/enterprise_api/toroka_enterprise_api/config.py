"""Enterprise API configuration and validation."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from sqlalchemy.engine import make_url

VALID_ROLES = {
    "investigator",
    "authoriser",
    "auditor",
    "data_steward",
    "system_administrator",
}


def read_setting(name: str, default: str = "") -> str:
    """Read a setting from an environment variable or a mounted secret file.
    
    If <name>_FILE is specified, the content of that file is read and stripped.
    This pattern supports Docker secrets and Kubernetes Secret volume mounts.
    """
    file_path = os.getenv(f"{name}_FILE")
    if file_path:
        path = Path(file_path)
        if not path.is_file():
            raise RuntimeError(
                f"Required secret file for {name} is unavailable"
            )
        value = path.read_text(encoding="utf-8").strip()
        if not value:
            raise RuntimeError(
                f"Required secret file for {name} is empty"
            )
        return value
    return os.getenv(name, default)


@dataclass(frozen=True, slots=True)
class EnterpriseSettings:
    environment: str = "development"
    auth_mode: str = "oidc"
    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_jwks_url: str = ""
    oidc_authorized_party: str = ""
    role_claim: str = "groups"
    algorithms: tuple[str, ...] = ("RS256",)
    role_map: dict[str, str] = field(default_factory=dict)
    database_url: str = "sqlite:///./enterprise_operational.db"
    vault_database_url: str = "sqlite:///./enterprise_vault.db"
    vault_key: str = ""
    vault_key_version: str = "v1"
    installation_id: str = "toroka-default-installation"
    cors_allowed_origins: tuple[str, ...] = ()
    vault_service_url: str = ""
    vault_service_token: str = ""
    vault_approval_key: str = ""   # signs reveal grants; must match the vault's TOROKA_VAULT_APPROVAL_KEY and differ from the token
    expected_schema_revision: str = ""
    audit_checkpoint_dir: str = ""
    audit_checkpoint_hmac_key: str = ""
    audit_checkpoint_key_id: str = "ent-hmac-v1"
    audit_checkpoint_previous_keys: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "EnterpriseSettings":
        raw_role_map = os.getenv("TOROKA_ENT_ROLE_MAP_JSON", "{}")
        try:
            role_map = json.loads(raw_role_map)
        except Exception as e:
            raise ValueError(f"Role map must be valid JSON: {e}")
        if not isinstance(role_map, dict):
            raise ValueError("Role map must be a JSON object")

        raw_algos = os.getenv("TOROKA_ENT_OIDC_ALGORITHMS", "RS256")
        algorithms = tuple(a.strip() for a in raw_algos.split(",") if a.strip())

        raw_origins = os.getenv("TOROKA_ENT_CORS_ORIGINS", "")
        cors_origins = tuple(
            origin.strip().rstrip("/")
            for origin in raw_origins.split(",")
            if origin.strip()
        )

        raw_prev_keys = read_setting("TOROKA_ENT_AUDIT_CHECKPOINT_PREVIOUS_KEYS_JSON", "{}")
        try:
            prev_keys = json.loads(raw_prev_keys or "{}")
        except Exception as e:
            raise ValueError(f"Previous checkpoint keys must be valid JSON: {e}")
        if not isinstance(prev_keys, dict) or any(
            not isinstance(k, str) or not k.strip() or not isinstance(v, str)
            for k, v in prev_keys.items()
        ):
            raise ValueError("Previous checkpoint keys must be a JSON object mapping key_id to secret string")

        return cls(
            environment=os.getenv("TOROKA_ENT_ENV", "development"),
            auth_mode=os.getenv("TOROKA_ENT_AUTH_MODE", "oidc"),
            oidc_issuer=os.getenv("TOROKA_ENT_OIDC_ISSUER", ""),
            oidc_audience=os.getenv("TOROKA_ENT_OIDC_AUDIENCE", ""),
            oidc_jwks_url=os.getenv("TOROKA_ENT_OIDC_JWKS_URL", ""),
            oidc_authorized_party=os.getenv("TOROKA_ENT_OIDC_AZP", ""),
            role_claim=os.getenv("TOROKA_ENT_ROLE_CLAIM", "groups"),
            algorithms=algorithms or ("RS256",),
            role_map=role_map,
            database_url=read_setting("TOROKA_ENT_DATABASE_URL", "sqlite:///./enterprise_operational.db"),
            vault_database_url=read_setting("TOROKA_ENT_VAULT_DATABASE_URL", "sqlite:///./enterprise_vault.db"),
            vault_key=read_setting("TOROKA_ENT_VAULT_KEY", ""),
            vault_key_version=os.getenv("TOROKA_ENT_VAULT_KEY_VERSION", "v1"),
            installation_id=read_setting("TOROKA_ENT_INSTALLATION_ID", "toroka-default-installation"),
            cors_allowed_origins=cors_origins,
            vault_service_url=read_setting("TOROKA_ENT_VAULT_SERVICE_URL", ""),
            vault_service_token=read_setting("TOROKA_ENT_VAULT_SERVICE_TOKEN", ""),
            vault_approval_key=read_setting("TOROKA_VAULT_APPROVAL_KEY", ""),
            expected_schema_revision=read_setting("TOROKA_ENT_EXPECTED_SCHEMA_REVISION", ""),
            audit_checkpoint_dir=read_setting("TOROKA_ENT_AUDIT_CHECKPOINT_DIR", ""),
            audit_checkpoint_hmac_key=read_setting("TOROKA_ENT_AUDIT_CHECKPOINT_KEY", ""),
            audit_checkpoint_key_id=os.getenv("TOROKA_ENT_AUDIT_CHECKPOINT_KEY_ID", "ent-hmac-v1").strip() or "ent-hmac-v1",
            audit_checkpoint_previous_keys=prev_keys,
        )

    def validate(self) -> None:
        if self.environment not in {
            "development",
            "test",
            "staging",
            "production",
        }:
            raise ValueError("Unsupported Enterprise environment")
        if self.environment in ("production", "staging"):
            if self.auth_mode == "development":
                raise RuntimeError(
                    "Development authentication is forbidden in staging and production. "
                    "Bank-controlled OIDC is required"
                )
            if self.auth_mode != "oidc":
                raise RuntimeError(
                    "Production Enterprise API requires OIDC"
                )
            if not self.oidc_issuer.startswith("https://") or not self.oidc_jwks_url.startswith("https://"):
                raise RuntimeError("OIDC issuer and JWKS URL must use HTTPS in staging and production")
            for origin in self.cors_allowed_origins:
                parsed = urlparse(origin)
                if parsed.scheme != "https" or not parsed.netloc or origin == "*":
                    raise RuntimeError("Production CORS origins must use HTTPS and specify a valid host")
            if self.vault_service_token and len(self.vault_service_token) < 32:
                raise RuntimeError("Production Identity Vault service token must be at least 32 characters")
            fed_salt = os.environ.get("TOROKA_FEDERATED_MULE_SALT", "")
            if fed_salt in (
                "TOROKA_CONSORTIUM_MULE_SALT_KENYA_CBK_2026_V1",
                "TOROKA_CONSORTIUM_MULE_SALT_KENYA_CBK_2026_DEV",
            ):
                raise RuntimeError("Production cannot use the default sample federation salt")
            from toroka_enterprise.integrations.federated_mule import get_federation_salt, is_federation_enabled
            if is_federation_enabled():
                get_federation_salt(environment=self.environment)
            if not self.audit_checkpoint_dir or not self.audit_checkpoint_hmac_key:
                raise RuntimeError(
                    "Signed audit checkpoints are required in staging and production: set "
                    "TOROKA_ENT_AUDIT_CHECKPOINT_DIR (write-once or off-host storage) and TOROKA_ENT_AUDIT_CHECKPOINT_KEY"
                )
            if len(self.audit_checkpoint_hmac_key.encode("utf-8")) < 32:
                raise RuntimeError("Audit checkpoint HMAC key must be at least 32 bytes")
            for prev_kid, prev_secret in self.audit_checkpoint_previous_keys.items():
                if len(prev_secret.encode("utf-8")) < 32:
                    raise RuntimeError(f"Archived checkpoint HMAC key '{prev_kid}' must be at least 32 bytes")
                if prev_kid == self.audit_checkpoint_key_id:
                    raise RuntimeError(
                        f"Archived checkpoint key_id '{prev_kid}' collides with active TOROKA_ENT_AUDIT_CHECKPOINT_KEY_ID"
                    )
        if self.environment == "production":
            if self.vault_key:
                raise RuntimeError(
                    "Production must not use a raw Fernet key "
                    "inside the Enterprise API"
                )
            if not self.vault_service_url:
                raise RuntimeError(
                    "Production requires the internal Identity Vault service"
                )
            if not self.expected_schema_revision:
                raise RuntimeError(
                    "Expected production schema revision is required"
                )
            op_url = make_url(self.database_url)
            if op_url.get_backend_name() != "postgresql":
                raise RuntimeError("Production Enterprise persistence requires PostgreSQL")
        if self.environment in ("production", "staging"):
            if self.environment == "production" and not self.vault_service_token:
                raise RuntimeError("Production requires TOROKA_ENT_VAULT_SERVICE_TOKEN for the internal Identity Vault")
            if len(self.vault_approval_key.encode("utf-8")) < 32:
                raise RuntimeError("Staging/production requires TOROKA_VAULT_APPROVAL_KEY (at least 32 bytes) to sign reveal grants")
            if self.vault_approval_key == self.vault_service_token:
                raise RuntimeError("TOROKA_VAULT_APPROVAL_KEY must differ from the vault service token")
        if self.auth_mode not in {"oidc", "development"}:
            raise ValueError("Unsupported authentication mode")
        if self.auth_mode == "oidc":
            if not all((self.oidc_issuer, self.oidc_audience, self.oidc_jwks_url)):
                raise RuntimeError("OIDC issuer, audience and JWKS URL are required")
            if not self.algorithms or any(a not in {"RS256", "ES256"} for a in self.algorithms):
                raise ValueError("Unsupported JWT signing algorithm")
        if any(role not in VALID_ROLES for role in self.role_map.values()):
            raise ValueError("Role map contains an unknown Toroka role")
