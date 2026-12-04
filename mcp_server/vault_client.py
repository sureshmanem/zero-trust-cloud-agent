"""Just-in-time secrets from HashiCorp Vault.

* No static credentials: the process authenticates with a *workload identity*
  (AppRole secret-id delivered as a file, a Vault-Agent token sink, or the AWS IAM
  role of the ECS task, or the Cloud Run service account via GCP auth) and
  receives short-lived tokens.
* Database credentials are generated per request by the Vault Database Secrets
  Engine (5-minute TTL) and the lease is revoked in a ``finally:`` block as soon
  as the query completes — even on error — so the Postgres role exists only for
  the duration of one tool call.

``hvac`` silently falls back to ``$VAULT_TOKEN`` / ``~/.vault-token`` when no token
is given; we always pass ``token=""`` so a developer's root token can never leak
into the agent.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

import hvac
from hvac.exceptions import VaultError

log = logging.getLogger(__name__)

AuthMethod = Literal["approle", "token_file", "aws", "gcp"]


class VaultUnavailable(RuntimeError):
    """Vault could not be reached or refused to issue a credential."""


def _read_secret_file(path: str | None, what: str) -> str:
    if not path:
        raise VaultUnavailable(f"{what} file path is not configured")
    p = Path(path).expanduser()
    try:
        mode = p.stat().st_mode & 0o777
    except FileNotFoundError as err:
        raise VaultUnavailable(f"{what} file not found: {p}") from err
    if mode & 0o077:
        log.warning("%s file %s is readable by group/other (mode %o)", what, p, mode)
    value = p.read_text(encoding="utf-8").strip()
    if not value:
        raise VaultUnavailable(f"{what} file is empty: {p}")
    return value


@dataclass(frozen=True)
class VaultSettings:
    addr: str = "http://127.0.0.1:8200"
    auth_method: AuthMethod = "approle"
    approle_mount: str = "approle"
    role_id_file: str | None = None
    secret_id_file: str | None = None
    token_file: str | None = None
    aws_role: str | None = None
    aws_mount: str = "aws"
    aws_region: str = "us-east-1"
    gcp_role: str | None = None
    gcp_mount: str = "gcp"
    namespace: str | None = None
    ca_cert: str | None = None
    timeout: int = 10

    @classmethod
    def from_env(cls, prefix: str = "VAULT_") -> VaultSettings:
        """Load *non-secret* settings (paths and addresses) from the environment.

        ``prefix`` lets two identities live in one shell without sharing secrets,
        e.g. ``VAULT_*`` for the MCP server and ``ORCH_VAULT_*`` for the orchestrator.
        """

        def get(name: str, default: str | None = None) -> str | None:
            return os.environ.get(f"{prefix}{name}") or os.environ.get(f"VAULT_{name}") or default

        def own(name: str) -> str | None:
            # Identity material is *never* shared across prefixes.
            return os.environ.get(f"{prefix}{name}")

        return cls(
            addr=get("ADDR", "http://127.0.0.1:8200") or "http://127.0.0.1:8200",
            auth_method=(own("AUTH_METHOD") or "approle"),  # type: ignore[arg-type]
            approle_mount=get("APPROLE_MOUNT", "approle") or "approle",
            role_id_file=own("ROLE_ID_FILE"),
            secret_id_file=own("SECRET_ID_FILE"),
            token_file=own("TOKEN_FILE"),
            aws_role=own("AWS_ROLE"),
            aws_mount=get("AWS_MOUNT", "aws") or "aws",
            aws_region=get("AWS_REGION", os.environ.get("AWS_REGION", "us-east-1")) or "us-east-1",
            gcp_role=own("GCP_ROLE"),
            gcp_mount=get("GCP_MOUNT", "gcp") or "gcp",
            namespace=get("NAMESPACE"),
            ca_cert=get("CACERT"),
        )


@dataclass(frozen=True)
class DynamicDBCredential:
    username: str
    password: str = field(repr=False)
    lease_id: str
    lease_duration: int
    issued_at: float = field(default_factory=time.monotonic)


class VaultClient:
    """Thread-safe Vault client with cached short-lived token."""

    def __init__(self, settings: VaultSettings | None = None) -> None:
        self.settings = settings or VaultSettings.from_env()
        self._lock = threading.Lock()
        self._client: hvac.Client | None = None
        self._token_expires_at = 0.0

    # ------------------------------------------------------------------ auth
    def _new_client(self) -> hvac.Client:
        verify: bool | str = self.settings.ca_cert or True
        return hvac.Client(
            url=self.settings.addr,
            token="",  # never fall back to $VAULT_TOKEN / ~/.vault-token
            namespace=self.settings.namespace,
            verify=verify,
            timeout=self.settings.timeout,
        )

    def _login(self, client: hvac.Client) -> int:
        """Authenticate ``client``; returns the token TTL in seconds."""
        s = self.settings
        if s.auth_method == "approle":
            role_id = _read_secret_file(s.role_id_file, "AppRole role-id")
            secret_id = _read_secret_file(s.secret_id_file, "AppRole secret-id")
            resp = client.auth.approle.login(
                role_id=role_id, secret_id=secret_id, mount_point=s.approle_mount
            )
            return int(resp["auth"]["lease_duration"])
        if s.auth_method == "token_file":
            # Vault Agent auto-auth sink: the agent renews/rotates the token for us.
            client.token = _read_secret_file(s.token_file, "Vault token sink")
            info = client.auth.token.lookup_self()["data"]
            return int(info.get("ttl") or 60)
        if s.auth_method == "aws":
            try:
                import boto3  # optional dependency: `uv sync --extra aws`
            except ImportError as err:  # pragma: no cover
                raise VaultUnavailable("boto3 is required for VAULT_AUTH_METHOD=aws") from err
            creds = boto3.Session().get_credentials()
            if creds is None:
                raise VaultUnavailable("no AWS workload credentials (ECS task role) available")
            frozen = creds.get_frozen_credentials()
            resp = client.auth.aws.iam_login(
                frozen.access_key,
                frozen.secret_key,
                frozen.token,
                role=s.aws_role,
                mount_point=s.aws_mount,
                region=s.aws_region,
            )
            return int(resp["auth"]["lease_duration"])
        if s.auth_method == "gcp":
            # Cloud Run / GCE: signed identity JWT from the metadata server (never leaves GCP).
            import urllib.request

            audience = quote(f"vault/{s.gcp_role}", safe="")
            req = urllib.request.Request(  # noqa: S310 — fixed metadata URL
                "http://metadata.google.internal/computeMetadata/v1/instance/"
                f"service-accounts/default/identity?audience={audience}&format=full",
                headers={"Metadata-Flavor": "Google"},
            )
            with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310 — fixed metadata URL
                jwt = r.read().decode()
            resp = client.auth.gcp.login(role=s.gcp_role, jwt=jwt, mount_point=s.gcp_mount)
            return int(resp["auth"]["lease_duration"])
        raise VaultUnavailable(f"unsupported auth method: {s.auth_method}")

    def client(self) -> hvac.Client:
        """Return an authenticated client, re-logging in shortly before expiry."""
        with self._lock:
            if self._client is not None and time.monotonic() < self._token_expires_at:
                return self._client
            client = self._new_client()
            try:
                ttl = self._login(client)
            except VaultError as err:
                raise VaultUnavailable(f"Vault login failed: {type(err).__name__}") from err
            except OSError as err:  # connection refused, DNS, TLS …
                raise VaultUnavailable(f"Vault unreachable at {self.settings.addr}: {err}") from err
            if not client.is_authenticated():
                raise VaultUnavailable("Vault login did not produce a valid token")
            # Refresh at 75% of TTL so we never present an about-to-expire token.
            self._token_expires_at = time.monotonic() + max(ttl * 0.75, 5)
            self._client = client
            return client

    # ------------------------------------------------------------------ KV v2
    def read_kv(self, path: str, mount_point: str = "kv") -> dict[str, Any]:
        try:
            resp = self.client().secrets.kv.v2.read_secret_version(
                path=path, mount_point=mount_point, raise_on_deleted_version=True
            )
        except VaultError as err:
            raise VaultUnavailable(
                f"cannot read {mount_point}/{path}: {type(err).__name__}"
            ) from err
        return dict(resp["data"]["data"])

    # ------------------------------------------------------------------ DB creds
    @contextmanager
    def dynamic_db_credentials(
        self, role: str | None = None, mount_point: str | None = None
    ) -> Iterator[DynamicDBCredential]:
        """Issue a just-in-time Postgres credential and revoke it on exit.

        The lease is revoked in ``finally:`` so that the database role is dropped
        immediately after use, even if the query raised. If revocation itself
        fails, the 5-minute TTL is the backstop.
        """
        role = role or os.environ.get("VAULT_DB_ROLE", "agent-readonly")
        mount_point = mount_point or os.environ.get("VAULT_DB_MOUNT", "database")
        client = self.client()
        try:
            resp = client.secrets.database.generate_credentials(name=role, mount_point=mount_point)
        except VaultError as err:
            raise VaultUnavailable(
                f"Vault refused DB credential for role '{role}': {type(err).__name__}"
            ) from err

        cred = DynamicDBCredential(
            username=resp["data"]["username"],
            password=resp["data"]["password"],
            lease_id=resp["lease_id"],
            lease_duration=int(resp["lease_duration"]),
        )
        log.info(
            "issued dynamic DB credential lease=%s ttl=%ss",
            _short_lease(cred.lease_id),
            cred.lease_duration,
        )
        try:
            yield cred
        finally:
            self._revoke(client, cred.lease_id)

    @staticmethod
    def _revoke(client: hvac.Client, lease_id: str) -> None:
        try:
            # Path-scoped endpoint so the Vault policy can restrict revocation to
            # `sys/leases/revoke/database/creds/agent-readonly/*` only.
            client.adapter.put(f"/v1/sys/leases/revoke/{quote(lease_id, safe='/')}")
            log.info("revoked DB credential lease=%s", _short_lease(lease_id))
        except Exception as err:  # noqa: BLE001 — must never mask the original error
            log.error(
                "lease revocation failed (TTL will expire it) lease=%s err=%s",
                _short_lease(lease_id),
                type(err).__name__,
            )


def _short_lease(lease_id: str) -> str:
    return lease_id.rsplit("/", 1)[-1][:8] + "…"
