"""Operator PR-scan configuration: GitHub hosts, token references and limits; never a secret."""

import os
import re
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from veriflow.domain import VeriFlowError
from veriflow.pr_scan_cwes import normalize_all

MAX_CONFIG_BYTES = 64 * 1024
MAX_TOKEN_BYTES = 1024
HOSTNAME = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
TOKEN = re.compile(r"[\x21-\x7e]{8,255}")
ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
GITHUB_COM = "github.com"
ISSUER = re.compile(r"https://[a-z0-9.-]+(/[A-Za-z0-9._/-]*)?")
PATTERN = re.compile(r"[a-z0-9.-]+/(?:\*|[a-z0-9][a-z0-9_-]{0,38})/(?:\*|[a-z0-9._*-]{1,100})")


def check_patterns(patterns):
    """Lowercase host/owner/repo patterns; owner and repo may be *, owner * needs repo *."""
    if not patterns or len(patterns) > 50:
        raise VeriFlowError("A token needs 1-50 repository patterns")
    for pattern in patterns:
        if not isinstance(pattern, str) or not PATTERN.fullmatch(pattern):
            raise VeriFlowError(
                "Repository patterns are host/owner/repo in lowercase; owner and repo may be *"
            )
        _, owner, repo = pattern.split("/")
        if owner == "*" and repo != "*":
            raise VeriFlowError("A pattern with owner * must also use repo *")
    return sorted(set(patterns))


def ghe_cloud(host):
    """GitHub Enterprise Cloud with data residency: `{subdomain}.ghe.com`."""
    return host.endswith(".ghe.com") and host.count(".") == 2


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Limits(StrictModel):
    max_changed_files: Annotated[int, Field(ge=1, le=3000)] = 3000
    max_patch_bytes: Annotated[int, Field(ge=1024, le=64 * 1024 * 1024)] = 8 * 1024 * 1024
    max_response_bytes: Annotated[int, Field(ge=64 * 1024, le=64 * 1024 * 1024)] = 16 * 1024 * 1024
    max_archive_bytes: Annotated[int, Field(ge=1024, le=2 * 1024**3)] = 256 * 1024 * 1024
    max_expanded_bytes: Annotated[int, Field(ge=1024, le=8 * 1024**3)] = 2 * 1024**3
    max_members: Annotated[int, Field(ge=1, le=200_000)] = 50_000
    max_files: Annotated[int, Field(ge=1, le=100_000)] = 20_000
    max_file_bytes: Annotated[int, Field(ge=1, le=64 * 1024 * 1024)] = 5 * 1024 * 1024
    max_source_bytes: Annotated[int, Field(ge=1, le=4 * 1024**3)] = 512 * 1024 * 1024
    request_timeout_seconds: Annotated[int, Field(ge=1, le=120)] = 30
    download_timeout_seconds: Annotated[int, Field(ge=1, le=900)] = 300
    on_limit: Literal["fail", "truncate"] = "fail"


class Oidc(StrictModel):
    """GitHub Actions OIDC for one host: a workflow may scan only its own repository."""

    repositories: Annotated[list[str], Field(min_length=1, max_length=50)]
    audience: Annotated[str, Field(min_length=1, max_length=200)] = "veriflow"
    issuer: str | None = None
    may_comment: bool = False
    rate_limit_per_minute: Annotated[int, Field(ge=1, le=10_000)] = 60

    @field_validator("repositories")
    @classmethod
    def patterns(cls, value):
        try:
            return check_patterns(value)
        except VeriFlowError as exc:
            raise ValueError(str(exc)) from None

    @field_validator("issuer")
    @classmethod
    def https_issuer(cls, value):
        if value is not None and not ISSUER.fullmatch(value):
            raise ValueError("issuer must be an HTTPS URL")
        return value


class Host(StrictModel):
    web_host: str
    api_base: str | None = None
    archive_hosts: Annotated[list[str], Field(max_length=8)] | None = None
    token_env: str | None = None
    token_file: str | None = None
    ca_bundle: str | None = None
    proxy: str | None = None
    owner: Annotated[str, Field(min_length=1, max_length=200)] = "pr-scan"
    classification: Annotated[str, Field(min_length=1, max_length=100)]
    # The host's PAT then also needs write access to pull request comments.
    comments_enabled: bool = False
    oidc: Oidc | None = None

    @property
    def oidc_issuer(self):
        """GitHub Actions OIDC issuer for this host, unless the configuration names one."""
        if self.oidc is not None and self.oidc.issuer is not None:
            return self.oidc.issuer.rstrip("/")
        if self.web_host == GITHUB_COM:
            return "https://token.actions.githubusercontent.com"
        if ghe_cloud(self.web_host):
            return f"https://token.actions.{self.web_host}"
        return f"https://{self.web_host}/_services/token"

    @field_validator("web_host")
    @classmethod
    def hostname(cls, value):
        if not HOSTNAME.fullmatch(value):
            raise ValueError("web_host must be a lowercase DNS host name")
        return value

    @field_validator("archive_hosts")
    @classmethod
    def archive_hostnames(cls, value):
        if value is not None and (not value or not all(HOSTNAME.fullmatch(h) for h in value)):
            raise ValueError("archive_hosts must be lowercase DNS host names")
        return value

    @field_validator("token_env")
    @classmethod
    def env_name(cls, value):
        if value is not None and not ENV_NAME.fullmatch(value):
            raise ValueError("token_env must be an environment variable name")
        return value

    @model_validator(mode="after")
    def complete(self):
        if (self.token_env is None) == (self.token_file is None):
            raise ValueError("set exactly one of token_env and token_file")
        if self.api_base is not None:
            match = re.fullmatch(r"https://([a-z0-9.-]+)(/api/v3)?", self.api_base)
            if not match or not HOSTNAME.fullmatch(match.group(1)):
                raise ValueError("api_base must be https://{host} or https://{host}/api/v3")
        return self

    @property
    def api(self):
        if self.api_base is not None:
            return self.api_base
        if self.web_host == GITHUB_COM:
            return "https://api.github.com"
        if ghe_cloud(self.web_host):
            return f"https://api.{self.web_host}"
        return f"https://{self.web_host}/api/v3"

    @property
    def api_host(self):
        return self.api.split("/")[2]

    @property
    def archives(self):
        """Hosts a tarball redirect may name; the token is never sent to them."""
        if self.archive_hosts is not None:
            return tuple(self.archive_hosts)
        if self.web_host == GITHUB_COM:
            return ("codeload.github.com",)
        return (self.web_host, f"codeload.{self.web_host}")


class Service(StrictModel):
    """`veriflow serve` settings. API scans are always metered with a budget per request."""

    advisory_config: str
    advisory_replay: str | None = None
    discovery_config: str | None = None
    discovery_replay: str | None = None
    joern_home: str
    joern_repair_dir: str | None = None
    rust_home: str | None = None
    budget_micro_usd: Annotated[int, Field(ge=0, le=10**12)]
    max_requests: Annotated[int, Field(ge=0, le=10000)] = 200
    triage_concurrency: Annotated[int, Field(ge=1, le=32)] = 4
    extraction_timeout_seconds: Annotated[int, Field(ge=1, le=3600)] = 300
    query_timeout_seconds: Annotated[int, Field(ge=1, le=3600)] = 600
    joern_heap_mb: Annotated[int, Field(ge=1024, le=262144)] = 2048
    max_queue_depth: Annotated[int, Field(ge=1, le=10000)] = 100
    max_wait_seconds: Annotated[int, Field(ge=0, le=60)] = 60
    # Skip the discovery call when no changed hunk has a marker of a target CWE.
    discovery_skip_without_marker: bool = True
    # Reuse a stored decision for identical evidence; the evidence gate still runs on it.
    verdict_cache: bool = True
    # Run the other profiles of a language in one Joern JVM against the shared CPG.
    batch_profiles: bool = True
    check_connectivity: bool = True


class PrScanConfig(StrictModel):
    schema_version: Literal["1"]
    default_cwes: Annotated[list[str], Field(max_length=64)]
    hosts: Annotated[list[Host], Field(min_length=1, max_length=16)]
    limits: Limits = Limits()
    service: Service | None = None

    @field_validator("default_cwes")
    @classmethod
    def cwes(cls, value):
        try:
            return normalize_all(value, "default_cwes")
        except VeriFlowError as exc:
            raise ValueError(str(exc)) from None

    @model_validator(mode="after")
    def unique_hosts(self):
        names = [host.web_host for host in self.hosts]
        if len(set(names)) != len(names):
            raise ValueError("each web_host may appear once")
        return self

    def host(self, name):
        for host in self.hosts:
            if host.web_host == name:
                return host
        raise VeriFlowError("pr_url names a GitHub host that is not configured")


def read_config(path):
    """Bounded operator JSON; a validation error names fields, never values."""
    try:
        with Path(path).open("rb") as source:
            raw = source.read(MAX_CONFIG_BYTES + 1)
        if len(raw) > MAX_CONFIG_BYTES:
            raise VeriFlowError("PR-scan configuration exceeds 64 KiB")
        return PrScanConfig.model_validate_json(raw)
    except OSError:
        raise VeriFlowError("PR-scan configuration is not readable") from None
    except (ValueError, UnicodeError) as exc:
        fields = (
            sorted({".".join(str(p) for p in e["loc"]) or "(root)" for e in exc.errors()})
            if isinstance(exc, ValidationError)
            else []
        )
        detail = f": check {', '.join(fields)}" if fields else ""
        raise VeriFlowError(f"Invalid PR-scan configuration{detail}") from None


def read_token(host, environ=None):
    """The host's PAT from its environment variable or file; errors never contain it."""
    environ = os.environ if environ is None else environ
    if host.token_env is not None:
        value = environ.get(host.token_env)
        if not value:
            raise VeriFlowError(f"Set {host.token_env} to the PAT for {host.web_host}")
    else:
        try:
            with Path(host.token_file).open("rb") as source:
                raw = source.read(MAX_TOKEN_BYTES + 1)
            if len(raw) > MAX_TOKEN_BYTES:
                raise ValueError
            value = raw.decode("ascii").strip()
        except (OSError, ValueError, UnicodeError):
            raise VeriFlowError(f"The token file for {host.web_host} is not readable") from None
    if not TOKEN.fullmatch(value):
        raise VeriFlowError(f"The PAT for {host.web_host} has an invalid format")
    return value
