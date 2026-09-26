"""Typed environment settings and fail-closed deployment validation."""

import ipaddress
import logging
import math
import re
from enum import StrEnum
from functools import lru_cache
from urllib.parse import urlsplit
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_JWT_SECRET = "development-only-change-me"
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
MIN_BOOTSTRAP_PASSWORD_LENGTH = 12
EXAMPLE_PASSWORD_PREFIXES = ("set-a-unique", "replace-with")  # placeholders shipped in .env.example
# Only HMAC algorithms: PyJWT must never be allowed to accept "none" or an asymmetric algorithm while verifying with this
# symmetric secret.
JWT_ALGORITHMS = ("HS256", "HS384", "HS512")
MAX_MCP_TOKEN_MINUTES = 24 * 60
MAX_ACCESS_TOKEN_MINUTES = 24 * 60
logger = logging.getLogger("cybershadow.config")


class DeploymentMode(StrEnum):
    LOCAL = "LOCAL"
    ON_PREMISES = "ON_PREMISES"
    CLOUD = "CLOUD"


class WorkspaceType(StrEnum):
    PERSONAL = "PERSONAL"
    COMPANY = "COMPANY"


class ConfigurationError(RuntimeError):
    """Raised at startup when the configuration is unsafe for the selected deployment mode."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="CYBERSHADOW_", extra="ignore")
    mode: DeploymentMode = DeploymentMode.LOCAL
    workspace_type: WorkspaceType | None = None
    database_url: str = "sqlite:///./data/cybershadow.db"
    # SQLCipher encrypts the whole SQLite database, including metadata and pages beyond the content columns.
    sqlite_encryption_enabled: bool = False
    sqlite_encryption_secret: str = ""
    # Write-ahead logging lets readers and writers proceed together, which matters for bulk imports and background indexing.
    # Off by default: WAL adds -wal/-shm sidecar files and must not sit on a synced or network folder. Docker volumes enable it.
    sqlite_wal_enabled: bool = False
    jwt_secret: str = DEFAULT_JWT_SECRET
    jwt_algorithm: str = "HS256"
    # Browser sessions use a rolling 60-minute token, renewed at half-life while the session is active.
    # The absolute cap stops renewal (and therefore a stolen cookie) after four hours of wall-clock time.
    access_token_minutes: int = 60
    access_token_absolute_minutes: int = 240
    # The browser session is an HttpOnly cookie, so page scripts and localStorage never hold a bearer token.
    session_cookie_name: str = "cybershadow_session"
    # None means: Secure outside LOCAL mode, plain HTTP allowed on loopback for development. Override deliberately.
    session_cookie_secure: bool | None = None
    # Reverse proxies whose X-Forwarded-For hop may be trusted (comma-separated IPs/CIDRs). Empty: use the socket peer only.
    trusted_proxies: str = ""
    # Lifetime of the scoped, read-only tokens issued for the MCP server (POST /api/v1/auth/mcp-token).
    mcp_token_minutes: int = 60
    cors_origins: str = "http://localhost:5173"
    # External sign-in is Company-only. Provider secrets are configured by the installation operator.
    public_url: str = ""
    google_client_id: str = ""
    google_client_secret: str = ""
    oidc_issuer: str = ""
    oidc_authorization_endpoint: str = ""
    oidc_token_endpoint: str = ""
    oidc_jwks_uri: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_provider_name: str = "Company identity provider"
    max_upload_bytes: int = 10 * 1024 * 1024
    # Decompression-bomb bounds. They cap the work an uploaded PDF/DOCX can cause, not just its compressed size.
    max_pdf_pages: int = 200
    max_docx_uncompressed_bytes: int = 50 * 1024 * 1024
    max_archive_entries: int = 2000
    max_extracted_chars: int = 2_000_000
    # PDF parsing runs in a short-lived subprocess so a crafted file cannot pin or exhaust the API process.
    # The address-space limit is enforced on POSIX; Windows still gets the wall-clock timeout.
    pdf_parse_timeout_seconds: float = 60
    pdf_parse_memory_mb: int = 1024
    ollama_url: str = "http://localhost:11434"
    # In LOCAL mode the model endpoint must be one of these hosts. Default is loopback only;
    # containerised deployments name the exact host they are allowed to reach (e.g. host.docker.internal).
    allowed_model_hosts: str = ",".join(LOOPBACK_HOSTS)
    embedding_provider: str = "ollama"
    embedding_model: str = "nomic-embed-text"
    # nomic-embed-text is trained with task prefixes ("search_query: " / "search_document: "). Off by default because vectors built
    # with and without them are not comparable: turning it on requires re-indexing (retrieval refuses to mix them).
    embedding_task_prefixes: bool = False
    llm_provider: str = "ollama"
    llm_model: str = "llama3.2:3b"
    # Fixed sampling seed. Empty keeps the provider default; benchmarks set it so a repeat measures the system, not sampling.
    llm_seed: int | None = None
    model_timeout_seconds: float = 90
    minimum_retrieval_score: float = 0.18
    llm_context_limit: int = 1
    # Withhold a model answer that the excerpt it was shown does not back up (a number or most of its wording is missing from the excerpt);
    # the user then gets the refusal plus the closest passage. Set CYBERSHADOW_ANSWER_SUPPORT_CHECK=false to measure the model without it.
    answer_support_check: bool = True
    answer_support_min_overlap: float = 0.5
    debug_llm_context: bool = False
    rate_limit_per_minute: int = 60
    # Failed-login throttle (services/login_throttle.py): per (client IP, username) and per client IP. 0 disables a limit.
    login_max_failures: int = 5
    login_ip_max_failures: int = 30
    login_lockout_seconds: int = 300
    # Audit events older than this many days are deleted at start-up. 0 keeps the audit trail forever (the default), because
    # shortening evidence is an operator decision; compliance regimes usually set a floor of one year or more.
    audit_retention_days: int = 0
    bootstrap_admin_username: str = ""
    bootstrap_admin_password: str = ""
    bootstrap_admin_email: str = ""
    # Bring-your-own-key: each signed-in user may send their questions, plus the passages retrieved for them, to a hosted model using their
    # own API key. Off by default and refused outside CLOUD mode, because it moves document text off this machine.
    user_ai_keys_enabled: bool = False
    # Secret for encrypting saved keys. Required (32+ characters, not the JWT secret) when user_ai_keys_enabled; otherwise unused. Changing it makes saved keys unreadable.
    key_encryption_secret: str = ""
    # Encrypt company document content and derived search data inside SQLite. The key must be backed up separately.
    storage_encryption_enabled: bool = False
    storage_encryption_secret: str = ""
    # Tool use on the Assistant page: the model may search documents (as the signed-in user), calculate, and PROPOSE files that a person must approve.
    agent_tools_enabled: bool = True
    # Signs approval tokens. Outside LOCAL mode it must be its own high-entropy value, never the JWT secret: a forged login
    # token must not also let someone sign an approval, and rotating one must not invalidate the other.
    agent_approval_secret: str = ""
    agent_max_steps: int = 5
    agent_max_file_bytes: int = 100_000
    # A finding whose last successful observation is older than this is reported as stale, never as current. The window
    # is deliberately short: a weekly scanner run must not leave a vanished finding looking live for a month.
    security_freshness_days: int = 14
    # Answer traces contain the encrypted question and answer, so they expire on a short clock. 1-3650 days; there is
    # deliberately no "keep forever" value for content that the privacy section says to purge.
    answer_trace_retention_days: int = 30
    # Reviewed feedback and its encrypted comment are kept long enough to learn from, then purged. 1-3650 days.
    security_feedback_retention_days: int = 90
    # Public web search and reading are available only in a Company workspace. The fetcher still blocks private,
    # local and metadata addresses. An optional host allow-list narrows page reading where an operator needs it.
    web_tool_enabled: bool = False
    web_allowed_hosts: str = ""
    web_search_url: str = "https://html.duckduckgo.com/html/"
    # HTTPS is the safe default for an outbound read. Plain HTTP can be enabled only by explicit operator choice,
    # because the page and any query string would otherwise cross the network in clear text.
    web_https_only: bool = True
    web_timeout_seconds: float = 10.0
    web_max_bytes: int = 512 * 1024
    web_max_redirects: int = 3
    web_max_fetches: int = 3
    web_user_agent: str = "CyberShadow/0.2 (read-only assistant)"

    @property
    def key_secret(self) -> str:
        return self.key_encryption_secret or self.jwt_secret

    @property
    def agent_secret(self) -> str:
        # LOCAL mode keeps the zero-configuration default; validate_for_runtime() warns about the fallback there and
        # refuses it everywhere else.
        return self.agent_approval_secret or self.jwt_secret

    @property
    def cookie_secure(self) -> bool:
        return self.mode != DeploymentMode.LOCAL if self.session_cookie_secure is None else self.session_cookie_secure

    @property
    def trusted_proxy_networks(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        networks = []
        for value in self.trusted_proxies.split(","):
            value = value.strip()
            if not value:
                continue
            try:
                networks.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                logger.warning("Ignoring invalid CYBERSHADOW_TRUSTED_PROXIES entry %r", value)
        return tuple(networks)

    @property
    def cloud_ai_enabled(self) -> bool:
        return self.mode == DeploymentMode.CLOUD

    @property
    def effective_workspace_type(self) -> WorkspaceType:
        """Honor explicit workspace type, while inferring legacy installs from their existing runtime mode."""
        if self.workspace_type is not None:
            return self.workspace_type
        return WorkspaceType.PERSONAL if self.mode == DeploymentMode.LOCAL else WorkspaceType.COMPANY

    @property
    def model_host_allowlist(self) -> set[str]:
        return {host.strip().lower() for host in self.allowed_model_hosts.split(",") if host.strip()}

    @property
    def web_hosts(self) -> tuple[str, ...]:
        return tuple(host.strip().lower().rstrip(".") for host in self.web_allowed_hosts.split(",") if host.strip())

    def _validate_web_configuration(self) -> None:
        if not self.agent_tools_enabled:
            raise ConfigurationError("CYBERSHADOW_WEB_TOOL_ENABLED requires CYBERSHADOW_AGENT_TOOLS_ENABLED=1")
        if self.effective_workspace_type != WorkspaceType.COMPANY:
            raise ConfigurationError("CYBERSHADOW_WEB_TOOL_ENABLED requires CYBERSHADOW_WORKSPACE_TYPE=COMPANY")
        hosts = self.web_hosts
        for entry in hosts:
            if not entry.isascii() or "://" in entry or "/" in entry or "?" in entry or "#" in entry:
                raise ConfigurationError(f"CYBERSHADOW_WEB_ALLOWED_HOSTS entry {entry!r} must be a bare host name")
            if entry.startswith("*."):
                suffix = entry[2:]
            else:
                suffix = entry
            if not suffix or "*" in suffix or "." not in suffix or suffix.startswith(".") or suffix.endswith(".") or ".." in suffix:
                raise ConfigurationError(f"CYBERSHADOW_WEB_ALLOWED_HOSTS entry {entry!r} is not a valid host name")
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", suffix):
                raise ConfigurationError(f"CYBERSHADOW_WEB_ALLOWED_HOSTS entry {entry!r} is not a valid host name")
            try:
                ipaddress.ip_address(suffix)
            except ValueError:
                pass
            else:
                raise ConfigurationError(f"CYBERSHADOW_WEB_ALLOWED_HOSTS entry {entry!r} is an IP address; use a DNS name")
            if entry in LOOPBACK_HOSTS or suffix in LOOPBACK_HOSTS or suffix.endswith((".localhost", ".local", ".internal", ".home.arpa", ".lan")):
                raise ConfigurationError(f"CYBERSHADOW_WEB_ALLOWED_HOSTS entry {entry!r} points at a private or local namespace")
        if not math.isfinite(self.web_timeout_seconds) or not 1 <= self.web_timeout_seconds <= 30:
            raise ConfigurationError("CYBERSHADOW_WEB_TIMEOUT_SECONDS must be between 1 and 30")
        if not 1024 <= self.web_max_bytes <= 5 * 1024 * 1024:
            raise ConfigurationError("CYBERSHADOW_WEB_MAX_BYTES must be between 1024 and 5242880")
        if not 0 <= self.web_max_redirects <= 5:
            raise ConfigurationError("CYBERSHADOW_WEB_MAX_REDIRECTS must be between 0 and 5")
        if not 1 <= self.web_max_fetches <= 5:
            raise ConfigurationError("CYBERSHADOW_WEB_MAX_FETCHES must be between 1 and 5")
        if not self.web_user_agent.strip() or len(self.web_user_agent) > 200 or any(c in "\r\n" for c in self.web_user_agent):
            raise ConfigurationError("CYBERSHADOW_WEB_USER_AGENT must be a single line of at most 200 characters")
        try:
            parsed_search_url = urlsplit(self.web_search_url.strip())
            search_port = parsed_search_url.port
        except ValueError:
            raise ConfigurationError("CYBERSHADOW_WEB_SEARCH_URL must be a valid HTTPS search endpoint") from None
        if (parsed_search_url.scheme != "https" or not parsed_search_url.hostname or parsed_search_url.username is not None
                or parsed_search_url.password is not None or search_port not in (None, 443)):
            raise ConfigurationError("CYBERSHADOW_WEB_SEARCH_URL must be an HTTPS endpoint on the standard port without credentials")
        search_host = (parsed_search_url.hostname or "").lower().rstrip(".")
        try:
            ipaddress.ip_address(search_host)
        except ValueError:
            pass
        else:
            raise ConfigurationError("CYBERSHADOW_WEB_SEARCH_URL must use a public DNS host, not an IP address")
        if (not search_host.isascii() or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", search_host)
                or search_host.endswith((".localhost", ".local", ".internal", ".home.arpa", ".lan"))):
            raise ConfigurationError("CYBERSHADOW_WEB_SEARCH_URL must use a public DNS host")

    def validate_for_runtime(self) -> None:
        """Fail closed on unsafe configuration outside LOCAL mode; warn loudly inside it."""
        if self.effective_workspace_type == WorkspaceType.PERSONAL and self.mode != DeploymentMode.LOCAL:
            raise ConfigurationError("PERSONAL workspaces require CYBERSHADOW_MODE=LOCAL")
        google_configured = bool(self.google_client_id or self.google_client_secret)
        oidc_values = (self.oidc_issuer, self.oidc_authorization_endpoint, self.oidc_token_endpoint,
                       self.oidc_jwks_uri, self.oidc_client_id, self.oidc_client_secret)
        oidc_configured = any(oidc_values)
        if (google_configured or oidc_configured) and self.effective_workspace_type != WorkspaceType.COMPANY:
            raise ConfigurationError("External sign-in providers are available only in COMPANY workspaces")
        if google_configured and not (self.google_client_id and self.google_client_secret):
            raise ConfigurationError("Google sign-in requires both CYBERSHADOW_GOOGLE_CLIENT_ID and CYBERSHADOW_GOOGLE_CLIENT_SECRET")
        if oidc_configured and not all(oidc_values):
            raise ConfigurationError("Company OIDC sign-in requires issuer, authorization, token, JWKS, client ID and client secret settings")
        if google_configured or oidc_configured:
            if not self.public_url:
                raise ConfigurationError("External sign-in requires CYBERSHADOW_PUBLIC_URL for the registered callback URL")
            from urllib.parse import urlsplit
            public = urlsplit(self.public_url)
            if public.scheme != "https" or not public.hostname or public.username is not None or public.password is not None or public.path not in {"", "/"} or public.query or public.fragment:
                raise ConfigurationError("CYBERSHADOW_PUBLIC_URL must be an HTTPS origin without credentials, path, query or fragment")
            for endpoint in (self.oidc_issuer, self.oidc_authorization_endpoint, self.oidc_token_endpoint, self.oidc_jwks_uri):
                if endpoint:
                    parsed = urlsplit(endpoint)
                    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.fragment:
                        raise ConfigurationError("Company OIDC issuer and endpoints must be HTTPS URLs without credentials or fragments")
        if not 1 <= self.access_token_minutes <= MAX_ACCESS_TOKEN_MINUTES:
            raise ConfigurationError(f"CYBERSHADOW_ACCESS_TOKEN_MINUTES must be between 1 and {MAX_ACCESS_TOKEN_MINUTES}")
        if not self.access_token_minutes <= self.access_token_absolute_minutes <= MAX_ACCESS_TOKEN_MINUTES:
            raise ConfigurationError(
                "CYBERSHADOW_ACCESS_TOKEN_ABSOLUTE_MINUTES must be between CYBERSHADOW_ACCESS_TOKEN_MINUTES "
                f"and {MAX_ACCESS_TOKEN_MINUTES}"
            )
        if not 1 <= self.mcp_token_minutes <= MAX_MCP_TOKEN_MINUTES:
            raise ConfigurationError(f"CYBERSHADOW_MCP_TOKEN_MINUTES must be between 1 and {MAX_MCP_TOKEN_MINUTES}")
        if self.audit_retention_days != 0 and not 30 <= self.audit_retention_days <= 3650:
            raise ConfigurationError("CYBERSHADOW_AUDIT_RETENTION_DAYS must be 0 (keep forever) or between 30 and 3650")
        if not 1 <= self.security_freshness_days <= 365:
            raise ConfigurationError("CYBERSHADOW_SECURITY_FRESHNESS_DAYS must be between 1 and 365")
        if not 1 <= self.answer_trace_retention_days <= 3650:
            raise ConfigurationError("CYBERSHADOW_ANSWER_TRACE_RETENTION_DAYS must be between 1 and 3650")
        if not 1 <= self.security_feedback_retention_days <= 3650:
            raise ConfigurationError("CYBERSHADOW_SECURITY_FEEDBACK_RETENTION_DAYS must be between 1 and 3650")
        if not math.isfinite(self.pdf_parse_timeout_seconds) or not 1 <= self.pdf_parse_timeout_seconds <= 300:
            raise ConfigurationError("CYBERSHADOW_PDF_PARSE_TIMEOUT_SECONDS must be between 1 and 300")
        if not 256 <= self.pdf_parse_memory_mb <= 4096:
            raise ConfigurationError("CYBERSHADOW_PDF_PARSE_MEMORY_MB must be between 256 and 4096")
        if self.jwt_algorithm not in JWT_ALGORITHMS:
            raise ConfigurationError(f"CYBERSHADOW_JWT_ALGORITHM must be one of {', '.join(JWT_ALGORITHMS)} (HMAC only)")
        weak_secret = self.jwt_secret == DEFAULT_JWT_SECRET or self.jwt_secret.startswith("replace-with") or len(self.jwt_secret) < 32
        if weak_secret:
            if self.mode != DeploymentMode.LOCAL:
                raise ConfigurationError("CYBERSHADOW_JWT_SECRET must be a random value of at least 32 characters outside LOCAL mode")
            logger.warning("CYBERSHADOW_JWT_SECRET is a development default or too short; anyone who knows it can mint admin tokens")
        if self.bootstrap_admin_username and self.bootstrap_admin_password:
            weak_password = len(self.bootstrap_admin_password) < MIN_BOOTSTRAP_PASSWORD_LENGTH or self.bootstrap_admin_password.startswith(EXAMPLE_PASSWORD_PREFIXES)
            if weak_password:
                if self.mode != DeploymentMode.LOCAL:
                    raise ConfigurationError(f"CYBERSHADOW_BOOTSTRAP_ADMIN_PASSWORD must be at least {MIN_BOOTSTRAP_PASSWORD_LENGTH} characters and not the .env.example placeholder outside LOCAL mode")
                logger.warning("CYBERSHADOW_BOOTSTRAP_ADMIN_PASSWORD is shorter than %d characters or still the example placeholder; set a unique password", MIN_BOOTSTRAP_PASSWORD_LENGTH)
        if self.user_ai_keys_enabled and self.mode != DeploymentMode.CLOUD:
            raise ConfigurationError("CYBERSHADOW_USER_AI_KEYS_ENABLED sends document text to third-party AI providers; it requires CYBERSHADOW_MODE=CLOUD")
        if self.user_ai_keys_enabled and (len(self.key_encryption_secret) < 32 or self.key_encryption_secret == self.jwt_secret):
            # The encryption key is derived from this secret. Falling back to the JWT secret would let anyone who can forge login tokens decrypt every saved key.
            raise ConfigurationError("CYBERSHADOW_USER_AI_KEYS_ENABLED requires its own CYBERSHADOW_KEY_ENCRYPTION_SECRET: at least 32 random characters and different from CYBERSHADOW_JWT_SECRET")
        if (self.storage_encryption_enabled or self.storage_encryption_secret) and (len(self.storage_encryption_secret) < 32 or self.storage_encryption_secret == self.jwt_secret):
            raise ConfigurationError("Company storage encryption requires its own CYBERSHADOW_STORAGE_ENCRYPTION_SECRET: at least 32 random characters and different from CYBERSHADOW_JWT_SECRET")
        if (self.sqlite_encryption_enabled or self.sqlite_encryption_secret) and (len(self.sqlite_encryption_secret) < 32 or self.sqlite_encryption_secret in {self.jwt_secret, self.storage_encryption_secret}):
            raise ConfigurationError("Whole-database encryption requires its own CYBERSHADOW_SQLITE_ENCRYPTION_SECRET: at least 32 random characters and different from all other secrets")
        if self.sqlite_encryption_enabled and not self.database_url.startswith("sqlite:///"):
            raise ConfigurationError("CYBERSHADOW_SQLITE_ENCRYPTION_ENABLED currently supports only on-disk SQLite databases")
        if self.mode != DeploymentMode.LOCAL and self.database_url.startswith("sqlite:///") and not self.sqlite_encryption_enabled:
            raise ConfigurationError("SQLite in ON_PREMISES/CLOUD mode requires CYBERSHADOW_SQLITE_ENCRYPTION_ENABLED=1")
        if self.debug_llm_context and self.mode != DeploymentMode.LOCAL:
            raise ConfigurationError("CYBERSHADOW_DEBUG_LLM_CONTEXT exposes prompts and is permitted only in LOCAL mode")
        if self.agent_tools_enabled:
            if self.agent_approval_secret and len(self.agent_approval_secret) < 32:
                raise ConfigurationError("CYBERSHADOW_AGENT_APPROVAL_SECRET must be at least 32 random characters when set")
            if self.mode != DeploymentMode.LOCAL and (len(self.agent_approval_secret) < 32 or self.agent_approval_secret == self.jwt_secret):
                # Reusing the JWT key would let a forged login token sign an approval, and rotating one secret would break the other.
                raise ConfigurationError("CYBERSHADOW_AGENT_TOOLS_ENABLED requires its own CYBERSHADOW_AGENT_APPROVAL_SECRET outside LOCAL mode: at least 32 random characters and different from CYBERSHADOW_JWT_SECRET")
            if self.mode == DeploymentMode.LOCAL and not self.agent_approval_secret:
                logger.warning("CYBERSHADOW_AGENT_APPROVAL_SECRET is not set; LOCAL mode derives approvals from the JWT secret, which must be replaced together")
        if self.web_tool_enabled:
            self._validate_web_configuration()
        if self.session_cookie_secure is False and self.mode != DeploymentMode.LOCAL:
            raise ConfigurationError("CYBERSHADOW_SESSION_COOKIE_SECURE must not be disabled outside LOCAL mode; session cookies could cross a plaintext network")


@lru_cache
def get_settings() -> Settings:
    return Settings()
