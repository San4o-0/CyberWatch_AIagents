from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_SECRET_KEY = "change-me-please-use-a-long-random-secret-at-least-32-chars"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "CyberWatch API"
    app_version: str = "1.2.0"
    environment: str = "development"

    database_url: str = "postgresql+asyncpg://cyberwatch:cyberwatch@localhost:5432/cyberwatch"
    database_echo: bool = False
    secret_key: str = DEFAULT_SECRET_KEY

    access_token_ttl_minutes: int = 60 * 24
    login_max_failures_per_email: int = 5
    login_max_failures_per_ip: int = 20
    login_throttle_window_minutes: int = 15
    register_max_per_ip_hour: int = 5
    jwt_algorithm: str = "HS256"

    demo_enabled: bool = True
    demo_email: str = "demo@cyberwatch.com"
    demo_operator_email: str = "operator@cyberwatch.com"
    demo_password: str = "CyberWatch2026!"

    public_base_url: str = "http://127.0.0.1:8080"
    github_client_id: str = ""
    github_client_secret: str = ""
    google_client_id: str = ""
    google_client_secret: str = ""
    oauth_state_ttl_minutes: int = 10

    quarantine_dir: str = "/quarantine"
    data_snapshot_path: str | None = None
    analyzer_url: str = "http://analyzer:8100"
    max_upload_mb: int = 150
    file_upload_limit_per_hour: int = 10
    sandbox_timeout_minutes: int = 20
    sandbox_poll_interval_s: int = 15

    openai_api_key: str | None = None
    openai_base_url: str | None = None
    openai_model: str = "gpt-4o-mini"
    openai_input_price_per_1m: float = 0.15
    openai_output_price_per_1m: float = 0.60

    mcp_env_file: str = "../mcp.env"
    mcp_autostart: bool = True
    # Comma-separated subset of the known MCP servers. Fewer servers use less
    # RAM; unknown names are ignored by McpHub.
    mcp_servers: str = "virustotal,urlscan,hibp,domain,username"

    lab_mode: bool = False
    # Only prefills the UI; the lab target allowlist is disabled.
    lab_targets: str = "http://juice-shop:3000"
    # Optional safeguard: when true, only the lab_operator role may start an active scan.
    # Off by default so any signed-in user can scan (confirmation and the hourly quota
    # still apply).
    lab_require_operator_role: bool = False
    lab_rate_limit_per_hour: int = 5
    zap_api_url: str = "http://zap:8080"
    zap_api_key: str = "cyberwatch-lab"
    lab_scan_timeout_s: int = 240

    # Allow owner-facing site scans/audits of local and private hosts (localhost, 127.0.0.1,
    # 192.168.*, *.local, host.docker.internal). Cloud metadata addresses stay blocked.
    allow_local_targets: bool = True

    # Scope-bound read-only assessment. Off by default: the page explains how to enable it.
    engagement_enabled: bool = False
    engagement_require_operator_role: bool = False
    engagement_rate_limit_per_hour: int = 5
    engagement_max_requests: int = 20
    # Empty means a per-run file under the system temp directory.
    engagement_ledger_dir: str = ""

    agent_max_tool_calls: int = 8
    agent_max_model_steps: int = 4
    agent_request_timeout_s: int = 90
    agent_max_cost_usd: float = 0.02
    # Wall-clock budget for all model calls in one request. Tool selection may use only the
    # part above the explanation reserve; when a budget runs out the code-only path continues.
    agent_model_budget_s: float = 13.0
    agent_explain_reserve_s: float = 8.0
    tool_timeout_s: int = 15
    urlscan_poll_timeout_s: int = 60
    user_rate_limit_per_hour: int = 20
    username_rate_limit_per_hour: int = 5
    service_cache_ttl_hours: int = 24
    max_context_messages: int = 10
    pending_action_ttl_minutes: int = 30

    @property
    def enabled_mcp_servers(self) -> tuple[str, ...]:
        names = (part.strip().lower() for part in self.mcp_servers.split(","))
        return tuple(dict.fromkeys(name for name in names if name))

    @property
    def model_enabled(self) -> bool:
        return bool(self.openai_api_key and self.openai_model)

    @property
    def is_production(self) -> bool:
        return self.environment.strip().lower() == "production"


def production_problems(config: Settings) -> list[str]:
    if not config.is_production:
        return []
    problems: list[str] = []
    if config.secret_key == DEFAULT_SECRET_KEY or len(config.secret_key) < 32:
        problems.append("SECRET_KEY має бути випадковим рядком щонайменше з 32 символів")
    if config.demo_enabled:
        problems.append("DEMO_ENABLED має бути false: пароль демо-акаунта відомий усім")
    if not config.public_base_url.startswith("https://"):
        problems.append("PUBLIC_BASE_URL має починатися з https://")
    return problems


settings = Settings()
