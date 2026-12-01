from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://cyberwatch:cyberwatch@localhost:5432/cyberwatch"
    secret_key: str = "change-me"

    openai_api_key: str | None = None
    openai_model: str = ""

    mcp_env_file: str = "../mcp.env"

    agent_max_tool_calls: int = 8
    agent_max_model_steps: int = 4
    agent_request_timeout_s: int = 90
    agent_max_cost_usd: float = 0.02
    tool_timeout_s: int = 15
    urlscan_poll_timeout_s: int = 60
    user_rate_limit_per_hour: int = 20
    service_cache_ttl_hours: int = 24


settings = Settings()
