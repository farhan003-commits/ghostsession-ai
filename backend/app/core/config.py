from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="forbid",
    )

    app_name: str = "GhostSession AI Orchestrator"
    app_env: str = Field(default="development", pattern="^(development|staging|production)$")
    redis_url: str

    # Security & Protocol Timers (Proposal v2.0)
    qr_ttl_seconds: int = Field(default=60, ge=15, le=120)
    heartbeat_timeout_seconds: int = Field(default=8, ge=3, le=300)
    command_timestamp_window_seconds: int = Field(default=30, ge=5, le=60)

    # Anti-Abuse & Network Controls
    max_containers_per_user: int = Field(default=2, ge=1, le=5)
    rate_limit_per_minute: int = Field(default=60, ge=10, le=1000)
    cors_allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
