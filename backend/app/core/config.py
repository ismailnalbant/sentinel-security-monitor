from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Sentinel Security Monitor"
    environment: str = "development"
    api_v1_prefix: str = "/api/v1"
    database_url: str = "sqlite:///./sentinel.db"
    jwt_secret: str = "CHANGE-ME-before-production-use-a-long-random-secret"
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 30
    cors_origins: str = "http://localhost:5173"
    bootstrap_admin_email: str = "admin@sentinel.local"
    bootstrap_admin_password: str = ""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def allowed_origins(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @model_validator(mode="after")
    def validate_production_secrets(self):
        if len(self.bootstrap_admin_password) < 12 or self.bootstrap_admin_password.startswith("replace-this"):
            raise ValueError("Set BOOTSTRAP_ADMIN_PASSWORD to a unique password of at least 12 characters")
        if self.environment.lower() in {"production", "prod"}:
            if len(self.jwt_secret) < 32 or self.jwt_secret.startswith("CHANGE-ME"):
                raise ValueError("JWT_SECRET must be a unique secret of at least 32 characters in production")
            if len(self.bootstrap_admin_password) < 16 or self.bootstrap_admin_password.startswith("ChangeMe"):
                raise ValueError("BOOTSTRAP_ADMIN_PASSWORD must be unique and at least 16 characters in production")
            if "*" in self.allowed_origins:
                raise ValueError("Wildcard CORS origins are not allowed in production")
            if self.database_url.startswith("sqlite"):
                raise ValueError("Use PostgreSQL or another production database in production")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
