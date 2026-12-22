from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "AXIS UNIVERSAL BATTERY INTELLIGENCE X"
    ORGANISATION: str = "Axis Ledger Lab Ltd"
    API_VERSION: str = "0.1.0"
    ENVIRONMENT: str = "development"
    API_KEY: str | None = None

    DATABASE_URL: str = "sqlite:///./axis.db"
    AXIS_TENANT_DATABASE_URL: str | None = None
    # Reserved for the staged identity migration; not yet used by API routes.
    AXIS_IDENTITY_DATABASE_URL: str | None = None
    # Opt-in, separately namespaced PostgreSQL identity API pilot; never silently falls back.
    AXIS_POSTGRES_IDENTITY_API_ENABLED: bool = False

    AXIS_RIGHTS_SIGNING_KEY: str | None = None
    AXIS_ADMIN_DB_PATH: str = "./axis_admin_trust.sqlite3"
    AXIS_IDENTITY_DB_PATH: str = "./axis_identity.sqlite3"
    AXIS_MFA_ENCRYPTION_KEY: str | None = None
    AXIS_REDIS_URL: str | None = None

    # Outbound email transport. Credentials belong in deployment secrets.
    AXIS_PUBLIC_APP_URL: str | None = None
    AXIS_REQUIRE_VERIFIED_EMAIL: bool = False
    AXIS_EMAIL_SMTP_HOST: str | None = None
    AXIS_EMAIL_SMTP_PORT: int = 587
    AXIS_EMAIL_SMTP_USERNAME: str | None = None
    AXIS_EMAIL_SMTP_PASSWORD: str | None = None
    AXIS_EMAIL_FROM: str | None = None
    AXIS_EMAIL_USE_SSL: bool = False
    AXIS_EMAIL_USE_STARTTLS: bool = True
    AXIS_EMAIL_TIMEOUT_SECONDS: float = 10.0

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
