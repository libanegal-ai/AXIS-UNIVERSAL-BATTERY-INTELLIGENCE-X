from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "AXIS UNIVERSAL BATTERY INTELLIGENCE X"
    ORGANISATION: str = "Axis Ledger Lab Ltd"
    API_VERSION: str = "0.1.0"
    ENVIRONMENT: str = "development"
    API_KEY: str | None = None

    DATABASE_URL: str = "sqlite:///./axis.db"

    AXIS_ADMIN_API_TOKEN: str | None = None
    AXIS_RIGHTS_SIGNING_KEY: str | None = None
    AXIS_ADMIN_ACTOR_ID: str | None = None
    AXIS_ADMIN_DB_PATH: str = "./axis_admin_trust.sqlite3"
    AXIS_IDENTITY_DB_PATH: str = "./axis_identity.sqlite3"

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
    )


settings = Settings()
