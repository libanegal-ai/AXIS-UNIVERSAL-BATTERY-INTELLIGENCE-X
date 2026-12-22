from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    PROJECT_NAME: str = "AXIS UNIVERSAL BATTERY INTELLIGENCE X"
    ORGANISATION: str = "Axis Ledger Lab Ltd"
    API_VERSION: str = "0.1.0"
    ENVIRONMENT: str = "development"
    API_KEY: str | None = None

    DATABASE_URL: str = "sqlite:///./axis.db"

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
    )


settings = Settings()
