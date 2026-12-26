from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "CYBERNEXUS API"
    version: str = "0.1.0"
    database_url: str = "postgresql+psycopg://cybernexus:change_me_local_dev@localhost:5432/cybernexus"
    redis_url: str = "redis://localhost:6379/0"
    allowed_origins: str = "http://localhost:3000"
    environment: str = "development"


settings = Settings()
