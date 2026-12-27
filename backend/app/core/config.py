from functools import lru_cache
from pathlib import Path
from typing import List
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(PROJECT_ROOT / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    APP_NAME: str = "SentinelAI 2.0"
    APP_ENV: str = "development"
    DEBUG: bool = False
    SECRET_KEY: str = "sentinelai-dev-secret-change-in-production-32chars"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    DATABASE_URL: str = f"sqlite:///{(BACKEND_DIR / 'sentinelai.db').as_posix()}"

    # LLM Provider Configuration (OpenAI-compatible)
    LLM_PROVIDER: str = "openrouter"
    LLM_API_KEY: str = ""
    LLM_BASE_URL: str = "https://openrouter.ai/api/v1"
    LLM_MODEL: str = ""
    LLM_TIMEOUT_SECONDS: float = 30.0
    LLM_MAX_RETRIES: int = 2
    LLM_TEMPERATURE: float = 0.2

    # RAG / Storage
    EMBEDDING_BACKEND: str = "tfidf_local"  # auto | sentence_transformers | tfidf_local
    EMBEDDING_MODEL: str = "all-MiniLM-L6-v2"
    VECTOR_STORE_DIR: str = str(BACKEND_DIR / "data" / "vector_store")
    UPLOAD_DIR: str = str(BACKEND_DIR / "data" / "uploads")
    MAX_UPLOAD_SIZE_MB: int = 10

    # Rate Limiting
    RATE_LIMIT_REQUESTS: int = 180
    RATE_LIMIT_WINDOW_SECONDS: int = 60

    # Demo Seeding
    SEED_DEMO_DATA: bool = True
    ADMIN_EMAIL: str = "admin@sentinelai.local"
    ADMIN_PASSWORD: str = "Admin@Sentinel2026!"
    ANALYST_EMAIL: str = "analyst@sentinelai.local"
    ANALYST_PASSWORD: str = "Analyst@Sentinel2026!"
    VIEWER_EMAIL: str = "viewer@sentinelai.local"
    VIEWER_PASSWORD: str = "Viewer@Sentinel2026!"

    @field_validator("LLM_BASE_URL")
    @classmethod
    def normalize_base_url(cls, v: str) -> str:
        return (v or "").strip().rstrip("/")

    @field_validator("LLM_API_KEY", "LLM_MODEL", "LLM_PROVIDER")
    @classmethod
    def strip_strings(cls, v: str) -> str:
        return (v or "").strip()

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @property
    def is_llm_configured(self) -> bool:
        return bool(self.LLM_API_KEY and self.LLM_BASE_URL and self.LLM_MODEL)

    @property
    def masked_llm_key(self) -> str:
        if not self.LLM_API_KEY:
            return ""
        if len(self.LLM_API_KEY) <= 8:
            return "****"
        return f"{self.LLM_API_KEY[:4]}...{self.LLM_API_KEY[-4:]}"


@lru_cache()
def get_settings() -> Settings:
    settings = Settings()
    Path(settings.VECTOR_STORE_DIR).mkdir(parents=True, exist_ok=True)
    Path(settings.UPLOAD_DIR).mkdir(parents=True, exist_ok=True)
    return settings
