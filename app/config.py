from functools import lru_cache
from typing import Optional

from pydantic import BaseModel


class Settings(BaseModel):
    app_name: str = "CRQ Modelling MVP"
    app_env: str = "development"
    app_version: str = "0.1.0"
    openai_api_key: Optional[str] = None

    @property
    def APP_VERSION(self) -> str:  # noqa: N802
        return self.app_version


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    # For the MVP we keep this simple; later this can be wired to .env.
    return Settings()


settings = get_settings()

