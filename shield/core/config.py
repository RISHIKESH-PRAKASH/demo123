import os
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    DB_PATH: str = os.getenv("SHIELD_DB_PATH", "shield.db")
    MAX_RISK_THRESHOLD: int = int(os.getenv("SHIELD_MAX_RISK", "70"))
    LOG_LEVEL: str = os.getenv("SHIELD_LOG_LEVEL", "INFO")
    MODEL_DIR: str = os.getenv("SHIELD_MODEL_DIR", "shield/models/artifacts")
    WINDOW_SIZE_SECONDS: int = 60

settings = Settings()
