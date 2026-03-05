from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    DATABASE_URL: str
    GROQ_API_KEY: str
    SECRET_KEY: str
    ALGORITHM: str
    REDIS_URL: str

    class Config:
        env_file = ".env"

settings = Settings()