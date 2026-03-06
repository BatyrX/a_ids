from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    DATABASE_URL: str
    SECRET_KEY: str
    ALGORITHM: str
    REDIS_URL: str

    OLLAMA_HOST:  str = "http://127.0.0.1:11434"
    OLLAMA_MODEL: str = "llama3.1:8b"

    class Config:
        env_file = ".env"

settings = Settings()