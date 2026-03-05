from pydantic import BaseModel
from datetime import datetime

class LogUpload(BaseModel):
    message: str