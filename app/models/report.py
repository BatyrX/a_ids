from sqlalchemy import Column, Integer, String, DateTime, JSON
from datetime import datetime
from app.core.database import Base

class Report(Base):
    __tablename__ = "reports"
    id = Column(Integer, primary_key=True, index=True)
    report_type = Column(String)  # hourly / daily
    generated_at = Column(DateTime, default=datetime.utcnow)
    data = Column(JSON)           # полный JSON от LLM
    html_path = Column(String, nullable=True)