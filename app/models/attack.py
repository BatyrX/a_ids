from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, JSON
from datetime import datetime
from app.core.database import Base

class Attack(Base):
    __tablename__ = "attacks"
    id = Column(Integer, primary_key=True, index=True)
    log_id = Column(Integer, ForeignKey("logs.id"))
    type = Column(String)  # DDOS, brute, nat_leak и т.д.
    threat_level = Column(String)
    details = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)