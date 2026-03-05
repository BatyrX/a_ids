from sqlalchemy import Column, Integer, String, DateTime, JSON
from datetime import datetime
from app.core.database import Base

class Log(Base):
    __tablename__ = "logs"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, index=True)
    src_ip = Column(String, index=True)
    dst_ip = Column(String, index=True)
    src_port = Column(Integer)
    dst_port = Column(Integer)
    proto = Column(String)
    flags = Column(String)
    bytes = Column(Integer)
    pkts = Column(Integer)
    raw_json = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)