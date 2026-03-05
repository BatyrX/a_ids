# app/api/reports.py
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.security import get_current_user
from app.models.report import Report
from datetime import datetime

router = APIRouter()

@router.get("/reports/hourly/")
async def get_hourly_reports(db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    reports = db.query(Report).filter(Report.report_type == "hourly").order_by(Report.generated_at.desc()).limit(10).all()
    return {"reports": reports}

@router.get("/reports/daily/")
async def get_daily_reports(db: Session = Depends(get_db), current_user=Depends(get_current_user)):
    reports = db.query(Report).filter(Report.report_type == "daily").order_by(Report.generated_at.desc()).limit(10).all()
    return {"reports": reports}