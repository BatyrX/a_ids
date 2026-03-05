# app/api/analyze.py
from fastapi import APIRouter, Depends, UploadFile, File
from sqlalchemy.orm import Session
from datetime import datetime
import json

from app.core.security import get_current_user
from app.core.database import get_db
from app.services.llm_service import analyze_with_llama
from app.utils.preprocess import parse_graylog_logs, aggregate_logs
from app.models.report import Report

router = APIRouter()

@router.post("/analyze/")
async def start_analysis(
    file: UploadFile = File(...),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    content = await file.read()
    raw_logs = json.loads(content)          # ← добавил импорт json ниже
    
    parsed = parse_graylog_logs(raw_logs)
    aggregated = aggregate_logs(parsed)
    
    result = analyze_with_llama(parsed, aggregated)
    
    # Сохраняем отчёт в базу
    report = Report(
        report_type="manual",
        data=result.dict(),                 # или result.model_dump() если Pydantic v2
        generated_at=datetime.utcnow()
    )
    db.add(report)
    db.commit()
    
    return {
        "status": "success",
        "total_events": result.total_events,
        "threat_level": result.threat_level,
        "llm_conclusion": result.llm_conclusion,
        "recommendations": result.recommendations,
        "report_id": report.id
    }