from fastapi import FastAPI, Request, UploadFile, File, Depends
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
import pandas as pd
import json
from datetime import datetime
import os

from app.core.database import get_db, engine, Base
from app.core.security import get_current_user
from app.api import auth, logs, analyze, reports   # твои существующие роутеры
from app.services.llm_service import analyze_with_llama
from app.utils.preprocess import parse_graylog_logs, aggregate_logs
from app.models.report import Report

Base.metadata.create_all(bind=engine)

app = FastAPI(title="AI IDS Web")

templates = Jinja2Templates(directory="templates")

# Главная страница
@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

# Загрузка + анализ
@app.post("/upload", response_class=HTMLResponse)
async def upload_file(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    content = await file.read()
    raw_logs = json.loads(content)
    
    parsed = parse_graylog_logs(raw_logs)
    aggregated = aggregate_logs(parsed)
    
    result = analyze_with_llama(parsed, aggregated)
    
    # Сохраняем в БД
    report = Report(
        report_type="web",
        data=result.dict(),
        generated_at=datetime.utcnow()
    )
    db.add(report)
    db.commit()
    
    return templates.TemplateResponse("report.html", {
        "request": request,
        "result": result,
        "report_id": report.id
    })

# Скачивание Excel
@app.get("/download/{report_id}")
async def download_excel(report_id: int, db: Session = Depends(get_db)):
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        return {"error": "Отчёт не найден"}
    
    data = report.data
    df = pd.DataFrame({
        "Тип атаки": list(data["attacks_by_type"].keys()),
        "Количество": list(data["attacks_by_type"].values()),
        "Уровень угрозы": [data["threat_level"]] * len(data["attacks_by_type"]),
        "Вывод ИИ": [data["llm_conclusion"]] * len(data["attacks_by_type"]),
    })
    
    filename = f"report_{report_id}.xlsx"
    df.to_excel(filename, index=False)
    
    return FileResponse(filename, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename=filename)

# Подключаем остальные API
app.include_router(auth.router, prefix="/api/auth")
app.include_router(logs.router, prefix="/api")
app.include_router(analyze.router, prefix="/api")
app.include_router(reports.router, prefix="/api")