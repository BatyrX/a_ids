from fastapi import APIRouter, UploadFile, File, Depends
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.security import get_current_user
from app.utils.preprocess import parse_graylog_logs
from app.models.log import Log
# from app.tasks.analyze_task import analyze_logs_task
import json

router = APIRouter()

@router.post("/logs/")
async def upload_logs(
    file: UploadFile = File(...),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    content = await file.read()
    raw_logs = json.loads(content)
    
    for raw in raw_logs:
        parsed = parse_graylog_logs([raw])[0]
        log = Log(**parsed, raw_json=raw)
        db.add(log)
    db.commit()
    
    # analyze_logs_task.delay()  # запускаем Celery
    return {"status": "ok", "uploaded": len(raw_logs)}