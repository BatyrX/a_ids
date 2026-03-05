# AI IDS Full — MikroTik + Graylog + LLM Meta

## Запуск (3 окна терминала)

1. Redis: `redis-server`
2. API: `uvicorn app.main:app --reload --port 8000`
3. Worker: `celery -A app.tasks.celery_app worker --loglevel=info`
4. Beat: `celery -A app.tasks.celery_app beat --loglevel=info`

Swagger: http://127.0.0.1:8000/docs
Авторизация: Bearer token (логин admin / admin123)

Загружай свои JSON через POST /api/logs/