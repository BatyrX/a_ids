# app/services/llm_service.py
import google.generativeai as genai
import json
import os
from pydantic import BaseModel
from datetime import datetime
from dotenv import load_dotenv
import warnings

# Игнорируем FutureWarning
warnings.filterwarnings("ignore", category=FutureWarning)

load_dotenv()

genai.configure(api_key=os.getenv("GEMINI_API_KEY"))

model = genai.GenerativeModel(
    model_name="gemini-1.5-flash-001", 
    generation_config={
        "temperature": 0.3,
        "response_mime_type": "application/json",
    }
)

class AnalysisResult(BaseModel):
    total_events: int
    attacks_by_type: dict
    top_sources: list
    threat_level: str
    llm_conclusion: str
    recommendations: list

def analyze_with_llama(parsed_logs: list, aggregated: dict):
    samples = json.dumps(parsed_logs[:50], ensure_ascii=False, indent=2)
    agg_str = json.dumps(aggregated, ensure_ascii=False, indent=2)
    
    prompt = f"""Ты — эксперт по кибербезопасности MikroTik и Graylog IDS.
Агрегация по src_ip:
{agg_str}

Примеры логов:
{samples}

Проанализируй и верни СТРОГО JSON без лишнего текста:
{{
  "total_events": int,
  "attacks_by_type": {{"DDOS": int, "botnet": int, "http_flood": int, "remote_access_brute": int, "torrent_activity": int, "suspicious_activity": int, "nat_leak": int, "normal": int}},
  "top_sources": ["ip1 (кол-во событий, SYN, байт)"],
  "threat_level": "Low|Medium|High|Critical",
  "llm_conclusion": "текстовый вывод на русском (3-5 предложений)",
  "recommendations": ["рекомендация1 на русском", "рекомендация2"]
}}

Классифицируй атаки: DDOS, botnet, http_flood, remote access (brute force), torrent activity, подозрительная активность, NAT-leak (внутренний трафик между подсетями через srcnat).
Уровень угрозы по количеству и типу.
Рекомендации — конкретные команды MikroTik для firewall."""

    response = model.generate_content(prompt)
    result_json = json.loads(response.text.strip())

    return AnalysisResult(**result_json)