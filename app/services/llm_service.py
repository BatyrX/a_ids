# app/services/llm_service.py
import json
import os
import requests
from pydantic import BaseModel
from collections import defaultdict
from typing import List, Dict
from dotenv import load_dotenv
import warnings

warnings.filterwarnings("ignore", category=FutureWarning)

load_dotenv()

# ─── Настройки ───────────────────────────────────────────────────────────────
GROQ_API_KEY  = os.getenv("GROQ_API_KEY", "")
OLLAMA_HOST   = os.getenv("OLLAMA_HOST",  "http://127.0.0.1:11434")
OLLAMA_MODEL  = os.getenv("OLLAMA_MODEL", "llama3.2:3b")

# Groq модели Llama (быстрые, бесплатные)
GROQ_MODEL    = "llama-3.1-8b-instant"   # или "llama3-70b-8192" для лучшего качества


# ─── Модель результата ───────────────────────────────────────────────────────
class AnalysisResult(BaseModel):
    total_events: int
    attacks_by_type: dict
    top_sources: list
    threat_level: str
    llm_conclusion: str
    recommendations: list


# ─── Промпт ──────────────────────────────────────────────────────────────────
def _build_prompt(parsed_logs: list, aggregated: dict) -> str:
    # Groq лимит ~6000 TPM — берём топ-10 логов и топ-10 IP из агрегации
    top_ips = dict(sorted(aggregated.items(), key=lambda x: x[1]["total_events"], reverse=True)[:10])
    samples = json.dumps(parsed_logs[:10], ensure_ascii=False, separators=(',', ':'))
    agg_str = json.dumps(top_ips,          ensure_ascii=False, separators=(',', ':'))

    return f"""You are a MikroTik and Graylog IDS cybersecurity expert.
Respond ONLY with valid JSON. No explanations, no markdown, no code fences.

Aggregation by src_ip:
{agg_str}

Sample logs:
{samples}

Return exactly this JSON:
{{
  "total_events": <integer>,
  "attacks_by_type": {{
    "DDOS": <integer>, "botnet": <integer>, "http_flood": <integer>,
    "remote_access_brute": <integer>, "torrent_activity": <integer>,
    "suspicious_activity": <integer>, "nat_leak": <integer>, "normal": <integer>
  }},
  "top_sources": ["<ip> (<events> events, <syn> SYN, <bytes> bytes)"],
  "threat_level": "<Low|Medium|High|Critical>",
  "llm_conclusion": "<3-5 sentences in Russian>",
  "recommendations": ["<MikroTik RouterOS /ip firewall command>", "<command 2>"]
}}

Rules: DDOS=high SYN/UDP volume, botnet=repeated unusual ports, http_flood=many HTTP requests,
remote_access_brute=ports 22/3389/8291, torrent=ports 6881-6889, nat_leak=internal srcnat traffic.
Threat: Low<100, Medium 100-500, High 500-2000, Critical>2000.
ONLY JSON."""


# ─── Groq (облако, быстро) ───────────────────────────────────────────────────
def _call_groq(prompt: str) -> str:
    from groq import Groq
    client = Groq(api_key=GROQ_API_KEY)
    response = client.chat.completions.create(
        model=GROQ_MODEL,
        messages=[{"role": "user", "content": prompt}],
        temperature=0.2,
        max_tokens=2048,
        response_format={"type": "json_object"},  # JSON-mode
    )
    return response.choices[0].message.content.strip()


# ─── Ollama (локально) ───────────────────────────────────────────────────────
def _call_ollama(prompt: str) -> str:
    url = f"{OLLAMA_HOST}/api/generate"
    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.2, "num_predict": 2048, "num_ctx": 4096},
    }
    try:
        resp = requests.post(url, json=payload, timeout=300)
        resp.raise_for_status()
    except requests.exceptions.ConnectionError:
        raise RuntimeError(f"Ollama недоступна по {OLLAMA_HOST}. Запусти: ollama serve")
    except requests.exceptions.Timeout:
        raise RuntimeError("Ollama не ответила за 5 минут.")
    return resp.json().get("response", "").strip()


# ─── Парсинг JSON из ответа ──────────────────────────────────────────────────
def _parse_json(raw: str) -> dict:
    raw = raw.strip()
    if raw.startswith("```"):
        parts = raw.split("```")
        raw = parts[1] if len(parts) > 1 else parts[0]
        if raw.lower().startswith("json"):
            raw = raw[4:]
    raw = raw.strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError(f"Невалидный JSON от модели: {e}\nОтвет:\n{raw[:500]}")


# ─── Основная функция ────────────────────────────────────────────────────────
def analyze_with_llama(parsed_logs: list, aggregated: dict) -> AnalysisResult:
    prompt = _build_prompt(parsed_logs, aggregated)

    # Приоритет: Groq (если есть ключ) → Ollama (если запущена)
    if GROQ_API_KEY:
        print(f"[LLM] Используем Groq ({GROQ_MODEL}) — облако")
        raw = _call_groq(prompt)
    else:
        print(f"[LLM] Используем Ollama ({OLLAMA_MODEL}) — локально")
        raw = _call_ollama(prompt)

    return AnalysisResult(**_parse_json(raw))


# ─── Health-check ─────────────────────────────────────────────────────────────
def check_ollama_health() -> dict:
    try:
        resp = requests.get(f"{OLLAMA_HOST}/api/tags", timeout=5)
        resp.raise_for_status()
        models = [m["name"] for m in resp.json().get("models", [])]
        ready  = any(OLLAMA_MODEL in m for m in models)
        return {"status": "ok", "host": OLLAMA_HOST,
                "current_model": OLLAMA_MODEL, "available_models": models, "model_ready": ready}
    except Exception as e:
        return {"status": "error", "detail": str(e)}


# ─── Препроцессинг логов ──────────────────────────────────────────────────────
def parse_graylog_logs(raw_logs: List[Dict]) -> List[Dict]:
    parsed = []
    for log in raw_logs:
        entry = {
            "timestamp": log.get("@timestamp") or log.get("timestamp"),
            "src_ip":    log.get("src_ip")  or log.get("nf_src_address"),
            "dst_ip":    log.get("dst_ip")  or log.get("nf_dst_address"),
            "src_port":  int(log.get("src_port")  or log.get("nf_src_port")  or 0),
            "dst_port":  int(log.get("dst_port")  or log.get("nf_dst_port")  or 0),
            "proto":     log.get("proto") or log.get("nf_proto_name") or "unknown",
            "flags":     log.get("proto_flags") or "",
            "bytes":     int(log.get("nf_bytes")  or log.get("packet_len") or 0),
            "pkts":      int(log.get("nf_pkts")   or 1),
            "message":   str(log.get("message", ""))[:200],
        }
        parsed.append(entry)
    return parsed


def aggregate_logs(parsed_logs: List[Dict]) -> Dict:
    agg = defaultdict(lambda: {
        "count": 0, "bytes": 0, "pkts": 0, "syn_count": 0,
        "dst_ports": defaultdict(int), "protocols": set()
    })
    for e in parsed_logs:
        if not e.get("src_ip"):
            continue
        key = e["src_ip"]
        agg[key]["count"] += 1
        agg[key]["bytes"] += e["bytes"]
        agg[key]["pkts"]  += e["pkts"]
        if "SYN" in e.get("flags", ""):
            agg[key]["syn_count"] += 1
        agg[key]["dst_ports"][e["dst_port"]] += 1
        agg[key]["protocols"].add(e["proto"])

    result = {}
    for ip, data in agg.items():
        top_ports = dict(sorted(data["dst_ports"].items(), key=lambda x: x[1], reverse=True)[:5])
        result[ip] = {
            "total_events": data["count"],
            "total_bytes":  data["bytes"],
            "total_pkts":   data["pkts"],
            "syn_count":    data["syn_count"],
            "top_dst_ports": top_ports,
            "protocols":    list(data["protocols"]),
        }
    return result