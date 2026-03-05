from collections import defaultdict
from typing import List, Dict

def parse_graylog_logs(raw_logs: List[Dict]) -> List[Dict]:
    parsed = []
    for log in raw_logs:
        entry = {
            "timestamp": log.get("@timestamp") or log.get("timestamp"),
            "src_ip": log.get("src_ip") or log.get("nf_src_address"),
            "dst_ip": log.get("dst_ip") or log.get("nf_dst_address"),
            "src_port": int(log.get("src_port") or log.get("nf_src_port") or 0),
            "dst_port": int(log.get("dst_port") or log.get("nf_dst_port") or 0),
            "proto": log.get("proto") or log.get("nf_proto_name") or "unknown",
            "flags": log.get("proto_flags") or "",
            "bytes": int(log.get("nf_bytes") or log.get("packet_len") or 0),
            "pkts": int(log.get("nf_pkts") or 1),
            "message": str(log.get("message", ""))[:200],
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
        agg[key]["pkts"] += e["pkts"]
        if "SYN" in e.get("flags", "") or (e.get("nf_tcp_flags") and e["nf_tcp_flags"] & 2):
            agg[key]["syn_count"] += 1
        agg[key]["dst_ports"][e["dst_port"]] += 1
        agg[key]["protocols"].add(e["proto"])
    
    result = {}
    for ip, data in agg.items():
        top_ports = dict(sorted(data["dst_ports"].items(), key=lambda x: x[1], reverse=True)[:5])
        result[ip] = {
            "total_events": data["count"],
            "total_bytes": data["bytes"],
            "total_pkts": data["pkts"],
            "syn_count": data["syn_count"],
            "top_dst_ports": top_ports,
            "protocols": list(data["protocols"])
        }
    return result