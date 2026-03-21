import os
import requests
import time
from urllib.parse import urlparse
from typing import Dict, Any
from api.schemas import ThreatIntelResult
from utils.logger import get_logger

from integrations.abuseipdb import check_abuseipdb
from integrations.phishtank import check_phishtank
from integrations.openphish import check_openphish

logger = get_logger(__name__)
VT_API_KEY = os.getenv("VT_API_KEY")
URLVOID_API_KEY = os.getenv("URLVOID_API_KEY")

def check_virustotal(url: str) -> Dict[str, Any]:
    if not VT_API_KEY:
        logger.warning("VirusTotal API key missing – skipping")
        return {"detections": None, "total": None}
    headers = {"x-apikey": VT_API_KEY}
    with requests.Session() as client:
        try:
            resp = client.post(
                "https://www.virustotal.com/api/v3/urls",
                data={"url": url},
                headers=headers,
                timeout=10.0
            )
            if resp.status_code == 200:
                data = resp.json()
                scan_id = data["data"]["id"]
                time.sleep(2)
                report = client.get(
                    f"https://www.virustotal.com/api/v3/analyses/{scan_id}",
                    headers=headers,
                    timeout=10.0
                )
                if report.status_code == 200:
                    stats = report.json()["data"]["attributes"]["stats"]
                    return {
                        "detections": stats["malicious"],
                        "total": sum(stats.values())
                    }
        except Exception as e:
            logger.error(f"VirusTotal error: {e}")
    return {"detections": None, "total": None}

def check_urlvoid(url: str) -> int:
    if not URLVOID_API_KEY:
        logger.warning("URLVoid API key missing – skipping")
        return 0
    with requests.Session() as client:
        try:
            resp = client.get(
                "https://api.urlvoid.com/v2/scan/",
                params={"url": url, "apikey": URLVOID_API_KEY},
                timeout=10.0
            )
            if resp.status_code == 200:
                data = resp.json()
                return data.get("detections", 0)
        except Exception as e:
            logger.error(f"URLVoid error: {e}")
    return 0

def strip_query(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

def gather_threat_intel(url: str, ip: str) -> ThreatIntelResult:
    # Security: Strip sensitive query parameters before submitting to external APIs
    safe_url = strip_query(url)
    
    vt_result = check_virustotal(safe_url)
    uv_detections = check_urlvoid(safe_url)
    
    abuse_res = check_abuseipdb(ip) if ip else {}
    pt_found = check_phishtank(safe_url)
    op_found = check_openphish(safe_url)
    
    return ThreatIntelResult(
        virustotal_detections=vt_result.get("detections"),
        virustotal_total=vt_result.get("total"),
        urlvoid_detections=uv_detections,
        abuseipdb_score=abuse_res.get("abuse_score"),
        abuseipdb_reports=abuse_res.get("reports"),
        abuseipdb_country=abuse_res.get("country"),
        phishtank_found=pt_found,
        openphish_found=op_found
    )