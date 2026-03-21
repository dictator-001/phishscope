import os
import requests
from typing import Dict, Any
from utils.logger import get_logger

logger = get_logger(__name__)

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

def check_abuseipdb(ip: str) -> Dict[str, Any]:
    if not ABUSEIPDB_API_KEY:
        logger.warning("AbuseIPDB API key missing – skipping")
        return {}
    if not ip:
        return {}
        
    headers = {
        'Accept': 'application/json',
        'Key': ABUSEIPDB_API_KEY
    }
    params = {
        'ipAddress': ip,
        'maxAgeInDays': '90'
    }
    
    with requests.Session() as client:
        try:
            resp = client.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers=headers,
                params=params,
                timeout=10.0
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                return {
                    "abuse_score": data.get("abuseConfidenceScore"),
                    "reports": data.get("totalReports"),
                    "country": data.get("countryCode")
                }
        except Exception as e:
            logger.error(f"AbuseIPDB error: {e}")
            
    return {}
