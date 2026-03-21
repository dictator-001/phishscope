import socket
import requests
import os
from api.schemas import IPGeoResult
from utils.logger import get_logger

logger = get_logger(__name__)

# Optional offline GeoIP
try:
    import geoip2.database
    GEOIP_READER = geoip2.database.Reader(os.getenv("GEOIP_DB_PATH")) if os.getenv("GEOIP_DB_PATH") else None
except ImportError:
    GEOIP_READER = None

def resolve_domain(url: str) -> str:
    from urllib.parse import urlparse
    domain = urlparse(url).hostname
    if not domain:
        return None
    try:
        ip = socket.gethostbyname(domain)
        return ip
    except Exception as e:
        logger.error(f"DNS resolution failed for {domain}: {e}")
        return None

def get_ip_geo(url: str) -> IPGeoResult:
    ip = resolve_domain(url)
    if not ip:
        return IPGeoResult()
    
    country = isp = asn = None
    risk_region = False
    
    # Try offline GeoIP first
    if GEOIP_READER:
        try:
            response = GEOIP_READER.city(ip)
            country = response.country.name
            isp = response.traits.isp
            asn = f"AS{response.traits.autonomous_system_number}"
            # High-risk countries (example)
            if country in ["Russia", "China", "Iran", "North Korea"]:
                risk_region = True
        except Exception:
            pass
    
    if not country:
        # Security: Fallback to secure ipapi.co via HTTPS
        try:
            resp = requests.get(f"https://ipapi.co/{ip}/json/", headers={'User-Agent': 'PhishScope'}, timeout=5.0)
            if resp.status_code == 200 and "error" not in resp.json():
                data = resp.json()
                country = data.get("country_name")
                isp = data.get("org")
                asn = data.get("asn")
                if country in ["Russia", "China", "Iran", "North Korea"]:
                    risk_region = True
        except Exception as e:
            logger.error(f"IP geolocation API error: {e}")
    
    return IPGeoResult(
        ip=ip,
        country=country,
        isp=isp,
        asn=asn,
        risk_region=risk_region
    )