import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse
from api.schemas import SSLAnalysisResult
from utils.logger import get_logger

logger = get_logger(__name__)

FREE_CAS = ["Let's Encrypt", "ZeroSSL", "TrustAsia", "Cloudflare"]

def analyze_ssl(url: str) -> SSLAnalysisResult:
    domain = urlparse(url).hostname
    if not domain:
        return SSLAnalysisResult()

    context = ssl.create_default_context()
    context.check_hostname = False
    
    try:
        with socket.create_connection((domain, 443), timeout=5.0) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                
                # Issuer
                issuer = "Unknown"
                for item in cert.get('issuer', []):
                    for k, v in item:
                        if k == 'organizationName':
                            issuer = v
                        elif k == 'commonName' and issuer == "Unknown":
                            issuer = v
                
                # SANs
                san_list = []
                for k, v in cert.get('subjectAltName', []):
                    if k == 'DNS':
                        san_list.append(v)
                
                # Dates
                not_before = cert.get('notBefore')
                not_after = cert.get('notAfter')
                
                valid_from_dt = None
                valid_to_dt = None
                validity_days = None
                cert_age_days = None
                indicators = []
                
                if not_before:
                    valid_from_dt = datetime.strptime(not_before, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
                if not_after:
                    valid_to_dt = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
                    
                if valid_from_dt and valid_to_dt:
                    validity_days = (valid_to_dt - valid_from_dt).days
                    cert_age_days = (datetime.now(timezone.utc) - valid_from_dt).days
                    
                    if cert_age_days < 30:
                        indicators.append("Recently issued certificate")
                    if validity_days <= 90:
                        indicators.append("Short validity period")
                
                if any(free_ca in issuer for free_ca in FREE_CAS):
                    indicators.append(f"Free CA ({issuer})")
                
                return SSLAnalysisResult(
                    issuer=issuer,
                    valid_from=valid_from_dt.isoformat() if valid_from_dt else None,
                    valid_to=valid_to_dt.isoformat() if valid_to_dt else None,
                    validity_days=validity_days,
                    certificate_age_days=cert_age_days,
                    san_list=san_list,
                    indicators=indicators
                )
    except Exception as e:
        logger.debug(f"SSL analysis failed for {domain}: {e}")
        return SSLAnalysisResult()
