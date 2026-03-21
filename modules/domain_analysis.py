import whois
import tldextract
from datetime import datetime, timezone
from api.schemas import DomainAgeResult
from utils.logger import get_logger

logger = get_logger(__name__)

def analyze_domain(url: str) -> DomainAgeResult:
    ext = tldextract.extract(url)
    domain = f"{ext.domain}.{ext.suffix}"
    try:
        # Run whois synchronously
        w = whois.whois(domain)
        
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        expiration = w.expiration_date
        if isinstance(expiration, list):
            expiration = expiration[0]
        
        # Calculate age
        age_days = None
        if creation:
            if isinstance(creation, str):
                creation = datetime.fromisoformat(creation.replace('Z', '+00:00'))
            if not creation.tzinfo:
                creation = creation.replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            age_days = (now - creation).days
        
        return DomainAgeResult(
            domain=domain,
            creation_date=str(creation) if creation else None,
            expiration_date=str(expiration) if expiration else None,
            registrar=w.registrar,
            age_days=age_days
        )
    except Exception as e:
        logger.error(f"WHOIS lookup failed for {domain}: {e}")
        return DomainAgeResult(domain=domain)