import tldextract
from api.schemas import SubdomainResult
from utils.logger import get_logger

logger = get_logger(__name__)

TARGET_BRANDS = ["google", "paypal", "microsoft", "amazon", "facebook", "apple", "bank", "netflix", "chase", "wells"]

def analyze_subdomain(url: str) -> SubdomainResult:
    ext = tldextract.extract(url)
    subdomain = ext.subdomain
    base_domain = f"{ext.domain}.{ext.suffix}"
    
    indicators = []
    subdomain_depth = 0
    
    if subdomain:
        parts = subdomain.split('.')
        subdomain_depth = len(parts)
        if subdomain_depth >= 3:
            indicators.append("Deep subdomain nesting")
        
        lower_sub = subdomain.lower()
        for brand in TARGET_BRANDS:
            if brand in lower_sub:
                indicators.append(f"Brand impersonation: {brand}")
                
    return SubdomainResult(
        subdomain=subdomain,
        base_domain=base_domain,
        subdomain_depth=subdomain_depth,
        indicators=indicators
    )
