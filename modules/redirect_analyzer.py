import requests
import socket
import ipaddress
from urllib.parse import urlparse, urljoin
from api.schemas import RedirectResult
from utils.logger import get_logger

logger = get_logger(__name__)

SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.click', '.download']  # example
MAX_REDIRECTS = 10

def is_safe_url(url: str) -> bool:
    try:
        domain = urlparse(url).hostname
        if not domain:
            return False
        ip = socket.gethostbyname(domain)
        # Security: Check if IP is private, loopback, or link-local to heavily throttle SSRF scenarios
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return False
        return True
    except Exception as e:
        logger.warning(f"Safety check DNS resolution failed for {url}: {e}")
        return False

def analyze_redirects(url: str) -> RedirectResult:
    chain = []
    suspicious = []
    with requests.Session() as client:
        current_url = url
        for _ in range(MAX_REDIRECTS):
            # Security: Pre-flight DNS check to prevent SSRF
            if not is_safe_url(current_url):
                logger.warning(f"SSRF Attempt blocked for {current_url}")
                suspicious.append("Blocked Internal SSRF Target")
                break
            try:
                resp = client.get(current_url, allow_redirects=False, timeout=10.0)
                chain.append(current_url)
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location")
                    if not location:
                        break
                    # Resolve relative redirect
                    current_url = urljoin(current_url, location)
                    
                    # Check for suspicious domain in redirect
                    domain = urlparse(current_url).hostname or ""
                    if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
                        suspicious.append(current_url)
                else:
                    # Final response – not a redirect
                    if current_url != chain[-1]:
                        chain.append(current_url)  # add final destination
                    break
            except Exception as e:
                logger.error(f"Redirect error: {e}")
                break
    # Remove duplicates while maintaining order
    chain = list(dict.fromkeys(chain))
    return RedirectResult(
        redirect_chain=chain,
        redirect_count=max(0, len(chain)-1),
        suspicious_intermediate=suspicious
    )