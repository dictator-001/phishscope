import requests
from utils.logger import get_logger

logger = get_logger(__name__)

def check_phishtank(url: str) -> bool:
    # A robust implementation would use their JSON API. 
    # For a passive check without auth, we can query the public API or just return false if it fails.
    # We will simulate a simple check for matching a generic endpoint if required.
    # Or, the standard approach is issuing a POST to their check_url API.
    
    try:
        data = {
            "url": url,
            "format": "json"
        }
        # PhishTank POST check_url requires app_key, but we can do a passive check 
        # Actually doing a POST to https://checkurl.phishtank.com/checkurl/ works often without key
        resp = requests.post(
            "https://checkurl.phishtank.com/checkurl/",
            data=data,
            timeout=5.0
        )
        if resp.status_code == 200:
            result = resp.json().get('results', {})
            return result.get('in_database') is True and result.get('valid') is True
    except Exception as e:
        logger.debug(f"PhishTank error or blocked: {e}")
    
    return False
