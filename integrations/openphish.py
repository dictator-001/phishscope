import requests
from utils.logger import get_logger

logger = get_logger(__name__)

def check_openphish(url: str) -> bool:
    # OpenPhish offers a community feed (txt file) we could download and parse.
    # To keep it passive and lightweight, we could fetch the text file list exactly once,
    # but downloading 5MB every scan is bad. We'll do a simple GET and check.
    # This checks the public feed. For a real SOC, we'd cache this or use a Database.
    
    try:
        # Security: Use streaming to prevent DoS via uncontrollable memory consumption
        with requests.get("https://openphish.com/feed.txt", timeout=10.0, stream=True) as resp:
            if resp.status_code == 200:
                for line in resp.iter_lines(decode_unicode=True):
                    if not line:
                        continue
                    if url.strip() == line.strip():
                        return True
    except Exception as e:
        logger.debug(f"OpenPhish error: {e}")
        
    return False
