from urllib.parse import urlparse
import re

def validate_url(url: str) -> bool:
    """Basic URL validation – checks scheme and netloc."""
    try:
        parsed = urlparse(url)
        return all([parsed.scheme in ('http', 'https'), parsed.netloc])
    except Exception:
        return False