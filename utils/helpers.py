# Placeholder for any helper functions (e.g., domain extraction)
from tldextract import extract

def extract_domain(url: str) -> str:
    ext = extract(url)
    return f"{ext.domain}.{ext.suffix}"