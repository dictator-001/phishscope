import re
from typing import List
from api.schemas import KeywordResult
from utils.logger import get_logger

logger = get_logger(__name__)

# List of common phishing keywords
PHISHING_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "bank",
    "password", "confirm", "authenticate", "billing", "signin",
    "webscr", "paypal", "appleid", "outlook", "office365"
]

# Obfuscation patterns (e.g., l0gin, vеrify with Cyrillic)
OBFUSCATION_PATTERNS = [
    r'[0-9]',                 # digits in place of letters
    r'[а-яА-Я]',              # Cyrillic characters
    r'[\\/_.-]{2,}'           # excessive separators
]

def analyze_keywords(url: str, email_content: str = None) -> KeywordResult:
    text = url.lower()
    if email_content:
        text += " " + email_content.lower()
    
    found = []
    for kw in PHISHING_KEYWORDS:
        if kw in text:
            found.append(kw)
    
    # Check for obfuscation patterns
    obfuscation_score = 0
    for pattern in OBFUSCATION_PATTERNS:
        if re.search(pattern, text):
            obfuscation_score += 1
    
    # Simple risk score based on keyword count and obfuscation
    keyword_score = min(len(found) * 3, 12)  # max 12 from keywords
    obfuscation_extra = min(obfuscation_score, 3)  # max 3 from obfuscation
    total = keyword_score + obfuscation_extra
    
    return KeywordResult(
        found_keywords=found,
        count=len(found),
        risk_score=min(total, 15)  # cap at 15
    )