import email
import re
from typing import List
from api.schemas import EmailAnalysisResult
from utils.logger import get_logger

logger = get_logger(__name__)

URL_REGEX = re.compile(r'https?://[^\s<>"\'{}|\\^`]+')

def extract_urls(text: str) -> List[str]:
    return list(set(URL_REGEX.findall(text)))

def analyze_email(email_content: str) -> EmailAnalysisResult:
    if not email_content:
        return EmailAnalysisResult()
    
    try:
        msg = email.message_from_string(email_content)
        
        sender = msg.get('From', '')
        reply_to = msg.get('Reply-To', '')
        return_path = msg.get('Return-Path', '')
        received = msg.get_all('Received', [])
        
        indicators = []
        
        # Simple string-mismatch logic for demonstration
        if reply_to and sender and reply_to not in sender and sender not in reply_to:
            indicators.append("Reply-To mismatch detected")
            
        if return_path and sender and return_path not in sender and sender not in return_path:
            indicators.append("Suspicious return-path domain")
            
        if len(received) >= 4:
            indicators.append("Multiple relay hops detected")
            
        # Also, check the body for URLs
        body_text = email_content
        if msg.is_multipart():
            parts = []
            for part in msg.walk():
                if part.get_content_type() == 'text/plain':
                    parts.append(part.get_payload(decode=True).decode(errors='ignore'))
            body_text = " ".join(parts)
            
        extracted_urls = extract_urls(body_text)
        
        return EmailAnalysisResult(
            sender_from=str(sender).strip(),
            reply_to=str(reply_to).strip(),
            return_path=str(return_path).strip(),
            received_chain=[str(r).strip() for r in received][:3],
            extracted_urls=extracted_urls,
            ioc_count=len(extracted_urls),
            indicators=indicators
        )
    except Exception as e:
        logger.error(f"Email analysis error: {e}")
        extracted_urls = extract_urls(email_content)
        return EmailAnalysisResult(
            extracted_urls=extracted_urls,
            ioc_count=len(extracted_urls)
        )
