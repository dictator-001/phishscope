from pydantic import BaseModel, HttpUrl
from typing import Optional, List, Dict, Any

class ScanRequest(BaseModel):
    url: HttpUrl
    email_content: Optional[str] = None

class DomainAgeResult(BaseModel):
    domain: str
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    registrar: Optional[str] = None
    age_days: Optional[int] = None

class IPGeoResult(BaseModel):
    ip: Optional[str] = None
    country: Optional[str] = None
    isp: Optional[str] = None
    asn: Optional[str] = None
    risk_region: bool = False

class KeywordResult(BaseModel):
    found_keywords: List[str] = []
    count: int = 0
    risk_score: int = 0

class RedirectResult(BaseModel):
    redirect_chain: List[str] = []
    redirect_count: int = 0
    suspicious_intermediate: List[str] = []

class SSLAnalysisResult(BaseModel):
    issuer: Optional[str] = None
    valid_from: Optional[str] = None
    valid_to: Optional[str] = None
    validity_days: Optional[int] = None
    certificate_age_days: Optional[int] = None
    san_list: List[str] = []
    indicators: List[str] = []

class SubdomainResult(BaseModel):
    subdomain: Optional[str] = None
    base_domain: Optional[str] = None
    subdomain_depth: int = 0
    indicators: List[str] = []

class EmailAnalysisResult(BaseModel):
    sender_from: Optional[str] = None
    reply_to: Optional[str] = None
    return_path: Optional[str] = None
    received_chain: List[str] = []
    extracted_urls: List[str] = []
    ioc_count: int = 0
    indicators: List[str] = []

class ThreatIntelResult(BaseModel):
    virustotal_detections: Optional[int] = None
    virustotal_total: Optional[int] = None
    urlvoid_detections: Optional[int] = None
    abuseipdb_score: Optional[int] = None
    abuseipdb_reports: Optional[int] = None
    abuseipdb_country: Optional[str] = None
    phishtank_found: bool = False
    openphish_found: bool = False

class RiskScoreResult(BaseModel):
    score: int   # 0-100
    classification: str   # Low Risk, Suspicious, High Risk
    confidence: float     # 0-1
    reasoning: List[str] = []

class ScanResponse(BaseModel):
    target_url: str
    domain_details: DomainAgeResult
    ip_info: IPGeoResult
    ssl_analysis: SSLAnalysisResult
    subdomain_analysis: SubdomainResult
    email_analysis: EmailAnalysisResult
    threat_intelligence: ThreatIntelResult
    redirects: RedirectResult
    keywords: KeywordResult
    indicators: List[str] = []
    risk: RiskScoreResult
    report_formats: Dict[str, Any]