from api.schemas import (
    DomainAgeResult, IPGeoResult, SSLAnalysisResult, 
    SubdomainResult, EmailAnalysisResult, ThreatIntelResult, 
    RedirectResult, KeywordResult, RiskScoreResult
)

# Severity mappings (weight 0 to 40)
INDICATOR_SEVERITY = {
    # SSL
    "Recently issued certificate": 15,
    "Short validity period": 10,
    "Free CA": 5,
    
    # Subdomain
    "Deep subdomain nesting": 15,
    "Brand impersonation": 30,
    
    # Email
    "Reply-To mismatch detected": 25,
    "Suspicious return-path domain": 20,
    "Multiple relay hops detected": 10,
    
    # Domain / Rep / Geo
    "Newly registered domain": 20,
    "Blacklisted on Threat Intel": 35,
    "High AbuseIPDB Score": 20,
    "Suspicious Geographic Region": 10,
    
    # Redirect
    "High redirect count": 10,
    "Suspicious intermediary": 15,
    
    # Keywords
    "High Keyword Risk": 15
}

def analyze_risk(
    domain_details: DomainAgeResult,
    ip_info: IPGeoResult,
    ssl_analysis: SSLAnalysisResult,
    subdomain_analysis: SubdomainResult,
    email_analysis: EmailAnalysisResult,
    threat_intel: ThreatIntelResult,
    redirects: RedirectResult,
    keywords: KeywordResult
) -> RiskScoreResult:
    
    indicators = []
    
    # Aggregate indicators
    if ssl_analysis.indicators:
        indicators.extend(ssl_analysis.indicators)
        
    if subdomain_analysis.indicators:
        indicators.extend(subdomain_analysis.indicators)
        
    if email_analysis.indicators:
        indicators.extend(email_analysis.indicators)
        
    # Synthesize other indicators
    if domain_details.age_days is not None and domain_details.age_days < 30:
        indicators.append("Newly registered domain")
        
    total_blacklists = (threat_intel.virustotal_detections or 0) + (threat_intel.urlvoid_detections or 0)
    if total_blacklists > 0 or threat_intel.phishtank_found or threat_intel.openphish_found:
        indicators.append("Blacklisted on Threat Intel")
        
    if threat_intel.abuseipdb_score and threat_intel.abuseipdb_score > 50:
        indicators.append("High AbuseIPDB Score")
        
    if ip_info.risk_region:
        indicators.append("Suspicious Geographic Region")
        
    if redirects.redirect_count > 3:
        indicators.append("High redirect count")
        
    if redirects.suspicious_intermediate:
        indicators.append("Suspicious intermediary")
        
    if keywords.risk_score >= 10:
        indicators.append("High Keyword Risk")
        
    # Compute Score
    score = 0
    reasoning = []
    
    for ind in indicators:
        matched_weight = 5 # default minor weight
        for key, w in INDICATOR_SEVERITY.items():
            if key in ind:
                matched_weight = w
                break
        
        score += matched_weight
        reasoning.append(ind)
        
    score = min(score, 100)
    
    # Confidence based on intelligence depth
    conf_points = 0
    total_points = 6
    if threat_intel.virustotal_detections is not None: conf_points += 1
    if ssl_analysis.issuer: conf_points += 1
    if domain_details.age_days is not None: conf_points += 1
    if ip_info.ip: conf_points += 1
    if subdomain_analysis.base_domain: conf_points += 1
    if email_analysis.sender_from: conf_points += 1
    
    confidence = round(conf_points / total_points, 2)
    
    # Increase confidence slightly if we have multiple strong signals
    if score > 60:
        confidence = min(confidence + 0.1, 1.0)
        
    if score <= 30:
        classification = "LOW RISK"
    elif score <= 60:
        classification = "SUSPICIOUS"
    else:
        classification = "HIGH RISK"
        
    return RiskScoreResult(
        score=score,
        classification=classification,
        confidence=confidence,
        reasoning=reasoning
    )