from flask import Flask, render_template, request, jsonify
import os
import json

# Core Modules
from modules.domain_analysis import analyze_domain
from modules.ip_geolocation import get_ip_geo
from modules.url_reputation import gather_threat_intel
from modules.ssl_analyzer import analyze_ssl
from modules.subdomain_analyzer import analyze_subdomain
from modules.email_analyzer import analyze_email
from modules.redirect_analyzer import analyze_redirects
from modules.keyword_detector import analyze_keywords
from modules.risk_engine import analyze_risk

from api.schemas import ScanResponse
from reports.report_generator import generate_reports
from utils.validators import validate_url

app = Flask(__name__)
# Security: Removed overly broad CORS(app) to prevent cross-origin abuse if hosted internally

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.json
    url = data.get("url")
    email_content = data.get("email_content", None)

    if not url or not validate_url(url):
        return jsonify({"error": "Invalid URL format"}), 400

    try:
        dom = analyze_domain(url)
        ip = get_ip_geo(url)
        ti = gather_threat_intel(url, ip.ip)
        ssl_res = analyze_ssl(url)
        sub_res = analyze_subdomain(url)
        em_res = analyze_email(email_content)
        red = analyze_redirects(url)
        kw = analyze_keywords(url, email_content)
        
        risk = analyze_risk(
            domain_details=dom,
            ip_info=ip,
            ssl_analysis=ssl_res,
            subdomain_analysis=sub_res,
            email_analysis=em_res,
            threat_intel=ti,
            redirects=red,
            keywords=kw
        )
        combined_indicators = risk.reasoning
        
        response_data = ScanResponse(
            target_url=url,
            domain_details=dom,
            ip_info=ip,
            ssl_analysis=ssl_res,
            subdomain_analysis=sub_res,
            email_analysis=em_res,
            threat_intelligence=ti,
            redirects=red,
            keywords=kw,
            indicators=combined_indicators,
            risk=risk,
            report_formats={}
        )
        
        reports = generate_reports(response_data)
        
        # Pydantic v2 support
        out_dict = {}
        if hasattr(response_data, "model_dump"):
            out_dict = response_data.model_dump()
        else:
            out_dict = response_data.dict()
            
        out_dict["report_formats"] = reports
        return jsonify(out_dict)
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    # Security: Ensure debug=False for production readiness to prevent Werkzeug RCE vectors.
    app.run(host="0.0.0.0", port=5000, debug=False)
