import json
import csv
import io
from typing import Dict, Any
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from api.schemas import ScanResponse

def generate_reports(response_data: ScanResponse) -> Dict[str, Any]:
    # Exact Output schema JSON build
    data = {
        "target_url": response_data.target_url,
        "domain_info": response_data.domain_details.dict(),
        "ip_info": response_data.ip_info.dict(),
        "ssl_analysis": response_data.ssl_analysis.dict(),
        "subdomain_analysis": response_data.subdomain_analysis.dict(),
        "email_analysis": response_data.email_analysis.dict(),
        "threat_intelligence": response_data.threat_intelligence.dict(),
        "indicators": response_data.indicators,
        "risk_score": response_data.risk.score,
        "classification": response_data.risk.classification,
        "confidence": response_data.risk.confidence,
        "reasoning": response_data.risk.reasoning
    }
    
    json_report = json.dumps(data, indent=2, default=str)
    
    # CSV report
    csv_output = io.StringIO()
    writer = csv.writer(csv_output)
    headers = ["url", "domain_age_days", "ip_country", "vt_detections", "abuseipdb_score", "risk_score", "classification"]
    row = [
        response_data.target_url,
        response_data.domain_details.age_days,
        response_data.ip_info.country,
        response_data.threat_intelligence.virustotal_detections,
        response_data.threat_intelligence.abuseipdb_score,
        response_data.risk.score,
        response_data.risk.classification
    ]
    writer.writerow(headers)
    writer.writerow(row)
    csv_report = csv_output.getvalue()
    
    # Terminal UI output using Rich 
    console = Console()
    with console.capture() as capture:
        console.print(Panel(f"[bold blue]PhishScope SOC-Grade Analysis Report[/bold blue]\n[cyan]Target:[/cyan] {response_data.target_url}", box=box.ROUNDED))
        
        # Threat Intel Table
        table_ti = Table(title="Threat Intelligence Expansion", box=box.MINIMAL, expand=True)
        table_ti.add_column("Source", style="bold")
        table_ti.add_column("Score / Status")
        table_ti.add_row("VirusTotal", f"{response_data.threat_intelligence.virustotal_detections}/{response_data.threat_intelligence.virustotal_total}" if response_data.threat_intelligence.virustotal_detections is not None else "N/A")
        table_ti.add_row("URLVoid", str(response_data.threat_intelligence.urlvoid_detections) if response_data.threat_intelligence.urlvoid_detections is not None else "N/A")
        table_ti.add_row("AbuseIPDB", f"Score: {response_data.threat_intelligence.abuseipdb_score} (Reports: {response_data.threat_intelligence.abuseipdb_reports})" if response_data.threat_intelligence.abuseipdb_score is not None else "N/A")
        table_ti.add_row("PhishTank", "Found" if response_data.threat_intelligence.phishtank_found else "Clean")
        table_ti.add_row("OpenPhish", "Found" if response_data.threat_intelligence.openphish_found else "Clean")
        console.print(table_ti)
        
        # SSL Analysis
        if response_data.ssl_analysis.issuer:
            table_ssl = Table(title="SSL/TLS Certificate Analysis", box=box.MINIMAL, expand=True)
            table_ssl.add_column("Property", style="bold")
            table_ssl.add_column("Value")
            table_ssl.add_row("Issuer", str(response_data.ssl_analysis.issuer))
            table_ssl.add_row("Valid From", str(response_data.ssl_analysis.valid_from))
            table_ssl.add_row("Valid To", str(response_data.ssl_analysis.valid_to))
            table_ssl.add_row("Age (Days)", str(response_data.ssl_analysis.certificate_age_days))
            console.print(table_ssl)
        
        # Subdomains
        table_sub = Table(title="Subdomain Analysis", box=box.MINIMAL, expand=True)
        table_sub.add_column("Base Domain", style="bold")
        table_sub.add_column("Depth")
        table_sub.add_row(str(response_data.subdomain_analysis.base_domain), str(response_data.subdomain_analysis.subdomain_depth))
        console.print(table_sub)

        # Email Headers
        if response_data.email_analysis.sender_from:
            table_email = Table(title="Email Header Analysis", box=box.MINIMAL, expand=True)
            table_email.add_column("Property", style="bold")
            table_email.add_column("Value")
            table_email.add_row("From", response_data.email_analysis.sender_from)
            table_email.add_row("Reply-To", response_data.email_analysis.reply_to)
            table_email.add_row("Return-Path", response_data.email_analysis.return_path)
            console.print(table_email)
        
        # Indicators Check
        console.print(f"\n[bold]Heuristic Indicators Triggered:[/bold] {', '.join(response_data.indicators) if response_data.indicators else 'None'}")
        
        risk_color = "green" if response_data.risk.score <= 30 else "yellow" if response_data.risk.score <= 60 else "red"
        console.print(Panel(f"[bold]Risk Score:[/bold] [{risk_color}]{response_data.risk.score}/100[/{risk_color}]\n[bold]Classification:[/bold] [{risk_color}]{response_data.risk.classification}[/{risk_color}]\n[bold]Confidence:[/bold] {response_data.risk.confidence*100:.0f}%", border_style=risk_color, title="Final Decision"))
    
    text_report = capture.get()
    
    return {
        "json": json_report,
        "csv": csv_report,
        "text": text_report
    }