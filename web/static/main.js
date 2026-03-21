document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('scan-form');
    const urlInput = document.getElementById('url-input');
    const emailInput = document.getElementById('email-input');
    const toggleBtn = document.getElementById('advanced-toggle');
    const loading = document.getElementById('loading');
    const resultsPanel = document.getElementById('results-panel');
    
    // Toggle Email Input
    toggleBtn.addEventListener('click', () => {
        emailInput.classList.toggle('hidden');
        if (emailInput.classList.contains('hidden')) {
            toggleBtn.innerHTML = '<span>+ Optional Email Content</span>';
            emailInput.value = '';
        } else {
            toggleBtn.innerHTML = '<span>- Hide Email Content</span>';
        }
    });

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const url = urlInput.value.trim();
        const email = emailInput.value.trim();
        
        if (!url) return;

        // UI Transition
        resultsPanel.classList.add('hidden');
        loading.classList.remove('hidden');

        try {
            const response = await fetch('/api/scan', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    url: url,
                    email_content: email ? email : null
                })
            });

            const data = await response.json();
            
            if (!response.ok) {
                alert(`Error: ${data.error || 'Failed to scan URL'}`);
                loading.classList.add('hidden');
                return;
            }

            populateResults(data);
            
            // Show results
            loading.classList.add('hidden');
            resultsPanel.classList.remove('hidden');
            
            // Scroll to results softly
            resultsPanel.scrollIntoView({ behavior: 'smooth' });
            
        } catch (error) {
            alert('A network error occurred: ' + error.message);
            loading.classList.add('hidden');
        }
    });

    function populateResults(data) {
        // Basic Risk Dial
        const riskScore = data.risk?.score || 0;
        const riskLevel = data.risk?.level || 'Unknown';
        
        document.getElementById('target-url-display').textContent = data.target_url;
        document.getElementById('risk-score').textContent = riskScore.toFixed(0);
        document.getElementById('risk-level').textContent = riskLevel;
        document.getElementById('risk-reasoning').textContent = Array.isArray(data.risk?.reasons) ? data.risk.reasons.join(' | ') : 'No specific reasons identified.';
        
        // Update Dial CSS stroke offset
        // 251.2 is the max circumference (stroke-dasharray)
        const offset = Math.max(0, 251.2 - (251.2 * (riskScore / 100)));
        const dialFill = document.getElementById('dial-fill');
        dialFill.style.strokeDashoffset = offset;
        
        // Color based on level
        let color = 'var(--accent-cyan)';
        if (riskScore >= 75) color = 'var(--danger)';
        else if (riskScore >= 40) color = 'var(--warning)';
        else if (riskScore > 0) color = 'var(--warning)';
        if (riskScore === 0 && riskLevel !== 'Unknown') color = 'var(--success)';
        
        dialFill.style.stroke = color;
        document.getElementById('risk-score').style.color = color;

        // Modules
        const vtDet = data.threat_intelligence?.virustotal_detections;
        const vtTot = data.threat_intelligence?.virustotal_total;
        document.getElementById('rep-vt').textContent = (vtDet != null) ? (vtDet > 0 ? `${vtDet}/${vtTot} DETECTS` : 'CLEAN') : 'NO DATA';
        
        const uvDet = data.threat_intelligence?.urlvoid_detections;
        document.getElementById('rep-urlvoid').textContent = (uvDet != null) ? (uvDet > 0 ? `${uvDet} DETECTS` : 'CLEAN') : 'NOT AVAILABLE';
        
        document.getElementById('rep-abuse').textContent = data.threat_intelligence?.abuseipdb_score != null ? `SCORE: ${data.threat_intelligence.abuseipdb_score}` : 'NOT AVAILABLE';
        
        const isListed = (data.threat_intelligence?.phishtank_found || data.threat_intelligence?.openphish_found);
        document.getElementById('rep-feeds').textContent = isListed ? 'LISTED' : 'NOT LISTED';
        
        let tiVerdict = "<strong>Threat Intel Verdict:</strong>";
        if ((vtDet > 0) || (uvDet > 0) || isListed || (data.threat_intelligence?.abuseipdb_score > 0)) {
            tiVerdict += "<span style='color: var(--danger);'>Detections found in threat feeds!</span>";
        } else {
            tiVerdict += "No known detections → does NOT guarantee safety<br>Heuristic analysis required";
        }
        const tiAssessment = document.getElementById('ti-assessment');
        if (tiAssessment) tiAssessment.innerHTML = tiVerdict;

        // SSL
        document.getElementById('ssl-issuer').textContent = data.ssl_analysis?.issuer || 'N/A';
        document.getElementById('ssl-age').textContent = data.ssl_analysis?.certificate_age_days ?? 'N/A';
        document.getElementById('ssl-to').textContent = data.ssl_analysis?.valid_to ? data.ssl_analysis.valid_to.substring(0, 10) : 'N/A';
        
        let sslRisk = "<strong>SSL Risk Assessment:</strong><ul>";
        if (data.ssl_analysis?.certificate_age_days !== undefined) {
            if (data.ssl_analysis.certificate_age_days < 90) sslRisk += "<li>Certificate issued recently → moderate suspicion</li>";
            else sslRisk += "<li>Mature certificate → stable</li>";
        }
        const suspiciousIssuers = ["let's encrypt", "zerossl", "cpanel"];
        const issuerLower = (data.ssl_analysis?.issuer || "").toLowerCase();
        if (suspiciousIssuers.some(i => issuerLower.includes(i))) {
            sslRisk += "<li>Free CA used → common in phishing infrastructure</li>";
        } else if (data.ssl_analysis?.issuer) {
            sslRisk += "<li>Paid/Standard CA → expected behavior</li>";
        }
        sslRisk += "</ul>";
        if (!data.ssl_analysis?.issuer) sslRisk = "<strong>SSL Risk Assessment:</strong><br>No SSL Data";
        const sslAssessment = document.getElementById('ssl-assessment');
        if (sslAssessment) sslAssessment.innerHTML = sslRisk;

        // Domain
        document.getElementById('dom-age').textContent = data.domain_details?.age_days ?? 'Unknown';
        document.getElementById('dom-reg').textContent = data.domain_details?.registrar || 'Unknown';
        document.getElementById('sub-depth').textContent = data.subdomain_analysis?.subdomain_depth ?? 0;

        let domRisk = "<strong>Domain Risk Indicators:</strong><ul>";
        const age = data.domain_details?.age_days;
        if (age !== undefined && age !== null) {
            if (age < 30) domRisk += "<li>Domain age < 30 days → high risk</li>";
            else if (age > 300) domRisk += "<li>Domain age > 300 days → stable</li>";
            else domRisk += `<li>Domain age ${age} days → neutral</li>`;
        } else {
            domRisk += "<li>Domain age unknown</li>";
        }
        if (data.subdomain_analysis?.subdomain_depth >= 3) {
            domRisk += "<li>Deep subdomain nesting detected</li>";
        } else {
            domRisk += "<li>No suspicious subdomain patterns</li>";
        }
        domRisk += "</ul>";
        const domAssessment = document.getElementById('dom-assessment');
        if (domAssessment) domAssessment.innerHTML = domRisk;

        document.getElementById('em-from').textContent = data.email_analysis?.sender_from || 'N/A';
        document.getElementById('em-reply').textContent = data.email_analysis?.reply_to || 'N/A';
        document.getElementById('em-return').textContent = data.email_analysis?.return_path || 'N/A';

        document.getElementById('ip-addr').textContent = data.ip_info?.ip || 'Unknown';
        document.getElementById('ip-region').textContent = data.ip_info?.country || 'Unknown';

        document.getElementById('red-count').textContent = data.redirects?.redirect_count ?? 0;
        document.getElementById('red-susp').textContent = data.redirects?.suspicious_intermediate?.length ?? 0;
        document.getElementById('kw-score').textContent = data.keywords?.risk_score ?? 0;

        // Terminal Output
        document.getElementById('cli-report').textContent = data.report_formats?.text || JSON.stringify(data, null, 2);
    }
});
