import re
import json
import logging
from typing import List, Dict, Any

# Setup production logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("LogSecurityAnalyzer")

class LogSecurityAnalyzer:
    """
    High-performance log parsing engine designed to scan server access logs 
    and identify SQL Injection (SQLi) and Cross-Site Scripting (XSS) vectors.
    """
    def __init__(self):
        # Advanced regex patterns for threat signatures
        self.sqli_pattern = re.compile(
            r"(\b(SELECT|INSERT|UPDATE|DELETE|UNION|DROP|ALTER)\b)|(['\x22];)|(--)|(\bOR\b\s+\d+=\d+)", 
            re.IGNORECASE
        )
        self.xss_pattern = re.compile(
            r"(<script.*?>)|(javascript:)|(onerror\s*=)|(onload\s*=)|(<iframe.*?>)", 
            re.IGNORECASE
        )

    def parse_line(self, log_line: str) -> Dict[str, Any] or None:
        """Parses a raw log entry and flags potential security threats."""
        # Simple tokenization mimicking common Nginx/Apache log formats
        match = re.search(r'"(GET|POST|PUT|DELETE) (.*?) HTTP/', log_line)
        if not match:
            return None

        method, uri = match.group(1), match.group(2)
        threat_detected = False
        attack_type = None

        if self.sqli_pattern.search(uri):
            threat_detected = True
            attack_type = "SQL_INJECTION"
        elif self.xss_pattern.search(uri):
            threat_detected = True
            attack_type = "CROSS_SITE_SCRIPTING"

        if threat_detected:
            return {
                "method": method,
                "uri": uri,
                "threat_level": "CRITICAL",
                "attack_type": attack_type
            }
        return None

    def analyze_batch(self, raw_logs: List[str]) -> List[Dict[str, Any]]:
        """Scans a batch of logs and extracts high-fidelity alerts."""
        alerts = []
        logger.info(f"Scanning log stream segment ({len(raw_logs)} lines)...")
        for line in raw_logs:
            result = self.parse_line(line)
            if result:
                alerts.append(result)
        logger.info(f"Scan complete. Found {len(alerts)} verified security alerts.")
        return alerts

def main():
    # Production mock data imitating server access logs with embedded attacks
    mock_server_logs = [
        '127.0.0.1 - - [29/Jun/2026:02:10:00] "GET /index.html HTTP/1.1" 200 4321',
        '192.168.1.50 - - [29/Jun/2026:02:10:05] "GET /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 400 123',
        '10.0.0.15 - - [29/Jun/2026:02:11:12] "POST /dashboard/settings HTTP/1.1" 200 512',
        '192.168.1.99 - - [29/Jun/2026:02:12:45] "GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1" 400 95'
    ]

    analyzer = LogSecurityAnalyzer()
    security_alerts = analyzer.analyze_batch(mock_server_logs)
    print(f"\n[!] Security Threat Intel Audit Trail:\n{json.dumps(security_alerts, indent=2)}")

if __name__ == "__main__":
    main()
