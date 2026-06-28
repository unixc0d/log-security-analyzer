# Log Security Analyzer

A high-performance Python-based log parser and threat detection utility designed to scan server access logs and identify SQL Injection (SQLi) and Cross-Site Scripting (XSS) attack vectors.

## Features
- **Regex Detection Engine**: Uses advanced pre-compiled regular expressions for precise signature matching.
- **Tokenization**: Efficiently extracts methods and URIs from standard Nginx/Apache log formats.
- **JSON Security Reporting**: Generates structured security alerts ready to be ingested by external SIEM systems.

## How to Run

### 1. Prerequisites
Ensure you have Python 3.8+ installed on your system. This utility uses only core built-in modules (`re`, `json`, `logging`), requiring zero external dependencies.

### 2. Execution
Run the security scanner directly from your terminal:
```bash
python log_analyzer.py
```

### 3. Expected Threat Intel Audit Trail
When executed, the engine scans the log stream and outputs structured critical alerts for validated attack payloads:
```json
[
  {
    "method": "GET",
    "uri": "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
    "threat_level": "CRITICAL",
    "attack_type": "SQL_INJECTION"
  },
  {
    "method": "GET",
    "uri": "/search?q=<script>alert(document.cookie)</script>",
    "threat_level": "CRITICAL",
    "attack_type": "CROSS_SITE_SCRIPTING"
  }
]
```
