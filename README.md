# 🛡️ NeatLabs™ Phishing Kit Decompiler
### Dual-Mode Phishing Forensics • Credential Harvesting Analysis • Email Header Intelligence

**NeatLabs™ — Bringing Context to Chaos**

---

## Overview

**NeatLabs™ Phishing Kit Decompiler** is an enterprise-grade forensic analysis platform designed for cybersecurity analysts, threat hunters, incident responders, and digital forensics professionals.

The system reverse-engineers phishing pages and email headers to identify credential harvesting behavior, data exfiltration mechanisms, brand impersonation, evasion techniques, and known phishing kit families.

The tool supports both **phishing page analysis** and **email header intelligence** with automated threat scoring, IOC extraction, and professional reporting.

---

## 🚀 Core Capabilities

## 🔎 Mode 1 — Phishing Page Analysis (HTML / PHP)

### Credential Harvesting Detection
- Password capture fields
- MFA / OTP collection
- Credit card harvesting
- Social Security number collection
- Banking credentials
- Cryptocurrency wallet capture
- Identity data collection
- Multi-step credential flows

### Data Exfiltration Analysis
- Form action endpoints
- Telegram bot exfiltration
- Discord webhooks
- AJAX / fetch / XHR data exfiltration
- WebSocket exfiltration
- Hidden iframe data transfer
- Email-based credential exfiltration

### Brand Spoofing Detection
- Microsoft, Google, PayPal, Apple, Amazon, banks, and more
- Logo and CSS fingerprint matching
- Domain impersonation detection
- Favicon sourcing analysis
- Visual brand indicators

### Evasion & Anti-Analysis Detection
- Bot detection logic
- User-agent filtering
- Geofencing / IP filtering
- CAPTCHA barriers
- Anti-debugging techniques
- Browser fingerprinting
- DevTools detection
- Timing-based evasion
- Referrer validation

### Code Deobfuscation
- Base64 decoding
- Hex / Unicode decoding
- String.fromCharCode analysis
- Packed JavaScript detection
- High-entropy script detection
- PHP obfuscation analysis

### Phishing Kit Attribution
- 16Shop
- EvilProxy
- Modlishka
- Greatness PaaS
- Tycoon 2FA
- LogoKit
- Storm-1575
- Telegram Exfil Kits
- GoPhish derivatives
- Additional kit families

---

## 📧 Mode 2 — Email Header Analysis

- SPF validation
- DKIM verification
- DMARC policy analysis
- Sender spoofing detection
- Return-path mismatch detection
- Reply-to analysis
- Received chain hop tracing
- Relay infrastructure analysis
- Social engineering indicators
- Email payload URL extraction

---

## 🎯 Threat Intelligence Features

- Risk scoring engine
- Severity-weighted findings
- MITRE ATT&CK mapping
- Full IOC extraction
  - URLs
  - domains
  - IPs
  - email addresses
  - hashes
  - exfiltration endpoints
- Known kit family fingerprinting
- Evidence-based findings

---

## 🖥 Interface Options

### Graphical Interface
- Interactive forensic dashboard
- Real-time scan results
- Threat severity visualization
- IOC viewer
- Structured report display

### Command Line Interface
- Automated analysis workflows
- Batch processing support
- Scriptable investigation pipeline
- JSON export
- HTML forensic reports

---

## 📦 Installation

### Requirements

- Python 3.9+

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## ⚡ Usage

### Launch GUI

```bash
python phishing_decompiler.py
```

---

### Analyze Phishing Page

```bash
python phishing_decompiler.py --cli -f page.html
```

---

### Analyze Email Headers

```bash
python phishing_decompiler.py --cli -f email.eml
```

---

### Generate HTML Report

```bash
python phishing_decompiler.py --cli -f page.html --html -o report.html
```

---

### Export JSON Results

```bash
python phishing_decompiler.py --cli -f page.html --json -o report.json
```

---

### Run Demo Phishing Sample

```bash
python phishing_decompiler.py --cli --demo
```

---

### Run Demo Email Analysis

```bash
python phishing_decompiler.py --cli --demo-email
```

---

## 🧠 Architecture

```
Input Parser
    ↓
HTML / Email Analyzer
    ↓
Credential Harvest Engine
    ↓
Exfiltration Detection Engine
    ↓
Brand Spoofing Engine
    ↓
Evasion Detection Engine
    ↓
Obfuscation Analyzer
    ↓
Kit Attribution Engine
    ↓
Risk Scoring Engine
    ↓
Report Generator
```

---

## 🎯 Use Cases

- Incident response investigations
- Phishing kit reverse engineering
- Email threat analysis
- Threat intelligence enrichment
- SOC automation workflows
- Security research
- OSINT investigations
- Fraud investigations
- Malware delivery analysis

---

## 🔐 Security Notice

This tool performs automated threat detection and should not replace expert analysis.

Always:

- Validate findings independently
- Execute in controlled environments
- Treat analyzed content as untrusted input

---

## 🗺 Roadmap

- ML-based phishing classification
- SIEM integration
- API service mode
- Threat intelligence feed integration
- Campaign clustering
- Infrastructure pivoting analysis

---

## 👤 Author

NeatLabs™  
https://neatlabs.ai

Service-Disabled Veteran-Owned Small Business

---

## 📜 License

MIT License

Copyright © NeatLabs™

---

## ⭐ About NeatLabs™

NeatLabs builds advanced cybersecurity, AI, and information integrity platforms designed to provide actionable intelligence and clarity in complex digital environments.
