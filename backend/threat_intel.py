"""
Threat Intelligence Module for Phishing Detection System.
Gathers information about phishing URLs: IP resolution, geolocation,
hosting info, and generates reports for cyber crime authorities.
"""

import socket
import struct
import re
from urllib.parse import urlparse
from datetime import datetime


# Simple IP-to-country mapping for common ranges (offline fallback)
# In production, you'd use MaxMind GeoIP2 or ip-api.com
IP_RANGES = {
    "US": ["3.", "4.", "8.", "13.", "15.", "17.", "20.", "23.", "34.", "35.", "40.", "44.", "52.", "54.", "64.", "65.", "66.", "67.", "68.", "69.", "70.", "71.", "72.", "73.", "74.", "75.", "76.", "96.", "97.", "98.", "99.", "100.", "104.", "107.", "108.", "128.", "129.", "130.", "131.", "132.", "134.", "135.", "136.", "137.", "138.", "139.", "140.", "141.", "142.", "143.", "144.", "147.", "148.", "149.", "150.", "152.", "155.", "156.", "157.", "158.", "159.", "160.", "161.", "162.", "163.", "164.", "165.", "166.", "167.", "168.", "169.", "170.", "171.", "172.", "173.", "174.", "184.", "198.", "199.", "204.", "205.", "206.", "207.", "208.", "209.", "216."],
    "EU": ["2.", "5.", "31.", "37.", "46.", "51.", "62.", "77.", "78.", "79.", "80.", "81.", "82.", "83.", "84.", "85.", "86.", "87.", "88.", "89.", "90.", "91.", "92.", "93.", "94.", "95.", "109.", "176.", "178.", "185.", "188.", "193.", "194.", "195.", "212.", "213.", "217."],
    "IN": ["14.", "27.", "36.", "39.", "42.", "43.", "49.", "59.", "61.", "101.", "103.", "106.", "110.", "111.", "112.", "113.", "114.", "115.", "116.", "117.", "118.", "119.", "120.", "121.", "122.", "123.", "124.", "125.", "175.", "180.", "182.", "183.", "202.", "203.", "210.", "211.", "218.", "219.", "220.", "221.", "222.", "223."],
    "RU": ["5.1", "5.2", "31.1", "37.1", "46.1", "77.3", "77.4", "78.3", "79.1", "80.6", "81.1", "82.1", "83.1", "85.1", "86.1", "87.2", "88.2", "89.1", "90.1", "91.1", "92.2", "93.1", "94.1", "95.1", "109.1", "176.1", "178.1", "185.1", "188.1"],
    "CN": ["1.", "14.1", "27.1", "36.1", "39.1", "42.1", "43.2", "49.1", "58.", "59.1", "60.", "61.1", "101.1", "103.1", "106.1", "110.1", "111.1", "112.1", "113.1", "114.1", "115.1", "116.1", "117.1", "118.1", "119.1", "120.1", "121.1", "122.1", "123.1", "124.1", "125.1"],
    "BR": ["177.", "179.", "186.", "187.", "189.", "190.", "191.", "200.", "201."],
    "NG": ["41.", "102.", "105.", "154.", "156.", "196.", "197."],
}

COUNTRY_NAMES = {
    "US": "United States", "EU": "Europe", "IN": "India",
    "RU": "Russia", "CN": "China", "BR": "Brazil", "NG": "Nigeria",
    "UNKNOWN": "Unknown"
}

# Known malicious hosting providers (simplified)
SUSPICIOUS_HOSTS = {
    "bulletproof": ["shinjiru", "ecatel", "hostkey", "king-servers"],
    "free_hosting": ["000webhost", "infinityfree", "freehostia", "byethost", "awardspace"],
    "common_phishing_tlds": [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club", ".work", ".click", ".link", ".info", ".online", ".site", ".website"]
}


def resolve_domain(url):
    """Resolve domain to IP address."""
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        if not hostname:
            return None
        
        # Check if already an IP
        ip_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
        if ip_pattern.match(hostname):
            return hostname
        
        ip = socket.gethostbyname(hostname)
        return ip
    except (socket.gaierror, socket.herror, OSError):
        return None


def geolocate_ip(ip):
    """Get approximate geolocation from IP address."""
    if not ip:
        return {"country_code": "UNKNOWN", "country": "Unknown", "region": "Unknown", "city": "Unknown"}
    
    # Check private/reserved ranges
    if ip.startswith(("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
                      "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.",
                      "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.", "127.")):
        return {
            "country_code": "LOCAL",
            "country": "Local/Private Network",
            "region": "Internal",
            "city": "Private Range",
            "note": "This is a private IP address - likely used in internal/testing attacks"
        }
    
    # Simple country detection based on IP prefix
    detected_country = "UNKNOWN"
    for country_code, prefixes in IP_RANGES.items():
        for prefix in prefixes:
            if ip.startswith(prefix):
                detected_country = country_code
                break
        if detected_country != "UNKNOWN":
            break
    
    return {
        "country_code": detected_country,
        "country": COUNTRY_NAMES.get(detected_country, "Unknown"),
        "region": "Approximate",
        "city": "Unknown (use online GeoIP for exact location)",
        "ip": ip
    }


def analyze_domain(url):
    """Analyze domain characteristics for threat assessment."""
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
    except Exception:
        hostname = ""
    
    if not hostname:
        return {"error": "Could not parse domain"}
    
    # Check TLD risk
    tld_risk = "low"
    for risky_tld in SUSPICIOUS_HOSTS["common_phishing_tlds"]:
        if hostname.endswith(risky_tld):
            tld_risk = "high"
            break
    
    # Check if using free hosting
    free_host = False
    for host in SUSPICIOUS_HOSTS["free_hosting"]:
        if host in hostname:
            free_host = True
            break
    
    # Domain age estimation (based on TLD and structure)
    parts = hostname.split(".")
    
    return {
        "domain": hostname,
        "tld": "." + parts[-1] if parts else "unknown",
        "tld_risk": tld_risk,
        "uses_free_hosting": free_host,
        "subdomain_count": max(0, len(parts) - 2),
        "domain_length": len(hostname),
        "contains_numbers": bool(re.search(r'\d', hostname)),
        "contains_hyphens": "-" in hostname,
        "suspicious_pattern": bool(re.search(r'(login|secure|verify|bank|account|update|paypal|google|apple|microsoft)', hostname.lower()))
    }


def get_threat_intel(url):
    """Get full threat intelligence report for a URL."""
    # Resolve IP
    ip = resolve_domain(url)
    
    # Geolocate
    geo = geolocate_ip(ip)
    
    # Analyze domain
    domain_info = analyze_domain(url)
    
    # Calculate threat score (0-100)
    threat_score = 0
    threat_factors = []
    
    if domain_info.get("tld_risk") == "high":
        threat_score += 25
        threat_factors.append("High-risk TLD detected")
    
    if domain_info.get("uses_free_hosting"):
        threat_score += 20
        threat_factors.append("Free hosting service detected")
    
    if domain_info.get("suspicious_pattern"):
        threat_score += 20
        threat_factors.append("Suspicious keywords in domain")
    
    if domain_info.get("contains_numbers") and domain_info.get("contains_hyphens"):
        threat_score += 15
        threat_factors.append("Domain contains numbers and hyphens")
    
    if domain_info.get("subdomain_count", 0) >= 3:
        threat_score += 15
        threat_factors.append("Excessive subdomains")
    
    if ip and ip.startswith(("192.168.", "10.", "172.")):
        threat_score += 20
        threat_factors.append("Private/internal IP address")
    
    if not ip:
        threat_score += 10
        threat_factors.append("Domain does not resolve (may be defunct)")
    
    # Build report
    return {
        "url": url,
        "ip_address": ip or "Unresolvable",
        "geolocation": geo,
        "domain_analysis": domain_info,
        "threat_score": min(threat_score, 100),
        "threat_factors": threat_factors,
        "hosting_info": {
            "ip": ip or "N/A",
            "country": geo.get("country", "Unknown"),
            "is_private_ip": ip.startswith(("192.168.", "10.", "172.")) if ip else False,
        },
        "report_data": {
            "timestamp": datetime.now().isoformat(),
            "recommended_action": "Report to CERT-In / Indian Cyber Crime Portal" if threat_score > 50 else "Monitor",
            "report_url": "https://cybercrime.gov.in/",
            "cert_in_url": "https://www.cert-in.org.in/",
        }
    }


def generate_report_text(url, prediction, confidence, threat_data):
    """Generate a formatted report for submission to cyber crime authorities."""
    report = f"""
╔══════════════════════════════════════════════════════════════════╗
║              PHISHING THREAT INTELLIGENCE REPORT                 ║
╚══════════════════════════════════════════════════════════════════╝

Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Report ID: PHG-{datetime.now().strftime('%Y%m%d%H%M%S')}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SUBJECT URL
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
URL: {url}
Classification: {prediction.upper()}
ML Confidence: {confidence}%
Threat Score: {threat_data['threat_score']}/100

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SERVER INFORMATION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
IP Address: {threat_data['ip_address']}
Country: {threat_data['geolocation']['country']}
Domain: {threat_data['domain_analysis'].get('domain', 'N/A')}
TLD Risk Level: {threat_data['domain_analysis'].get('tld_risk', 'N/A')}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
THREAT INDICATORS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
    for factor in threat_data['threat_factors']:
        report += f"  ⚠ {factor}\n"
    
    report += f"""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
RECOMMENDED ACTIONS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
1. Report to Indian Cyber Crime Portal: https://cybercrime.gov.in/
2. Report to CERT-In: https://www.cert-in.org.in/
3. Block this URL in your firewall/DNS
4. Warn users who may have visited this URL

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
DISCLAIMER: This report is auto-generated by PhishGuard AI system.
Geolocation data is approximate. Full investigation requires
coordination with ISP and law enforcement authorities.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
    return report
