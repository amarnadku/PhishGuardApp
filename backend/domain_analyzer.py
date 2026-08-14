"""
Domain Reputation & Typosquatting Analyzer

Catches phishing sites that fool the ML model by using:
1. Suspicious/phishing-heavy TLDs
2. Brand typosquatting (e.g., electrollux.site mimicking electrolux.com)
3. Domain pattern analysis (excessive hyphens, random chars, etc.)

This module provides a "risk score" that overrides the ML prediction
when the domain is clearly suspicious.
"""

import re
from urllib.parse import urlparse
from difflib import SequenceMatcher


# === TLD RISK SCORING ===
# TLDs commonly abused for phishing (based on industry threat reports)
HIGH_RISK_TLDS = {
    # Very commonly used for phishing/scams
    ".site": 8, ".xyz": 8, ".top": 8, ".club": 7, ".online": 7,
    ".work": 7, ".click": 8, ".link": 6, ".info": 5, ".tk": 9,
    ".ml": 9, ".ga": 9, ".cf": 9, ".gq": 9, ".buzz": 7,
    ".rest": 7, ".icu": 8, ".cam": 7, ".quest": 7, ".sbs": 8,
    ".cfd": 8, ".lol": 6, ".fun": 6, ".monster": 7, ".life": 5,
    ".store": 6, ".shop": 7, ".live": 6, ".support": 6,
    ".world": 5, ".website": 6, ".space": 6, ".tech": 4,
    ".cc": 5, ".pw": 7, ".ws": 5, ".to": 4, ".su": 7,
}

# Safe TLDs (legitimate, well-established)
SAFE_TLDS = {
    ".com", ".org", ".net", ".edu", ".gov", ".mil",
    ".co.uk", ".co.in", ".ac.in", ".gov.in", ".org.in",
    ".ac.uk", ".gov.uk", ".eu", ".de", ".fr", ".jp",
    ".au", ".ca", ".in", ".us", ".io", ".dev", ".app",
}

# === KNOWN BRANDS (for typosquatting detection) ===
KNOWN_BRANDS = {
    "google": ["google.com", "gmail.com", "youtube.com"],
    "microsoft": ["microsoft.com", "outlook.com", "office.com", "live.com", "hotmail.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com", "instagram.com"],
    "netflix": ["netflix.com"],
    "paypal": ["paypal.com"],
    "whatsapp": ["whatsapp.com", "web.whatsapp.com"],
    "linkedin": ["linkedin.com"],
    "twitter": ["twitter.com", "x.com"],
    "dropbox": ["dropbox.com"],
    "adobe": ["adobe.com"],
    "spotify": ["spotify.com"],
    "samsung": ["samsung.com"],
    "electrolux": ["electrolux.com", "electrolux.in", "electrolux.co.uk"],
    "philips": ["philips.com"],
    "bosch": ["bosch.com", "bosch-home.com"],
    "lg": ["lg.com"],
    "sony": ["sony.com"],
    "panasonic": ["panasonic.com"],
    "walmart": ["walmart.com"],
    "ebay": ["ebay.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"],
    "citibank": ["citibank.com", "citi.com"],
    "hsbc": ["hsbc.com"],
    "hdfc": ["hdfcbank.com", "hdfc.com"],
    "icici": ["icicibank.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "usps": ["usps.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
    "metamask": ["metamask.io"],
    "instagram": ["instagram.com"],
    "tiktok": ["tiktok.com"],
    "snapchat": ["snapchat.com"],
    "zoom": ["zoom.us"],
    "slack": ["slack.com"],
    "github": ["github.com"],
    "stripe": ["stripe.com"],
}

# Build a flat set of legitimate brand domains for quick lookup
LEGITIMATE_BRAND_DOMAINS = set()
for domains in KNOWN_BRANDS.values():
    LEGITIMATE_BRAND_DOMAINS.update(domains)


def _get_tld(hostname):
    """Extract TLD from hostname."""
    parts = hostname.split(".")
    if len(parts) >= 3:
        # Check for two-part TLDs like .co.uk, .co.in
        two_part = "." + ".".join(parts[-2:])
        if two_part in (".co.uk", ".co.in", ".ac.in", ".gov.in", ".org.in",
                        ".ac.uk", ".gov.uk", ".org.uk", ".net.au", ".com.au",
                        ".co.jp", ".co.nz", ".com.br"):
            return two_part
    if parts:
        return "." + parts[-1]
    return ""


def _get_domain_name(hostname):
    """Get the registrable domain name (without TLD and subdomains)."""
    parts = hostname.split(".")
    if len(parts) >= 3:
        tld = _get_tld(hostname)
        tld_parts = len(tld.split(".")) - 1  # minus the leading empty string
        if tld_parts >= 2:
            return parts[-(tld_parts + 1)]
    if len(parts) >= 2:
        return parts[-2]
    return hostname


def _similarity(a, b):
    """Calculate string similarity ratio (0-1)."""
    return SequenceMatcher(None, a.lower(), b.lower()).ratio()


def check_typosquatting(hostname):
    """
    Check if a domain is typosquatting a known brand.
    
    Returns:
        dict with:
            - is_typosquat: bool
            - target_brand: str or None
            - similarity: float (0-1)
            - technique: str describing the squatting method
    """
    domain_name = _get_domain_name(hostname).lower()
    tld = _get_tld(hostname)
    
    # Skip if this IS a legitimate brand domain
    if hostname.lower() in LEGITIMATE_BRAND_DOMAINS:
        return {"is_typosquat": False, "target_brand": None, "similarity": 0, "technique": None}
    # Also check with www
    if hostname.lower().startswith("www."):
        bare = hostname[4:].lower()
        if bare in LEGITIMATE_BRAND_DOMAINS:
            return {"is_typosquat": False, "target_brand": None, "similarity": 0, "technique": None}

    best_match = {"is_typosquat": False, "target_brand": None, "similarity": 0, "technique": None}

    for brand, legit_domains in KNOWN_BRANDS.items():
        # Direct brand name comparison
        sim = _similarity(domain_name, brand)
        
        # Check if brand name is contained in domain
        brand_in_domain = brand in domain_name
        
        # Check character-swap / addition / omission typos
        if sim >= 0.75 and domain_name != brand:
            # High similarity but not exact — likely typosquat
            if sim > best_match["similarity"]:
                # Determine technique
                if len(domain_name) > len(brand):
                    technique = "character addition"
                elif len(domain_name) < len(brand):
                    technique = "character omission"
                else:
                    technique = "character swap"
                
                best_match = {
                    "is_typosquat": True,
                    "target_brand": brand,
                    "similarity": round(sim, 3),
                    "technique": technique,
                }
        
        # Check if brand is embedded with extra chars (e.g., "google-verify.site")
        elif brand_in_domain and domain_name != brand:
            # Brand name is inside the domain but with extra stuff
            # Only flag if the TLD is suspicious
            if tld.lower() in HIGH_RISK_TLDS or tld.lower() not in SAFE_TLDS:
                extra_ratio = (len(domain_name) - len(brand)) / max(len(domain_name), 1)
                if extra_ratio < 0.6:  # Brand is the main part of the domain
                    match_sim = len(brand) / len(domain_name)
                    if match_sim > best_match["similarity"]:
                        best_match = {
                            "is_typosquat": True,
                            "target_brand": brand,
                            "similarity": round(match_sim, 3),
                            "technique": "brand embedding",
                        }

    return best_match


def check_suspicious_patterns(hostname):
    """
    Check for suspicious domain name patterns common in phishing.
    
    Returns:
        dict with risk indicators
    """
    domain_name = _get_domain_name(hostname).lower()
    
    patterns = {
        "excessive_hyphens": hostname.count("-") >= 3,
        "excessive_numbers": len(re.findall(r'\d', domain_name)) > 4,
        "random_looking": bool(re.search(r'[bcdfghjklmnpqrstvwxz]{5,}', domain_name)),  # 5+ consonants in a row
        "very_long_domain": len(hostname) > 50,
        "many_subdomains": hostname.count(".") >= 4,
        "has_brand_keywords": bool(re.search(
            r'(login|verify|secure|account|update|confirm|signin|auth|validation|recovery|support|help)',
            hostname.lower()
        )),
        "uses_double_tld": bool(re.search(r'\.(com|net|org)\.\w+$', hostname)),
    }
    
    return patterns


def analyze_domain_risk(url):
    """
    Comprehensive domain risk analysis.
    
    Returns:
        dict with:
            - risk_score: 0-100 (higher = more likely phishing)
            - risk_level: "low", "medium", "high", "critical"
            - factors: list of risk factors found
            - typosquat: typosquatting analysis result
            - should_override: bool — if True, override ML prediction to "phishing"
    """
    try:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower().strip()
    except Exception:
        hostname = ""

    if not hostname:
        return {
            "risk_score": 0,
            "risk_level": "unknown",
            "factors": [],
            "typosquat": {"is_typosquat": False},
            "should_override": False,
        }

    # Skip analysis for known legitimate domains
    bare_host = hostname[4:] if hostname.startswith("www.") else hostname
    if bare_host in LEGITIMATE_BRAND_DOMAINS:
        return {
            "risk_score": 0,
            "risk_level": "safe",
            "factors": [],
            "typosquat": {"is_typosquat": False},
            "should_override": False,
        }

    risk_score = 0
    factors = []

    # --- TLD Risk ---
    tld = _get_tld(hostname)
    tld_risk = HIGH_RISK_TLDS.get(tld.lower(), 0)
    if tld_risk > 0:
        risk_score += tld_risk * 4  # Scale: 4-36 points
        factors.append(f"High-risk TLD: {tld} (risk: {tld_risk}/9)")

    # --- Typosquatting ---
    typosquat = check_typosquatting(hostname)
    if typosquat["is_typosquat"]:
        squatting_score = int(typosquat["similarity"] * 40)  # Up to 40 points
        risk_score += squatting_score
        factors.append(f"Typosquatting '{typosquat['target_brand']}' via {typosquat['technique']} (similarity: {typosquat['similarity']})")

    # --- Suspicious Patterns ---
    patterns = check_suspicious_patterns(hostname)
    if patterns["excessive_hyphens"]:
        risk_score += 10
        factors.append("Excessive hyphens in domain")
    if patterns["excessive_numbers"]:
        risk_score += 8
        factors.append("Many numbers in domain name")
    if patterns["random_looking"]:
        risk_score += 12
        factors.append("Domain appears randomly generated")
    if patterns["very_long_domain"]:
        risk_score += 8
        factors.append("Unusually long domain name")
    if patterns["many_subdomains"]:
        risk_score += 10
        factors.append("Excessive subdomain depth")
    if patterns["has_brand_keywords"]:
        risk_score += 8
        factors.append("Contains authentication keywords (login/verify/secure/etc)")
    if patterns["uses_double_tld"]:
        risk_score += 15
        factors.append("Uses double TLD pattern (e.g., .com.xyz)")

    # --- Domain length heuristic ---
    domain_name = _get_domain_name(hostname)
    if len(domain_name) > 20:
        risk_score += 5
        factors.append(f"Long domain name ({len(domain_name)} chars)")

    # --- Non-dictionary domain on risky TLD ---
    # If the domain is on a risky TLD and doesn't match any known brand or common word,
    # it's very likely a throwaway phishing domain
    if tld_risk >= 5 and not typosquat["is_typosquat"]:
        # Check if domain looks like a real word/brand
        common_words = {
            "shop", "store", "buy", "sell", "market", "trade", "deal",
            "best", "good", "great", "free", "fast", "easy", "smart",
            "tech", "web", "net", "cloud", "data", "info", "news",
            "blog", "game", "play", "music", "video", "photo", "art",
            "home", "life", "health", "food", "travel", "sport",
        }
        is_common = domain_name.lower() in common_words
        is_very_short = len(domain_name) <= 3
        
        if not is_common and not is_very_short:
            # Not a recognizable word on a risky TLD — suspicious
            risk_score += 15
            factors.append(f"Unrecognized domain name on risky TLD ({tld})")

    # Cap at 100
    risk_score = min(risk_score, 100)

    # Determine risk level
    if risk_score >= 60:
        risk_level = "critical"
    elif risk_score >= 40:
        risk_level = "high"
    elif risk_score >= 20:
        risk_level = "medium"
    else:
        risk_level = "low"

    # Should we override the ML prediction?
    # Override if: high-risk TLD + typosquatting, or high risk score
    should_override = (
        risk_score >= 50 or
        (typosquat["is_typosquat"] and tld_risk >= 5) or
        (typosquat["is_typosquat"] and typosquat["similarity"] >= 0.85) or
        (tld_risk >= 7 and risk_score >= 40)
    )

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "factors": factors,
        "typosquat": typosquat,
        "should_override": should_override,
    }


def check_content_domain_mismatch(url, site_info):
    """
    Check if the page content (title, description) mentions a known brand
    but the domain doesn't belong to that brand.
    
    This catches compromised sites used for phishing (e.g., headfire.pt
    showing a PayPal login page).
    
    Args:
        url: The URL being scanned
        site_info: dict with 'title', 'description', 'site_name' from the page
        
    Returns:
        dict with:
            - is_mismatch: bool
            - claimed_brand: str or None
            - actual_domain: str
            - risk_boost: int (points to add to risk score)
    """
    try:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()
    except Exception:
        return {"is_mismatch": False, "claimed_brand": None, "actual_domain": "", "risk_boost": 0}

    bare_host = hostname[4:] if hostname.startswith("www.") else hostname

    # Combine all text content for brand detection
    text_parts = []
    if site_info.get("title"):
        text_parts.append(site_info["title"].lower())
    if site_info.get("description"):
        text_parts.append(site_info["description"].lower())
    if site_info.get("site_name"):
        text_parts.append(site_info["site_name"].lower())
    
    combined_text = " ".join(text_parts)
    if not combined_text.strip():
        return {"is_mismatch": False, "claimed_brand": None, "actual_domain": bare_host, "risk_boost": 0}

    # Check each brand
    for brand, legit_domains in KNOWN_BRANDS.items():
        # Skip if this IS the brand's domain
        if any(bare_host == d or bare_host.endswith("." + d) for d in legit_domains):
            continue
        
        # Check if brand name appears in the page content
        if brand in combined_text:
            # Found brand mentioned on non-brand domain
            return {
                "is_mismatch": True,
                "claimed_brand": brand,
                "actual_domain": bare_host,
                "risk_boost": 35,
            }
    
    # Also check for common phishing page titles
    phishing_titles = [
        "sign in", "log in", "verify your", "confirm your", "update your",
        "suspended", "locked", "unusual activity", "security alert",
        "verify identity", "recover account", "reset password",
    ]
    
    title_lower = (site_info.get("title") or "").lower()
    for phrase in phishing_titles:
        if phrase in title_lower:
            # Suspicious title on unknown domain — add moderate risk
            return {
                "is_mismatch": False,
                "claimed_brand": None,
                "actual_domain": bare_host,
                "risk_boost": 15,
            }
    
    return {"is_mismatch": False, "claimed_brand": None, "actual_domain": bare_host, "risk_boost": 0}
