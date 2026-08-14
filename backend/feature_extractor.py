"""
Feature Extraction Module for Phishing URL Detection

Extracts numeric features from a URL for use with the trained ML model.
Combines URL-based features with live content analysis features.
"""

import re
from urllib.parse import urlparse

from content_analyzer import analyze_content, CONTENT_FEATURE_NAMES

SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "account", "update", "bank",
                       "confirm", "signin", "password", "credential"]

# Whitelist of known legitimate domains that contain suspicious keywords
WHITELISTED_DOMAINS = [
    "federal.bank.in", "www.federal.bank.in",
    "hdfcbank.com", "www.hdfcbank.com",
    "icicibank.com", "www.icicibank.com",
    "sbi.co.in", "www.sbi.co.in", "onlinesbi.sbi",
    "axisbank.com", "www.axisbank.com",
    "kotak.com", "www.kotak.com",
    "bankofbaroda.in", "www.bankofbaroda.in",
    "pnbindia.in", "www.pnbindia.in",
    "canarabank.com", "www.canarabank.com",
    "unionbankofindia.co.in", "www.unionbankofindia.co.in",
    "idfcfirstbank.com", "www.idfcfirstbank.com",
    "yesbank.in", "www.yesbank.in",
    "rbi.org.in", "www.rbi.org.in",
    "paypal.com", "www.paypal.com",
    "chase.com", "www.chase.com",
    "bankofamerica.com", "www.bankofamerica.com",
    "wellsfargo.com", "www.wellsfargo.com",
    "citibank.com", "www.citibank.com",
    "accounts.google.com", "myaccount.google.com",
    "login.microsoftonline.com", "login.live.com",
    "signin.apple.com",
    "secure.bankofamerica.com",
    "online.citi.com",
]

SHORTENER_DOMAINS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
                     "is.gd", "buff.ly", "shorturl.at", "rb.gy"]

# URL-only feature names (kept for backward compatibility)
URL_FEATURE_NAMES = [
    "url_length", "num_dots", "has_https", "has_ip", "num_subdomains",
    "has_suspicious_keywords", "url_depth", "special_char_count",
    "domain_length", "is_shortened"
]

# Combined feature names (URL + content) used by the enhanced model
FEATURE_NAMES = URL_FEATURE_NAMES + CONTENT_FEATURE_NAMES


def extract_url_features(url):
    """
    Extract URL-based features only (no network requests).

    Args:
        url: A URL string to analyze.

    Returns:
        Dictionary of URL-based feature values.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        parsed = urlparse("http://invalid.com")

    hostname = parsed.hostname if parsed.hostname else ""
    path = parsed.path if parsed.path else ""
    url_lower = url.lower()

    # Check if domain is whitelisted
    is_whitelisted = hostname.lower() in WHITELISTED_DOMAINS

    # IP address pattern
    ip_pattern = re.compile(
        r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    )

    # Special characters set
    special_chars = set("@!#$%^&*()+=[]{}|;:'\"<>,~`")

    features = {
        "url_length": len(url),
        "num_dots": url.count("."),
        "has_https": 1 if parsed.scheme == "https" else 0,
        "has_ip": 1 if ip_pattern.search(url) else 0,
        "num_subdomains": max(0, len(hostname.split(".")) - 2),
        "has_suspicious_keywords": 0 if is_whitelisted else (1 if any(kw in url_lower for kw in SUSPICIOUS_KEYWORDS) else 0),
        "url_depth": path.count("/"),
        "special_char_count": sum(1 for c in url if c in special_chars),
        "domain_length": len(hostname),
        "is_shortened": 1 if any(s in hostname for s in SHORTENER_DOMAINS) else 0,
    }

    return features


def extract_features(url):
    """
    Extract all features (URL + content) for phishing detection.
    Fetches the live website and analyzes its content.

    Args:
        url: A URL string to analyze.

    Returns:
        List of numeric feature values in the order expected by the model.
    """
    # Get URL-based features
    url_features = extract_url_features(url)

    # Get content-based features (fetches the live page)
    content_features = analyze_content(url)

    # Combine into ordered list
    combined = {}
    combined.update(url_features)
    combined.update(content_features)

    return [combined[name] for name in FEATURE_NAMES]


def extract_features_dict(url):
    """
    Extract all features and return as a dictionary (useful for API responses).

    Args:
        url: A URL string to analyze.

    Returns:
        Dictionary with feature names as keys and values.
    """
    values = extract_features(url)
    return dict(zip(FEATURE_NAMES, values))
