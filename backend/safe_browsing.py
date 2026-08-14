"""
Google Safe Browsing API Integration

Checks URLs against Google's threat lists which include:
- PhishTank reported URLs
- Social engineering (phishing) sites
- Malware distribution sites
- Unwanted software sites

This is the most comprehensive free phishing URL database available.
API is free for non-commercial use (10,000 requests/day).

Setup:
1. Go to https://console.cloud.google.com/
2. Create a project (or use existing)
3. Enable "Safe Browsing API"
4. Create an API key
5. Set GOOGLE_SAFE_BROWSING_API_KEY environment variable or put in .env file
"""

import os
import json
import time
import hashlib
import requests

# API Configuration
SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

# Try to load API key from environment or .env file
API_KEY = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "")

if not API_KEY:
    # Try loading from .env file
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")
    if os.path.exists(env_path):
        try:
            with open(env_path) as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("GOOGLE_SAFE_BROWSING_API_KEY="):
                        API_KEY = line.split("=", 1)[1].strip().strip('"').strip("'")
                        break
        except Exception:
            pass

# Cache to avoid re-checking same URLs
_cache = {}
CACHE_TTL = 600  # 10 minutes

REQUEST_TIMEOUT = 10


def is_configured():
    """Check if Google Safe Browsing API is configured."""
    return bool(API_KEY)


def check_url(url):
    """
    Check a single URL against Google Safe Browsing.
    
    Returns:
        dict with:
            - is_threat: bool
            - threat_type: str or None (e.g., "SOCIAL_ENGINEERING", "MALWARE")
            - platform: str or None
            - error: str or None
    """
    if not API_KEY:
        return {
            "is_threat": False,
            "threat_type": None,
            "platform": None,
            "error": "Google Safe Browsing API key not configured",
        }

    # Check cache
    url_hash = hashlib.md5(url.encode()).hexdigest()
    if url_hash in _cache:
        cached = _cache[url_hash]
        if time.time() - cached["timestamp"] < CACHE_TTL:
            return cached["result"]

    result = {
        "is_threat": False,
        "threat_type": None,
        "platform": None,
        "error": None,
    }

    try:
        payload = {
            "client": {
                "clientId": "phishguard",
                "clientVersion": "1.0.0",
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }

        resp = requests.post(
            f"{SAFE_BROWSING_URL}?key={API_KEY}",
            json=payload,
            timeout=REQUEST_TIMEOUT,
            headers={"Content-Type": "application/json"},
        )

        if resp.status_code == 200:
            data = resp.json()
            matches = data.get("matches", [])
            if matches:
                # URL is in threat lists
                match = matches[0]
                result["is_threat"] = True
                result["threat_type"] = match.get("threatType", "UNKNOWN")
                result["platform"] = match.get("platformType", "ANY_PLATFORM")
            # Empty response = URL is clean (according to Google)
        elif resp.status_code == 400:
            result["error"] = "Invalid request to Safe Browsing API"
        elif resp.status_code == 403:
            result["error"] = "Safe Browsing API key is invalid or quota exceeded"
        else:
            result["error"] = f"Safe Browsing API returned HTTP {resp.status_code}"

    except requests.exceptions.Timeout:
        result["error"] = "Safe Browsing API request timed out"
    except requests.exceptions.ConnectionError:
        result["error"] = "Could not connect to Safe Browsing API"
    except Exception as e:
        result["error"] = f"Safe Browsing check failed: {type(e).__name__}"

    # Cache result
    _cache[url_hash] = {"result": result, "timestamp": time.time()}

    return result


def check_urls_batch(urls):
    """
    Check multiple URLs at once (more efficient, up to 500 URLs per request).
    
    Returns:
        dict mapping URL -> result
    """
    if not API_KEY or not urls:
        return {url: {"is_threat": False, "threat_type": None, "error": "Not configured"} for url in urls}

    results = {url: {"is_threat": False, "threat_type": None, "platform": None, "error": None} for url in urls}

    try:
        payload = {
            "client": {
                "clientId": "phishguard",
                "clientVersion": "1.0.0",
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url} for url in urls[:500]],
            },
        }

        resp = requests.post(
            f"{SAFE_BROWSING_URL}?key={API_KEY}",
            json=payload,
            timeout=REQUEST_TIMEOUT,
            headers={"Content-Type": "application/json"},
        )

        if resp.status_code == 200:
            data = resp.json()
            for match in data.get("matches", []):
                matched_url = match.get("threat", {}).get("url", "")
                if matched_url in results:
                    results[matched_url]["is_threat"] = True
                    results[matched_url]["threat_type"] = match.get("threatType", "UNKNOWN")
                    results[matched_url]["platform"] = match.get("platformType")

    except Exception as e:
        for url in urls:
            results[url]["error"] = f"Batch check failed: {type(e).__name__}"

    return results


def get_status():
    """Get the configuration status of Safe Browsing API."""
    return {
        "configured": is_configured(),
        "api_key_set": bool(API_KEY),
        "api_key_preview": (API_KEY[:8] + "..." + API_KEY[-4:]) if len(API_KEY) > 12 else "not set",
    }
