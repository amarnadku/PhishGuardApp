"""
PhishTank & OpenPhish Integration Module

Checks URLs against known phishing databases:
1. PhishTank API - community-verified phishing URLs
2. OpenPhish - curated phishing feed (downloaded periodically)

If a URL is found in these databases, it's phishing regardless of ML model output.
"""

import os
import time
import json
import hashlib
import threading
import requests
from urllib.parse import quote

# PhishTank API endpoint
PHISHTANK_API_URL = "http://checkurl.phishtank.com/checkurl/"

# OpenPhish feed URL (free community feed)
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"

# Cache settings
CACHE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
OPENPHISH_CACHE_FILE = os.path.join(CACHE_DIR, "openphish_feed.txt")
OPENPHISH_CACHE_TTL = 3600  # Refresh every 1 hour

# In-memory caches
_phishtank_cache = {}  # url_hash -> {result, timestamp}
_openphish_urls = set()
_openphish_last_update = 0
_openphish_lock = threading.Lock()

# PhishTank cache TTL (don't re-check the same URL for 30 min)
PHISHTANK_CACHE_TTL = 1800

# Request timeout
REQUEST_TIMEOUT = 10


def _url_hash(url):
    """Create a hash key for caching."""
    return hashlib.md5(url.lower().strip().encode()).hexdigest()


def _load_openphish_feed():
    """Download and cache the OpenPhish community feed."""
    global _openphish_urls, _openphish_last_update

    with _openphish_lock:
        now = time.time()
        # Don't refresh if recently updated
        if now - _openphish_last_update < OPENPHISH_CACHE_TTL and _openphish_urls:
            return

        # Try to load from disk cache first (faster, no network)
        if os.path.exists(OPENPHISH_CACHE_FILE):
            try:
                with open(OPENPHISH_CACHE_FILE, "r") as f:
                    urls = set(line.strip().lower() for line in f if line.strip())
                    if urls:
                        _openphish_urls = urls
                        _openphish_last_update = now
                        print(f"  [PhishTank] OpenPhish loaded from cache: {len(urls)} URLs")
                        return
            except Exception:
                pass

        # Try to fetch fresh feed
        try:
            resp = requests.get(
                OPENPHISH_FEED_URL,
                timeout=REQUEST_TIMEOUT,
                headers={"User-Agent": "phishguard/1.0"}
            )
            if resp.status_code == 200 and resp.text.strip():
                urls = set(line.strip().lower() for line in resp.text.splitlines() if line.strip())
                _openphish_urls = urls
                _openphish_last_update = now

                # Save to disk cache
                os.makedirs(CACHE_DIR, exist_ok=True)
                with open(OPENPHISH_CACHE_FILE, "w") as f:
                    f.write(resp.text)
                print(f"  [PhishTank] OpenPhish feed updated: {len(urls)} URLs loaded")
                return
        except Exception as e:
            print(f"  [PhishTank] OpenPhish fetch failed (will work without it): {type(e).__name__}")

        # If we get here, we have no data — that's okay, PhishTank API will still work
        _openphish_last_update = now  # Don't retry immediately


def check_openphish(url):
    """
    Check if a URL is in the OpenPhish feed.
    Returns True if found (known phishing), False otherwise.
    """
    _load_openphish_feed()

    url_lower = url.lower().strip()
    # Check exact match and without trailing slash
    if url_lower in _openphish_urls:
        return True
    if url_lower.rstrip("/") in _openphish_urls:
        return True
    # Check if the URL without protocol matches
    for prefix in ("http://", "https://"):
        if url_lower.startswith(prefix):
            without_proto = url_lower[len(prefix):]
            if without_proto in _openphish_urls or without_proto.rstrip("/") in _openphish_urls:
                return True
            # Also check the opposite protocol
            other = "https://" if prefix == "http://" else "http://"
            if (other + without_proto) in _openphish_urls:
                return True
    return False


def check_phishtank(url):
    """
    Check a URL against PhishTank's API.

    Returns:
        dict with keys:
            - in_database: bool - whether URL was found
            - verified: bool - whether it's verified as phishing
            - phish_id: str or None
            - detail_url: str or None
            - error: str or None (if API call failed)
    """
    url_key = _url_hash(url)

    # Check in-memory cache
    if url_key in _phishtank_cache:
        cached = _phishtank_cache[url_key]
        if time.time() - cached["timestamp"] < PHISHTANK_CACHE_TTL:
            return cached["result"]

    result = {
        "in_database": False,
        "verified": False,
        "phish_id": None,
        "detail_url": None,
        "error": None,
    }

    try:
        # PhishTank API accepts POST with url parameter
        resp = requests.post(
            PHISHTANK_API_URL,
            data={
                "url": url,
                "format": "json",
            },
            headers={
                "User-Agent": "phishguard/1.0",
            },
            timeout=REQUEST_TIMEOUT,
        )

        if resp.status_code == 200:
            try:
                data = resp.json()
                results = data.get("results", {})
                in_db = results.get("in_database", False)
                # PhishTank returns in_database as string "true"/"false" or bool
                if isinstance(in_db, str):
                    in_db = in_db.lower() == "true"
                result["in_database"] = in_db
                if result["in_database"]:
                    verified = results.get("verified", False)
                    if isinstance(verified, str):
                        verified = verified.lower() in ("true", "y", "yes")
                    result["verified"] = verified
                    result["phish_id"] = results.get("phish_id")
                    result["detail_url"] = results.get("phish_detail_page")
            except (json.JSONDecodeError, KeyError, ValueError) as e:
                result["error"] = f"Invalid response from PhishTank: {type(e).__name__}"
        elif resp.status_code == 509:
            result["error"] = "PhishTank rate limit reached"
        else:
            result["error"] = f"PhishTank returned HTTP {resp.status_code}"

    except requests.exceptions.Timeout:
        result["error"] = "PhishTank request timed out"
    except requests.exceptions.ConnectionError:
        result["error"] = "Could not connect to PhishTank"
    except Exception as e:
        result["error"] = f"PhishTank check failed: {type(e).__name__}"

    # Cache the result
    _phishtank_cache[url_key] = {"result": result, "timestamp": time.time()}

    return result


def check_url_against_databases(url):
    """
    Check a URL against all known phishing databases.

    Returns:
        dict with keys:
            - is_known_phishing: bool - definitive answer
            - sources: list of sources that flagged it
            - phishtank: dict with PhishTank result details
            - openphish: bool
    """
    sources = []

    # Check OpenPhish first (fast, local lookup)
    in_openphish = check_openphish(url)
    if in_openphish:
        sources.append("OpenPhish")

    # Check PhishTank API
    phishtank_result = check_phishtank(url)
    if phishtank_result["in_database"] and phishtank_result["verified"]:
        sources.append("PhishTank (verified)")
    elif phishtank_result["in_database"]:
        sources.append("PhishTank (unverified)")

    is_known_phishing = len(sources) > 0

    return {
        "is_known_phishing": is_known_phishing,
        "sources": sources,
        "phishtank": phishtank_result,
        "openphish": in_openphish,
    }


def init_phishing_databases():
    """Initialize phishing databases on startup (pre-load OpenPhish feed)."""
    print("  Loading phishing databases...")
    try:
        _load_openphish_feed()
    except Exception as e:
        print(f"  [Warning] Could not load OpenPhish feed: {type(e).__name__}: {e}")
    print(f"  Phishing databases ready (OpenPhish: {len(_openphish_urls)} URLs)")
    print("  PhishTank API: will check URLs on demand")
