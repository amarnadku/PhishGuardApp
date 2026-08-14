"""
URL Shortener Resolution & Redirect Chain Tracker

Follows the full redirect chain of any URL (especially shortened ones like
bit.ly, tinyurl, etc.) and returns every hop. This exposes the infrastructure
behind phishing campaigns that hide behind multiple redirect layers.

Example:
    bit.ly/abc → track.evil.com → fake-bank-login.net (final)
"""

import requests
from urllib.parse import urlparse
from typing import Optional

# Known URL shortener domains
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "shorturl.at", "rb.gy", "cutt.ly",
    "tiny.cc", "lnkd.in", "t.ly", "surl.li", "rebrand.ly",
    "bl.ink", "short.io", "v.gd", "qr.ae", "x.co",
}

# Max redirects to follow (prevent infinite loops)
MAX_REDIRECTS = 10

# Timeout per request (seconds)
REQUEST_TIMEOUT = 8


def is_shortened_url(url: str) -> bool:
    """Check if a URL is from a known shortener service."""
    try:
        hostname = urlparse(url).hostname
        if not hostname:
            return False
        hostname = hostname.lower()
        return hostname in SHORTENER_DOMAINS
    except Exception:
        return False


def resolve_url(url: str) -> dict:
    """
    Follow the entire redirect chain of a URL.

    Returns:
        {
            "original_url": "https://bit.ly/abc123",
            "final_url": "https://evil-phishing.com/login",
            "is_shortened": True,
            "redirect_chain": [
                {"hop": 1, "url": "https://bit.ly/abc123", "status": 301},
                {"hop": 2, "url": "https://tracker.evil.com/r?id=xyz", "status": 302},
                {"hop": 3, "url": "https://evil-phishing.com/login", "status": 200},
            ],
            "total_redirects": 2,
            "domain_changed": True,
            "domains_visited": ["bit.ly", "tracker.evil.com", "evil-phishing.com"],
            "suspicious": True,
            "error": None,
        }
    """
    result = {
        "original_url": url,
        "final_url": url,
        "is_shortened": is_shortened_url(url),
        "redirect_chain": [],
        "total_redirects": 0,
        "domain_changed": False,
        "domains_visited": [],
        "suspicious": False,
        "error": None,
    }

    try:
        current_url = url
        visited_urls = set()
        chain = []
        domains = []

        for hop in range(1, MAX_REDIRECTS + 1):
            # Prevent circular redirects
            if current_url in visited_urls:
                result["error"] = "Circular redirect detected"
                break
            visited_urls.add(current_url)

            # Track domain
            try:
                domain = urlparse(current_url).hostname or ""
                if domain and domain not in domains:
                    domains.append(domain)
            except Exception:
                pass

            try:
                response = requests.head(
                    current_url,
                    allow_redirects=False,
                    timeout=REQUEST_TIMEOUT,
                    headers={
                        "User-Agent": (
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36 (KHTML, like Gecko) "
                            "Chrome/120.0.0.0 Safari/537.36"
                        )
                    },
                    verify=False,  # Some phishing sites have bad certs
                )
            except requests.exceptions.SSLError:
                # Try without SSL verification
                chain.append({"hop": hop, "url": current_url, "status": "SSL_ERROR"})
                break
            except requests.exceptions.Timeout:
                chain.append({"hop": hop, "url": current_url, "status": "TIMEOUT"})
                break
            except requests.exceptions.ConnectionError:
                chain.append({"hop": hop, "url": current_url, "status": "CONN_ERROR"})
                break
            except Exception as e:
                chain.append({"hop": hop, "url": current_url, "status": "ERROR"})
                result["error"] = str(e)[:200]
                break

            status = response.status_code
            chain.append({"hop": hop, "url": current_url, "status": status})

            # Check if this is a redirect
            if status in (301, 302, 303, 307, 308):
                location = response.headers.get("Location", "")
                if not location:
                    break

                # Handle relative redirects
                if location.startswith("/"):
                    parsed = urlparse(current_url)
                    location = f"{parsed.scheme}://{parsed.netloc}{location}"
                elif not location.startswith("http"):
                    # Relative URL
                    parsed = urlparse(current_url)
                    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rsplit('/', 1)[0]}"
                    location = f"{base}/{location}"

                current_url = location
            else:
                # Final destination reached
                break

        result["redirect_chain"] = chain
        result["final_url"] = current_url
        result["total_redirects"] = max(0, len(chain) - 1)
        result["domains_visited"] = domains
        result["domain_changed"] = len(set(domains)) > 1

        # Determine if the redirect pattern is suspicious
        result["suspicious"] = _is_suspicious_chain(result)

    except Exception as e:
        result["error"] = f"Resolution failed: {str(e)[:200]}"

    return result


def _is_suspicious_chain(result: dict) -> bool:
    """
    Determine if a redirect chain looks suspicious.

    Suspicious indicators:
    - Shortened URL redirecting to a different domain
    - More than 2 redirects
    - Domain changed during redirects
    - Final domain differs significantly from original
    """
    if result["total_redirects"] >= 3:
        return True

    if result["is_shortened"] and result["domain_changed"]:
        return True

    if result["total_redirects"] >= 1 and result["domain_changed"]:
        # Check if the final domain looks phishy
        final_domain = ""
        try:
            final_domain = urlparse(result["final_url"]).hostname or ""
        except Exception:
            pass

        # Suspicious if final domain has IP address
        import re
        ip_pattern = re.compile(
            r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
            r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
        )
        if ip_pattern.search(final_domain):
            return True

        # Suspicious if final domain is very long
        if len(final_domain) > 40:
            return True

    return False


def resolve_url_safe(url: str) -> dict:
    """
    Safe wrapper that never raises exceptions.
    Returns minimal result on any failure.
    """
    try:
        return resolve_url(url)
    except Exception as e:
        return {
            "original_url": url,
            "final_url": url,
            "is_shortened": is_shortened_url(url),
            "redirect_chain": [],
            "total_redirects": 0,
            "domain_changed": False,
            "domains_visited": [],
            "suspicious": False,
            "error": str(e)[:200],
        }
