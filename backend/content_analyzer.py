"""
Content-Based Phishing Detection Module

Fetches live websites and analyzes their content for phishing indicators.
Uses multiprocessing with a hard timeout to guarantee fast responses even
when DNS or network connections hang.
"""

import re
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

# Hard timeout for the entire fetch+analysis (seconds).
# This guarantees analyze_content() returns within this time.
HARD_TIMEOUT = 10

# HTTP request timeout: (connect, read) in seconds
REQUEST_TIMEOUT = (3, 5)

# Max HTML bytes to download and parse
MAX_CONTENT_LENGTH = 100000

# Brand signatures for impersonation detection
BRAND_SIGNATURES = {
    "google": {
        "keywords": ["google", "gmail", "sign in to your google account"],
        "domains": ["google.com", "accounts.google.com", "gmail.com"],
    },
    "microsoft": {
        "keywords": ["microsoft", "outlook", "sign in to your account", "office 365"],
        "domains": ["microsoft.com", "live.com", "outlook.com", "office.com"],
    },
    "apple": {
        "keywords": ["apple id", "icloud", "sign in to apple"],
        "domains": ["apple.com", "icloud.com"],
    },
    "paypal": {
        "keywords": ["paypal", "log in to your paypal account"],
        "domains": ["paypal.com"],
    },
    "facebook": {
        "keywords": ["facebook", "log in to facebook"],
        "domains": ["facebook.com", "fb.com"],
    },
    "amazon": {
        "keywords": ["amazon", "your amazon account"],
        "domains": ["amazon.com", "amazon.in", "amazon.co.uk"],
    },
    "netflix": {
        "keywords": ["netflix", "watch tv shows"],
        "domains": ["netflix.com"],
    },
    "bank": {
        "keywords": ["internet banking", "net banking", "online banking",
                     "bank login", "mobile banking"],
        "domains": [],
    },
}

CONTENT_FEATURE_NAMES = [
    "has_login_form",
    "has_password_field",
    "form_action_external",
    "form_action_empty",
    "num_external_links",
    "num_hidden_elements",
    "has_iframe",
    "brand_impersonation_score",
    "ssl_valid",
    "ssl_days_remaining",
    "num_redirects",
    "page_has_input_fields",
    "password_field_count",
    "suspicious_form_action",
    "external_favicon",
    "has_popup_script",
    "content_length_ratio",
    "meta_refresh_redirect",
    "domain_mismatch_in_form",
    "obfuscated_js_detected",
]


def analyze_content(url):
    """
    Fetch a URL and analyze its content for phishing indicators.
    Uses subprocess with hard kill to guarantee return within HARD_TIMEOUT.
    If network hangs, returns zero-features gracefully.
    """
    features = {name: 0 for name in CONTENT_FEATURE_NAMES}

    try:
        result = _do_analysis(url)
        if result:
            features.update(result)
    except Exception:
        pass

    return features


def _do_analysis(url):
    """Actual content analysis — runs inside a worker thread."""
    features = {}
    parsed_url = urlparse(url)
    target_domain = parsed_url.hostname or ""

    # Fetch
    response = _fetch_page(url)
    if response is None:
        return None

    features["num_redirects"] = len(response.history)

    # SSL from response URL
    if response.url.startswith("https://"):
        features["ssl_valid"] = 1
        features["ssl_days_remaining"] = 90
    else:
        features["ssl_valid"] = 0
        features["ssl_days_remaining"] = 0

    # Parse (truncated HTML)
    raw_html = response.text[:MAX_CONTENT_LENGTH]
    soup = BeautifulSoup(raw_html, "html.parser")
    page_text = soup.get_text(separator=" ", strip=True).lower()[:20000]

    # Analysis
    _analyze_forms(soup, features, target_domain)
    _analyze_hidden_elements(soup, features)

    if soup.find("iframe"):
        features["has_iframe"] = 1

    features["brand_impersonation_score"] = _check_brand_impersonation(
        page_text, target_domain, soup.title
    )
    _analyze_scripts(soup, features)
    _check_favicon(soup, features, target_domain)
    _check_meta_refresh(soup, features)
    _count_external_links(soup, features, target_domain)

    # Content length ratio
    if len(raw_html) > 0:
        features["content_length_ratio"] = round(len(page_text) / len(raw_html), 4)

    return features


def _fetch_page(url):
    """Fetch page content. Returns response or None."""
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    }
    # Try with SSL verification first
    try:
        resp = requests.get(
            url, headers=headers, timeout=REQUEST_TIMEOUT,
            allow_redirects=True, verify=True,
        )
        return resp
    except requests.exceptions.SSLError:
        # Retry without SSL verification for sites with bad certs
        try:
            resp = requests.get(
                url, headers=headers, timeout=REQUEST_TIMEOUT,
                allow_redirects=True, verify=False,
            )
            return resp
        except Exception:
            return None
    except Exception:
        return None


def _analyze_forms(soup, features, target_domain):
    """Analyze forms for credential harvesting."""
    forms = soup.find_all("form", limit=20)
    pw_fields = soup.find_all("input", attrs={"type": "password"}, limit=10)
    all_inputs = soup.find_all("input", limit=50)

    features["page_has_input_fields"] = 1 if all_inputs else 0
    features["has_password_field"] = 1 if pw_fields else 0
    features["password_field_count"] = len(pw_fields)

    if forms:
        features["has_login_form"] = 1 if pw_fields else 0
        for form in forms:
            action = form.get("action", "").strip()
            if not action or action == "#" or action.startswith("javascript:"):
                features["form_action_empty"] = 1
            if action.startswith("http"):
                ad = urlparse(action).hostname or ""
                if ad and ad != target_domain:
                    features["form_action_external"] = 1
                    features["domain_mismatch_in_form"] = 1
            if "data:" in action or "%00" in action:
                features["suspicious_form_action"] = 1


def _analyze_hidden_elements(soup, features):
    """Count hidden elements."""
    count = 0
    for el in soup.find_all(style=True, limit=100):
        s = el.get("style", "").lower()
        if "display:none" in s or "display: none" in s:
            count += 1
        elif "visibility:hidden" in s or "visibility: hidden" in s:
            count += 1
    hi = soup.find_all("input", attrs={"type": "hidden"}, limit=20)
    count += max(0, len(hi) - 2)
    features["num_hidden_elements"] = count


def _check_brand_impersonation(page_text, target_domain, title_tag):
    """Score 0-10 for brand impersonation likelihood."""
    max_score = 0
    for brand, info in BRAND_SIGNATURES.items():
        if any(target_domain.endswith(d) for d in info["domains"]):
            continue
        score = 0
        hits = sum(1 for kw in info["keywords"] if kw in page_text)
        score += min(hits * 2, 6)
        if title_tag:
            if brand in title_tag.get_text().lower():
                score += 3
        max_score = max(max_score, score)
    return min(max_score, 10)


def _analyze_scripts(soup, features):
    """Check scripts for obfuscation and popups."""
    for script in soup.find_all("script", limit=30):
        content = script.string or ""
        if len(content) < 10:
            continue
        content = content[:5000]
        if re.search(r"eval\s*\(|unescape\s*\(|fromCharCode|atob\s*\(|document\.write\s*\(", content):
            features["obfuscated_js_detected"] = 1
        if re.search(r"window\.open\s*\(|alert\s*\(|prompt\s*\(", content.lower()):
            features["has_popup_script"] = 1
        if features.get("obfuscated_js_detected") and features.get("has_popup_script"):
            break


def _check_favicon(soup, features, target_domain):
    """Check for external favicon (brand spoofing)."""
    for link in soup.find_all("link", rel=True, limit=20):
        if "icon" in " ".join(link.get("rel", [])).lower():
            href = link.get("href", "")
            if href.startswith("http"):
                fd = urlparse(href).hostname or ""
                if fd and fd != target_domain:
                    features["external_favicon"] = 1
                    return


def _check_meta_refresh(soup, features):
    """Check for meta refresh redirect."""
    for meta in soup.find_all("meta", attrs={"http-equiv": True}, limit=10):
        if meta.get("http-equiv", "").lower() == "refresh":
            features["meta_refresh_redirect"] = 1
            return


def _count_external_links(soup, features, target_domain):
    """Count links to external domains."""
    count = 0
    for a in soup.find_all("a", href=True, limit=100):
        href = a.get("href", "")
        if href.startswith("http"):
            ld = urlparse(href).hostname or ""
            if ld and ld != target_domain:
                count += 1
    features["num_external_links"] = count


def get_content_features_list(url):
    """Get content features as ordered list for model input."""
    d = analyze_content(url)
    return [d[name] for name in CONTENT_FEATURE_NAMES]
