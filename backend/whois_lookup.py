"""
WHOIS Domain Age Lookup with SQLite Caching & Graceful Fallback

Checks when a domain was registered and computes its age in days.
Young domains (<30 days) are highly suspicious for phishing.

Features:
- SQLite cache to avoid hammering WHOIS servers (24-hour TTL)
- Graceful fallback: returns None on failure instead of crashing
- Extracts creation_date from WHOIS records
- Risk classification based on domain age
"""

import os
import time
import sqlite3
import threading
from datetime import datetime, timezone
from urllib.parse import urlparse
from typing import Optional

try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

# Cache configuration
CACHE_DB_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "data", "whois_cache.db"
)
CACHE_TTL_SECONDS = 86400  # 24 hours

# Thread-safe lock for DB operations
_db_lock = threading.Lock()


def _init_cache_db():
    """Create the cache table if it doesn't exist."""
    os.makedirs(os.path.dirname(CACHE_DB_PATH), exist_ok=True)
    with sqlite3.connect(CACHE_DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS whois_cache (
                domain TEXT PRIMARY KEY,
                creation_date TEXT,
                registrar TEXT,
                age_days INTEGER,
                cached_at REAL,
                raw_error TEXT
            )
        """)
        conn.commit()


def _get_from_cache(domain: str) -> Optional[dict]:
    """Check if we have a fresh cached result for this domain."""
    try:
        with sqlite3.connect(CACHE_DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM whois_cache WHERE domain = ?", (domain,)
            ).fetchone()

            if not row:
                return None

            # Check TTL
            if (time.time() - row["cached_at"]) > CACHE_TTL_SECONDS:
                return None  # Expired

            return {
                "domain": row["domain"],
                "creation_date": row["creation_date"],
                "registrar": row["registrar"],
                "age_days": row["age_days"],
                "from_cache": True,
                "error": row["raw_error"],
            }
    except Exception:
        return None


def _save_to_cache(domain: str, creation_date: Optional[str],
                   registrar: Optional[str], age_days: Optional[int],
                   error: Optional[str] = None):
    """Save a WHOIS result to cache."""
    try:
        with sqlite3.connect(CACHE_DB_PATH) as conn:
            conn.execute("""
                INSERT OR REPLACE INTO whois_cache
                (domain, creation_date, registrar, age_days, cached_at, raw_error)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (domain, creation_date, registrar, age_days, time.time(), error))
            conn.commit()
    except Exception:
        pass  # Cache write failure is non-critical


def extract_domain(url: str) -> str:
    """Extract the registrable domain from a URL."""
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        # Remove www. prefix
        if hostname.startswith("www."):
            hostname = hostname[4:]
        return hostname.lower()
    except Exception:
        return ""


def lookup_domain_age(url: str) -> dict:
    """
    Look up the domain age for a URL via WHOIS.

    Returns:
        {
            "domain": "example.com",
            "creation_date": "2020-03-15",
            "registrar": "GoDaddy",
            "age_days": 1580,
            "age_category": "established",  # or "new", "young", "moderate"
            "risk_level": "low",            # low, medium, high, critical
            "from_cache": False,
            "error": None,
        }
    """
    domain = extract_domain(url)

    result = {
        "domain": domain,
        "creation_date": None,
        "registrar": None,
        "age_days": None,
        "age_category": "unknown",
        "risk_level": "unknown",
        "from_cache": False,
        "error": None,
    }

    if not domain:
        result["error"] = "Could not extract domain"
        return result

    # Skip IP addresses
    import re
    ip_pattern = re.compile(
        r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    )
    if ip_pattern.match(domain):
        result["age_category"] = "ip_address"
        result["risk_level"] = "high"
        result["error"] = "IP address (no WHOIS domain data)"
        return result

    # Initialize cache DB
    _init_cache_db()

    # Check cache first
    with _db_lock:
        cached = _get_from_cache(domain)

    if cached:
        result.update(cached)
        result["from_cache"] = True
        # Recompute category from cached age
        if result["age_days"] is not None:
            result["age_category"] = _categorize_age(result["age_days"])
            result["risk_level"] = _assess_risk(result["age_days"])
        return result

    # WHOIS lookup
    if not WHOIS_AVAILABLE:
        result["error"] = "python-whois not installed"
        _save_to_cache(domain, None, None, None, result["error"])
        return result

    try:
        w = whois.whois(domain)

        # Extract creation date
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]  # Take the earliest

        if creation_date:
            # Ensure it's a datetime
            if isinstance(creation_date, str):
                try:
                    creation_date = datetime.strptime(creation_date, "%Y-%m-%d")
                except ValueError:
                    creation_date = None

            if creation_date:
                # Make timezone-aware if needed
                if creation_date.tzinfo is None:
                    creation_date = creation_date.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                age_days = (now - creation_date).days
                creation_str = creation_date.strftime("%Y-%m-%d")

                result["creation_date"] = creation_str
                result["age_days"] = age_days
                result["age_category"] = _categorize_age(age_days)
                result["risk_level"] = _assess_risk(age_days)

        # Extract registrar
        registrar = w.registrar
        if isinstance(registrar, list):
            registrar = registrar[0] if registrar else None
        result["registrar"] = str(registrar)[:100] if registrar else None

        # Cache the result
        with _db_lock:
            _save_to_cache(
                domain,
                result["creation_date"],
                result["registrar"],
                result["age_days"],
            )

    except Exception as e:
        error_msg = str(e)[:200]
        # Common errors: timeout, connection refused, rate-limited
        if "timed out" in error_msg.lower() or "timeout" in error_msg.lower():
            result["error"] = "WHOIS server timed out"
        elif "connection" in error_msg.lower():
            result["error"] = "WHOIS server unreachable"
        elif "rate" in error_msg.lower() or "limit" in error_msg.lower():
            result["error"] = "WHOIS rate-limited (try again later)"
        else:
            result["error"] = f"WHOIS lookup failed: {error_msg}"

        # Cache the error too (so we don't retry immediately)
        with _db_lock:
            _save_to_cache(domain, None, None, None, result["error"])

    return result


def _categorize_age(age_days: int) -> str:
    """Categorize a domain by its age."""
    if age_days < 7:
        return "brand_new"      # Less than a week
    elif age_days < 30:
        return "new"            # Less than a month
    elif age_days < 90:
        return "young"          # Less than 3 months
    elif age_days < 365:
        return "moderate"       # Less than a year
    else:
        return "established"    # Over a year


def _assess_risk(age_days: int) -> str:
    """Assess phishing risk based on domain age."""
    if age_days < 7:
        return "critical"   # Brand new domains are very suspicious
    elif age_days < 30:
        return "high"       # New domains are often phishing
    elif age_days < 90:
        return "medium"     # Young domains need scrutiny
    elif age_days < 365:
        return "low"        # Moderate age, likely fine
    else:
        return "safe"       # Well-established domain


def lookup_domain_age_safe(url: str) -> dict:
    """
    Safe wrapper that never raises exceptions.
    Returns a minimal result on any failure.
    """
    try:
        return lookup_domain_age(url)
    except Exception as e:
        domain = extract_domain(url)
        return {
            "domain": domain,
            "creation_date": None,
            "registrar": None,
            "age_days": None,
            "age_category": "unknown",
            "risk_level": "unknown",
            "from_cache": False,
            "error": str(e)[:200],
        }


def clear_expired_cache():
    """Remove entries older than CACHE_TTL_SECONDS. Call periodically."""
    try:
        cutoff = time.time() - CACHE_TTL_SECONDS
        with sqlite3.connect(CACHE_DB_PATH) as conn:
            conn.execute("DELETE FROM whois_cache WHERE cached_at < ?", (cutoff,))
            conn.commit()
    except Exception:
        pass
