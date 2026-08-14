"""
Phishing Website Detection - Flask API Server
Enhanced with live content analysis.
Free-to-use version with scan history and admin panel.
"""

import os
import sys
import json
import warnings
import traceback
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import joblib
import numpy as np
import urllib3

# Suppress SSL warnings from content analyzer (we check SSL validity separately)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings("ignore", category=UserWarning)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from feature_extractor import extract_features, extract_features_dict, FEATURE_NAMES
from database import init_db, save_scan, get_all_scans, get_stats
from threat_intel import get_threat_intel, generate_report_text
from url_resolver import resolve_url_safe, is_shortened_url
from whois_lookup import lookup_domain_age_safe
from phishtank_checker import check_url_against_databases, init_phishing_databases
from domain_analyzer import analyze_domain_risk, check_content_domain_mismatch
from safe_browsing import check_url as check_safe_browsing, is_configured as sb_configured

FRONTEND_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "frontend")
MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "model", "phishing_model.pkl")

# Maximum time allowed for the entire scan pipeline (seconds)
SCAN_TIMEOUT = 45


def get_site_info(url):
    """Fetch page title and meta description from a URL. Gracefully handles failures."""
    try:
        from urllib.parse import urlparse
        from bs4 import BeautifulSoup
        import requests as req

        parsed = urlparse(url)
        hostname = parsed.hostname or ""

        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
        }
        resp = req.get(url, headers=headers, timeout=(3, 5), allow_redirects=True, verify=False)
        html = resp.text[:100000]
        soup = BeautifulSoup(html, "html.parser")

        # Get title
        title = ""
        title_tag = soup.find("title")
        if title_tag:
            title = title_tag.get_text(strip=True)

        # Get meta description
        description = ""
        meta_desc = soup.find("meta", attrs={"name": "description"})
        if meta_desc:
            description = meta_desc.get("content", "").strip()
        if not description:
            meta_og = soup.find("meta", attrs={"property": "og:description"})
            if meta_og:
                description = meta_og.get("content", "").strip()

        # Get og:site_name
        site_name = ""
        og_name = soup.find("meta", attrs={"property": "og:site_name"})
        if og_name:
            site_name = og_name.get("content", "").strip()

        # Get favicon
        favicon = ""
        icon_link = soup.find("link", rel=lambda x: x and "icon" in " ".join(x).lower())
        if icon_link and icon_link.get("href"):
            fav = icon_link["href"]
            if fav.startswith("//"):
                favicon = "https:" + fav
            elif fav.startswith("/"):
                favicon = f"{parsed.scheme}://{hostname}{fav}"
            elif fav.startswith("http"):
                favicon = fav

        return {
            "title": title[:200],
            "description": description[:500],
            "site_name": site_name[:100],
            "favicon": favicon,
            "domain": hostname,
        }
    except Exception:
        # Return empty info on any failure — don't let this block the scan
        from urllib.parse import urlparse as _up
        hostname = ""
        try:
            hostname = _up(url).hostname or ""
        except Exception:
            pass
        return {
            "title": "",
            "description": "",
            "site_name": "",
            "favicon": "",
            "domain": hostname,
        }



app = Flask(__name__, static_folder=FRONTEND_DIR)
# Allow CORS from any origin (needed for browser extension and localhost frontend)
CORS(app, resources={r"/api/*": {"origins": "*"}}, supports_credentials=False)
CORS(app, resources={r"/health": {"origins": "*"}}, supports_credentials=False)

model = None


def load_model():
    global model
    try:
        model = joblib.load(MODEL_PATH)
        print(f"  Model loaded: {MODEL_PATH}")
    except FileNotFoundError:
        print(f"  ERROR: Model not found at {MODEL_PATH}")
        print("  Run 'python model/train_model.py' first.")
        sys.exit(1)


# === PAGE ROUTES ===

@app.route("/", methods=["GET"])
def home():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/scanner", methods=["GET"])
def scanner_page():
    return send_from_directory(FRONTEND_DIR, "scanner.html")


@app.route("/history", methods=["GET"])
def history_page():
    return send_from_directory(FRONTEND_DIR, "history.html")


@app.route("/admin", methods=["GET"])
def admin_page():
    return send_from_directory(FRONTEND_DIR, "admin.html")


@app.route("/<path:filename>", methods=["GET"])
def serve_static(filename):
    # Don't serve static files for API routes
    if filename.startswith("api/"):
        return jsonify({"error": "Not found"}), 404
    return send_from_directory(FRONTEND_DIR, filename)


# === SCAN API ROUTES ===

def _run_scan_pipeline(url):
    """
    Run the full scan pipeline for a URL. This is wrapped in a thread
    with a timeout to prevent hanging on slow/unreachable sites.
    
    EVERY step is individually wrapped in try/except so a failure in one
    step never crashes the entire scan.
    """
    # --- Step 1: Check against known phishing databases (PhishTank + OpenPhish) ---
    try:
        db_check = check_url_against_databases(url)
    except Exception:
        db_check = {"is_known_phishing": False, "sources": [], "phishtank": {"verified": False, "detail_url": None}, "openphish": False}

    # --- Step 1b: Check Google Safe Browsing API ---
    safe_browsing_result = {"is_threat": False, "threat_type": None, "error": None}
    try:
        if sb_configured():
            safe_browsing_result = check_safe_browsing(url)
            if safe_browsing_result["is_threat"]:
                db_check["is_known_phishing"] = True
                db_check["sources"].append(f"Google Safe Browsing ({safe_browsing_result['threat_type']})")
    except Exception:
        pass

    # --- Step 2: URL Shortener Resolution ---
    try:
        redirect_info = resolve_url_safe(url)
    except Exception:
        redirect_info = {"final_url": url, "is_shortened": False, "total_redirects": 0, "redirect_chain": [], "domain_changed": False, "domains_visited": [], "suspicious": False}

    # Use the FINAL URL for scanning (after all redirects)
    scan_url = redirect_info.get("final_url", url)

    # If original URL wasn't in database, also check the final URL after redirects
    if not db_check["is_known_phishing"] and scan_url != url:
        try:
            db_check_final = check_url_against_databases(scan_url)
            if db_check_final["is_known_phishing"]:
                db_check = db_check_final
        except Exception:
            pass

    # Also check final URL against Google Safe Browsing
    if not db_check["is_known_phishing"] and scan_url != url:
        try:
            if sb_configured():
                sb_final = check_safe_browsing(scan_url)
                if sb_final["is_threat"]:
                    db_check["is_known_phishing"] = True
                    db_check["sources"].append(f"Google Safe Browsing ({sb_final['threat_type']})")
        except Exception:
            pass

    # --- Step 3: Extract features and run ML model ---
    try:
        features = extract_features(scan_url)
        features_dict = dict(zip(FEATURE_NAMES, features))
    except Exception:
        # If feature extraction fails, use zeros
        features = [0] * len(FEATURE_NAMES)
        features_dict = dict(zip(FEATURE_NAMES, features))

    try:
        features_array = np.array(features).reshape(1, -1)
        prediction = model.predict(features_array)[0]
        probabilities = model.predict_proba(features_array)[0]
    except Exception:
        # If model prediction fails, default to uncertain
        prediction = 0
        probabilities = np.array([0.5, 0.5])

    # --- Step 4: Determine prediction ---
    ml_prediction = "phishing" if prediction == 1 else "legitimate"
    ml_confidence = round(float(max(probabilities)) * 100, 2)

    # --- Step 4b: Domain risk analysis (catches typosquatting & suspicious TLDs) ---
    try:
        domain_risk = analyze_domain_risk(scan_url)
    except Exception:
        domain_risk = {"risk_score": 0, "risk_level": "unknown", "factors": [], "typosquat": {"is_typosquat": False, "target_brand": None, "similarity": 0}, "should_override": False}

    # --- Step 5: Fetch site info ---
    try:
        site_info = get_site_info(scan_url)
    except Exception:
        site_info = {"title": "", "description": "", "site_name": "", "favicon": "", "domain": ""}

    # --- Step 5b: Content-domain mismatch (brand on wrong domain) ---
    try:
        content_mismatch = check_content_domain_mismatch(scan_url, site_info)
        if content_mismatch["risk_boost"] > 0:
            domain_risk["risk_score"] = min(100, domain_risk["risk_score"] + content_mismatch["risk_boost"])
            if content_mismatch["is_mismatch"]:
                domain_risk["factors"].append(
                    f"Page claims to be '{content_mismatch['claimed_brand']}' but domain is {content_mismatch['actual_domain']}"
                )
                domain_risk["should_override"] = True
            elif content_mismatch["risk_boost"] >= 15:
                domain_risk["factors"].append("Suspicious page title (login/verify/security alert)")
            # Recalculate risk level
            if domain_risk["risk_score"] >= 60:
                domain_risk["risk_level"] = "critical"
            elif domain_risk["risk_score"] >= 40:
                domain_risk["risk_level"] = "high"
    except Exception:
        pass

    # --- Step 6: Final decision ---
    if db_check["is_known_phishing"]:
        final_prediction = "phishing"
        final_confidence = max(ml_confidence, 95.0)
        detection_source = "database + ML"
    elif domain_risk["should_override"]:
        final_prediction = "phishing"
        final_confidence = max(ml_confidence, min(domain_risk["risk_score"] + 30, 98.0))
        detection_source = "domain analysis"
    else:
        final_prediction = ml_prediction
        final_confidence = ml_confidence
        detection_source = "ML model"

    # --- Step 7: WHOIS Domain Age Lookup ---
    try:
        whois_info = lookup_domain_age_safe(scan_url)
    except Exception:
        whois_info = {"domain": "", "creation_date": None, "registrar": None, "age_days": None, "age_category": "unknown", "risk_level": "unknown", "from_cache": False, "error": "lookup failed"}

    # --- Build response ---
    result = {
        "url": url,
        "scan_url": scan_url,
        "prediction": final_prediction,
        "confidence": final_confidence,
        "probability_legitimate": round(float(probabilities[0]) * 100, 2),
        "probability_phishing": round(float(probabilities[1]) * 100, 2),
        "features": features_dict,
        "analysis_type": "url + content + database",
        "content_analyzed": True,
        "detection_source": detection_source,
        "database_check": {
            "is_known_phishing": db_check["is_known_phishing"],
            "sources": db_check.get("sources", []),
            "phishtank_verified": db_check.get("phishtank", {}).get("verified", False),
            "phishtank_detail": db_check.get("phishtank", {}).get("detail_url"),
        },
        "domain_risk": {
            "risk_score": domain_risk.get("risk_score", 0),
            "risk_level": domain_risk.get("risk_level", "unknown"),
            "factors": domain_risk.get("factors", []),
            "is_typosquat": domain_risk.get("typosquat", {}).get("is_typosquat", False),
            "target_brand": domain_risk.get("typosquat", {}).get("target_brand"),
            "similarity": domain_risk.get("typosquat", {}).get("similarity", 0),
        },
        "redirect_info": {
            "is_shortened": redirect_info.get("is_shortened", False),
            "final_url": redirect_info.get("final_url", url),
            "total_redirects": redirect_info.get("total_redirects", 0),
            "redirect_chain": redirect_info.get("redirect_chain", []),
            "domain_changed": redirect_info.get("domain_changed", False),
            "domains_visited": redirect_info.get("domains_visited", []),
            "suspicious": redirect_info.get("suspicious", False),
        },
        "whois_info": {
            "domain": whois_info.get("domain", ""),
            "creation_date": whois_info.get("creation_date"),
            "registrar": whois_info.get("registrar"),
            "age_days": whois_info.get("age_days"),
            "age_category": whois_info.get("age_category", "unknown"),
            "risk_level": whois_info.get("risk_level", "unknown"),
            "from_cache": whois_info.get("from_cache", False),
            "error": whois_info.get("error"),
        },
        "site_info": site_info,
    }

    return result


@app.route("/api/predict", methods=["POST"])
def api_predict():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "Missing 'url' field"}), 400

    url = data["url"].strip()
    if not url:
        return jsonify({"error": "URL cannot be empty"}), 400

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    try:
        # Run the scan pipeline with a hard timeout to prevent hanging
        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(_run_scan_pipeline, url)
            try:
                result = future.result(timeout=SCAN_TIMEOUT)
            except FuturesTimeout:
                return jsonify({
                    "error": f"Analysis timed out after {SCAN_TIMEOUT}s — the target site may be slow or unreachable"
                }), 504

        # Save to history
        save_scan(
            None,
            url,
            result["prediction"],
            result["confidence"],
            json.dumps(result.get("features", {}))
        )

        return jsonify(result)

    except Exception as e:
        # Provide more specific error messages
        error_msg = str(e)
        if "ConnectionError" in error_msg or "MaxRetryError" in error_msg:
            error_msg = f"Could not connect to {url} — site may be down or blocking requests"
        elif "SSLError" in error_msg:
            error_msg = f"SSL certificate error for {url}"
        elif "Timeout" in error_msg:
            error_msg = f"Connection to {url} timed out — site is unreachable"
        else:
            error_msg = f"Analysis failed: {error_msg}"

        return jsonify({"error": error_msg}), 500


@app.route("/api/history", methods=["GET"])
def api_history():
    scans = get_all_scans()
    return jsonify({"scans": scans})


# === ADMIN API ROUTES ===

@app.route("/api/admin/stats", methods=["GET"])
def api_admin_stats():
    return jsonify(get_stats())


@app.route("/api/admin/scans", methods=["GET"])
def api_admin_scans():
    return jsonify({"scans": get_all_scans()})


# === THREAT INTELLIGENCE API ===

@app.route("/api/threat-intel", methods=["POST"])
def api_threat_intel():
    """Get threat intelligence for a URL."""
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "Missing 'url' field"}), 400

    url = data["url"].strip()
    if not url:
        return jsonify({"error": "URL cannot be empty"}), 400

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    try:
        threat_data = get_threat_intel(url)
        return jsonify(threat_data)
    except Exception as e:
        return jsonify({"error": f"Threat intelligence failed: {str(e)}"}), 500


@app.route("/api/generate-report", methods=["POST"])
def api_generate_report():
    """Generate a threat report for a phishing URL."""
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid request"}), 400

    url = data.get("url", "")
    prediction = data.get("prediction", "phishing")
    confidence = data.get("confidence", 0)

    if not url:
        return jsonify({"error": "URL required"}), 400

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    try:
        threat_data = get_threat_intel(url)
        report = generate_report_text(url, prediction, confidence, threat_data)
        return jsonify({"report": report, "threat_data": threat_data})
    except Exception as e:
        return jsonify({"error": f"Report generation failed: {str(e)}"}), 500


# === LEGACY ENDPOINT (backward compatibility) ===

@app.route("/predict", methods=["POST"])
def predict_legacy():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "Missing 'url' field"}), 400
    url = data["url"].strip()
    if not url:
        return jsonify({"error": "URL cannot be empty"}), 400
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    try:
        features = extract_features(url)
        features_dict = dict(zip(FEATURE_NAMES, features))
        features_array = np.array(features).reshape(1, -1)
        prediction = model.predict(features_array)[0]
        probabilities = model.predict_proba(features_array)[0]
        return jsonify({
            "url": url,
            "prediction": "phishing" if prediction == 1 else "legitimate",
            "confidence": round(float(max(probabilities)) * 100, 2),
            "probability_legitimate": round(float(probabilities[0]) * 100, 2),
            "probability_phishing": round(float(probabilities[1]) * 100, 2),
            "features": features_dict,
            "analysis_type": "url + content",
            "content_analyzed": True,
        })
    except Exception as e:
        return jsonify({"error": f"Prediction failed: {str(e)}"}), 500


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "running", "message": "PhishGuard API is active"})


if __name__ == "__main__":
    print("\n  Initializing PhishGuard (Enhanced)...")
    print("  Features: URL analysis + Live content analysis + Phishing databases")
    init_db()
    load_model()
    init_phishing_databases()
    if sb_configured():
        print("  Google Safe Browsing API: ACTIVE")
    else:
        print("  Google Safe Browsing API: NOT CONFIGURED")
        print("  (Set GOOGLE_SAFE_BROWSING_API_KEY in .env for maximum detection)")
    print("\n  PhishGuard is ready!")
    print("  URL: http://localhost:5000")
    print("  Mode: URL + Content + Domain Analysis + Threat Databases")
    print("  Free to use - no login required\n")
    app.run(host="0.0.0.0", port=5000, debug=True)
