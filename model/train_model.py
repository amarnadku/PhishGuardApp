"""
Phishing Detection Model Training Script (Enhanced with Content Features)

This script generates a synthetic dataset with both URL-based and content-based
features, trains Random Forest and SVM classifiers, and saves the best model.

The model uses 30 features:
- 10 URL-based features (url_length, num_dots, etc.)
- 20 content-based features (has_login_form, brand_impersonation_score, etc.)

Algorithms used:
- Random Forest (sklearn.ensemble.RandomForestClassifier)
- Support Vector Machine (sklearn.svm.SVC)

Usage:
    python train_model.py
"""

import re
import random
import os
import numpy as np
import pandas as pd
from urllib.parse import urlparse
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from imblearn.over_sampling import SMOTE
import joblib


# --- Constants ---

LEGITIMATE_DOMAINS = [
    "google.com", "github.com", "amazon.com", "microsoft.com", "apple.com",
    "facebook.com", "twitter.com", "linkedin.com", "youtube.com", "netflix.com",
    "stackoverflow.com", "wikipedia.org", "reddit.com", "medium.com", "nytimes.com",
    "bbc.co.uk", "cnn.com", "spotify.com", "dropbox.com", "slack.com",
]

LEGITIMATE_PATHS = [
    "/", "/about", "/contact", "/products", "/services", "/blog",
    "/help", "/faq", "/terms", "/privacy", "/search", "/login",
    "/docs", "/api", "/settings", "/profile", "/dashboard",
    "/news", "/articles/2024/tech-update", "/shop/electronics",
    "/users/profile/settings", "/repository/main/src",
]

LEGITIMATE_PATHS = [
    "/", "/about", "/contact", "/products", "/services", "/blog",
    "/help", "/faq", "/terms", "/privacy", "/search", "/login",
    "/docs", "/api", "/settings", "/profile", "/dashboard",
    "/news", "/articles/2024/tech-update", "/shop/electronics",
    "/users/profile/settings", "/repository/main/src",
]

SUSPICIOUS_KEYWORDS = ["login", "verify", "secure", "account", "update", "bank",
                       "confirm", "signin", "password", "credential"]

URL_SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
                  "is.gd", "buff.ly", "shorturl.at", "rb.gy"]

MISSPELLED_DOMAINS = [
    "g00gle.com", "goggle.com", "amaz0n.com", "amazom.com",
    "facebo0k.com", "facbook.com", "micros0ft.com", "microsfot.com",
    "paypa1.com", "paypall.com", "app1e.com", "netfliix.com",
    "linkedln.com", "twltter.com", "dropb0x.com", "sp0tify.com",
]

# All 30 feature names (10 URL + 20 content)
URL_FEATURE_NAMES = [
    "url_length", "num_dots", "has_https", "has_ip", "num_subdomains",
    "has_suspicious_keywords", "url_depth", "special_char_count",
    "domain_length", "is_shortened"
]

CONTENT_FEATURE_NAMES = [
    "has_login_form", "has_password_field", "form_action_external",
    "form_action_empty", "num_external_links", "num_hidden_elements",
    "has_iframe", "brand_impersonation_score", "ssl_valid",
    "ssl_days_remaining", "num_redirects", "page_has_input_fields",
    "password_field_count", "suspicious_form_action", "external_favicon",
    "has_popup_script", "content_length_ratio", "meta_refresh_redirect",
    "domain_mismatch_in_form", "obfuscated_js_detected",
]

ALL_FEATURE_NAMES = URL_FEATURE_NAMES + CONTENT_FEATURE_NAMES


# ============================================================
# URL GENERATION
# ============================================================

def generate_legitimate_urls(n=1000):
    """Generate a list of realistic legitimate URLs."""
    urls = []
    for _ in range(n):
        domain = random.choice(LEGITIMATE_DOMAINS)
        path = random.choice(LEGITIMATE_PATHS)
        protocol = "https"  # Legit sites almost always use HTTPS
        # 50/50 mix of www and non-www (both are common for legit sites)
        if random.random() < 0.5:
            url = f"{protocol}://{domain}{path}"
        else:
            url = f"{protocol}://www.{domain}{path}"
        if random.random() > 0.7:
            params = random.choice([
                "?q=search+term", "?page=2", "?id=12345",
                "?ref=homepage", "?lang=en", "?utm_source=email",
            ])
            url += params
        urls.append(url)
    return urls


def generate_phishing_urls(n=1000):
    """Generate a list of realistic phishing URLs."""
    urls = []
    strategies = [
        _phishing_ip_address, _phishing_suspicious_keywords,
        _phishing_excessive_subdomains, _phishing_url_shortener,
        _phishing_misspelled_domain, _phishing_long_url, _phishing_special_chars,
    ]
    for _ in range(n):
        strategy = random.choice(strategies)
        urls.append(strategy())
    return urls


def _phishing_ip_address():
    ip = f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"
    path = random.choice(["/login", "/verify", "/account/secure", "/update-info", "/bank/signin"])
    return f"http://{ip}{path}"


def _phishing_suspicious_keywords():
    keyword = random.choice(SUSPICIOUS_KEYWORDS)
    base_domain = random.choice(["secure-site.com", "online-service.net", "web-portal.org", "user-auth.com"])
    path = f"/{keyword}/{random.choice(['form', 'page', 'confirm', 'submit'])}"
    return f"http://{keyword}-{base_domain}{path}"


def _phishing_excessive_subdomains():
    real_domain = random.choice(["google.com", "paypal.com", "amazon.com", "apple.com"])
    subdomains = ".".join(
        [random.choice(["secure", "login", "verify", "account", "update", "mail", "www"])
         for _ in range(random.randint(3, 6))]
    )
    evil_domain = random.choice(["evil-site.com", "phish-server.net", "fake-host.org"])
    return f"http://{subdomains}.{real_domain}.{evil_domain}/login"


def _phishing_url_shortener():
    shortener = random.choice(URL_SHORTENERS)
    code = "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=random.randint(5, 8)))
    return f"https://{shortener}/{code}"


def _phishing_misspelled_domain():
    domain = random.choice(MISSPELLED_DOMAINS)
    path = random.choice(["/login", "/account/verify", "/secure/update", "/signin", "/"])
    return f"http://{domain}{path}"


def _phishing_long_url():
    base = random.choice(["http://suspicious-site.com", "http://phishing-domain.net"])
    segments = [
        random.choice(["login", "verify", "secure", "account", "update", "confirm", "auth", "user"])
        for _ in range(random.randint(8, 15))
    ]
    path = "/" + "/".join(segments)
    params = "?token=" + "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=50))
    return f"{base}{path}{params}"


def _phishing_special_chars():
    domain = random.choice(["legit-looking.com", "secure-bank.net"])
    special = random.choice(["@", "@evil.com/", "?redirect="])
    path = f"/login{special}phishing-page"
    return f"http://{domain}{path}"


# ============================================================
# URL FEATURE EXTRACTION (for training only)
# ============================================================

def extract_url_features(url):
    """Extract URL-based features for training."""
    features = {}
    try:
        parsed = urlparse(url)
    except Exception:
        parsed = urlparse("http://invalid.com")

    features["url_length"] = len(url)
    features["num_dots"] = url.count(".")
    features["has_https"] = 1 if parsed.scheme == "https" else 0

    ip_pattern = re.compile(
        r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    )
    features["has_ip"] = 1 if ip_pattern.search(url) else 0

    hostname = parsed.hostname if parsed.hostname else ""
    parts = hostname.split(".")
    features["num_subdomains"] = max(0, len(parts) - 2)

    url_lower = url.lower()
    features["has_suspicious_keywords"] = 1 if any(
        kw in url_lower for kw in SUSPICIOUS_KEYWORDS
    ) else 0

    path = parsed.path if parsed.path else ""
    features["url_depth"] = path.count("/")

    special_chars = set("@!#$%^&*()+=[]{}|;:'\"<>,~`")
    features["special_char_count"] = sum(1 for c in url if c in special_chars)
    features["domain_length"] = len(hostname)

    shortener_domains = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
                         "is.gd", "buff.ly", "shorturl.at", "rb.gy"]
    features["is_shortened"] = 1 if any(s in hostname for s in shortener_domains) else 0

    return features


# ============================================================
# CONTENT FEATURE GENERATION (synthetic for training)
# ============================================================

def generate_content_features_legitimate():
    """
    Generate synthetic content features for a legitimate website.

    Legitimate sites typically:
    - Have valid SSL with many days remaining
    - May have login forms but actions point to same domain
    - Low brand impersonation scores
    - Few hidden elements, no obfuscated JS
    - Normal content-length ratios
    """
    has_login = 1 if random.random() < 0.3 else 0  # 30% have login forms

    features = {
        "has_login_form": has_login,
        "has_password_field": has_login,
        "form_action_external": 0 if random.random() > 0.05 else 1,
        "form_action_empty": 0 if random.random() > 0.1 else 1,
        "num_external_links": random.randint(0, 15),
        "num_hidden_elements": random.randint(0, 3),
        "has_iframe": 1 if random.random() < 0.15 else 0,
        "brand_impersonation_score": 0,
        "ssl_valid": 1 if random.random() > 0.05 else 0,
        "ssl_days_remaining": random.randint(30, 365),
        "num_redirects": random.randint(0, 2),
        "page_has_input_fields": 1 if random.random() < 0.5 else 0,
        "password_field_count": 1 if has_login else 0,
        "suspicious_form_action": 0,
        "external_favicon": 0 if random.random() > 0.05 else 1,
        "has_popup_script": 0 if random.random() > 0.1 else 1,
        "content_length_ratio": round(random.uniform(0.15, 0.45), 4),
        "meta_refresh_redirect": 0,
        "domain_mismatch_in_form": 0 if random.random() > 0.02 else 1,
        "obfuscated_js_detected": 0 if random.random() > 0.05 else 1,
    }
    return features


def generate_content_features_phishing():
    """
    Generate synthetic content features for a phishing website.

    Phishing sites typically:
    - Almost always have login/password forms
    - Form actions often external or empty
    - High brand impersonation scores
    - SSL may be missing or newly issued (few days remaining)
    - More hidden elements, obfuscated scripts
    - External favicons (stolen brand icons)
    - Meta refresh redirects
    """
    # Mix of sophisticated (60%) and crude (40%) phishing
    is_sophisticated = random.random() < 0.6

    if is_sophisticated:
        features = {
            "has_login_form": 1,
            "has_password_field": 1,
            "form_action_external": 1 if random.random() < 0.6 else 0,
            "form_action_empty": 1 if random.random() < 0.4 else 0,
            "num_external_links": random.randint(0, 5),
            "num_hidden_elements": random.randint(2, 10),
            "has_iframe": 1 if random.random() < 0.4 else 0,
            "brand_impersonation_score": random.randint(5, 10),
            "ssl_valid": 1 if random.random() < 0.7 else 0,
            "ssl_days_remaining": random.randint(5, 60),
            "num_redirects": random.randint(1, 5),
            "page_has_input_fields": 1,
            "password_field_count": random.randint(1, 3),
            "suspicious_form_action": 1 if random.random() < 0.5 else 0,
            "external_favicon": 1 if random.random() < 0.6 else 0,
            "has_popup_script": 1 if random.random() < 0.3 else 0,
            "content_length_ratio": round(random.uniform(0.05, 0.20), 4),
            "meta_refresh_redirect": 1 if random.random() < 0.3 else 0,
            "domain_mismatch_in_form": 1 if random.random() < 0.7 else 0,
            "obfuscated_js_detected": 1 if random.random() < 0.5 else 0,
        }
    else:
        # Crude phishing — simpler but still detectable
        features = {
            "has_login_form": 1 if random.random() < 0.8 else 0,
            "has_password_field": 1 if random.random() < 0.8 else 0,
            "form_action_external": 1 if random.random() < 0.4 else 0,
            "form_action_empty": 1 if random.random() < 0.6 else 0,
            "num_external_links": random.randint(0, 3),
            "num_hidden_elements": random.randint(0, 5),
            "has_iframe": 1 if random.random() < 0.3 else 0,
            "brand_impersonation_score": random.randint(2, 7),
            "ssl_valid": 0 if random.random() < 0.5 else 1,
            "ssl_days_remaining": random.randint(0, 30),
            "num_redirects": random.randint(0, 3),
            "page_has_input_fields": 1,
            "password_field_count": random.randint(1, 2),
            "suspicious_form_action": 1 if random.random() < 0.3 else 0,
            "external_favicon": 1 if random.random() < 0.4 else 0,
            "has_popup_script": 1 if random.random() < 0.4 else 0,
            "content_length_ratio": round(random.uniform(0.03, 0.15), 4),
            "meta_refresh_redirect": 1 if random.random() < 0.2 else 0,
            "domain_mismatch_in_form": 1 if random.random() < 0.5 else 0,
            "obfuscated_js_detected": 1 if random.random() < 0.3 else 0,
        }

    return features


# ============================================================
# DATASET GENERATION
# ============================================================

def generate_dataset():
    """Generate the full synthetic dataset with URL + content features."""
    print("=" * 60)
    print("PHISHING DETECTION - ENHANCED MODEL TRAINING")
    print("(URL + Content-Based Features)")
    print("=" * 60)
    print("\n[Step 1/5] Generating synthetic dataset...")

    legitimate_urls = generate_legitimate_urls(2000)
    phishing_urls = generate_phishing_urls(2000)

    labels = [0] * len(legitimate_urls) + [1] * len(phishing_urls)
    all_urls = legitimate_urls + phishing_urls

    print("[Step 2/5] Extracting features (URL + Content)...")
    feature_list = []

    for i, url in enumerate(all_urls):
        # Extract URL features
        url_feats = extract_url_features(url)

        # Generate synthetic content features based on label
        if labels[i] == 0:
            # 10% of legit URLs simulate "fetch timeout" (all content zeros)
            # This teaches the model that HTTPS + clean URL + zero content = still legit
            if random.random() < 0.10:
                content_feats = {name: 0 for name in CONTENT_FEATURE_NAMES}
            else:
                content_feats = generate_content_features_legitimate()
        else:
            # 35% of phishing URLs simulate "fetch failed" (site offline/unreachable)
            # This is realistic: many phishing sites go down quickly
            if random.random() < 0.35:
                content_feats = {name: 0 for name in CONTENT_FEATURE_NAMES}
            else:
                content_feats = generate_content_features_phishing()

        # Combine
        combined = {}
        combined.update(url_feats)
        combined.update(content_feats)
        feature_list.append(combined)

    df = pd.DataFrame(feature_list)
    # Ensure column order matches ALL_FEATURE_NAMES
    df = df[ALL_FEATURE_NAMES]
    y = pd.Series(labels, name="label")

    print(f"  Dataset: {len(df)} samples ({sum(y == 0)} legitimate, {sum(y == 1)} phishing)")
    print(f"  Features: {len(ALL_FEATURE_NAMES)} total ({len(URL_FEATURE_NAMES)} URL + {len(CONTENT_FEATURE_NAMES)} content)")
    return df, y


def handle_class_imbalance(X_train, y_train):
    """Handle class imbalance using SMOTE."""
    print("\n[Step 3/5] Handling class imbalance with SMOTE...")
    print(f"  Before SMOTE: Class 0={sum(y_train == 0)}, Class 1={sum(y_train == 1)}")

    smote = SMOTE(random_state=42)
    X_resampled, y_resampled = smote.fit_resample(X_train, y_train)

    print(f"  After SMOTE:  Class 0={sum(y_resampled == 0)}, Class 1={sum(y_resampled == 1)}")
    return X_resampled, y_resampled


def train_models(X_train, y_train, X_test, y_test):
    """Train both Random Forest and SVM classifiers."""
    print("\n[Step 4/5] Training ML models...")

    results = {}

    # --- Model 1: Random Forest ---
    print("\n  Training Random Forest (sklearn.ensemble.RandomForestClassifier)...")
    print("  - n_estimators=200, class_weight='balanced', max_depth=15")

    rf_model = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        class_weight='balanced',
        max_depth=15
    )
    rf_model.fit(X_train, y_train)

    rf_train_acc = accuracy_score(y_train, rf_model.predict(X_train))
    rf_test_acc = accuracy_score(y_test, rf_model.predict(X_test))

    results['random_forest'] = {
        'model': rf_model,
        'train_accuracy': rf_train_acc,
        'test_accuracy': rf_test_acc,
        'name': 'Random Forest (sklearn.ensemble)'
    }

    print(f"  - Training accuracy: {rf_train_acc:.4f}")
    print(f"  - Test accuracy:     {rf_test_acc:.4f}")

    # --- Model 2: SVM ---
    print("\n  Training SVM (sklearn.svm.SVC)...")
    print("  - kernel='rbf', class_weight='balanced', probability=True")

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    svm_model = SVC(
        kernel='rbf',
        random_state=42,
        class_weight='balanced',
        probability=True
    )
    svm_model.fit(X_train_scaled, y_train)

    svm_train_acc = accuracy_score(y_train, svm_model.predict(X_train_scaled))
    svm_test_acc = accuracy_score(y_test, svm_model.predict(X_test_scaled))

    results['svm'] = {
        'model': svm_model,
        'scaler': scaler,
        'train_accuracy': svm_train_acc,
        'test_accuracy': svm_test_acc,
        'name': 'SVM (sklearn.svm)'
    }

    print(f"  - Training accuracy: {svm_train_acc:.4f}")
    print(f"  - Test accuracy:     {svm_test_acc:.4f}")

    return results


def evaluate_and_compare(results, X_test, y_test, feature_names):
    """Evaluate both models and compare their performance."""
    print("\n\n" + "=" * 60)
    print("MODEL COMPARISON")
    print("=" * 60)

    print(f"\n{'Model':<35} {'Train Acc':<12} {'Test Acc':<12}")
    print("-" * 60)

    for key, res in results.items():
        print(f"  {res['name']:<33} {res['train_accuracy']:.4f}       {res['test_accuracy']:.4f}")

    best_key = max(results, key=lambda k: results[k]['test_accuracy'])
    best = results[best_key]

    print(f"\n  Best Model: {best['name']} (Test Accuracy: {best['test_accuracy']:.4f})")

    # Detailed evaluation
    for key, res in results.items():
        model = res['model']
        name = res['name']

        if key == 'svm':
            X_eval = res['scaler'].transform(X_test)
        else:
            X_eval = X_test

        y_pred = model.predict(X_eval)

        print(f"\n\n{'=' * 60}")
        print(f"DETAILED RESULTS: {name}")
        print(f"{'=' * 60}")

        print(f"\nClassification Report:")
        print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))

        cm = confusion_matrix(y_test, y_pred)
        print(f"Confusion Matrix:")
        print(f"                  Predicted Legit  Predicted Phish")
        print(f"  Actual Legit    {cm[0][0]:>14}  {cm[0][1]:>15}")
        print(f"  Actual Phish    {cm[1][0]:>14}  {cm[1][1]:>15}")

    # Feature importance (Random Forest)
    rf_model = results['random_forest']['model']
    print(f"\n\n{'=' * 60}")
    print("FEATURE IMPORTANCE (Random Forest)")
    print(f"{'=' * 60}")

    importances = rf_model.feature_importances_
    indices = np.argsort(importances)[::-1]

    for rank, idx in enumerate(indices, 1):
        bar = "█" * int(importances[idx] * 50)
        print(f"  {rank:>2}. {feature_names[idx]:<30} {importances[idx]:.4f}  {bar}")

    return best_key, results


def save_model(results, best_key, model_dir):
    """Save both models and the scaler to disk."""
    print(f"\n\n[Step 5/5] Saving models...")

    os.makedirs(model_dir, exist_ok=True)

    # Save the best model as the primary model
    best = results[best_key]
    primary_path = os.path.join(model_dir, "phishing_model.pkl")
    joblib.dump(best['model'], primary_path)
    print(f"  Primary model ({best['name']}): {primary_path}")

    # Save Random Forest separately
    rf_path = os.path.join(model_dir, "random_forest_model.pkl")
    joblib.dump(results['random_forest']['model'], rf_path)
    print(f"  Random Forest model: {rf_path}")

    # Save SVM model and scaler
    svm_path = os.path.join(model_dir, "svm_model.pkl")
    scaler_path = os.path.join(model_dir, "svm_scaler.pkl")
    joblib.dump(results['svm']['model'], svm_path)
    joblib.dump(results['svm']['scaler'], scaler_path)
    print(f"  SVM model: {svm_path}")
    print(f"  SVM scaler: {scaler_path}")

    # Save metadata
    metadata = {
        'best_model': best_key,
        'best_model_name': best['name'],
        'best_test_accuracy': best['test_accuracy'],
        'models_trained': list(results.keys()),
        'feature_names': ALL_FEATURE_NAMES,
        'num_url_features': len(URL_FEATURE_NAMES),
        'num_content_features': len(CONTENT_FEATURE_NAMES),
    }
    meta_path = os.path.join(model_dir, "model_metadata.pkl")
    joblib.dump(metadata, meta_path)
    print(f"  Metadata: {meta_path}")


# ============================================================
# MAIN ENTRY POINT
# ============================================================

if __name__ == "__main__":
    random.seed(42)
    np.random.seed(42)

    # ===== ENHANCED URL + CONTENT MODEL TRAINING =====

    # Generate dataset with both URL and content features
    X, y = generate_dataset()

    # Split data 80/20
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"\n  Training set: {len(X_train)} samples")
    print(f"  Test set: {len(X_test)} samples")

    # Handle class imbalance
    try:
        X_train_balanced, y_train_balanced = handle_class_imbalance(X_train, y_train)
    except ImportError:
        print("\n  [NOTE] imbalanced-learn not installed. Using class_weight='balanced' instead.")
        X_train_balanced, y_train_balanced = X_train, y_train

    # Train both models
    results = train_models(X_train_balanced, y_train_balanced, X_test, y_test)

    # Evaluate and compare
    best_key, results = evaluate_and_compare(results, X_test, y_test, feature_names=ALL_FEATURE_NAMES)

    # Save models
    model_dir = os.path.dirname(os.path.abspath(__file__))
    save_model(results, best_key, model_dir)

    print("\n" + "=" * 60)
    print("TRAINING COMPLETE!")
    print("=" * 60)
    print(f"\nModel uses {len(ALL_FEATURE_NAMES)} features:")
    print(f"  • {len(URL_FEATURE_NAMES)} URL-based features")
    print(f"  • {len(CONTENT_FEATURE_NAMES)} content-based features (live page analysis)")
    print(f"\nModels saved:")
    print(f"  • phishing_model.pkl        — Primary model (URL + Content)")
    print(f"  • random_forest_model.pkl   — Random Forest")
    print(f"  • svm_model.pkl             — SVM")
    print(f"\nRun 'python backend/app.py' to start the detection server.\n")
