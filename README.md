# Phishing Website Detection Using Machine Learning

A web-based application that detects phishing websites using a Random Forest machine learning classifier. The system analyzes URL-based features to determine whether a given URL is legitimate or potentially a phishing attempt.

![Project Banner](docs/screenshots/banner.png)

## Table of Contents
- [Overview](#overview)
- [Screenshots](#screenshots)
- [Tech Stack](#tech-stack)
- [Features Extracted](#features-extracted)
- [ML Algorithm - Why Random Forest?](#ml-algorithm---why-random-forest)
- [Model Performance](#model-performance)
- [Feature Importance](#feature-importance)
- [Installation & Setup](#installation--setup)
- [Usage](#usage)
- [Project Structure](#project-structure)
- [Future Enhancements](#future-enhancements)
- [References](#references)

## Overview

Phishing is a type of social engineering attack where attackers create fraudulent websites that mimic legitimate ones to steal sensitive information. This project uses machine learning to analyze URL patterns and detect potential phishing websites in real-time.

**Key Highlights:**
- 97.75% test accuracy
- Real-time URL analysis via web interface
- 10 URL-based features extracted for classification
- Flask REST API backend with a clean frontend UI

## Screenshots

| Home Page | Legitimate Result | Phishing Detected |
|-----------|-------------------|-------------------|
| ![Home](docs/screenshots/home.png) | ![Safe](docs/screenshots/legitimate_result.png) | ![Phishing](docs/screenshots/phishing_result.png) |

| Feature Details | API Response |
|-----------------|--------------|
| ![Features](docs/screenshots/features_expanded.png) | ![API](docs/screenshots/api_response.png) |

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Backend | Python, Flask, Flask-CORS |
| Frontend | HTML5, CSS3, Vanilla JavaScript |
| ML Library | scikit-learn (Random Forest) |
| Data Processing | NumPy, Pandas |
| Model Persistence | Joblib |

## Features Extracted

The model analyzes 10 URL-based features:

| # | Feature | Description | Example |
|---|---------|-------------|---------|
| 1 | `url_length` | Total character count of the URL | google.com → 22, suspicious-long-url.com/path/path → 85 |
| 2 | `num_dots` | Number of dots (.) in the URL | Phishing URLs often have more dots |
| 3 | `has_https` | Whether URL uses HTTPS (1/0) | Legitimate sites typically use HTTPS |
| 4 | `has_ip` | IP address present in URL (1/0) | http://192.168.1.1/login → suspicious |
| 5 | `num_subdomains` | Count of subdomains | secure.login.verify.evil.com → 3 subdomains |
| 6 | `has_suspicious_keywords` | Contains words like login, verify, secure, bank (1/0) | Common in phishing URLs |
| 7 | `url_depth` | Number of forward slashes in path | Deeper paths can indicate phishing |
| 8 | `special_char_count` | Count of @, !, #, $, %, etc. | Phishing URLs use special chars to confuse |
| 9 | `domain_length` | Length of the domain name | Phishing domains tend to be longer |
| 10 | `is_shortened` | URL shortener detected (1/0) | bit.ly, tinyurl.com hide real destinations |

## ML Algorithm - Why Random Forest?

### What is Random Forest?
Random Forest is an ensemble learning method that constructs multiple decision trees during training and outputs the mode of their predictions. It combines the concept of bagging (Bootstrap Aggregating) with random feature selection.

### Why Random Forest for Phishing Detection?

1. **High Accuracy with Mixed Feature Types**: Our dataset contains both binary features (has_https, has_ip) and continuous features (url_length, domain_length). Random Forest handles mixed types naturally without requiring feature scaling or normalization.

2. **Resistance to Overfitting**: Unlike a single decision tree, Random Forest averages predictions from 100 trees, significantly reducing overfitting on the training data. Our training accuracy (98.75%) and test accuracy (97.75%) gap is minimal, confirming low overfitting.

3. **Feature Importance Ranking**: Random Forest provides built-in feature importance scores, helping us understand which URL characteristics are most indicative of phishing. This interpretability is crucial for a security application.

4. **Robustness to Noise**: Phishing URLs are diverse and noisy. Random Forest handles outliers well because individual noisy samples only affect a small subset of trees.

5. **Fast Prediction Time**: Once trained, Random Forest predicts in milliseconds — essential for real-time URL checking in a web application.

6. **No Feature Scaling Required**: Unlike SVM or Neural Networks, Random Forest doesn't require feature normalization, simplifying the preprocessing pipeline.

### Model Configuration
```python
RandomForestClassifier(
    n_estimators=100,     # 100 decision trees
    random_state=42,      # Reproducibility
    # Uses Gini impurity by default
    # Uses bootstrap sampling by default
)
```

## Model Performance

### Accuracy Metrics

| Metric | Value |
|--------|-------|
| Training Accuracy | 98.75% |
| Test Accuracy | **97.75%** |
| Dataset Size | 2000 URLs (1000 legitimate + 1000 phishing) |
| Train/Test Split | 80/20 |

### Classification Report

| Class | Precision | Recall | F1-Score | Support |
|-------|-----------|--------|----------|---------|
| Legitimate | 0.98 | 0.98 | 0.98 | 200 |
| Phishing | 0.98 | 0.97 | 0.98 | 200 |
| **Weighted Avg** | **0.98** | **0.98** | **0.98** | **400** |

### Confusion Matrix

|  | Predicted Legitimate | Predicted Phishing |
|--|---------------------|-------------------|
| **Actual Legitimate** | 196 (TN) | 4 (FP) |
| **Actual Phishing** | 5 (FN) | 195 (TP) |

- **False Positive Rate**: 2% (4 legitimate URLs flagged as phishing)
- **False Negative Rate**: 2.5% (5 phishing URLs missed)

## Feature Importance

The Random Forest model reveals which features contribute most to detecting phishing:

```
Feature Importance Ranking:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
1. has_suspicious_keywords   ████████████████████  0.3287 (32.9%)
2. domain_length             ███████████████       0.2589 (25.9%)
3. url_length                ████████              0.1321 (13.2%)
4. is_shortened              █████                 0.0797 (8.0%)
5. has_https                 ███                   0.0480 (4.8%)
6. num_subdomains            ███                   0.0480 (4.8%)
7. num_dots                  ██                    0.0380 (3.8%)
8. url_depth                 ██                    0.0362 (3.6%)
9. special_char_count        █                     0.0208 (2.1%)
10. has_ip                   █                     0.0096 (1.0%)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

**Key Insight**: Suspicious keywords (login, verify, bank, etc.) and domain length are the strongest indicators of phishing, together accounting for ~59% of the model's decision-making.

## Installation & Setup

### Prerequisites
- Python 3.8+
- pip (Python package manager)

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/phishing-detector.git
cd phishing-detector

# 2. Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Linux/Mac
# .venv\Scripts\activate   # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Train the model
python model/train_model.py

# 5. Start the application
python backend/app.py
```

### Access the Application
Open your browser and navigate to: **http://localhost:5000**

## Usage

1. Enter a URL in the input field (e.g., `https://www.google.com`)
2. Click "Check URL" or press Enter
3. View the prediction result:
   - ✅ **Green** = Legitimate website
   - ⚠️ **Red** = Phishing detected
4. Click "Show extracted features" to see the detailed analysis

### API Usage (for developers)

```bash
curl -X POST http://localhost:5000/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "https://www.google.com"}'
```

Response:
```json
{
  "url": "https://www.google.com",
  "prediction": "legitimate",
  "confidence": 95.0,
  "probability_legitimate": 95.0,
  "probability_phishing": 5.0,
  "features": {
    "url_length": 22,
    "num_dots": 2,
    "has_https": 1,
    "has_ip": 0,
    "num_subdomains": 1,
    "has_suspicious_keywords": 0,
    "url_depth": 0,
    "special_char_count": 1,
    "domain_length": 14,
    "is_shortened": 0
  }
}
```

## Project Structure

```
phishing-detector/
├── backend/
│   ├── __init__.py
│   ├── app.py                 # Flask API server + frontend serving
│   └── feature_extractor.py   # URL feature extraction module
├── frontend/
│   ├── index.html             # Main UI page
│   ├── style.css              # Styling
│   └── app.js                 # Frontend logic
├── model/
│   ├── train_model.py         # Model training script
│   └── phishing_model.pkl     # Trained model (generated)
├── docs/
│   ├── project_report.md      # Formal project report
│   └── screenshots/           # UI screenshots
├── requirements.txt           # Python dependencies
└── README.md                  # This file
```

## Future Enhancements

1. **Real Dataset Integration**: Replace synthetic data with real phishing URL datasets from PhishTank or OpenPhish for improved real-world accuracy.

2. **Additional Features**: Add content-based features (page HTML analysis), WHOIS data (domain age, registrar), SSL certificate details, and DNS records.

3. **Deep Learning Model**: Implement a CNN or LSTM model that learns directly from raw URL character sequences, potentially capturing patterns missed by hand-crafted features.

4. **Browser Extension**: Build a Chrome/Firefox extension that automatically checks URLs before the user visits them.

5. **Real-time Threat Feed**: Integrate with live threat intelligence feeds to combine ML predictions with known blacklists.

6. **User Feedback Loop**: Allow users to report false positives/negatives to continuously improve the model.

7. **Multi-language Support**: Detect phishing in internationalized domain names (IDN homograph attacks).

8. **Batch URL Scanning**: Add ability to upload a file with multiple URLs for bulk analysis.

9. **Dashboard & Analytics**: Add an admin dashboard showing detection statistics, most common phishing patterns, and trends over time.

10. **Model Retraining Pipeline**: Automated periodic retraining with new data to keep up with evolving phishing techniques.

## References

1. Mohammad, R.M., Thabtah, F. and McCluskey, L. (2014). "Predicting phishing websites based on self-structuring neural network." *Neural Computing and Applications*, 25(2), pp.443-458.

2. Sahingoz, O.K., Buber, E., Demir, O. and Canbay, B. (2019). "Machine learning based phishing detection from URLs." *Expert Systems with Applications*, 117, pp.345-357.

3. Breiman, L. (2001). "Random Forests." *Machine Learning*, 45(1), pp.5-32.

4. Anti-Phishing Working Group (APWG). "Phishing Activity Trends Reports." https://apwg.org/trendsreports/

5. PhishTank - Community-driven phishing verification. https://phishtank.org/

6. UCI Machine Learning Repository - Phishing Websites Dataset. https://archive.ics.uci.edu/ml/datasets/phishing+websites

7. scikit-learn Documentation - Random Forest Classifier. https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html

8. Flask Web Framework Documentation. https://flask.palletsprojects.com/

---

**Developed by**: Amarnad K U  
**Registration**: 241190104, BCA (II Year)  
**Institution**: Chinmaya Vishwa Vidyapeth Deemed University, Kochi  
**Internship**: Artificial Intelligence and Data Science (120 hours)  
**Duration**: May 2026 - June 2026  
**Organization**: Nestsoft TechnoMaster Pvt Ltd, Infopark, Cochin
