# Phishing Website Detection Using Machine Learning

## A Project Report

**Submitted by**: Amarnad K U  
**Registration Number**: 241190104  
**Programme**: BCA (II Year)  
**Institution**: Chinmaya Vishwa Vidyapeth Deemed University, Kochi  
**Internship Organization**: Nestsoft TechnoMaster Pvt Ltd, Infopark, Cochin  
**Duration**: 02 May 2026 to 05 June 2026  
**Domain**: Artificial Intelligence and Data Science

---

## Table of Contents
1. [Abstract](#1-abstract)
2. [Introduction](#2-introduction)
3. [Literature Survey](#3-literature-survey)
4. [System Design](#4-system-design)
5. [Implementation](#5-implementation)
6. [Results](#6-results)
7. [Conclusion](#7-conclusion)
8. [References](#8-references)

---

## 1. Abstract

Phishing attacks continue to be one of the most prevalent cybersecurity threats, causing billions of dollars in losses annually. This project presents a machine learning-based phishing website detection system that analyzes URL characteristics to classify websites as legitimate or phishing. The system extracts 10 URL-based features and employs a Random Forest classifier achieving 97.75% accuracy on the test dataset. The application provides a user-friendly web interface built with Flask and vanilla JavaScript, enabling real-time URL verification. The system demonstrates that URL-based features alone, without requiring page content analysis, can effectively identify phishing attempts with high confidence.

**Keywords**: Phishing Detection, Machine Learning, Random Forest, URL Analysis, Cybersecurity, Web Security

---

## 2. Introduction

### 2.1 Background

Phishing is a form of cyber attack where malicious actors create fraudulent websites that impersonate legitimate organizations to trick users into revealing sensitive information such as credentials, credit card numbers, and personal data. According to the Anti-Phishing Working Group (APWG), phishing attacks reached record levels in 2023 with over 4.7 million attacks reported.

### 2.2 Problem Statement

Traditional phishing detection methods rely on blacklists, which are reactive and cannot detect new (zero-day) phishing URLs. There is a need for proactive detection systems that can identify phishing websites based on their characteristics rather than known signatures.

### 2.3 Objective

The objective of this project is to develop a machine learning-based system that:
- Analyzes URL-based features to detect phishing websites
- Provides real-time classification with confidence scores
- Offers an accessible web interface for end users
- Achieves high accuracy while maintaining low false positive rates

### 2.4 Scope

This project focuses on URL-based feature analysis without requiring access to the webpage content or network traffic. This makes the detection faster and applicable even before the page is loaded.

---

## 3. Literature Survey

### 3.1 Existing Approaches to Phishing Detection

| Approach | Description | Limitations |
|----------|-------------|-------------|
| Blacklist-based | Maintains a database of known phishing URLs | Cannot detect new/zero-day attacks |
| Heuristic-based | Uses hand-crafted rules | High false positive rate, difficult to maintain |
| Content-based | Analyzes page HTML/CSS content | Requires page loading, slow |
| URL-based ML | Applies ML on URL features | Our approach - fast, no page access needed |
| Deep Learning | Uses neural networks on raw URLs | Requires large datasets, less interpretable |

### 3.2 Related Work

**Mohammad et al. (2014)** proposed a self-structuring neural network for phishing detection using 30 features from URLs, HTML content, and external services, achieving 92.18% accuracy.

**Sahingoz et al. (2019)** compared seven different classification algorithms for phishing URL detection and found that Random Forest achieved the best performance with 97.98% accuracy using natural language processing features extracted from URLs.

**Rao & Pais (2019)** demonstrated that URL-based features alone can achieve comparable performance to content-based methods, with the advantage of faster detection since no page rendering is required.

**Jain & Gupta (2016)** proposed a client-side approach using 16 URL-based features and achieved 95.8% accuracy, demonstrating the viability of lightweight phishing detection.

### 3.3 Gap Analysis

Most existing systems either:
- Require complex feature extraction from page content (slow)
- Use proprietary threat feeds (expensive)
- Lack user-friendly interfaces for non-technical users

Our project addresses these gaps by providing a fast, URL-only analysis with an intuitive web interface.

---

## 4. System Design

### 4.1 System Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    USER (Browser)                         │
│                                                          │
│  ┌──────────────────────────────────────────────────┐   │
│  │           Frontend (HTML/CSS/JS)                  │   │
│  │  ┌─────────┐  ┌──────────┐  ┌────────────────┐  │   │
│  │  │URL Input│  │Check Btn │  │ Result Display │  │   │
│  │  └─────────┘  └──────────┘  └────────────────┘  │   │
│  └──────────────────────┬───────────────────────────┘   │
└─────────────────────────┼───────────────────────────────┘
                          │ HTTP POST /predict
                          ▼
┌─────────────────────────────────────────────────────────┐
│                  Flask Backend (Port 5000)                │
│                                                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  │
│  │  /predict    │  │   Feature    │  │    Model     │  │
│  │  Endpoint    │──│  Extractor   │──│  Prediction  │  │
│  └──────────────┘  └──────────────┘  └──────────────┘  │
│                                              │           │
│                                              ▼           │
│                                    ┌──────────────┐     │
│                                    │ phishing_    │     │
│                                    │ model.pkl    │     │
│                                    └──────────────┘     │
└─────────────────────────────────────────────────────────┘
```

### 4.2 Data Flow

1. User enters a URL in the web interface
2. Frontend sends POST request with URL to `/predict` endpoint
3. Backend extracts 10 features from the URL
4. Features are passed to the trained Random Forest model
5. Model returns prediction (0=legitimate, 1=phishing) with probability
6. Backend formats response with prediction, confidence, and features
7. Frontend displays result with color coding and details

### 4.3 Feature Engineering

| Feature | Type | Rationale |
|---------|------|-----------|
| url_length | Continuous | Phishing URLs tend to be longer to hide suspicious patterns |
| num_dots | Continuous | More dots suggest excessive subdomains |
| has_https | Binary | Legitimate sites increasingly use HTTPS |
| has_ip | Binary | IP addresses in URLs are highly suspicious |
| num_subdomains | Continuous | Excessive subdomains are a phishing indicator |
| has_suspicious_keywords | Binary | Words like "login", "verify", "bank" are common in phishing |
| url_depth | Continuous | Deeper paths can hide phishing pages |
| special_char_count | Continuous | Special characters confuse users |
| domain_length | Continuous | Phishing domains are often longer |
| is_shortened | Binary | URL shorteners hide the real destination |

### 4.4 Technology Stack

- **Backend**: Python 3.8+, Flask 3.x, Flask-CORS
- **Frontend**: HTML5, CSS3, JavaScript (ES6+)
- **Machine Learning**: scikit-learn, NumPy, Pandas
- **Model Storage**: Joblib

---

## 5. Implementation

### 5.1 Dataset Generation

Due to the dynamic nature of phishing (URLs become inactive quickly), we generated a synthetic dataset of 2000 URLs:

- **1000 Legitimate URLs**: Generated from 20 well-known domains (google.com, github.com, amazon.com, etc.) with realistic paths and query parameters.
- **1000 Phishing URLs**: Generated using 7 different phishing strategies:
  1. IP address-based URLs
  2. Suspicious keyword injection
  3. Excessive subdomain chains
  4. URL shortener masking
  5. Domain misspelling (typosquatting)
  6. Excessively long URLs
  7. Special character insertion

### 5.2 Model Training

```python
# Train/Test split: 80/20 with stratification
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# Random Forest with 100 trees
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)
```

### 5.3 Backend API Implementation

The Flask backend provides:
- `GET /` — Serves the frontend UI
- `GET /health` — API health check
- `POST /predict` — URL classification endpoint

Key design decisions:
- Model loaded once at startup for fast predictions
- CORS enabled for cross-origin requests
- Input validation with helpful error messages
- Auto-prepends `http://` for URLs without protocol

### 5.4 Frontend Implementation

The frontend is a single-page application with:
- Clean, centered card layout with gradient background
- Real-time input validation
- Loading spinner during API calls
- Color-coded results (green/red)
- Collapsible feature details section
- Responsive design for mobile devices

---

## 6. Results

### 6.1 Model Performance

| Metric | Score |
|--------|-------|
| Training Accuracy | 98.75% |
| Test Accuracy | 97.75% |
| Precision (Phishing) | 0.98 |
| Recall (Phishing) | 0.97 |
| F1-Score (Phishing) | 0.98 |

### 6.2 Confusion Matrix

|  | Predicted Legitimate | Predicted Phishing |
|--|---------------------|-------------------|
| **Actual Legitimate** | 196 (True Negative) | 4 (False Positive) |
| **Actual Phishing** | 5 (False Negative) | 195 (True Positive) |

### 6.3 Feature Importance Analysis

The model identified the following features as most important for classification:

1. **has_suspicious_keywords (32.9%)**: The presence of words like "login", "verify", "bank" in URLs is the strongest phishing indicator.
2. **domain_length (25.9%)**: Phishing domains tend to be significantly longer than legitimate ones.
3. **url_length (13.2%)**: Overall URL length provides additional discriminative power.
4. **is_shortened (8.0%)**: URL shorteners are frequently used to hide phishing destinations.

### 6.4 Sample Predictions

| URL | Prediction | Confidence |
|-----|-----------|------------|
| https://www.google.com | ✅ Legitimate | 95.0% |
| https://github.com | ✅ Legitimate | 60.8% |
| http://192.168.1.1/login/verify-account.html | ⚠️ Phishing | 86.0% |
| http://g00gle-secure-login.tk/account | ⚠️ Phishing | 81.0% |

### 6.5 Limitations

- Model trained on synthetic data; real-world phishing URLs may have different patterns
- URL-only analysis cannot detect phishing that perfectly mimics legitimate URL structures
- github.com shows lower confidence (60.8%) due to short domain length resembling shorteners
- Does not analyze page content, SSL certificates, or WHOIS data

---

## 7. Conclusion

### 7.1 Summary

This project successfully demonstrates that machine learning, specifically Random Forest classification, can effectively detect phishing websites based solely on URL characteristics. The system achieves 97.75% accuracy with a balanced precision-recall tradeoff, making it suitable for real-world deployment as a first-line defense against phishing attacks.

### 7.2 Key Achievements

- Developed a complete end-to-end phishing detection system
- Achieved 97.75% test accuracy with only 10 URL-based features
- Built an intuitive web interface accessible to non-technical users
- Created a REST API for integration with other applications
- Demonstrated the viability of URL-only analysis for phishing detection

### 7.3 Learning Outcomes

Through this project, the following skills were developed:
- Machine learning model training and evaluation using scikit-learn
- Feature engineering for cybersecurity applications
- Web application development with Flask
- Frontend development with HTML/CSS/JavaScript
- REST API design and implementation
- Software engineering practices (modular code, documentation)

### 7.4 Future Work

- Integration with real-world phishing datasets (PhishTank, OpenPhish)
- Addition of content-based and WHOIS features
- Browser extension for real-time protection
- Deep learning approach using character-level URL embeddings
- Continuous model retraining pipeline

---

## 8. References

1. Mohammad, R.M., Thabtah, F. and McCluskey, L. (2014). "Predicting phishing websites based on self-structuring neural network." *Neural Computing and Applications*, 25(2), pp.443-458.

2. Sahingoz, O.K., Buber, E., Demir, O. and Canbay, B. (2019). "Machine learning based phishing detection from URLs." *Expert Systems with Applications*, 117, pp.345-357.

3. Rao, R.S. and Pais, A.R. (2019). "Detection of phishing websites using an efficient feature-based machine learning framework." *Neural Computing and Applications*, 31(8), pp.3851-3873.

4. Jain, A.K. and Gupta, B.B. (2016). "A novel approach to protect against phishing attacks at client side using auto-updated white-list." *EURASIP Journal on Information Security*, 2016(1), pp.1-11.

5. Breiman, L. (2001). "Random Forests." *Machine Learning*, 45(1), pp.5-32.

6. Anti-Phishing Working Group (APWG). "Phishing Activity Trends Reports." Available at: https://apwg.org/trendsreports/

7. PhishTank - Community-driven phishing verification. Available at: https://phishtank.org/

8. UCI Machine Learning Repository - Phishing Websites Dataset. Available at: https://archive.ics.uci.edu/ml/datasets/phishing+websites

9. scikit-learn Documentation - Random Forest Classifier. Available at: https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html

10. Flask Web Framework Documentation. Available at: https://flask.palletsprojects.com/

---

*Project completed as part of the Artificial Intelligence and Data Science internship (120 hours) at Nestsoft TechnoMaster Pvt Ltd, Infopark, Cochin.*
