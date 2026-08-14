"""
Generate Level 1 Project Presentation as PDF
Project: Phishing Website Detection Using Machine Learning
"""

from fpdf import FPDF
import os


class PresentationPDF(FPDF):
    def __init__(self):
        super().__init__(orientation='L', unit='mm', format='A4')
        # Landscape A4: 297mm x 210mm
        self.set_auto_page_break(auto=False)

    def slide_title(self, title):
        """Add slide title at top."""
        self.set_font("Helvetica", "B", 24)
        self.set_text_color(0, 0, 0)
        self.set_xy(15, 15)
        self.cell(267, 12, title, ln=True)
        self.ln(5)

    def slide_body(self, lines, font_size=13):
        """Add body text lines."""
        self.set_font("Helvetica", "", font_size)
        self.set_text_color(30, 30, 30)
        self.set_x(20)
        for line in lines:
            self.set_x(20)
            self.cell(260, 7, line, ln=True)

    def new_slide(self):
        """Add a new blank slide page."""
        self.add_page()


def create_pdf():
    pdf = PresentationPDF()

    # ===== SLIDE 1: TITLE =====
    pdf.new_slide()
    pdf.set_font("Helvetica", "B", 30)
    pdf.set_text_color(0, 0, 0)
    pdf.set_xy(15, 30)
    pdf.cell(267, 15, "PHISHING WEBSITE DETECTION", ln=True, align="C")
    pdf.set_font("Helvetica", "B", 24)
    pdf.set_xy(15, 48)
    pdf.cell(267, 12, "USING MACHINE LEARNING", ln=True, align="C")

    pdf.ln(15)
    pdf.set_font("Helvetica", "", 14)
    pdf.set_text_color(40, 40, 40)
    details = [
        "Student Name: Amarnad K U",
        "Register Number: 241190104",
        "Programme: BCA (II Year)",
        "",
        "Guide: Nestsoft TechnoMaster Pvt Ltd",
        "Institution: Chinmaya Vishwa Vidyapeth Deemed University, Kochi",
        "",
        "Domain: Artificial Intelligence and Data Science",
    ]
    for line in details:
        pdf.set_x(70)
        pdf.cell(160, 8, line, ln=True)

    # ===== SLIDE 2: ABSTRACT =====
    pdf.new_slide()
    pdf.slide_title("ABSTRACT")
    abstract_lines = [
        "Phishing attacks are one of the most prevalent cybersecurity threats,",
        "causing billions of dollars in losses annually. This project presents a",
        "machine learning-based phishing website detection system that analyzes",
        "URL characteristics and webpage content to classify websites as",
        "legitimate or phishing.",
        "",
        "The system extracts 30 features (10 URL-based + 20 content-based)",
        "and employs Random Forest and SVM classifiers. The application",
        "provides a user-friendly web interface built with Flask, enabling",
        "real-time URL verification with high accuracy.",
        "",
        "Keywords: Phishing Detection, Machine Learning, Random Forest,",
        "URL Analysis, Cybersecurity, Web Security",
    ]
    pdf.slide_body(abstract_lines)

    # ===== SLIDE 3: OBJECTIVES =====
    pdf.new_slide()
    pdf.slide_title("OBJECTIVES")
    objectives = [
        "* To develop a machine learning model that detects phishing",
        "  websites by analyzing URL-based and content-based features.",
        "",
        "* To provide real-time classification with confidence scores.",
        "",
        "* To build an accessible web interface for end users to check URLs.",
        "",
        "* To achieve high accuracy while maintaining low false positive rates.",
        "",
        "* To compare Random Forest and SVM classifiers for",
        "  phishing detection.",
    ]
    pdf.slide_body(objectives)

    # ===== SLIDE 4: EXISTING SYSTEM =====
    pdf.new_slide()
    pdf.slide_title("EXISTING SYSTEM")
    existing = [
        "* Blacklist-based Detection:",
        "  Maintains a database of known phishing URLs and blocks them.",
        "",
        "* Heuristic-based Detection:",
        "  Uses hand-crafted rules to identify phishing patterns.",
        "",
        "* Content-based Detection:",
        "  Analyzes HTML/CSS page content after loading the website.",
        "",
        "* Browser built-in warnings:",
        "  Google Safe Browsing, Microsoft SmartScreen etc.",
    ]
    pdf.slide_body(existing)

    # ===== SLIDE 5: DISADVANTAGES =====
    pdf.new_slide()
    pdf.slide_title("DISADVANTAGES OF EXISTING SYSTEM")
    disadvantages = [
        "* Blacklists cannot detect new (zero-day) phishing URLs.",
        "",
        "* Heuristic methods have high false positive rates and are",
        "  difficult to maintain as phishing techniques evolve.",
        "",
        "* Content-based methods require full page loading, making",
        "  them slow and unable to protect before page access.",
        "",
        "* Proprietary threat feeds are expensive and not accessible",
        "  to individual users or small organizations.",
        "",
        "* Existing tools lack user-friendly interfaces for",
        "  non-technical users.",
    ]
    pdf.slide_body(disadvantages)

    # ===== SLIDE 6: PROPOSED SYSTEM =====
    pdf.new_slide()
    pdf.slide_title("PROPOSED SYSTEM")
    proposed = [
        "* A machine learning-based phishing detection system that",
        "  analyzes both URL features and live webpage content.",
        "",
        "* Uses 30 features (10 URL-based + 20 content-based) for",
        "  comprehensive analysis.",
        "",
        "* Employs Random Forest and SVM classifiers trained on",
        "  4000 synthetic samples (2000 legitimate + 2000 phishing).",
        "",
        "* Provides a Flask web application with a clean UI for",
        "  real-time URL checking.",
        "",
        "* Includes a Chrome browser extension for automatic",
        "  protection while browsing.",
    ]
    pdf.slide_body(proposed)

    # ===== SLIDE 7: ADVANTAGES =====
    pdf.new_slide()
    pdf.slide_title("ADVANTAGES")
    advantages = [
        "* Can detect new/zero-day phishing URLs not in any blacklist.",
        "",
        "* Fast prediction time (milliseconds) - suitable for real-time checking.",
        "",
        "* High accuracy (~97.75%) with low false positive rate.",
        "",
        "* No dependency on expensive proprietary threat feeds.",
        "",
        "* User-friendly web interface accessible to non-technical users.",
        "",
        "* Dual-model approach (Random Forest + SVM) provides robust detection.",
        "",
        "* Browser extension provides seamless protection.",
    ]
    pdf.slide_body(advantages)

    # ===== SLIDE 8: HW/SW SPECIFICATIONS =====
    pdf.new_slide()
    pdf.slide_title("HARDWARE AND SOFTWARE SPECIFICATIONS")
    specs = [
        "Hardware Requirements:",
        "    * Processor: Intel i3 or above",
        "    * RAM: 4 GB minimum",
        "    * Storage: 500 MB free space",
        "    * Internet connection for live URL analysis",
        "",
        "Software Requirements:",
        "    * Operating System: Windows / Linux / macOS",
        "    * Python 3.8+",
        "    * Flask 3.x (Web Framework)",
        "    * scikit-learn (Machine Learning)",
        "    * Chrome/Firefox Browser",
        "    * VS Code / Any Code Editor",
    ]
    pdf.slide_body(specs)

    # ===== SLIDE 9: METHODOLOGY =====
    pdf.new_slide()
    pdf.slide_title("METHODOLOGY")
    methodology = [
        "1. Data Collection:",
        "   Generated 4000 synthetic URLs (2000 legit + 2000 phishing)",
        "",
        "2. Feature Extraction:",
        "   Extract 30 features (10 URL-based + 20 content-based)",
        "",
        "3. Data Preprocessing:",
        "   Train/Test split (80/20) + SMOTE for class balancing",
        "",
        "4. Model Training:",
        "   Random Forest (200 trees) and SVM (RBF kernel)",
        "",
        "5. Model Evaluation:",
        "   Accuracy, Precision, Recall, F1-Score, Confusion Matrix",
        "",
        "6. Deployment:",
        "   Flask web app + Chrome browser extension",
    ]
    pdf.slide_body(methodology)

    # ===== SLIDE 10: TOOLS USED =====
    pdf.new_slide()
    pdf.slide_title("TOOLS USED")
    tools = [
        "Programming Language:",
        "    * Python 3.8+",
        "",
        "Machine Learning Libraries:",
        "    * scikit-learn (Random Forest, SVM)",
        "    * NumPy, Pandas (Data Processing)",
        "    * imbalanced-learn (SMOTE)",
        "",
        "Web Framework:",
        "    * Flask 3.x, Flask-CORS",
        "",
        "Frontend:",
        "    * HTML5, CSS3, JavaScript (ES6+)",
        "",
        "Other Tools:",
        "    * Joblib (Model Persistence)",
        "    * BeautifulSoup4 (Content Analysis)",
        "    * python-whois (Domain Lookup)",
    ]
    pdf.slide_body(tools)

    # ===== SLIDE 11: EXPECTED OUTCOMES =====
    pdf.new_slide()
    pdf.slide_title("EXPECTED OUTCOMES")
    outcomes = [
        "* A trained ML model that classifies URLs as legitimate or",
        "  phishing with ~97.75% accuracy.",
        "",
        "* A web application where users can check any URL in real-time",
        "  and get instant results with confidence scores.",
        "",
        "* A Chrome browser extension that automatically warns users",
        "  when they visit a suspicious website.",
        "",
        "* Feature importance analysis showing which URL/content",
        "  characteristics are most indicative of phishing.",
        "",
        "* A REST API that other applications can integrate",
        "  for phishing detection.",
    ]
    pdf.slide_body(outcomes)

    # ===== SLIDE 12: FUTURE ENHANCEMENTS =====
    pdf.new_slide()
    pdf.slide_title("FUTURE ENHANCEMENTS")
    future = [
        "* Integration with real-world phishing datasets",
        "  (PhishTank, OpenPhish) for improved accuracy.",
        "",
        "* Deep Learning model (CNN/LSTM) that learns directly",
        "  from raw URL character sequences.",
        "",
        "* Real-time threat intelligence feed integration.",
        "",
        "* User feedback loop to continuously improve the model.",
        "",
        "* Multi-language support for internationalized domain",
        "  names (IDN homograph attack detection).",
        "",
        "* Admin dashboard with detection statistics and trends.",
    ]
    pdf.slide_body(future)

    # ===== SLIDE 13: REFERENCES =====
    pdf.new_slide()
    pdf.slide_title("REFERENCES")
    references = [
        "1. Mohammad, R.M. et al. (2014). \"Predicting phishing websites based",
        "   on self-structuring neural network.\" Neural Computing and Applications.",
        "",
        "2. Sahingoz, O.K. et al. (2019). \"Machine learning based phishing",
        "   detection from URLs.\" Expert Systems with Applications, 117.",
        "",
        "3. Breiman, L. (2001). \"Random Forests.\" Machine Learning, 45(1).",
        "",
        "4. Anti-Phishing Working Group (APWG) - apwg.org",
        "",
        "5. scikit-learn Documentation - scikit-learn.org",
        "",
        "6. Flask Web Framework - flask.palletsprojects.com",
    ]
    pdf.slide_body(references, font_size=12)

    # ===== SLIDE 14: THANK YOU =====
    pdf.new_slide()
    pdf.set_font("Helvetica", "B", 40)
    pdf.set_text_color(0, 0, 0)
    pdf.set_xy(15, 60)
    pdf.cell(267, 20, "THANK YOU", ln=True, align="C")
    pdf.set_font("Helvetica", "", 24)
    pdf.set_text_color(80, 80, 80)
    pdf.set_xy(15, 85)
    pdf.cell(267, 15, "Questions?", ln=True, align="C")
    pdf.set_font("Helvetica", "", 16)
    pdf.set_xy(15, 115)
    pdf.cell(267, 10, "Amarnad K U", ln=True, align="C")
    pdf.set_font("Helvetica", "", 14)
    pdf.set_text_color(100, 100, 100)
    pdf.set_xy(15, 128)
    pdf.cell(267, 10, "BCA (II Year) - 241190104", ln=True, align="C")
    pdf.set_xy(15, 140)
    pdf.cell(267, 10, "Chinmaya Vishwa Vidyapeth Deemed University, Kochi", ln=True, align="C")

    # ===== SAVE =====
    output_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "docs", "PhishGuard_Level1_Presentation.pdf")
    pdf.output(output_path)
    print(f"PDF Presentation saved to: {output_path}")
    print(f"Total slides/pages: 14")


if __name__ == "__main__":
    create_pdf()
