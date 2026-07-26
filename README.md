

# 🛡️ Phish-Chaser: Multi-Modal Threat Intelligence System
<img width="1777" height="1032" alt="3ef90877-d473-46f9-bb6f-b1c0b6703946" src="https://github.com/user-attachments/assets/5149d0b7-cdcb-4a25-9ba1-597b1e581b3f" />
<img width="1752" height="712" alt="3dca4e49-4461-48ab-9927-ce3565caf235" src="https://github.com/user-attachments/assets/b479da74-2bf6-4c75-8be5-5066fa40fb72" /><img width="1780" height="747" alt="056c530b-8815-48f8-ace2-5b30a7bbd533" src="https://github.com/user-attachments/assets/f206babb-cbd3-4454-abd8-fcb618ad3ed3" />



## 📖 Overview
**Phish-Chaser** is an advanced, end-to-end threat intelligence web application designed to detect and block zero-day phishing attacks. Traditional phishing detectors rely solely on blacklists or basic URL analysis, which fail against modern "contextless" attacks (e.g., disposable, random URLs hosting stolen brand logos). 

This project solves that vulnerability by utilizing a **Multi-Modal "Defense in Depth" Architecture**:
1. **Lexical Engine (Machine Learning):** Analyzes the mathematical structure of the URL using an Ensemble of XGBoost and Random Forest models.
2. **Vision Engine (Deep Learning):** Uses Optical Character Recognition (OCR) on webpage screenshots to extract brand telemetry, catching visual impersonations on unauthorized domains.

## ✨ Core Features
* **Zero-Day Detection:** Identifies malicious credential-harvesting sites before they appear on any security database by catching the visual "lie" of stolen logos.
* **Real-Time SOC Dashboard:** Built with Streamlit and Plotly, featuring a dynamic Master Threat Gauge and live historical scan metrics.
* **Data Normalization Engine:** Includes custom regex and URL parsers that dynamically strip benign prefixes (like `www.`) to prevent training bias and false positives.
* **Explainable AI (XAI):** Features a forensic dropdown in the UI that displays the exact mathematical features driving the algorithmic verdict.

---


## 🛠️ Tech Stack
* **Frontend/UI:** Streamlit, Plotly
* **Machine Learning:** XGBoost, Scikit-Learn (Random Forest), Joblib
* **Computer Vision:** EasyOCR (PyTorch)
* **Data Processing:** Pandas, NumPy, Regex, Urllib

---

## 🧠 How It Works: The Pipeline
1. **Input:** The user provides a suspicious URL and uploads a screenshot of the target landing page.
2. **Lexical Extraction:** The backend mathematically deconstructs the URL into 28 discrete features (e.g., character frequency, subdomain count, hyphens, entropy).
3. **ML Classification:** The features are evaluated by pre-trained XGBoost and Random Forest models to determine a baseline structural risk score.
4. **Spatial OCR Analysis:** EasyOCR scans the screenshot to read text and identify brand names (e.g., "PayPal", "Amazon"). 
5. **Contextual Validation:** The system checks if the identified brand is legally authorized to be hosted on the True Hostname of the URL.
6. **Master Verdict:** If the lexical score is highly anomalous, OR if the OCR detects an unauthorized brand impersonation, the site is flagged as a **CRITICAL THREAT**.

---

## 📊 Explainable AI & Feature Importance
To ensure our machine learning models are transparent, we analyzed the feature importance of both the XGBoost and Random Forest classifiers.

**Key Insights:**
* **Top Threat Indicator:** Both models unanimously identified `num_special_chars_url` as the most critical feature for detecting malicious links. Attackers frequently use excessive special characters (`@`, `-`, `_`) to obfuscate true destinations or embed stolen API keys.
* **XGBoost Behavior:** The XGBoost model heavily isolates the special character count, assigning it over 90% relative importance for its decision trees, making it highly efficient at catching obfuscation.
* **Random Forest Behavior:** The Random Forest model utilizes a more balanced Gini importance spread. While it also prioritizes special characters, it heavily factors in `num_slashes_url`, `path_length`, and `num_dots_url` to evaluate the overall structural anomaly of the routing path.

### XGBoost Feature Importance
![XGBoost Chart](module1/xgboost/xgboost_feature_importance.png)

### Random Forest Feature Importance
![Random Forest Chart](module1/random_forest/rf_feature_importance.png)
---

## 🚀 Installation & Setup

### Prerequisites
Ensure you have Python 3.8+ installed. 

### 1. Clone the Repository
```bash
git clone https://github.com/suriyaSEnthilkumarSD/phising_detection
cd phish-chaser

```

### 2. Install Dependencies

```bash
pip install streamlit pandas plotly xgboost scikit-learn easyocr joblib pillow

```

### 3. Model Setup

Ensure your pre-trained model files and configuration dictionaries are placed in the correct directories:

* `xgboost_lexical_stage1.pkl`
* `random_forest_lexical_stage1.pkl`
* `brand_config.py`
* `ocr_chaser.py`

### 4. Dataset Configuration (Local Setup)

Due to GitHub's file size limits and automated security protocols (which block the upload of real, live phishing URLs containing exposed API keys), the raw datasets and image banks are not included in this repository.

To train the models or run the batch scanners locally, you must recreate the `datasets/` directory and download the raw data from their official sources:

**A. Create the Directory:**
Create a folder named `datasets` in the root directory of the project.

**B. Download the Malicious URL Dataset (PhishTank):**

* Visit [PhishTank](https://www.google.com/search?q=https://phishtank.org/developer_info.php) and download the active phishing URLs dataset in CSV format.
* Save the file as `datasets/phishtank.csv`.

**C. Download the Benign URL Dataset (Tranco):**

* Visit the [Tranco List](https://tranco-list.eu/) and download the most recent top 1 million domains list.
* Save the file as `datasets/tranco.csv`.

**E. Download the Webpage Screenshot Datasets (For OCR Pipeline):**

* Download the **Phish30k** dataset (30,000 malicious webpage screenshots) and the **Benign_30k** dataset (30,000 safe webpage screenshots) used for training and evaluating the OCR engine here: [Link to your Screenshot Dataset]
* Extract the folders into `datasets/phish30k/` and `datasets/benign_30k/`.

**Expected Folder Structure:**

```text
phish-chaser/
├── datasets/
│   ├── benign_30k/         # 30,000 safe webpage screenshots for OCR
│   ├── phish30k/           # 30,000 malicious webpage screenshots for OCR
│   ├── phishtank.csv
│   └── tranco.csv
├── app.py
└── ...

```

### 5. Run the Application

```bash
streamlit run app.py

```

---

## 🎯 Future Enhancements

* **Automated Screenshotting:** Integrate Selenium or Playwright to automatically capture the webpage screenshot in the background using just the URL.
* **Advanced NLP:** Implement BERT to analyze the natural language of the scraped webpage text for urgent/threatening language common in social engineering.
* **Cloud Deployment:** Containerize the application using Docker and deploy via AWS EC2 or Google Cloud Run.

---

> **Disclaimer:** This tool was developed for educational and research purposes as part of a cybersecurity capstone project. Always utilize safe browsing environments when analyzing active malware or live phishing domains.

```

```
