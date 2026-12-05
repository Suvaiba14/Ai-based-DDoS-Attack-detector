# DDOS SENTINEL AI
### AI-Powered DDoS Attack Detection and Prevention System

A complete, full-stack academic cybersecurity web application built with **Python, Flask, Scikit-learn, Pandas, NumPy, Plotly, Matplotlib, Seaborn, Bootstrap 5, and SQLite**.

---

## 1. Project Overview

**DDoS Sentinel AI** analyzes network flow features using supervised Machine Learning to classify network traffic as **NORMAL** or **DDoS ATTACK**, assigns rule-based threat severity (**LOW, MEDIUM, HIGH, CRITICAL**), logs incidents into **SQLite**, visualizes telemetry on an enterprise dark-themed **Security Operations Center (SOC)** dashboard, and provides **simulated application-level IP prevention**.

> **Academic Safety & Integrity Notice**
> - **SIMULATION MODE**: Live monitoring generates synthetic traffic patterns in Python for safe demonstration. It never transmits real attack packets.
> - **SIMULATED PREVENTION**: Blocking/unblocking IPs is simulated inside SQLite (`blocked_ips` table). It never alters the Windows Firewall or OS network configuration.
> - **HONEST METRICS**: All ML accuracy, precision, recall, F1-score, and confusion matrix values are computed from actual test-set evaluation—never hardcoded.

---

## 2. Folder Structure

```text
ddos_sentinel_ai/
├── app.py                        # Flask web application & REST API backend
├── train_model.py                # ML training, comparison & artifact persistence
├── predict.py                    # Standalone CLI prediction script
├── requirements.txt              # Python dependencies
├── README.md                     # Documentation, setup & viva guide
│
├── dataset/
│   ├── generate_sample_dataset.py# Reproducible synthetic CIC-schema generator
│   └── sample_dataset.csv        # Synthetic demonstration dataset (2,525 rows)
│
├── models/
│   ├── best_model.pkl            # Best evaluated Scikit-learn classifier
│   ├── scaler.pkl                # StandardScaler fitted strictly on X_train
│   ├── imputer.pkl               # SimpleImputer fitted strictly on X_train
│   ├── selector.pkl              # SelectKBest feature selector fitted on X_train
│   └── training_metrics.json     # Real evaluated metrics & selected features
│
├── database/
│   ├── database.py               # SQLite schema & CRUD/analytics queries
│   └── sentinel.db               # Auto-initialized SQLite database
│
├── templates/
│   ├── base.html                 # Collapsible SOC sidebar & dark layout
│   ├── index.html                # Overview alias
│   ├── dashboard.html            # SOC KPI cards, charts & recent alerts
│   ├── monitoring.html           # Live traffic simulation dashboard
│   ├── detection.html            # CSV upload & single-flow live inspector
│   ├── performance.html          # 3-model comparison, CM & feature importance
│   ├── history.html              # Searchable/filterable SQLite attack log
│   ├── prevention.html           # Simulated IP blocking & mitigation center
│   ├── reports.html              # Executive & attack history CSV downloads
│   └── settings.html             # Configurable severity thresholds & retraining
│
├── static/
│   ├── css/style.css             # Dark navy/black + neon blue SOC theme
│   ├── js/dashboard.js           # Plotly dashboard charts & polling
│   ├── js/monitoring.js          # Real-time simulation stream & Plotly charts
│   └── images/                   # Matplotlib/Seaborn evaluation plots
│
└── utils/
    ├── preprocessing.py          # Leak-free cleaning, imputation & scaling
    ├── traffic_generator.py      # Python simulation traffic generator
    ├── detection.py              # ML detection engine & metadata preservation
    ├── severity.py               # Configurable rule-based severity classifier
    └── report_generator.py       # Downloadable CSV report builder
```

---

## 3. Dataset Information (Synthetic Demo + CIC Official Download)

### Included Synthetic Demonstration Dataset
`dataset/sample_dataset.csv` is a **clearly labelled synthetic demonstration dataset** modeled after **CIC-IDS2017 / CIC-DDoS2019** flow features (`Flow Duration`, `Total Fwd Packets`, `Flow Packets/s`, `Flow Bytes/s`, `SYN Flag Count`, `ACK Flag Count`, `Flow IAT Mean`, etc.), intentionally containing missing values, `inf` values, and duplicate rows so the preprocessing pipeline performs genuine cleaning.

### Using Official CIC-IDS2017 or CIC-DDoS2019 Datasets
1. Visit the **Canadian Institute for Cybersecurity (UNB)** dataset portal:
   - CIC-IDS2017: `https://www.unb.ca/cic/datasets/ids-2017.html`
   - CIC-DDoS2019: `https://www.unb.ca/cic/datasets/ddos-2019.html`
2. Download the MachineLearningCVE / CSV flow files (e.g., `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`).
3. Place the CSV inside `ddos_sentinel_ai/dataset/` and train directly via:
   ```powershell
   python train_model.py --dataset dataset\your_cic_file.csv
   ```
   Or upload it in the web UI under **Settings → Train Models on Uploaded CSV**.

---

## 4. Windows PowerShell Installation & Execution Commands

Open PowerShell in `ddos_sentinel_ai`:

```powershell
# 1. Navigate to the project folder
cd c:\Users\Admin\Desktop\Cybersecurity\ddos_sentinel_ai

# 2. (Optional) Create & activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) Regenerate sample dataset and retrain ML models
python dataset\generate_sample_dataset.py
python train_model.py

# 5. Launch the Flask SOC web application
python app.py
```

Then open your browser and navigate to:
`http://127.0.0.1:5000`

*(Note: If `python` resolves to a Windows Store alias on your machine, use the explicit Python interpreter path or activate `.venv` first.)*

---

## 5. System Architecture

1. **Data Preprocessing (`utils/preprocessing.py`)**:
   - Standardizes CIC column headers (strips whitespace, maps aliases).
   - Removes duplicate records and converts `+/-inf` to `NaN`.
   - Splits data via stratified `train_test_split` **before** fitting `SimpleImputer(median)`, `SelectKBest(f_classif)`, and `StandardScaler`—preventing data leakage.
2. **ML Training & Comparison (`train_model.py`)**:
   - Trains **Random Forest**, **Decision Tree**, and **Logistic Regression**.
   - Evaluates Accuracy, Precision, Recall, F1-Score, ROC-AUC, and Confusion Matrix on the held-out test set.
   - Dynamically selects and saves the top-performing model (`models/best_model.pkl`).
3. **Detection & Severity Separation (`utils/detection.py`, `utils/severity.py`)**:
   - The ML model performs **binary classification** (`NORMAL` vs `DDoS ATTACK`) with confidence probabilities.
   - A separate configurable rule engine classifies severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) using packet-rate thresholds stored in SQLite.
   - Missing network metadata (`Source IP`, `Destination IP`, `Protocol`) in uploaded CSVs is faithfully shown as `N/A`—never invented.
4. **Persistence & SOC UI (`database/database.py`, `app.py`, `templates/`)**:
   - SQLite stores traffic telemetry, batch summaries, attack history, simulated blocked IPs, and threshold settings.
   - Flask serves interactive Plotly dashboards, CSV detection endpoints, simulated live monitoring, simulated IP blocking, and downloadable CSV reports.

---

## 6. Module-by-Module Viva Explanation Guide

- **`utils/preprocessing.py`**: Explain how data leakage happens if you scale/impute before `train_test_split`, and how fitting `SimpleImputer`, `SelectKBest`, and `StandardScaler` strictly on `X_train` solves it.
- **`train_model.py`**: Explain why comparing ensemble (**Random Forest**), single-tree (**Decision Tree**), and linear (**Logistic Regression**) classifiers using **F1-score** (crucial for imbalanced cyber datasets) is better than relying on accuracy alone.
- **`utils/detection.py` & `predict.py`**: Explain schema validation on uploaded CSVs, `predict_proba()` confidence calculation, and handling missing optional metadata safely.
- **`utils/severity.py`**: Explain the architectural distinction between ML binary threat detection and policy-driven severity classification (`LOW` to `CRITICAL`).
- **`utils/traffic_generator.py`**: Explain how `SIMULATION MODE` synthesizes realistic TCP SYN flood, UDP flood, HTTP flood, and normal web flows safely without generating real network attacks.
- **`database/database.py`**: Explain the 5 normalized SQLite tables (`traffic_records`, `detection_results`, `attack_history`, `blocked_ips`, `settings`) and parameterized queries to prevent SQL injection.
- **`app.py`**: Explain the REST API architecture connecting the Bootstrap + Plotly SOC frontend to the Scikit-learn engine and SQLite database.
