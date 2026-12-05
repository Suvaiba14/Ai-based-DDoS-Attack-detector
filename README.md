# 🛡️ AI-Based DDoS Attack Detector

An intelligent web-based system designed to detect and monitor potential Distributed Denial of Service (DDoS) attacks using Machine Learning.

## 📌 Project Overview

Distributed Denial of Service (DDoS) attacks are a major cybersecurity threat that can disrupt the availability of online services by overwhelming servers with excessive network traffic.

The **AI-Based DDoS Attack Detector** uses machine learning techniques to analyze network traffic patterns, identify suspicious activity, and classify potential malicious traffic.

The project provides a dashboard for monitoring traffic, viewing detection results, analyzing model performance, and generating reports.

## 🎯 Objectives

- Detect potentially malicious network traffic using Machine Learning.
- Identify suspicious traffic patterns associated with DDoS attacks.
- Monitor network traffic through an interactive dashboard.
- Classify traffic based on predicted attack severity.
- Generate reports and visualize detection results.
- Explore AI-driven approaches to network security.

## ✨ Key Features

- **Machine Learning-Based Detection:** Uses a trained ML model to classify network traffic.
- **Traffic Monitoring:** Provides a dashboard for observing traffic activity.
- **Attack Detection:** Identifies potentially suspicious network traffic.
- **Severity Analysis:** Categorizes detected threats based on severity.
- **Performance Visualization:** Displays model comparison and confusion matrix visualizations.
- **Detection History:** Maintains detection records.
- **Report Generation:** Supports generating detection reports.
- **Web-Based Dashboard:** Provides an interactive interface for accessing system features.

## 🛠️ Technologies Used

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Machine Learning | Scikit-learn |
| Data Processing | Pandas, NumPy |
| Web Framework | Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Data Visualization | Matplotlib |
| Model Storage | Pickle |

*Verify the framework and library names against your requirements.txt before publishing.*

## 📂 Project Structure

```text
ddos_sentinel_ai/
│
├── app.py
├── train_model.py
├── predict.py
├── requirements.txt
│
├── database/
│   ├── __init__.py
│   └── database.py
│
├── dataset/
│   ├── generate_sample_dataset.py
│   └── sample_dataset.csv
│
├── models/
│   ├── best_model.pkl
│   ├── imputer.pkl
│   ├── scaler.pkl
│   ├── selector.pkl
│   └── training_metrics.json
│
├── static/
│   ├── css/
│   ├── images/
│   └── js/
│
├── templates/
│
└── utils/
    ├── detection.py
    ├── preprocessing.py
    ├── report_generator.py
    ├── severity.py
    └── traffic_generator.py
```

## ⚙️ Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/Suvaiba14/Ai-based-DDoS-Attack-detector.git
```

### 2. Navigate to the Project Directory

```bash
cd Ai-based-DDoS-Attack-detector/ddos_sentinel_ai
```

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

### 4. Activate the Virtual Environment

For Windows:

```bash
venv\Scripts\activate
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the Application

```bash
python app.py
```

Open your browser and navigate to:

```text
http://127.0.0.1:5000/
```

## 🧠 Machine Learning Workflow

The system follows a machine learning workflow:

1. **Dataset Preparation:** Loads network traffic data for analysis.
2. **Data Preprocessing:** Handles missing values and prepares features.
3. **Feature Selection:** Selects relevant features for model training.
4. **Model Training:** Trains a machine learning model using the prepared dataset.
5. **Prediction:** Uses the trained model to classify incoming traffic data.
6. **Detection and Analysis:** Presents classification results through the dashboard.

## 📊 Model Evaluation

The project includes model evaluation and visualization resources such as:

- Confusion Matrix
- Model Comparison
- Training Metrics

These visualizations help analyze the performance of the trained model.

## 🔮 Future Enhancements

- Real-time network traffic integration.
- Improved detection accuracy through advanced ML/DL models.
- Enhanced anomaly detection capabilities.
- Automated alert and notification mechanisms.
- Deployment on cloud infrastructure.
- Improved scalability and monitoring capabilities.

## ⚠️ Disclaimer

This project is developed for educational and research purposes to explore Machine Learning applications in cybersecurity.

The system should be tested in authorized environments using controlled or publicly available datasets. It is not intended to replace professional network security solutions.

---

⭐ If you find this project interesting, consider giving the repository a star!
