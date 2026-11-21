# 🛡️ Windows Brute-Force Detector

A Python-based Windows Security Monitoring System that detects potential brute-force login attempts by analyzing failed Windows login events (Event ID 4625).

The project collects failed login events from Windows Security Logs, analyzes login activity within a configurable time window, classifies security alerts by severity, and displays the results through an interactive Streamlit dashboard.

## 🚀 Features

- **Windows Security Log Monitoring:** Collects failed login events using Windows Event ID 4625.
- **Failed Login Analysis:** Extracts usernames, source IP addresses, timestamps, and computer information.
- **Brute-Force Detection:** Identifies repeated failed login attempts using a configurable threshold and time window.
- **Severity Classification:** Categorizes detected incidents as MEDIUM, HIGH, or CRITICAL.
- **IP Address Analysis:** Classifies source IP addresses as Localhost, Private IP, Public IP, or Other / Reserved.
- **Security Dashboard:** Displays scan information, security metrics, incident details, and charts.
- **JSON Reporting:** Generates structured security reports.
- **CSV Export:** Allows users to download incident reports.
- **Automated Testing:** Includes parser, detector, and dashboard report-generation test scripts.

## 🛠️ Technologies Used

- Python
- Streamlit
- Pandas
- Windows Security Event Logs
- JSON
- XML
- IP Address Processing

## 📂 Project Structure

```text
Windows-BruteForce-Detector/
│
├── agent/
│   └── windows_agent.py
│
├── logs/
│
├── reports/
│   └── brute_force_report.json
│
├── screenshots/
│
├── parser.py
├── detector.py
├── analyzer.py
├── dashboard.py
│
├── test_parser.py
├── test_detector.py
├── test_dashboard.py
│
├── requirements.txt
└── README.md
```

## ⚙️ Detection Configuration

| Parameter | Configuration |
|---|---|
| Monitored Event ID | 4625 |
| Failed Attempt Threshold | 5 |
| Detection Time Window | 5 minutes |
| Grouping Method | Username and IP Address |

### Alert Severity Classification

| Failed Attempts | Severity |
|---|---|
| 5–7 | MEDIUM |
| 8–10 | HIGH |
| 11 or more | CRITICAL |

*Severity is determined by the maximum number of failed attempts within the configured time window.*

## 💻 Installation and Setup

### 1. Clone the Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd Windows-BruteForce-Detector
```

Replace `YOUR_GITHUB_REPOSITORY_URL` with your actual GitHub repository URL.

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

### 3. Activate the Virtual Environment

For Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the Security Analyzer

Open VS Code or PowerShell as Administrator and execute:

```bash
python analyzer.py
```

Administrator privileges may be required to access Windows Security Logs.

### 6. Launch the Dashboard

```bash
streamlit run dashboard.py
```

Open the following address in your browser:

```text
http://localhost:8501
```

## 🧪 Testing

Run the individual test scripts:

```bash
python test_parser.py
python test_detector.py
python test_dashboard.py
```

These tests check event parsing, brute-force detection, severity classification, and dashboard report generation.

## 📊 Dashboard Overview

The dashboard provides:

- Scan status and report generation time
- Total failed login events
- Detected security incidents
- Targeted accounts and unique source IPs
- Alert severity metrics
- Source IP analysis
- Incident timeline
- Security recommendations
- CSV report download


## 🖼️ Project Screenshots

### Dashboard Overview
![Dashboard Overview](screenshots/dashboard_overview.png)

### Alert Severity
![Alert Severity](screenshots/alert_severity.png)

### Terminal Analysis
![Terminal Analysis](screenshots/terminal_analysis.png)

### Test Results
![Test Results](screenshots/test_results.png)


## 🔐 Security Notes

- This project is designed for Windows environments.
- Windows Security Log access may require Administrator privileges.
- Event ID 4625 represents a failed login attempt.
- A failed login event alone does not confirm a brute-force attack.
- The detector identifies potential brute-force activity based on repeated failed attempts within the configured time window.
- Source IP addresses such as `127.0.0.1` represent localhost and should not be treated as evidence of an external attacker.

## 🎯 Project Objective

The objective of this project is to develop a lightweight security monitoring tool that helps identify suspicious login activity on Windows systems and presents useful security insights through an interactive dashboard.

## 👩‍💻 Author

**Debalina Das**

Cybersecurity | Security Monitoring | Python

---

*Windows Brute-Force Detector — Security Monitoring and Failed Login Analysis.*