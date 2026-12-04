# AI-Based Cybersecurity Threat Detector

Standalone Python desktop application implementing the B.Tech Mini Project proposal by **Anuj Rathore (2B)**, **Devesh Kumar Sharma (2A)**, and **Ayush Maderna**.

## Features Implemented
1. **Data Collection & Raw Log Parsing:** Built-in cybersecurity network/auth dataset (`cybersecurity_network_logs.csv`), unseen test CSV, raw text security log (`sample_security.log`), plus support for importing external CSV/JSON/LOG files.
2. **Data Preprocessing:** Automatic duplicate removal, missing-value imputation, categorical encoding (`protocol`, `service`, `auth_status`), and standard scaling via scikit-learn `ColumnTransformer`.
3. **Feature Engineering:** `connection_frequency`, `packet_count`, `bytes_transferred`, `failed_login_rate`, `request_frequency`, `connection_duration`, plus derived features (`bytes_per_packet`, `failed_login_count`, `unique_dst_ports`, `is_privileged_port`, `off_hours_activity`).
4. **Machine Learning & Anomaly Detection:** Trains and evaluates **Random Forest** (primary), **Decision Tree**, **Logistic Regression**, **Support Vector Machine (SVM)**, and **Isolation Forest** with Accuracy, Precision, Recall, F1-Score, Confusion Matrix, and Feature Importances.
5. **Real-Time Device, Windows Log & USB Monitoring:**
   - Starts automatically on launch with a clean **Safe / Attention / Threat Alert** verdict banner and **Checked Activities Log**.
   - Cross-platform `psutil` monitoring (active network connections with locked `Accessed At` timestamp, `Duration`, reverse-DNS `Server / Host`, CPU, RAM, and network Kbps).
   - Windows Security (`4624`, `4625`, `1102`, `4720`), System (`7045`), Microsoft Defender (`1116`, `1117`, `5001`, `5007`), and USB PnP connect/disconnect monitoring (gracefully falls back on Linux/macOS; Security channel requires Administrator privileges if restricted by Windows).
6. **Real-Time Pop-Up Notifications & Persistent Alerts:** Native System Tray notifications + non-blocking in-app floating Toast pop-ups for new threats, Windows alerts, and USB connect/disconnect events, persisted in local SQLite (`threat_detector.db`).

## Run on Any Device (Python Source)
```powershell
# Windows
powershell -ExecutionPolicy Bypass -File .\start.ps1
```
```bash
# Linux / macOS
chmod +x start.sh && ./start.sh
```

## Run Tests
```powershell
python -m unittest discover -s tests -v
```

## Build Portable Standalone Windows EXE (Zero Python Required on Target PC)
```powershell
powershell -ExecutionPolicy Bypass -File .\build_portable.ps1
```
Output: `dist/ThreatDetector/ThreatDetector.exe` and `releases/ThreatDetector-Portable-Windows-x64.zip`.


## Team & Roles
| Member | Role and Responsibilities |
| :--- | :--- |
| **Anuj Rathore** | Team Lead (Backend Developer): requirements, coordination, documentation, ingestion, APIs, and backend integration |
| **Devesh Kumar Sharma** | ML Developer (Backend: Database & Access Control): data preparation, training, evaluation, SQLite database design, and alerting |
| **Ayush Maderna** | UI / QA Developer: PySide6 desktop dashboard, custom charts, integration testing, and usability |
