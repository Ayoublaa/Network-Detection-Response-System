# Network Detection & Response (NDR) System

A complete Python-based cybersecurity tool for monitoring, detecting, and responding to network threats in real time. Designed for local environments and lab setups, it combines low-level network scanning with machine learning for anomaly detection.

![Dashboard Preview](photo/dashboard.png)

## 🚀 Key Features

- **Active Network Scanning**: Complete discovery using ARP, IPv6 NDP, and Port scanning (via Scapy).
- **Passive Monitoring**: Sniffs network traffic (ARP/DHCP/DNS) without disruption.
- **Machine Learning Anomaly Detection**: Uses `IsolationForest` to profile normal behavior and score malicious anomalies.
- **Automated Incident Response**: Cross-platform OS firewall integration (Windows `netsh`, Linux `iptables`, macOS `pfctl`) to automatically block malicious IPs.
- **Multi-channel Alerting**: Notifies SOC teams via Email, Discord, and Slack webhooks.
- **Web-based Dashboard**: A sleek, real-time UI built with Flask to visualize threats and manage devices.
- **Authentication**: Secured login portal for accessing the dashboard.

![Login Page](photo/login.png)

## 🛠️ Technology Stack

- **Backend**: Python, Flask
- **Networking**: Scapy
- **Machine Learning**: Scikit-Learn (`IsolationForest`)
- **Database**: SQLite
- **Frontend**: HTML5, CSS3, JavaScript (Auto-refresh & data visualization)

## ⚙️ Installation

1. Clone the repository
   ```bash
   git clone https://github.com/Ayoublaa/Network-Detection-Response-System.git
   cd Network-Detection-Response-System
   ```

2. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Run the system (requires Administrator/root privileges for packet sniffing and firewall control):
   ```bash
   python main.py
   ```

4. Access the web dashboard at `http://localhost:5000`

## 📂 Project Architecture

- `core/`: Network scanning engines and core logic
- `detection/`: Behavioral rules and Machine Learning anomaly scoring
- `response/`: Notification webhooks and OS firewall action layer
- `ui/`: Flask web application, API routes, and templates
- `database/`: Persistent SQLite event and device modeling
- `utils/`: Assorted helper functions and logging

## 🔒 Security Notes

- This tool modifies firewall rules when threats are blocked. Always configure it carefully.
- Logs are tamper-protected using hashing mechanisms.
- Do not run in production enterprise networks without proper authorization and testing.

## 📄 License
Internal use / Showcase project. All rights reserved.