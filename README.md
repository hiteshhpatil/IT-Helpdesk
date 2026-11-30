# AI-Powered IT Helpdesk & Cybersecurity Monitoring System

A portfolio project that combines IT support workflows, machine learning, cybersecurity log review, Linux diagnostics, SQL storage and an interactive dashboard.

## Features

- **IT helpdesk ticket classification:** TF-IDF + Logistic Regression predicts categories such as Network, Performance, Storage, Account, Hardware, Software and Security.
- **Troubleshooting guidance:** Displays a practical first-response checklist for the predicted category.
- **Network anomaly detection:** Isolation Forest flags unusual network-flow rows using bytes, packets, duration, unique destination ports and failed-connection ratio.
- **Authentication log review:** Parses pasted authentication logs and flags failed login events for investigation.
- **Linux diagnostics:** Runs read-only checks for disk, memory, IP configuration, listening sockets and processes when launched on Linux.
- **SQL persistence:** SQLite stores support tickets and detected incidents.
- **Analytics dashboard:** Shows ticket and incident history and category/severity summaries.

## Tech stack

Python · Streamlit · Scikit-learn · Pandas · NumPy · SQLite · Linux · Bash

## Run locally

### 1. Install Python
Use Python 3.10 or newer.

### 2. Clone the repository
```bash
git clone https://github.com/YOUR-USERNAME/ai-it-helpdesk-cybersecurity.git
cd ai-it-helpdesk-cybersecurity
```

### 3. Create and activate a virtual environment

**Windows (PowerShell):**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 4. Install dependencies
```bash
pip install -r requirements.txt
```

### 5. Start the application
```bash
streamlit run app.py
```
Streamlit will show a local URL, usually `http://localhost:8501`.

## How to demonstrate it

1. Open **IT Helpdesk**, enter: `My laptop connects to Wi-Fi but websites do not load`. Analyse it and save the ticket.
2. Open **Network Anomaly**, run the built-in demo traffic and inspect the flagged rows.
3. Open **Login Monitor**, analyse the pre-filled sample authentication log.
4. Open **Linux Diagnostics** on an Ubuntu/Linux machine to run read-only system checks.
5. Open **Analytics** to show saved tickets and incidents.

## Network CSV format

Upload a CSV containing these numeric columns:

| Column | Meaning |
|---|---|
| `bytes` | Bytes observed in a flow |
| `packets` | Packet count |
| `duration` | Flow duration in seconds |
| `unique_ports` | Number of destination ports contacted |
| `failed_ratio` | Failed connection ratio from 0 to 1 |

A small example:
```csv
bytes,packets,duration,unique_ports,failed_ratio
420,10,2.4,2,0.05
1800,55,0.4,75,0.92
360,9,2.1,2,0.00
```

## Important limitations

- The ticket classifier is trained on a small, built-in educational dataset. Its confidence is not a guarantee of correctness.
- The network Isolation Forest model is trained on synthetic baseline traffic. Its alerts are anomaly indicators, not proof of an attack.
- The login monitor currently uses transparent rules to flag failed authentication events; it is not a trained ML model.
- Linux diagnostics are read-only and only run when the app is launched on Linux.
- Use only systems, network captures and logs you own or are explicitly authorised to analyse. Redact usernames, IP addresses and other personal information before sharing logs.

## Suggested improvements

- Train the ticket classifier on a larger labelled support-ticket dataset and evaluate it with a held-out test set.
- Train and evaluate the network model on a labelled dataset such as CIC-IDS2017; document precision, recall and false positives.
- Add ticket status updates, assignment and resolution-time tracking.
- Add role-based access, audit logging and secure deployment configuration before any real organisational use.

## Repository structure

```text
ai-it-helpdesk-cybersecurity/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── data/
│   └── sample_network_traffic.csv
└── scripts/
    └── linux_diagnostics.sh
```

## Author

Hitesh Patil  
B.Tech Computer Science | Interested in IT Support, Networking, Linux, Machine Learning and Cybersecurity
