# SentinelX 🔐

**A Python-Based Security Log Analyzer and Mini SOC Tool**

SentinelX is a beginner-friendly defensive cybersecurity project that analyzes security logs, identifies suspicious activity, generates security alerts, and creates reports.

## Features

- Security log reading and analysis
- INFO, WARNING, and ERROR classification
- Failed login detection
- Unauthorized access detection
- Threshold-based threat detection
- HIGH and MEDIUM security alerts
- Terminal SOC dashboard
- User activity statistics
- Text security reports
- JSON security reports

## Technology Stack

- Python 3
- JSON
- pathlib
- datetime
- Git and GitHub

## Project Structure

```text
sentinelx/
├── data/
│   └── sample_logs.txt
├── docs/
│   ├── MASTER_CONTEXT.md
│   ├── PROGRESS.md
│   ├── CHANGELOG.md
│   └── ROADMAP.md
├── reports/
│   ├── security_report.txt
│   └── security_report.json
├── main.py
├── README.md
└── AI_HANDOVER.md
```

## Installation

Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
```

Enter the project folder:

```bash
cd sentinelx
```

Run SentinelX:

```bash
python main.py
```

## Current Detection Rules

| Detection | Severity |
|---|---|
| 3 or more failed logins | MEDIUM |
| 3 or more ERROR events | HIGH |
| Unauthorized access event | HIGH |

These are basic threshold-based detection rules, not a complete intrusion detection system.

## Generated Reports

SentinelX generates:

- `reports/security_report.txt`
- `reports/security_report.json`

The current implementation overwrites the latest report files on each run.

## Project Status

**Completed through Step 17.**

Next milestone: Step 18 — Report History and Timestamped Reports.

## Project Scope

SentinelX is an educational defensive cybersecurity project. It is designed for log analysis, security monitoring concepts, and basic threat detection.

## Author

Developed as a learning project.