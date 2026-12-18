# SentinelX

A Python security log analyzer and mini SOC tool. It reads security logs, detects suspicious activity, raises alerts, and writes reports. It can run once on a log file, watch a log live, or show a desktop dashboard. Built for education.

## Features
- Log analysis (INFO / WARNING / ERROR counts, user activity stats)
- Threshold-based alerts (MEDIUM / HIGH) with configurable rules
- Failed login spike detection (many failures in a short time)
- Terminal SOC dashboard and a Tkinter desktop dashboard
- Event filtering by level and keyword
- Live log monitoring with a log simulator
- Text and JSON reports with timestamped history
- Automated tests (pytest)
- Linux `auth.log` support (SSH logins, failures, sudo violations)

## Requirements
Python 3.8 or newer. The GUI uses Tkinter, which ships with Python. Tests need pytest (`pip install pytest`).

## Usage
```bash
python main.py                              # analyze data/sample_logs.txt
python main.py --level WARNING              # also list only WARNING events
python main.py --keyword login              # also list events containing "login"
python dashboard.py                         # desktop dashboard
python monitor.py                           # watch data/live_logs.txt live
python monitor.py --save-report             # save reports when monitoring stops
python simulate_logs.py --clear --attack    # write fake events (run in a second terminal)
python -m pytest                            # run the tests
python main.py --file data/auth_sample.log  # Linux auth.log (auto-detected)

```

## Detection Rules
| Rule | Severity | Config key (default) |
|---|---|---|
| Failed logins reach the threshold | MEDIUM | `failed_login_threshold` (3) |
| ERROR events reach the threshold | HIGH | `error_threshold` (3) |
| Unauthorized access events reach the threshold | HIGH | `unauthorized_threshold` (1) |
| Failed logins within a time window | HIGH | `spike_threshold` (3) in `spike_window_minutes` (5) |

Edit `config.json` to change a rule. Missing or invalid values fall back to the defaults.

System status: CRITICAL if any HIGH alert, WARNING if any MEDIUM alert, otherwise NORMAL.

## Reports
Each run saves `reports/security_report_<YYYYMMDD_HHMMSS>.txt` and `.json`.
`security_report.txt` and `security_report.json` always hold the latest run.

## Log Format
```text
2026-12-09 10:05:00 WARNING Failed login attempt
```
Date, time, level (INFO / WARNING / ERROR), then the message.

`auth.log` lines with ISO timestamps and a timezone offset (like `+05:30`) are converted to UTC so events from different zones line up. Classic syslog timestamps have no timezone and are used as written.

## Project Structure
```text
sentinelx/
├── sentinelx/
│   ├── config.py        paths, default thresholds, config loading
│   ├── analysis.py      reading, counting, filtering, spike peak
│   ├── detection.py     alert rules and system status
│   ├── reports.py       text and JSON reports
│   ├── display.py       terminal output
│   └── cli.py           command line options and main()
├── data/
├── reports/
├── tests/
├── docs/
├── main.py
├── monitor.py
├── dashboard.py
├── simulate_logs.py
└── config.json
```

## Development Steps
| Step | What was built |
|---|---|
| 1 | Project setup and Python environment |
| 2 | Sample log file |
| 3 | Log reading |
| 4 | INFO / WARNING / ERROR classification |
| 5 | Event counting |
| 6 | Failed login detection |
| 7 | Unauthorized access detection |
| 8 | User activity stats |
| 9 | Threshold-based detection rules |
| 10 | MEDIUM / HIGH alerts |
| 11 | Terminal SOC dashboard |
| 12 | System status |
| 13 | Text security report |
| 14 | JSON security report |
| 15 | Git and GitHub setup |
| 16 | Project documentation |
| 17 | Milestone 1 complete |
| 18 | Timestamped report history |
| 19 | Event filtering (`--level`, `--keyword`) |
| 20 | Tkinter desktop dashboard |
| 21 | Configurable thresholds (`config.json`) |
| 22 | Failed login spike detection |
| 23 | Automated tests (pytest) |
| 24 | Live log monitor and log simulator |
| 25 | Modular package structure |
| 26 | Users and IP addresses, per-IP brute force detection |
| 27 | Linux auth.log support (auto-detected, converted to SentinelX format) |
| 28 | Timezone normalization (UTC) and spike window boundary tests |
| 29 | Normalize auth.log ISO timestamps to UTC, add window boundary tests |
## Status
Completed through Step 29.

Educational defensive security project.