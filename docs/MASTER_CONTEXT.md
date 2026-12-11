# SentinelX — Master Project Context

## Project Overview

SentinelX is a Python-based defensive cybersecurity log analysis and mini Security Operations Center (SOC) project.

Its purpose is to analyze security logs, identify suspicious events, generate alerts, display activity statistics, and create security reports.

## Environment

- Operating system: Windows
- Editor: Visual Studio Code
- Language: Python 3
- Version control: Git and GitHub
- Local directory: `C:\Users\Dell\sentinelx`

## Current Architecture

The main application is contained in `main.py`.

Current functions include:

- `start_sentinelx()`
- `read_logs()`
- `analyze_logs(logs)`
- `detect_threats(results)`
- `display_dashboard(results, alerts)`
- `generate_text_report(results, alerts)`
- `generate_json_report(results, alerts)`
- `main()`

## Completed Features

- Log reading
- Event classification
- Event counting
- Failed login detection
- Unauthorized access detection
- Basic threshold-based threat detection
- Security alert generation
- Terminal SOC dashboard
- Text report generation
- JSON report generation

## Detection Rules

- 3 or more failed login attempts: MEDIUM
- 3 or more ERROR events: HIGH
- At least one unauthorized access event: HIGH

## Report Files

- `reports/security_report.txt`
- `reports/security_report.json`

Both files currently represent the latest analysis and are overwritten on subsequent runs.

## Current Milestone

Step 17 completed.

## Next Development Task

Step 18 — Report History and Timestamped Reports.

## Development Guidelines

1. Explain new concepts clearly.
2. Provide complete updated code when requested.
3. Work in manageable milestones.
4. Test changes before marking steps complete.
5. Update documentation after major milestones.
6. Keep the project focused on defensive cybersecurity.
7. Commit and push meaningful milestones to GitHub.

## Instructions for the Next AI Session

Read this file, `README.md`, `PROGRESS.md`, `CHANGELOG.md`, and `ROADMAP.md` before continuing.

Continue from Step 18. Do not repeat completed work unnecessarily.