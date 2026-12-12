# Changelog

## Steps 1–17 (Milestone 1)
- Log reading, classification, and event counting.
- Failed login and unauthorized access detection.
- User activity stats.
- Threshold-based MEDIUM / HIGH alerts.
- Terminal SOC dashboard with system status.
- Text and JSON reports.
- Git/GitHub setup and project docs.

## Steps 18–25 — (Milestone 2)
- Timestamped text and JSON report history; latest copies kept.
- Event filtering with `--level` and `--keyword`.
- Tkinter desktop dashboard (`dashboard.py`).
- Detection thresholds moved to `config.json`, with safe fallbacks.
- Failed login spike detection (count within a time window).
- pytest test suite in `tests/`.
- Live log monitor (`monitor.py`) and log simulator (`simulate_logs.py`).
- Code split into the `sentinelx/` package; shared `get_status()`.

