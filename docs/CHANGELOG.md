# Changelog

## Steps 1–17 (Milestone 1)
- Log reading, classification, and event counting.
- Failed login and unauthorized access detection.
- User activity stats.
- Threshold-based MEDIUM / HIGH alerts.
- Terminal SOC dashboard with system status.
- Text and JSON reports.
- Git/GitHub setup and project docs.

## Steps 18–28 — (Milestone 2)
- Timestamped text and JSON report history; latest copies kept.
- Event filtering with `--level` and `--keyword`.
- Tkinter desktop dashboard (`dashboard.py`).
- Detection thresholds moved to `config.json`, with safe fallbacks.
- Failed login spike detection (count within a time window).
- pytest test suite in `tests/`.
- Live log monitor (`monitor.py`) and log simulator (`simulate_logs.py`).
- Code split into the `sentinelx/` package; shared `get_status()`.
- Users and IP addresses, per-IP brute force detection.
- Linux auth.log support (auto-detected, converted to SentinelX format).
- Timezone normalization (UTC) and spike window boundary tests.

## Step 29 — 2026-12-17
- auth.log ISO timestamps with a UTC offset are converted to UTC; impossible offsets are skipped.
- Tests for the spike window edge, sliding behavior, midnight crossing, and per-IP edge.
