# SentinelX — Handover

Educational Python 3 security log analyzer. Windows, VS Code, branch `main`. Only the standard library is used (pytest for tests).

**Status:** Steps 1–29 complete and tested. Don't rewrite working features.

## Layout
- `sentinelx/config.py` — paths, `DEFAULT_THRESHOLDS`, `load_thresholds()`
- `sentinelx/analysis.py` — `read_logs`, `analyze_logs`, `filter_logs`, `parse_log_time`, `find_failed_login_peak`
- `sentinelx/detection.py` — `detect_threats`, `get_status`
- `sentinelx/reports.py` — `make_timestamp`, `generate_text_report`, `generate_json_report`
- `sentinelx/display.py` — terminal output
- `sentinelx/cli.py` — arguments and `main()`
- `main.py`, `dashboard.py`, `monitor.py`, `simulate_logs.py` — entry points
- `tests/` — pytest suite; `config.json` — thresholds

## Rules
3+ failed logins = MEDIUM. 3+ ERRORs = HIGH. 1+ unauthorized = HIGH. 3+ failed logins within 5 minutes = HIGH. All configurable in `config.json`.

## Working notes
- Other modules read paths as `config.LOG_FILE`, `config.REPORT_DIR`, `config.CONFIG_FILE` at call time, so tests redirect them with `monkeypatch`.
- Run `python -m pytest` before committing.
- Live monitor data goes in `data/live_logs.txt` (generated, not committed).
- Spike window is inclusive: an event exactly N minutes after the first still counts.
- ISO auth.log timestamps are normalized to UTC; syslog-style ones are used as written.

## Preferences
Short docs, simple explanations, full files when useful, test before marking done.