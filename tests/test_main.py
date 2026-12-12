import json
import re
import sys

import pytest

from sentinelx import analysis, cli, config, detection, reports

SAMPLE_LOGS = [
    "2026-12-09 10:00:00 INFO User login successful\n",
    "2026-12-09 10:05:00 WARNING Failed login attempt\n",
    "2026-12-09 10:06:00 WARNING Failed login attempt\n",
    "2026-12-09 10:07:00 WARNING Failed login attempt\n",
    "2026-12-09 10:10:00 INFO User logout successful\n",
    "2026-12-09 10:15:00 ERROR Unauthorized access detected\n",
]

CLEAN_LOGS = [
    "2026-12-09 10:00:00 INFO User login successful\n",
    "2026-12-09 10:10:00 INFO User logout successful\n",
]


def make_results(**overrides):
    results = {
        "total": 0,
        "info": 0,
        "warning": 0,
        "error": 0,
        "failed_logins": 0,
        "unauthorized": 0,
        "successful_logins": 0,
        "logouts": 0,
    }
    results.update(overrides)
    return results


# ---------- timestamp ----------

def test_timestamp_format():
    assert re.fullmatch(r"\d{8}_\d{6}", reports.make_timestamp())


# ---------- analyze_logs ----------

def test_analyze_logs_counts_sample():
    results = analysis.analyze_logs(SAMPLE_LOGS)

    assert results == {
        "total": 6,
        "info": 2,
        "warning": 3,
        "error": 1,
        "failed_logins": 3,
        "unauthorized": 1,
        "successful_logins": 1,
        "logouts": 1,
    }


def test_analyze_logs_empty():
    assert analysis.analyze_logs([]) == make_results()


# ---------- parse_log_time ----------

def test_parse_log_time_valid():
    parsed = analysis.parse_log_time(SAMPLE_LOGS[0])

    assert parsed.year == 2026
    assert parsed.month == 12
    assert parsed.day == 9
    assert parsed.hour == 10
    assert parsed.minute == 0


def test_parse_log_time_invalid_date():
    assert analysis.parse_log_time("not-a-date 10:00:00 INFO test") is None


def test_parse_log_time_short_line():
    assert analysis.parse_log_time("INFO") is None
    assert analysis.parse_log_time("") is None


# ---------- find_failed_login_peak ----------

def test_peak_within_five_minutes():
    assert analysis.find_failed_login_peak(SAMPLE_LOGS, 5) == 3


def test_peak_within_one_minute():
    assert analysis.find_failed_login_peak(SAMPLE_LOGS, 1) == 2


def test_peak_spread_out_failures():
    logs = [
        "2026-12-09 10:05:00 WARNING Failed login attempt\n",
        "2026-12-09 10:20:00 WARNING Failed login attempt\n",
        "2026-12-09 10:40:00 WARNING Failed login attempt\n",
    ]
    assert analysis.find_failed_login_peak(logs, 5) == 1


def test_peak_no_failures():
    assert analysis.find_failed_login_peak(CLEAN_LOGS, 5) == 0


def test_peak_handles_unsorted_logs():
    assert analysis.find_failed_login_peak(list(reversed(SAMPLE_LOGS)), 5) == 3


# ---------- get_status ----------

def test_get_status_levels():
    medium = {"severity": "MEDIUM", "message": "x"}
    high = {"severity": "HIGH", "message": "y"}

    assert detection.get_status([]) == "NORMAL"
    assert detection.get_status([medium]) == "WARNING"
    assert detection.get_status([medium, high]) == "CRITICAL"


# ---------- detect_threats ----------

def test_detect_threats_defaults_with_logs():
    results = analysis.analyze_logs(SAMPLE_LOGS)
    alerts = detection.detect_threats(results, config.DEFAULT_THRESHOLDS, SAMPLE_LOGS)

    assert [a["severity"] for a in alerts] == ["MEDIUM", "HIGH", "HIGH"]

    messages = [a["message"] for a in alerts]
    assert "Failed login spike: 3 failed logins within 5 minutes" in messages


def test_detect_threats_without_logs_skips_spike():
    results = analysis.analyze_logs(SAMPLE_LOGS)
    alerts = detection.detect_threats(results, config.DEFAULT_THRESHOLDS)

    assert len(alerts) == 2
    assert not any("spike" in a["message"] for a in alerts)


def test_detect_threats_clean_logs_no_alerts():
    results = analysis.analyze_logs(CLEAN_LOGS)
    alerts = detection.detect_threats(results, config.DEFAULT_THRESHOLDS, CLEAN_LOGS)

    assert alerts == []


def test_detect_threats_error_threshold():
    results = make_results(error=3)
    alerts = detection.detect_threats(results, config.DEFAULT_THRESHOLDS)

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HIGH"
    assert "error" in alerts[0]["message"].lower()


def test_detect_threats_custom_thresholds_raise_bar():
    thresholds = {
        **config.DEFAULT_THRESHOLDS,
        "failed_login_threshold": 5,
        "unauthorized_threshold": 2,
        "spike_threshold": 4,
    }
    results = analysis.analyze_logs(SAMPLE_LOGS)

    assert detection.detect_threats(results, thresholds, SAMPLE_LOGS) == []


# ---------- filter_logs ----------

def test_filter_by_level():
    assert len(analysis.filter_logs(SAMPLE_LOGS, level="WARNING")) == 3
    assert len(analysis.filter_logs(SAMPLE_LOGS, level="ERROR")) == 1


def test_filter_by_keyword():
    assert len(analysis.filter_logs(SAMPLE_LOGS, keyword="login")) == 4


def test_filter_by_level_and_keyword():
    result = analysis.filter_logs(SAMPLE_LOGS, level="INFO", keyword="logout")

    assert result == ["2026-12-09 10:10:00 INFO User logout successful"]


def test_filter_keyword_is_case_insensitive():
    assert len(analysis.filter_logs(SAMPLE_LOGS, keyword="LOGIN")) == 4


def test_filter_no_match():
    assert analysis.filter_logs(SAMPLE_LOGS, keyword="xyz") == []


def test_filter_level_uses_level_field_not_message():
    logs = ["2026-12-09 11:00:00 INFO ERROR code cleared\n"]

    assert analysis.filter_logs(logs, level="ERROR") == []
    assert len(analysis.filter_logs(logs, level="INFO")) == 1


def test_filter_without_criteria_returns_all_stripped():
    result = analysis.filter_logs(SAMPLE_LOGS)

    assert len(result) == 6
    assert all(not line.endswith("\n") for line in result)


# ---------- load_thresholds ----------

@pytest.fixture
def config_path(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    monkeypatch.setattr(config, "CONFIG_FILE", path)
    return path


def test_load_thresholds_missing_file(config_path):
    assert config.load_thresholds() == config.DEFAULT_THRESHOLDS


def test_load_thresholds_returns_a_copy(config_path):
    thresholds = config.load_thresholds()
    thresholds["error_threshold"] = 99

    assert config.DEFAULT_THRESHOLDS["error_threshold"] == 3


def test_load_thresholds_valid_override(config_path):
    config_path.write_text(json.dumps({
        "failed_login_threshold": 5,
        "spike_window_minutes": 10,
    }))

    thresholds = config.load_thresholds()

    assert thresholds["failed_login_threshold"] == 5
    assert thresholds["spike_window_minutes"] == 10
    assert thresholds["error_threshold"] == 3


@pytest.mark.parametrize("bad_value", ["abc", 0, -1, True, 2.5])
def test_load_thresholds_rejects_invalid_values(config_path, capsys, bad_value):
    config_path.write_text(json.dumps({"error_threshold": bad_value}))

    thresholds = config.load_thresholds()

    assert thresholds["error_threshold"] == 3
    assert "Invalid value for error_threshold" in capsys.readouterr().out


def test_load_thresholds_broken_json(config_path, capsys):
    config_path.write_text("{ not json")

    assert config.load_thresholds() == config.DEFAULT_THRESHOLDS
    assert "could not be read" in capsys.readouterr().out


def test_load_thresholds_not_a_dict(config_path, capsys):
    config_path.write_text("[1, 2, 3]")

    assert config.load_thresholds() == config.DEFAULT_THRESHOLDS
    assert "not valid" in capsys.readouterr().out


def test_load_thresholds_ignores_unknown_keys(config_path):
    config_path.write_text(json.dumps({"something_else": 7}))

    assert config.load_thresholds() == config.DEFAULT_THRESHOLDS


# ---------- reports ----------

@pytest.fixture
def report_dir(tmp_path, monkeypatch):
    path = tmp_path / "reports"
    monkeypatch.setattr(config, "REPORT_DIR", path)
    return path


def sample_analysis():
    results = analysis.analyze_logs(SAMPLE_LOGS)
    alerts = detection.detect_threats(results, config.DEFAULT_THRESHOLDS, SAMPLE_LOGS)
    return results, alerts


def test_text_report_creates_history_and_latest(report_dir):
    results, alerts = sample_analysis()

    history = reports.generate_text_report(results, alerts, "20261212_000000")

    assert history.name == "security_report_20261212_000000.txt"
    assert history.exists()

    latest = report_dir / "security_report.txt"
    assert latest.exists()
    assert latest.read_text() == history.read_text()

    content = latest.read_text()
    assert "SENTINELX SECURITY REPORT" in content
    assert "[HIGH] Unauthorized access activity detected" in content


def test_text_report_history_is_kept_across_runs(report_dir):
    results, alerts = sample_analysis()

    reports.generate_text_report(results, alerts, "20261212_000000")
    reports.generate_text_report(results, alerts, "20261212_000001")

    # 2 history files + 1 latest copy
    assert len(list(report_dir.glob("security_report*.txt"))) == 3


def test_json_report_content(report_dir):
    results, alerts = sample_analysis()

    history = reports.generate_json_report(results, alerts, "20261212_000000")

    assert history.name == "security_report_20261212_000000.json"

    data = json.loads((report_dir / "security_report.json").read_text())

    assert data["project"] == "SentinelX"
    assert data["system_status"] == "CRITICAL"
    assert data["log_analysis"]["total"] == 6
    assert data["alert_summary"] == {
        "total_alerts": 3,
        "high_alerts": 2,
        "medium_alerts": 1,
    }


def test_json_report_normal_status_without_alerts(report_dir):
    results = analysis.analyze_logs(CLEAN_LOGS)

    reports.generate_json_report(results, [], "20261212_000000")

    data = json.loads((report_dir / "security_report.json").read_text())

    assert data["system_status"] == "NORMAL"
    assert data["alert_summary"]["total_alerts"] == 0


# ---------- command line ----------

def test_parse_arguments_level_is_uppercased(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["main.py", "--level", "warning"])

    assert cli.parse_arguments().level == "WARNING"


def test_parse_arguments_rejects_unknown_level(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["main.py", "--level", "DEBUG"])

    with pytest.raises(SystemExit):
        cli.parse_arguments()


# ---------- whole program ----------

def test_main_end_to_end(tmp_path, monkeypatch, capsys):
    log_file = tmp_path / "logs.txt"
    log_file.write_text("".join(SAMPLE_LOGS))

    monkeypatch.setattr(config, "LOG_FILE", log_file)
    monkeypatch.setattr(config, "REPORT_DIR", tmp_path / "reports")
    monkeypatch.setattr(config, "CONFIG_FILE", tmp_path / "missing.json")
    monkeypatch.setattr(sys, "argv", ["main.py", "--level", "WARNING"])

    cli.main()

    output = capsys.readouterr().out

    assert "SYSTEM STATUS: CRITICAL" in output
    assert "Matches: 3" in output
    assert (tmp_path / "reports" / "security_report.json").exists()
    assert (tmp_path / "reports" / "security_report.txt").exists()