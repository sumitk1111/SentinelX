import json
import sys

import pytest

from sentinelx import analysis, cli, config, detection, display, reports

LOGS = [
    "2026-12-09 10:00:00 WARNING Failed login attempt user=admin ip=203.0.113.7\n",
    "2026-12-09 10:00:20 WARNING Failed login attempt user=admin ip=203.0.113.7\n",
    "2026-12-09 10:00:40 WARNING Failed login attempt user=root ip=203.0.113.7\n",
    "2026-12-09 10:01:00 WARNING Failed login attempt user=bob ip=192.0.2.44\n",
    "2026-12-09 10:30:00 INFO User login successful user=alice ip=198.51.100.10\n",
]

PLAIN_LOGS = [
    "2026-12-09 10:00:00 INFO System health check passed\n",
]


# ---------- parse_log_fields ----------

def test_parse_log_fields_user_and_ip():
    line = "2026-12-09 10:00:00 WARNING Failed login attempt user=admin ip=203.0.113.7"

    assert analysis.parse_log_fields(line) == {
        "user": "admin",
        "ip": "203.0.113.7",
    }


def test_parse_log_fields_missing():
    assert analysis.parse_log_fields(PLAIN_LOGS[0]) == {}


def test_parse_log_fields_ip_only():
    line = "2026-12-09 10:00:00 WARNING Failed login attempt ip=10.0.0.5"

    assert analysis.parse_log_fields(line) == {"ip": "10.0.0.5"}


def test_parse_log_fields_ignores_lookalike_names():
    assert analysis.parse_log_fields("x notuser=a myip=1.2.3.4") == {}


# ---------- read_logs ----------

def test_read_logs_from_given_path(tmp_path):
    path = tmp_path / "custom.txt"
    path.write_text("".join(LOGS))

    assert analysis.read_logs(path) == LOGS


# ---------- find_ip_bruteforce / find_top_offenders ----------

def test_find_ip_bruteforce_peaks_per_ip():
    peaks = analysis.find_ip_bruteforce(LOGS, 5)

    assert peaks == {"203.0.113.7": 3, "192.0.2.44": 1}


def test_find_ip_bruteforce_ignores_lines_without_ip():
    assert analysis.find_ip_bruteforce(PLAIN_LOGS, 5) == {}


def test_find_top_offenders_ranking():
    offenders = analysis.find_top_offenders(LOGS)

    assert offenders["ips"] == [("203.0.113.7", 3), ("192.0.2.44", 1)]
    assert offenders["users"] == [("admin", 2), ("bob", 1), ("root", 1)]


def test_find_top_offenders_limit():
    offenders = analysis.find_top_offenders(LOGS, top_n=1)

    assert offenders["ips"] == [("203.0.113.7", 3)]
    assert offenders["users"] == [("admin", 2)]


def test_find_top_offenders_empty_for_plain_logs():
    assert analysis.find_top_offenders(PLAIN_LOGS) == {"ips": [], "users": []}


# ---------- detect_threats ----------

def test_detect_threats_flags_ip_bruteforce():
    results = analysis.analyze_logs(LOGS)
    alerts = detection.detect_threats(results, config.DEFAULT_THRESHOLDS, LOGS)
    messages = [a["message"] for a in alerts]

    assert (
        "Brute force from 203.0.113.7: 3 failed logins within 5 minutes"
        in messages
    )
    assert not any("192.0.2.44" in message for message in messages)


def test_failures_spread_over_many_ips_are_not_ip_bruteforce():
    logs = [
        "2026-12-09 10:00:00 WARNING Failed login attempt user=a ip=10.0.0.1\n",
        "2026-12-09 10:00:10 WARNING Failed login attempt user=a ip=10.0.0.2\n",
        "2026-12-09 10:00:20 WARNING Failed login attempt user=a ip=10.0.0.3\n",
    ]
    results = analysis.analyze_logs(logs)
    alerts = detection.detect_threats(results, config.DEFAULT_THRESHOLDS, logs)
    messages = [a["message"] for a in alerts]

    assert any("spike" in message for message in messages)
    assert not any("Brute force" in message for message in messages)


# ---------- display ----------

def test_display_offenders_prints_sections(capsys):
    display.display_offenders(analysis.find_top_offenders(LOGS))

    output = capsys.readouterr().out

    assert "TOP FAILED LOGIN SOURCES" in output
    assert "203.0.113.7: 3" in output
    assert "admin: 2" in output


def test_display_offenders_silent_without_data(capsys):
    display.display_offenders(analysis.find_top_offenders(PLAIN_LOGS))
    display.display_offenders(None)

    assert capsys.readouterr().out == ""


# ---------- reports ----------

@pytest.fixture
def report_dir(tmp_path, monkeypatch):
    path = tmp_path / "reports"
    monkeypatch.setattr(config, "REPORT_DIR", path)
    return path


def sample_analysis():
    results = analysis.analyze_logs(LOGS)
    alerts = detection.detect_threats(results, config.DEFAULT_THRESHOLDS, LOGS)
    offenders = analysis.find_top_offenders(LOGS)
    return results, alerts, offenders


def test_text_report_includes_offenders(report_dir):
    results, alerts, offenders = sample_analysis()

    reports.generate_text_report(results, alerts, "20261212_000000", offenders)

    content = (report_dir / "security_report.txt").read_text()

    assert "TOP FAILED LOGIN SOURCES" in content
    assert "203.0.113.7: 3" in content


def test_text_report_without_offenders_has_no_section(report_dir):
    results, alerts, _ = sample_analysis()

    reports.generate_text_report(results, alerts, "20261212_000000")

    content = (report_dir / "security_report.txt").read_text()

    assert "TOP FAILED LOGIN SOURCES" not in content


def test_json_report_includes_offenders(report_dir):
    results, alerts, offenders = sample_analysis()

    reports.generate_json_report(results, alerts, "20261212_000000", offenders)

    data = json.loads((report_dir / "security_report.json").read_text())

    assert data["top_offenders"]["ips"][0] == {
        "ip": "203.0.113.7",
        "failed_logins": 3,
    }
    assert data["top_offenders"]["users"][0] == {
        "user": "admin",
        "failed_logins": 2,
    }


def test_json_report_without_offenders_has_no_key(report_dir):
    results, alerts, _ = sample_analysis()

    reports.generate_json_report(results, alerts, "20261212_000000")

    data = json.loads((report_dir / "security_report.json").read_text())

    assert "top_offenders" not in data


# ---------- command line ----------

def test_main_with_file_option_shows_offenders(tmp_path, monkeypatch, capsys):
    log_file = tmp_path / "attack.txt"
    log_file.write_text("".join(LOGS))

    monkeypatch.setattr(config, "REPORT_DIR", tmp_path / "reports")
    monkeypatch.setattr(config, "CONFIG_FILE", tmp_path / "missing.json")
    monkeypatch.setattr(sys, "argv", ["main.py", "--file", str(log_file)])

    cli.main()

    output = capsys.readouterr().out

    assert "TOP FAILED LOGIN SOURCES" in output
    assert "Brute force from 203.0.113.7" in output


def test_main_with_missing_file_exits_cleanly(tmp_path, monkeypatch, capsys):
    missing = tmp_path / "nope.txt"

    monkeypatch.setattr(config, "CONFIG_FILE", tmp_path / "missing.json")
    monkeypatch.setattr(sys, "argv", ["main.py", "--file", str(missing)])

    with pytest.raises(SystemExit):
        cli.main()

    assert "Log file not found" in capsys.readouterr().err


# ---------- the sample attack file ----------

def test_attack_logs_sample_file():
    path = config.BASE_DIR / "data" / "attack_logs.txt"

    logs = analysis.read_logs(path)
    results = analysis.analyze_logs(logs)
    alerts = detection.detect_threats(results, config.DEFAULT_THRESHOLDS, logs)
    messages = [a["message"] for a in alerts]
    offenders = analysis.find_top_offenders(logs)

    assert results["total"] == 13
    assert results["failed_logins"] == 8
    assert [a["severity"] for a in alerts] == ["MEDIUM", "HIGH", "HIGH", "HIGH"]
    assert "Failed login spike: 6 failed logins within 5 minutes" in messages
    assert (
        "Brute force from 203.0.113.7: 5 failed logins within 5 minutes"
        in messages
    )
    assert offenders["ips"][0] == ("203.0.113.7", 5)
    assert offenders["users"][0] == ("admin", 3)