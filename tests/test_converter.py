import sys

import pytest

from sentinelx import analysis, cli, config, converter, detection

SSH_FAIL = "Dec  9 10:00:09 web01 sshd[2305]: Failed password for root from 203.0.113.7 port 41005 ssh2\n"


# ---------- single events ----------

def test_failed_password_valid_user():
    converted, skipped = converter.convert_auth_log([SSH_FAIL], 2026)

    assert converted == [
        "2026-12-09 10:00:09 WARNING Failed login attempt user=root ip=203.0.113.7\n"
    ]
    assert skipped == 0


def test_failed_password_invalid_user():
    line = "Dec  9 10:00:02 web01 sshd[2301]: Failed password for invalid user admin from 203.0.113.7 port 41001 ssh2\n"

    converted, _ = converter.convert_auth_log([line], 2026)

    assert converted == [
        "2026-12-09 10:00:02 WARNING Failed login attempt user=admin ip=203.0.113.7\n"
    ]


def test_failed_publickey_is_also_a_failed_login():
    line = "Dec  9 10:00:02 web01 sshd[1]: Failed publickey for bob from 192.0.2.44 port 1 ssh2\n"

    converted, _ = converter.convert_auth_log([line], 2026)

    assert "Failed login attempt user=bob ip=192.0.2.44" in converted[0]


def test_accepted_password_and_publickey():
    lines = [
        "Dec  9 09:00:01 web01 sshd[1]: Accepted password for alice from 198.51.100.10 port 50122 ssh2\n",
        "Dec  9 09:05:12 web01 sshd[2]: Accepted publickey for bob from 198.51.100.22 port 50210 ssh2: RSA SHA256:abc\n",
    ]

    converted, skipped = converter.convert_auth_log(lines, 2026)

    assert converted == [
        "2026-12-09 09:00:01 INFO User login successful user=alice ip=198.51.100.10\n",
        "2026-12-09 09:05:12 INFO User login successful user=bob ip=198.51.100.22\n",
    ]
    assert skipped == 0


def test_session_closed_is_a_logout():
    line = "Dec  9 11:10:00 web01 sshd[2101]: pam_unix(sshd:session): session closed for user alice\n"

    converted, _ = converter.convert_auth_log([line], 2026)

    assert converted == [
        "2026-12-09 11:10:00 INFO User logout successful user=alice\n"
    ]


def test_sudo_not_in_sudoers_is_unauthorized():
    line = "Dec  9 11:00:00 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/0 ; USER=root ; COMMAND=/bin/ls\n"

    converted, _ = converter.convert_auth_log([line], 2026)

    assert converted == [
        "2026-12-09 11:00:00 ERROR Unauthorized access detected user=alice\n"
    ]


def test_ipv6_address_is_kept():
    line = "Dec  9 10:00:09 web01 sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2\n"

    converted, _ = converter.convert_auth_log([line], 2026)

    assert "ip=2001:db8::1" in converted[0]


# ---------- skipping ----------

def test_noise_lines_are_skipped_and_counted():
    lines = [
        "\n",
        "Dec  9 09:30:00 web01 CRON[2200]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)\n",
        "Dec  9 10:00:00 web01 sshd[2301]: Invalid user admin from 203.0.113.7 port 41001\n",
        "this is not a log line\n",
    ]

    converted, skipped = converter.convert_auth_log(lines, 2026)

    assert converted == []
    assert skipped == 3  # the blank line is not counted


def test_impossible_date_is_skipped():
    line = "Feb 30 10:00:00 web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2\n"

    assert converter.convert_auth_log([line], 2026) == ([], 1)


# ---------- timestamps ----------

def test_iso_timestamp_style():
    line = "2026-12-09T10:00:09.123456+05:30 web01 sshd[2305]: Failed password for root from 203.0.113.7 port 41005 ssh2\n"

    converted, _ = converter.convert_auth_log([line])

    assert converted == [
        "2026-12-09 10:00:09 WARNING Failed login attempt user=root ip=203.0.113.7\n"
    ]


def test_year_rolls_over_from_december_to_january():
    lines = [
        "Dec 31 23:59:00 web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2\n",
        "Jan  1 00:00:05 web01 sshd[2]: Failed password for root from 1.2.3.4 port 2 ssh2\n",
    ]

    converted, _ = converter.convert_auth_log(lines, 2026)

    assert converted[0].startswith("2026-12-31 23:59:00")
    assert converted[1].startswith("2027-01-01 00:00:05")


def test_default_year_is_current_year():
    from datetime import datetime

    converted, _ = converter.convert_auth_log([SSH_FAIL])

    assert converted[0].startswith(f"{datetime.now().year}-12-09")


# ---------- format detection ----------

def test_looks_like_auth_log_syslog_and_iso():
    iso = "2026-12-09T10:00:09+05:30 web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2\n"

    assert converter.looks_like_auth_log([SSH_FAIL])
    assert converter.looks_like_auth_log([iso])


def test_looks_like_auth_log_false_for_native_and_empty():
    native = ["2026-12-09 10:00:00 INFO User login successful\n"]

    assert not converter.looks_like_auth_log(native)
    assert not converter.looks_like_auth_log([])


def test_converted_lines_work_with_field_parser():
    converted, _ = converter.convert_auth_log([SSH_FAIL], 2026)

    assert analysis.parse_log_fields(converted[0]) == {
        "user": "root",
        "ip": "203.0.113.7",
    }
    assert analysis.parse_log_time(converted[0]) is not None


# ---------- the sample file ----------

def test_auth_sample_file_end_to_end():
    path = config.BASE_DIR / "data" / "auth_sample.log"

    raw = analysis.read_logs(path)
    logs, skipped = converter.convert_auth_log(raw, 2026)
    results = analysis.analyze_logs(logs)
    alerts = detection.detect_threats(results, config.DEFAULT_THRESHOLDS, logs)
    messages = [a["message"] for a in alerts]
    offenders = analysis.find_top_offenders(logs)

    assert len(logs) == 13
    assert skipped == 4
    assert results["total"] == 13
    assert results["failed_logins"] == 9
    assert results["successful_logins"] == 2
    assert results["logouts"] == 1
    assert results["unauthorized"] == 1
    assert [a["severity"] for a in alerts] == ["MEDIUM", "HIGH", "HIGH", "HIGH"]
    assert "Failed login spike: 6 failed logins within 5 minutes" in messages
    assert (
        "Brute force from 203.0.113.7: 6 failed logins within 5 minutes"
        in messages
    )
    assert offenders["ips"][0] == ("203.0.113.7", 6)
    assert offenders["users"][0] == ("admin", 2)


# ---------- command line ----------

AUTH_LINES = [
    "Dec  9 10:00:02 web01 sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2\n",
    "Dec  9 10:00:05 web01 sshd[2]: Failed password for root from 203.0.113.7 port 2 ssh2\n",
    "Dec  9 10:00:09 web01 sshd[3]: Failed password for admin from 203.0.113.7 port 3 ssh2\n",
]


@pytest.fixture
def quiet_config(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "REPORT_DIR", tmp_path / "reports")
    monkeypatch.setattr(config, "CONFIG_FILE", tmp_path / "missing.json")


def test_main_autodetects_auth_log(tmp_path, monkeypatch, capsys, quiet_config):
    log_file = tmp_path / "auth.log"
    log_file.write_text("".join(AUTH_LINES))
    monkeypatch.setattr(sys, "argv", ["main.py", "--file", str(log_file), "--year", "2026"])

    cli.main()

    output = capsys.readouterr().out

    assert "auth.log format: 3 security events" in output
    assert "Brute force from 203.0.113.7: 3 failed logins" in output


def test_main_native_file_does_not_mention_auth(tmp_path, monkeypatch, capsys, quiet_config):
    log_file = tmp_path / "native.txt"
    log_file.write_text("2026-12-09 10:00:00 INFO User login successful\n")
    monkeypatch.setattr(sys, "argv", ["main.py", "--file", str(log_file)])

    cli.main()

    assert "auth.log format" not in capsys.readouterr().out


def test_main_forced_sentinelx_format_ignores_auth_conversion(
    tmp_path, monkeypatch, capsys, quiet_config
):
    log_file = tmp_path / "auth.log"
    log_file.write_text("".join(AUTH_LINES))
    monkeypatch.setattr(
        sys, "argv", ["main.py", "--file", str(log_file), "--format", "sentinelx"]
    )

    cli.main()

    assert "auth.log format" not in capsys.readouterr().out


def test_parse_arguments_format_and_year(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["main.py", "--format", "auth", "--year", "2026"])

    args = cli.parse_arguments()

    assert args.log_format == "auth"
    assert args.year == 2026


def test_parse_arguments_rejects_unknown_format(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["main.py", "--format", "windows"])

    with pytest.raises(SystemExit):
        cli.parse_arguments()