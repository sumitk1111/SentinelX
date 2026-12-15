import re

import monitor
import simulate_logs
from sentinelx.analysis import parse_log_time
from sentinelx.config import DEFAULT_THRESHOLDS

THREE_EVENTS = (
    b"2026-12-09 10:00:00 INFO User login successful\n"
    b"2026-12-09 10:05:00 INFO System health check passed\n"
    b"2026-12-09 10:10:00 INFO User logout successful\n"
)

SAMPLE_BYTES = (
    b"2026-12-09 10:00:00 INFO User login successful\n"
    b"2026-12-09 10:05:00 WARNING Failed login attempt\n"
    b"2026-12-09 10:06:00 WARNING Failed login attempt\n"
    b"2026-12-09 10:07:00 WARNING Failed login attempt\n"
    b"2026-12-09 10:10:00 INFO User logout successful\n"
    b"2026-12-09 10:15:00 ERROR Unauthorized access detected\n"
)


def append_text(path, text):
    with open(path, "ab") as file:
        file.write(text.encode())


# ---------- read_new_lines ----------

def test_read_new_lines_holds_back_partial_line(tmp_path):
    path = tmp_path / "live.txt"
    path.write_bytes(b"line one\nline two par")

    lines, position = monitor.read_new_lines(path, 0)

    assert lines == ["line one\n"]
    assert position == len(b"line one\n")

    append_text(path, "tial\n")
    lines, position = monitor.read_new_lines(path, position)

    assert lines == ["line two partial\n"]


def test_read_new_lines_without_any_newline(tmp_path):
    path = tmp_path / "live.txt"
    path.write_bytes(b"abc")

    assert monitor.read_new_lines(path, 0) == ([], 0)


# ---------- LiveMonitor ----------

def test_poll_missing_file(tmp_path):
    live = monitor.LiveMonitor(tmp_path / "missing.txt", DEFAULT_THRESHOLDS)

    assert live.poll() == ([], [])


def test_poll_returns_only_new_lines(tmp_path):
    path = tmp_path / "live.txt"
    first_two_events = b"".join(THREE_EVENTS.splitlines(keepends=True)[:2])
    path.write_bytes(first_two_events)
    live = monitor.LiveMonitor(path, DEFAULT_THRESHOLDS)

    lines, alerts = live.poll()
    assert len(lines) == 2
    assert alerts == []

    assert live.poll() == ([], [])

    append_text(path, "2026-12-09 10:11:00 INFO System health check passed\n")
    lines, alerts = live.poll()

    assert len(lines) == 1
    assert len(live.lines) == 3


def test_alerts_are_raised_once_and_escalate(tmp_path):
    path = tmp_path / "live.txt"
    path.write_bytes(
        b"2026-12-09 10:05:00 WARNING Failed login attempt\n"
        b"2026-12-09 10:06:00 WARNING Failed login attempt\n"
    )
    live = monitor.LiveMonitor(path, DEFAULT_THRESHOLDS)

    _, alerts = live.poll()
    assert alerts == []

    append_text(path, "2026-12-09 10:07:00 WARNING Failed login attempt\n")
    _, alerts = live.poll()
    messages = [a["message"] for a in alerts]

    assert "Repeated failed login attempts detected" in messages
    assert "Failed login spike: 3 failed logins within 5 minutes" in messages

    append_text(path, "2026-12-09 10:07:30 INFO System health check passed\n")
    _, alerts = live.poll()
    assert alerts == []

    append_text(path, "2026-12-09 10:08:00 WARNING Failed login attempt\n")
    _, alerts = live.poll()

    assert [a["message"] for a in alerts] == [
        "Failed login spike: 4 failed logins within 5 minutes"
    ]


def test_poll_recovers_when_file_is_cleared(tmp_path):
    path = tmp_path / "live.txt"
    path.write_bytes(THREE_EVENTS)
    live = monitor.LiveMonitor(path, DEFAULT_THRESHOLDS)

    live.poll()
    assert len(live.lines) == 3

    path.write_bytes(b"")
    assert live.poll() == ([], [])
    assert live.lines == []

    append_text(path, "2026-12-09 11:00:00 INFO User login successful\n")
    lines, _ = live.poll()

    assert len(lines) == 1
    assert len(live.lines) == 1


def test_summary_reflects_everything_seen(tmp_path):
    path = tmp_path / "live.txt"
    path.write_bytes(SAMPLE_BYTES)
    live = monitor.LiveMonitor(path, DEFAULT_THRESHOLDS)

    live.poll()
    results, alerts = live.summary()

    assert results["total"] == 6
    assert len(alerts) == 3


# ---------- simulator ----------

def test_build_plan_normal_has_no_attack():
    plan = simulate_logs.build_plan(10, attack=False)

    assert len(plan) == 10
    assert not any(level in ("WARNING", "ERROR") for level, _ in plan)


def test_build_plan_attack_inserts_burst_in_middle():
    plan = simulate_logs.build_plan(10, attack=True)
    burst = simulate_logs.ATTACK_EVENTS

    assert len(plan) == 10 + len(burst)
    assert plan[5:5 + len(burst)] == burst


def test_write_event_format(tmp_path):
    path = tmp_path / "live.txt"

    line = simulate_logs.write_event(path, "INFO", "User login successful")

    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} INFO User login successful",
        line
    )
    assert parse_log_time(line) is not None