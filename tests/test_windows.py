from sentinelx import analysis, config, detection


def failed(stamp, ip=None):
    suffix = f" user=admin ip={ip}" if ip else ""
    return f"2026-12-09 {stamp} WARNING Failed login attempt{suffix}\n"


def alert_messages(logs, thresholds=None):
    thresholds = thresholds or config.DEFAULT_THRESHOLDS
    results = analysis.analyze_logs(logs)
    alerts = detection.detect_threats(results, thresholds, logs)
    return [a["message"] for a in alerts]


# ---------- the window edge ----------

def test_event_exactly_at_window_edge_is_inside():
    logs = [failed("10:00:00"), failed("10:02:30"), failed("10:05:00")]

    assert analysis.find_failed_login_peak(logs, 5) == 3


def test_event_one_second_past_window_edge_is_outside():
    logs = [failed("10:00:00"), failed("10:02:30"), failed("10:05:01")]

    assert analysis.find_failed_login_peak(logs, 5) == 2


def test_one_minute_window_edge():
    inside = [failed("10:00:00"), failed("10:01:00")]
    outside = [failed("10:00:00"), failed("10:01:01")]

    assert analysis.find_failed_login_peak(inside, 1) == 2
    assert analysis.find_failed_login_peak(outside, 1) == 1


# ---------- how the window slides ----------

def test_window_slides_instead_of_accumulating():
    logs = [
        failed("10:00:00"),
        failed("10:04:00"),
        failed("10:08:00"),
        failed("10:12:00"),
    ]

    assert analysis.find_failed_login_peak(logs, 5) == 2


def test_duplicate_timestamps_all_count():
    logs = [failed("10:00:00")] * 3

    assert analysis.find_failed_login_peak(logs, 5) == 3


def test_window_works_across_midnight():
    logs = [
        "2026-12-09 23:58:00 WARNING Failed login attempt\n",
        "2026-12-10 00:02:00 WARNING Failed login attempt\n",
    ]

    assert analysis.find_failed_login_peak(logs, 5) == 2


def test_lines_with_unreadable_time_are_ignored():
    logs = [
        "not-a-date 10:00:00 WARNING Failed login attempt\n",
        failed("10:00:00"),
    ]

    assert analysis.find_failed_login_peak(logs, 5) == 1


# ---------- alerts at the threshold ----------

def test_spike_alert_fires_exactly_at_threshold():
    logs = [failed("10:00:00"), failed("10:02:30"), failed("10:05:00")]

    assert "Failed login spike: 3 failed logins within 5 minutes" in alert_messages(logs)


def test_no_alerts_one_below_threshold():
    logs = [failed("10:00:00"), failed("10:02:00")]

    assert alert_messages(logs) == []


def test_no_spike_alert_when_window_is_exceeded():
    logs = [failed("10:00:00"), failed("10:02:30"), failed("10:05:01")]

    messages = alert_messages(logs)

    assert not any("spike" in message for message in messages)
    assert "Repeated failed login attempts detected" in messages


def test_ip_bruteforce_window_edge():
    inside = [
        failed("10:00:00", "203.0.113.7"),
        failed("10:02:30", "203.0.113.7"),
        failed("10:05:00", "203.0.113.7"),
    ]
    outside = [
        failed("10:00:00", "203.0.113.7"),
        failed("10:02:30", "203.0.113.7"),
        failed("10:05:01", "203.0.113.7"),
    ]

    assert any("Brute force from 203.0.113.7" in m for m in alert_messages(inside))
    assert not any("Brute force" in m for m in alert_messages(outside))


def test_custom_window_and_threshold_are_respected():
    thresholds = {
        **config.DEFAULT_THRESHOLDS,
        "spike_window_minutes": 1,
        "spike_threshold": 2,
    }
    logs = [failed("10:00:00"), failed("10:01:00")]

    assert any("spike" in m for m in alert_messages(logs, thresholds))