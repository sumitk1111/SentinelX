import re
from collections import Counter
from datetime import datetime, timedelta

from . import config

FIELD_PATTERN = re.compile(r"\b(user|ip)=(\S+)")


def read_logs(path=None):
        with open(path or config.LOG_FILE, "r", errors="replace") as file:
            return file.readlines()


def parse_log_time(log):
    parts = log.split()

    if len(parts) < 2:
        return None

    try:
        return datetime.strptime(
            parts[0] + " " + parts[1],
            "%Y-%m-%d %H:%M:%S"
        )
    except ValueError:
        return None


def parse_log_fields(log):
    return {key: value for key, value in FIELD_PATTERN.findall(log)}


def peak_in_window(times, window_minutes):
    times = sorted(times)

    window = timedelta(minutes=window_minutes)
    peak = 0
    start = 0

    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        peak = max(peak, end - start + 1)

    return peak


def find_failed_login_peak(logs, window_minutes):
    times = []

    for log in logs:
        if "Failed login attempt" in log:
            log_time = parse_log_time(log)
            if log_time:
                times.append(log_time)

    return peak_in_window(times, window_minutes)


def find_ip_bruteforce(logs, window_minutes):
    times_by_ip = {}

    for log in logs:
        if "Failed login attempt" not in log:
            continue

        ip = parse_log_fields(log).get("ip")
        log_time = parse_log_time(log)

        if ip and log_time:
            times_by_ip.setdefault(ip, []).append(log_time)

    return {
        ip: peak_in_window(times, window_minutes)
        for ip, times in times_by_ip.items()
    }


def rank(counter, top_n):
    ranked = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    return ranked[:top_n]


def find_top_offenders(logs, top_n=5):
    ips = Counter()
    users = Counter()

    for log in logs:
        if "Failed login attempt" not in log:
            continue

        fields = parse_log_fields(log)

        if "ip" in fields:
            ips[fields["ip"]] += 1

        if "user" in fields:
            users[fields["user"]] += 1

    return {
        "ips": rank(ips, top_n),
        "users": rank(users, top_n),
    }


def analyze_logs(logs):
    results = {
        "total": len(logs),
        "info": 0,
        "warning": 0,
        "error": 0,
        "failed_logins": 0,
        "unauthorized": 0,
        "successful_logins": 0,
        "logouts": 0
    }

    for log in logs:
        if "INFO" in log:
            results["info"] += 1
        elif "WARNING" in log:
            results["warning"] += 1
        elif "ERROR" in log:
            results["error"] += 1

        if "Failed login attempt" in log:
            results["failed_logins"] += 1

        if "Unauthorized access detected" in log:
            results["unauthorized"] += 1

        if "User login successful" in log:
            results["successful_logins"] += 1

        if "User logout successful" in log:
            results["logouts"] += 1

    return results


def filter_logs(logs, level=None, keyword=None):
    filtered = []

    for log in logs:
        parts = log.split()
        log_level = parts[2] if len(parts) > 2 else ""

        if level and log_level != level:
            continue

        if keyword and keyword.lower() not in log.lower():
            continue

        filtered.append(log.strip())

    return filtered