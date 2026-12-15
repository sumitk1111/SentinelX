from . import config
from .analysis import find_failed_login_peak, find_ip_bruteforce


def get_status(alerts):
    if any(alert["severity"] == "HIGH" for alert in alerts):
        return "CRITICAL"

    if any(alert["severity"] == "MEDIUM" for alert in alerts):
        return "WARNING"

    return "NORMAL"


def detect_threats(results, thresholds=None, logs=None):
    if thresholds is None:
        thresholds = config.load_thresholds()

    alerts = []

    if results["failed_logins"] >= thresholds["failed_login_threshold"]:
        alerts.append({
            "severity": "MEDIUM",
            "message": "Repeated failed login attempts detected"
        })

    if results["error"] >= thresholds["error_threshold"]:
        alerts.append({
            "severity": "HIGH",
            "message": "High number of error events detected"
        })

    if results["unauthorized"] >= thresholds["unauthorized_threshold"]:
        alerts.append({
            "severity": "HIGH",
            "message": "Unauthorized access activity detected"
        })

    if logs is not None:
        window = thresholds["spike_window_minutes"]
        peak = find_failed_login_peak(logs, window)

        if peak >= thresholds["spike_threshold"]:
            alerts.append({
                "severity": "HIGH",
                "message": (
                    f"Failed login spike: {peak} failed logins "
                    f"within {window} minutes"
                )
            })

        ip_peaks = find_ip_bruteforce(logs, window)

        for ip, ip_peak in sorted(
            ip_peaks.items(), key=lambda item: (-item[1], item[0])
        ):
            if ip_peak >= thresholds["spike_threshold"]:
                alerts.append({
                    "severity": "HIGH",
                    "message": (
                        f"Brute force from {ip}: {ip_peak} failed "
                        f"logins within {window} minutes"
                    )
                })

    return alerts