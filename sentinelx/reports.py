import json
from datetime import datetime

from . import config
from .detection import get_status


def make_timestamp():
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def generate_text_report(results, alerts, timestamp):
    report_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    report = f"""
========================================
          SENTINELX SECURITY REPORT
========================================

Generated: {report_time}

LOG ANALYSIS
Total logs: {results['total']}
INFO: {results['info']}
WARNING: {results['warning']}
ERROR: {results['error']}

USER ACTIVITY
Successful logins: {results['successful_logins']}
Failed logins: {results['failed_logins']}
Logouts: {results['logouts']}
Unauthorized events: {results['unauthorized']}

SECURITY ALERTS
"""

    if alerts:
        for alert in alerts:
            report += (
                f"[{alert['severity']}] "
                f"{alert['message']}\n"
            )
    else:
        report += "No suspicious activity detected.\n"

    config.REPORT_DIR.mkdir(exist_ok=True)

    history_file = config.REPORT_DIR / f"security_report_{timestamp}.txt"
    latest_file = config.REPORT_DIR / "security_report.txt"

    for path in (history_file, latest_file):
        with open(path, "w") as file:
            file.write(report)

    return history_file


def generate_json_report(results, alerts, timestamp):
    high_alerts = sum(
        1 for alert in alerts
        if alert["severity"] == "HIGH"
    )

    medium_alerts = sum(
        1 for alert in alerts
        if alert["severity"] == "MEDIUM"
    )

    report_data = {
        "project": "SentinelX",
        "report_generated": datetime.now().isoformat(
            timespec="seconds"
        ),
        "system_status": get_status(alerts),
        "log_analysis": results,
        "alert_summary": {
            "total_alerts": len(alerts),
            "high_alerts": high_alerts,
            "medium_alerts": medium_alerts
        },
        "security_alerts": alerts
    }

    config.REPORT_DIR.mkdir(exist_ok=True)

    history_file = config.REPORT_DIR / f"security_report_{timestamp}.json"
    latest_file = config.REPORT_DIR / "security_report.json"

    for path in (history_file, latest_file):
        with open(path, "w") as file:
            json.dump(report_data, file, indent=4)

    return history_file