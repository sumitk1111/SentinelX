
import json
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "data" / "sample_logs.txt"
REPORT_DIR = BASE_DIR / "reports"


def start_sentinelx():
    print("=" * 45)
    print("             SENTINELX SOC")
    print("          SECURITY DASHBOARD")
    print("=" * 45)


def read_logs():
    with open(LOG_FILE, "r") as file:
        return file.readlines()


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


def detect_threats(results):
    alerts = []

    if results["failed_logins"] >= 3:
        alerts.append({
            "severity": "MEDIUM",
            "message": "Repeated failed login attempts detected"
        })

    if results["error"] >= 3:
        alerts.append({
            "severity": "HIGH",
            "message": "High number of error events detected"
        })

    if results["unauthorized"] >= 1:
        alerts.append({
            "severity": "HIGH",
            "message": "Unauthorized access activity detected"
        })

    return alerts


def display_dashboard(results, alerts):
    high_alerts = sum(
        1 for alert in alerts
        if alert["severity"] == "HIGH"
    )

    medium_alerts = sum(
        1 for alert in alerts
        if alert["severity"] == "MEDIUM"
    )

    if high_alerts:
        status = "CRITICAL"
    elif medium_alerts:
        status = "WARNING"
    else:
        status = "NORMAL"

    print("\n===== SOC OVERVIEW =====")
    print("SYSTEM STATUS:", status)
    print("TOTAL LOGS:", results["total"])

    print("\n===== EVENT STATISTICS =====")
    print("INFO:", results["info"])
    print("WARNING:", results["warning"])
    print("ERROR:", results["error"])

    print("\n===== USER ACTIVITY =====")
    print("Successful logins:", results["successful_logins"])
    print("Failed logins:", results["failed_logins"])
    print("Logouts:", results["logouts"])
    print("Unauthorized events:", results["unauthorized"])

    print("\n===== SECURITY ALERTS =====")

    if alerts:
        for alert in alerts:
            print(
                "[" + alert["severity"] + "]",
                alert["message"]
            )
    else:
        print("No suspicious activity detected.")


def generate_text_report(results, alerts):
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

    REPORT_DIR.mkdir(exist_ok=True)

    with open(REPORT_DIR / "security_report.txt", "w") as file:
        file.write(report)


def generate_json_report(results, alerts):
    high_alerts = sum(
        1 for alert in alerts
        if alert["severity"] == "HIGH"
    )

    medium_alerts = sum(
        1 for alert in alerts
        if alert["severity"] == "MEDIUM"
    )

    if high_alerts:
        status = "CRITICAL"
    elif medium_alerts:
        status = "WARNING"
    else:
        status = "NORMAL"

    report_data = {
        "project": "SentinelX",
        "report_generated": datetime.now().isoformat(
            timespec="seconds"
        ),
        "system_status": status,
        "log_analysis": results,
        "alert_summary": {
            "total_alerts": len(alerts),
            "high_alerts": high_alerts,
            "medium_alerts": medium_alerts
        },
        "security_alerts": alerts
    }

    REPORT_DIR.mkdir(exist_ok=True)

    report_file = REPORT_DIR / "security_report.json"

    with open(report_file, "w") as file:
        json.dump(report_data, file, indent=4)

    return report_file


def main():
    start_sentinelx()

    logs = read_logs()
    results = analyze_logs(logs)
    alerts = detect_threats(results)

    display_dashboard(results, alerts)

    generate_text_report(results, alerts)
    json_file = generate_json_report(results, alerts)

    print("\n===== REPORT STATUS =====")
    print("[SUCCESS] Text report generated.")
    print("[SUCCESS] JSON report generated.")
    print("JSON location:", json_file)

    print("\nSentinelX analysis complete!")


if __name__ == "__main__":
    main()
