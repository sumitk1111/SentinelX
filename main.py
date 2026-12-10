
def start_sentinelx():
    print("==============================")
    print("       SENTINELX SOC")
    print("   Security Log Analyzer")
    print("==============================")


def read_logs():
    with open("data/sample_logs.txt", "r") as file:
        logs = file.readlines()

    return logs


def analyze_logs(logs):
    info_count = 0
    warning_count = 0
    error_count = 0
    failed_login_count = 0

    for log in logs:
        if "INFO" in log:
            info_count += 1

        elif "WARNING" in log:
            warning_count += 1

        elif "ERROR" in log:
            error_count += 1

        if "Failed login attempt" in log:
            failed_login_count += 1

    results = {
        "total": len(logs),
        "info": info_count,
        "warning": warning_count,
        "error": error_count,
        "failed_logins": failed_login_count
    }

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

    return alerts


# MAIN PROGRAM

start_sentinelx()

logs = read_logs()

results = analyze_logs(logs)

print("\n===== LOG ANALYSIS =====")
print("Total logs:", results["total"])
print("INFO:", results["info"])
print("WARNING:", results["warning"])
print("ERROR:", results["error"])
print("Failed logins:", results["failed_logins"])

alerts = detect_threats(results)


print("\n===== SECURITY ALERTS =====")

if alerts:
    for alert in alerts:
        print(
            "[" + alert["severity"] + "]",
            alert["message"]
        )
else:
    print("No suspicious activity detected.")

