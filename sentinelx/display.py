from .detection import get_status


def start_sentinelx():
    print("=" * 45)
    print("             SENTINELX SOC")
    print("          SECURITY DASHBOARD")
    print("=" * 45)


def display_dashboard(results, alerts):
    print("\n===== SOC OVERVIEW =====")
    print("SYSTEM STATUS:", get_status(alerts))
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


def display_thresholds(thresholds):
    print("\n===== DETECTION RULES =====")
    print("Failed logins (MEDIUM) at:", thresholds["failed_login_threshold"])
    print("ERROR events (HIGH) at:", thresholds["error_threshold"])
    print("Unauthorized events (HIGH) at:", thresholds["unauthorized_threshold"])
    print(
        "Failed login spike (HIGH):",
        thresholds["spike_threshold"],
        "within",
        thresholds["spike_window_minutes"],
        "minutes"
    )


def display_filtered_logs(filtered, level, keyword):
    print("\n===== FILTERED EVENTS =====")

    criteria = []
    if level:
        criteria.append("level=" + level)
    if keyword:
        criteria.append("keyword=" + keyword)
    print("Filter:", ", ".join(criteria))

    if filtered:
        for entry in filtered:
            print(entry)
    else:
        print("No matching events found.")

    print("Matches:", len(filtered))

def display_offenders(offenders):
    if not offenders or not (offenders["ips"] or offenders["users"]):
        return

    print("\n===== TOP FAILED LOGIN SOURCES =====")

    if offenders["ips"]:
        print("By IP address:")
        for ip, count in offenders["ips"]:
            print(f"  {ip}: {count}")

    if offenders["users"]:
        print("By username:")
        for user, count in offenders["users"]:
            print(f"  {user}: {count}")