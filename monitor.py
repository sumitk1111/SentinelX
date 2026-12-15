import argparse
import time
from datetime import datetime
from pathlib import Path

from sentinelx.analysis import analyze_logs, find_top_offenders
from sentinelx.config import DEFAULT_LIVE_LOG, load_thresholds
from sentinelx.detection import detect_threats
from sentinelx.display import (
    display_dashboard,
    display_offenders,
    display_thresholds,
)
from sentinelx.reports import (
    generate_json_report,
    generate_text_report,
    make_timestamp,
)

def read_new_lines(path, position):
    """Return (complete_new_lines, new_position).

    A line still being written (no newline yet) is held back
    until the next read.
    """
    with open(path, "rb") as file:
        file.seek(position)
        data = file.read()

    last_newline = data.rfind(b"\n")

    if last_newline == -1:
        return [], position

    complete = data[:last_newline + 1]
    text = complete.decode("utf-8", errors="replace")
    lines = [line + "\n" for line in text.split("\n")[:-1]]

    return lines, position + len(complete)


class LiveMonitor:
    def __init__(self, path, thresholds):
        self.path = Path(path)
        self.thresholds = thresholds
        self.position = 0
        self.lines = []
        self.seen_alerts = set()

    def poll(self):
        """Read newly added lines. Return (new_lines, new_alerts)."""
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return [], []

        if size < self.position:
            print("[INFO] Log file was reset. Starting over.")
            self.position = 0
            self.lines = []
            self.seen_alerts = set()

        new_lines, self.position = read_new_lines(self.path, self.position)

        if not new_lines:
            return [], []

        self.lines.extend(new_lines)

        results = analyze_logs(self.lines)
        alerts = detect_threats(results, self.thresholds, self.lines)

        new_alerts = []
        for alert in alerts:
            key = (alert["severity"], alert["message"])
            if key not in self.seen_alerts:
                self.seen_alerts.add(key)
                new_alerts.append(alert)

        return new_lines, new_alerts

    def summary(self):
        results = analyze_logs(self.lines)
        alerts = detect_threats(results, self.thresholds, self.lines)
        return results, alerts


def clock():
    return datetime.now().strftime("%H:%M:%S")


def print_alerts(alerts):
    for alert in alerts:
        print(f"[{clock()}] [ALERT] [{alert['severity']}] {alert['message']}")


def finish(monitor, save_report):
    results, alerts = monitor.summary()
    offenders = find_top_offenders(monitor.lines)

    display_dashboard(results, alerts)
    display_offenders(offenders)

    if save_report:
        timestamp = make_timestamp()
        text_file = generate_text_report(results, alerts, timestamp, offenders)
        json_file = generate_json_report(results, alerts, timestamp, offenders)

        print("\n===== REPORT STATUS =====")
        print("[SUCCESS] Text report saved:", text_file.name)
        print("[SUCCESS] JSON report saved:", json_file.name)

def run(monitor, interval, save_report):
    print("=" * 45)
    print("          SENTINELX LIVE MONITOR")
    print("=" * 45)
    print("Watching:", monitor.path)
    display_thresholds(monitor.thresholds)

    if not monitor.path.exists():
        print("\nWaiting for the log file to appear...")

    lines, alerts = monitor.poll()

    print(f"\nLoaded {len(lines)} existing events.")
    print_alerts(alerts)
    print("Watching for new events... (press Ctrl+C to stop)\n")

    try:
        while True:
            time.sleep(interval)

            lines, alerts = monitor.poll()

            for line in lines:
                print("  >", line.strip())

            print_alerts(alerts)
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")

    finish(monitor, save_report)


def parse_monitor_arguments():
    parser = argparse.ArgumentParser(
        description="SentinelX live log monitor"
    )
    parser.add_argument(
        "--file",
        default=str(DEFAULT_LIVE_LOG),
        help="log file to watch (default: data/live_logs.txt)"
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="seconds between checks (default: 1)"
    )
    parser.add_argument(
        "--save-report",
        action="store_true",
        help="save text and JSON reports when monitoring stops"
    )

    args = parser.parse_args()

    if args.interval <= 0:
        parser.error("--interval must be greater than 0")

    return args


def main():
    args = parse_monitor_arguments()

    monitor = LiveMonitor(args.file, load_thresholds())
    run(monitor, args.interval, args.save_report)


if __name__ == "__main__":
    main()