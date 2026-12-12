import argparse

from .analysis import analyze_logs, filter_logs, read_logs
from .config import load_thresholds
from .detection import detect_threats
from .display import (
    display_dashboard,
    display_filtered_logs,
    display_thresholds,
    start_sentinelx,
)
from .reports import (
    generate_json_report,
    generate_text_report,
    make_timestamp,
)


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="SentinelX security log analyzer"
    )
    parser.add_argument(
        "--level",
        type=str.upper,
        choices=["INFO", "WARNING", "ERROR"],
        help="show only events of this level"
    )
    parser.add_argument(
        "--keyword",
        help="show only events containing this word"
    )
    return parser.parse_args()


def main():
    args = parse_arguments()

    start_sentinelx()

    thresholds = load_thresholds()

    logs = read_logs()
    results = analyze_logs(logs)
    alerts = detect_threats(results, thresholds, logs)

    display_dashboard(results, alerts)
    display_thresholds(thresholds)

    if args.level or args.keyword:
        filtered = filter_logs(logs, args.level, args.keyword)
        display_filtered_logs(filtered, args.level, args.keyword)

    timestamp = make_timestamp()

    text_file = generate_text_report(results, alerts, timestamp)
    json_file = generate_json_report(results, alerts, timestamp)

    print("\n===== REPORT STATUS =====")
    print("[SUCCESS] Text report saved:", text_file.name)
    print("[SUCCESS] JSON report saved:", json_file.name)
    print("Latest copies: security_report.txt / security_report.json")

    print("\nSentinelX analysis complete!")