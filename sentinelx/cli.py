import argparse
import sys

from . import config
from .analysis import (
    analyze_logs,
    filter_logs,
    find_top_offenders,
    read_logs,
)
from .config import load_thresholds
from .converter import convert_auth_log, looks_like_auth_log
from .detection import detect_threats
from .display import (
    display_dashboard,
    display_filtered_logs,
    display_offenders,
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
        "--file",
        help="log file to analyze (default: data/sample_logs.txt)"
    )
    parser.add_argument(
        "--format",
        dest="log_format",
        choices=["auto", "sentinelx", "auth"],
        default="auto",
        help="log format: sentinelx, auth (Linux auth.log), or auto-detect"
    )
    parser.add_argument(
        "--year",
        type=int,
        help="year for auth.log lines that have no year (default: current year)"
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

    try:
        logs = read_logs(args.file)
    except FileNotFoundError:
        missing = args.file or config.LOG_FILE
        print(f"[ERROR] Log file not found: {missing}", file=sys.stderr)
        raise SystemExit(1)

    log_format = args.log_format

    if log_format == "auto":
        log_format = "auth" if looks_like_auth_log(logs) else "sentinelx"

    if log_format == "auth":
        logs, skipped = convert_auth_log(logs, args.year)
        print(
            f"[INFO] auth.log format: {len(logs)} security events, "
            f"{skipped} other lines skipped"
        )

    results = analyze_logs(logs)
    alerts = detect_threats(results, thresholds, logs)
    offenders = find_top_offenders(logs)

    display_dashboard(results, alerts)
    display_offenders(offenders)
    display_thresholds(thresholds)

    if args.level or args.keyword:
        filtered = filter_logs(logs, args.level, args.keyword)
        display_filtered_logs(filtered, args.level, args.keyword)

    timestamp = make_timestamp()

    text_file = generate_text_report(results, alerts, timestamp, offenders)
    json_file = generate_json_report(results, alerts, timestamp, offenders)

    print("\n===== REPORT STATUS =====")
    print("[SUCCESS] Text report saved:", text_file.name)
    print("[SUCCESS] JSON report saved:", json_file.name)
    print("Latest copies: security_report.txt / security_report.json")

    print("\nSentinelX analysis complete!")