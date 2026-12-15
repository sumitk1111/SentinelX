import argparse
import random
import time
from datetime import datetime
from pathlib import Path

from sentinelx.config import DEFAULT_LIVE_LOG

NORMAL_EVENTS = [
    ("INFO", "User login successful user=alice ip=198.51.100.10"),
    ("INFO", "User login successful user=bob ip=198.51.100.22"),
    ("INFO", "User logout successful user=alice ip=198.51.100.10"),
    ("INFO", "System health check passed"),
    ("INFO", "Scheduled backup completed"),
]

ATTACK_EVENTS = (
    [("WARNING", "Failed login attempt user=admin ip=203.0.113.7")] * 5
    + [("ERROR", "Unauthorized access detected user=admin ip=203.0.113.7")]
)


def build_plan(count, attack):
    plan = [random.choice(NORMAL_EVENTS) for _ in range(count)]

    if attack:
        middle = count // 2
        plan[middle:middle] = ATTACK_EVENTS

    return plan


def write_event(path, level, message):
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{stamp} {level} {message}\n"

    with open(path, "a") as file:
        file.write(line)

    return line.strip()


def main():
    parser = argparse.ArgumentParser(
        description="Write simulated log events for SentinelX"
    )
    parser.add_argument("--file", default=str(DEFAULT_LIVE_LOG))
    parser.add_argument("--count", type=int, default=20,
                        help="number of normal events (default: 20)")
    parser.add_argument("--delay", type=float, default=1.0,
                        help="seconds between events (default: 1)")
    parser.add_argument("--attack", action="store_true",
                        help="insert a brute-force burst in the middle")
    parser.add_argument("--clear", action="store_true",
                        help="empty the log file before starting")
    args = parser.parse_args()

    if args.count < 1:
        parser.error("--count must be at least 1")
    if args.delay < 0:
        parser.error("--delay cannot be negative")

    path = Path(args.file)
    path.parent.mkdir(parents=True, exist_ok=True)

    if args.clear:
        open(path, "w").close()

    plan = build_plan(args.count, args.attack)

    print(f"Writing {len(plan)} events to {path} (Ctrl+C to stop)")

    try:
        for level, message in plan:
            print("wrote:", write_event(path, level, message))
            time.sleep(args.delay)
    except KeyboardInterrupt:
        print("\nStopped.")

    print("Simulation finished.")


if __name__ == "__main__":
    main()