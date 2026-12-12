import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "data" / "sample_logs.txt"
DEFAULT_LIVE_LOG = BASE_DIR / "data" / "live_logs.txt"
REPORT_DIR = BASE_DIR / "reports"
CONFIG_FILE = BASE_DIR / "config.json"

DEFAULT_THRESHOLDS = {
    "failed_login_threshold": 3,
    "error_threshold": 3,
    "unauthorized_threshold": 1,
    "spike_window_minutes": 5,
    "spike_threshold": 3
}


def load_thresholds():
    thresholds = DEFAULT_THRESHOLDS.copy()

    if not CONFIG_FILE.exists():
        return thresholds

    try:
        with open(CONFIG_FILE, "r") as file:
            custom = json.load(file)
    except (json.JSONDecodeError, OSError):
        print("[WARNING] config.json could not be read. Using default thresholds.")
        return thresholds

    if not isinstance(custom, dict):
        print("[WARNING] config.json is not valid. Using default thresholds.")
        return thresholds

    for key in thresholds:
        if key not in custom:
            continue

        value = custom[key]

        if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
            thresholds[key] = value
        else:
            print(f"[WARNING] Invalid value for {key}. Using default.")

    return thresholds