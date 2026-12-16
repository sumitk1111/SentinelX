import re
from datetime import datetime

MONTHS = {
    name: number
    for number, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1
    )
}

SYSLOG_HEADER = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+\S+\s+(.*)$"
)

ISO_HEADER = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}:\d{2}:\d{2})"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+\S+\s+(.*)$"
)

FAILED_PATTERN = re.compile(
    r"sshd(?:\[\d+\])?: Failed \S+ for (?:invalid user )?(\S+) from (\S+) port \d+"
)
ACCEPTED_PATTERN = re.compile(
    r"sshd(?:\[\d+\])?: Accepted \S+ for (\S+) from (\S+) port \d+"
)
CLOSED_PATTERN = re.compile(
    r"sshd(?:\[\d+\])?: pam_unix\(sshd:session\): session closed for user (\S+)"
)
SUDO_PATTERN = re.compile(
    r"sudo(?:\[\d+\])?:\s+(\S+)\s+:\s+user NOT in sudoers"
)


def looks_like_auth_log(lines):
    for line in lines[:20]:
        text = line.strip()

        if SYSLOG_HEADER.match(text) or ISO_HEADER.match(text):
            return True

    return False


def build_time(year, month, day, clock):
    try:
        hour, minute, second = (int(part) for part in clock.split(":"))
        return datetime(year, month, day, hour, minute, second)
    except ValueError:
        return None


def translate_message(message):
    match = FAILED_PATTERN.search(message)
    if match:
        user, ip = match.groups()
        return f"WARNING Failed login attempt user={user} ip={ip}"

    match = ACCEPTED_PATTERN.search(message)
    if match:
        user, ip = match.groups()
        return f"INFO User login successful user={user} ip={ip}"

    match = CLOSED_PATTERN.search(message)
    if match:
        return f"INFO User logout successful user={match.group(1)}"

    match = SUDO_PATTERN.search(message)
    if match:
        return f"ERROR Unauthorized access detected user={match.group(1)}"

    return None


def convert_auth_log(lines, year=None):
    """Convert auth.log lines to SentinelX format.

    Returns (converted_lines, skipped_count). Blank lines are ignored;
    every other line that is not a security event counts as skipped.
    """
    if year is None:
        year = datetime.now().year

    converted = []
    skipped = 0
    previous_month = None

    for line in lines:
        text = line.strip()

        if not text:
            continue

        match = SYSLOG_HEADER.match(text)

        if match:
            month = MONTHS.get(match.group(1))

            if month is None:
                skipped += 1
                continue

            # Dec -> Jan means the log crossed into a new year
            if previous_month is not None and previous_month - month >= 6:
                year += 1

            previous_month = month

            timestamp = build_time(
                year, month, int(match.group(2)), match.group(3)
            )
            message = match.group(4)
        else:
            match = ISO_HEADER.match(text)

            if not match:
                skipped += 1
                continue

            timestamp = build_time(
                int(match.group(1)),
                int(match.group(2)),
                int(match.group(3)),
                match.group(4),
            )
            message = match.group(5)

        if timestamp is None:
            skipped += 1
            continue

        native = translate_message(message)

        if native is None:
            skipped += 1
            continue

        converted.append(f"{timestamp:%Y-%m-%d %H:%M:%S} {native}\n")

    return converted, skipped