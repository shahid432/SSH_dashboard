import sys
import re
import os
from collections import defaultdict
from datetime import datetime

if len(sys.argv) < 2:
    print("Usage: python3 parser.py syslog.log")
    sys.exit(1)

log_file = sys.argv[1]

server_ips = []

EMAIL = ""
EMAIL_PASSWORD = ""
ALERT_THRESHOLD = 5
ALERT_WINDOW = 60

alerted_ips = set()
attackers = []

# ----------------------------------
# Load alerted IPs
# ----------------------------------

try:
    with open("alerted_ips.txt", "r") as f:
        alerted_ips = set(line.strip() for line in f)
except:
    pass

# ----------------------------------
# Read config.sh
# ----------------------------------

with open("config.sh", "r") as cfg:

    for line in cfg:

        clean = line.strip().replace('"', "")

        ip_match = re.search(
            r'(\d+\.\d+\.\d+\.\d+)',
            clean
        )

        if ip_match:
            server_ips.append(ip_match.group(1))

        if clean.startswith("EMAIL="):
            EMAIL = clean.split("=", 1)[1]

        elif clean.startswith("EMAIL_PASSWORD="):
            EMAIL_PASSWORD = clean.split("=", 1)[1]

        elif clean.startswith("ALERT_THRESHOLD="):
            ALERT_THRESHOLD = int(
                clean.split("=", 1)[1]
            )

        elif clean.startswith("ALERT_WINDOW="):
            ALERT_WINDOW = int(
                clean.split("=", 1)[1]
            )

# ----------------------------------
# Results
# ----------------------------------

results = defaultdict(
    lambda: defaultdict(
        lambda: {
            "success": 0,
            "fail": 0,
            "reasons": []
        }
    )
)

attack_tracker = defaultdict(list)

# ----------------------------------
# Parse log
# ----------------------------------

with open(log_file, "r", errors="ignore") as f:

    for line in f:

        line = line.strip()

        ip_match = re.search(
            r'from\s+(\d+\.\d+\.\d+\.\d+)',
            line
        )

        if not ip_match:
            continue

        client_ip = ip_match.group(1)

        login_success = False
        login_fail = False
        reason = ""

        if (
            "Accepted password" in line
            or
            "Accepted keyboard-interactive/pam" in line
        ):
            login_success = True

        elif (
            "Failed password" in line
            or
            "Authentication failed" in line
            or
            "Failed keyboard-interactive/pam" in line
        ):
            login_fail = True
            reason = "WrongPassword"

        elif "Invalid user" in line:
            login_fail = True
            reason = "InvalidUser"

        else:
            continue

        if login_fail:

            try:

                parts = line.split()

                month = parts[0]
                day = parts[1]
                time_str = parts[2]

                timestamp = datetime.strptime(
                    f"2026 {month} {day} {time_str}",
                    "%Y %b %d %H:%M:%S"
                )

                attack_tracker[client_ip].append(
                    timestamp
                )

            except:
                pass

        for server_ip in server_ips:

            if login_success:
                results[server_ip][client_ip]["success"] += 1

            if login_fail:

                results[server_ip][client_ip]["fail"] += 1

                if reason:
                    results[server_ip][client_ip]["reasons"].append(
                        reason
                    )

# ----------------------------------
# Output + Brute Force Detection
# ----------------------------------

for server_ip, clients in results.items():

    for client_ip, data in clients.items():

        success = data["success"]
        fail = data["fail"]

        if fail >= 10:
            severity = "HIGH"
        elif fail >= 5:
            severity = "MEDIUM"
        elif fail > 0:
            severity = "LOW"
        else:
            severity = "SAFE"

        reasons = list(
            sorted(
                set(data["reasons"])
            )
        )

        # ------------------------------
        # Brute force detection
        # ------------------------------

        if client_ip in attack_tracker:

            timestamps = sorted(
                attack_tracker[client_ip]
            )

            left = 0

            for right in range(len(timestamps)):

                while (
                    (
                        timestamps[right]
                        -
                        timestamps[left]
                    ).seconds
                    >
                    ALERT_WINDOW
                ):
                    left += 1

                window_size = (
                    right
                    -
                    left
                    +
                    1
                )

                if (
                    window_size
                    >=
                    ALERT_THRESHOLD
                ):

                    severity = "HIGH"

                    if "BruteForce" not in reasons:
                        reasons.append(
                            "BruteForce"
                        )

                    if client_ip not in alerted_ips:

                        attackers.append(
                            f"Server: {server_ip} | "
                            f"IP: {client_ip} | "
                            f"Failed Attempts: {window_size}"
                        )

                        with open(
                            "alerted_ips.txt",
                            "a"
                        ) as af:

                            af.write(
                                client_ip + "\n"
                            )

                        alerted_ips.add(
                            client_ip
                        )

                    break

        reasons_text = ",".join(
            reasons
        )

        print(
            f"{server_ip}|"
            f"{client_ip}|"
            f"{success}|"
            f"{fail}|"
            f"{severity}|"
            f"{reasons_text}"
        )

# ----------------------------------
# Send ONE summary email
# ----------------------------------

if (
    attackers
    and EMAIL
    and EMAIL_PASSWORD
):

    subject = (
        "SSH Dashboard Alert Report"
    )

    message = """
SSH Brute Force Attack Report

The following IPs exceeded the threshold:

"""

    message += "\n".join(attackers)

    os.system(
        f'python3 mailer.py "{subject}" "{message}"'
    )