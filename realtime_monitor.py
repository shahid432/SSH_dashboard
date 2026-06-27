import subprocess
import re
from collections import defaultdict
from datetime import datetime
import os

ALERT_THRESHOLD = 3
ALERT_WINDOW = 60

attack_tracker = defaultdict(list)
alerted_ips = set()

try:
    with open("alerted_ips.txt", "r") as f:
        alerted_ips = set(line.strip() for line in f)
except:
    pass

process = subprocess.Popen(
    ["tail", "-F", "/var/log/secure"],
    stdout=subprocess.PIPE,
    text=True
)

print("Real-Time SSH Monitor Started...")

for line in process.stdout:

    line = line.strip()

    print(line)

    if (
        "Failed password" not in line
        and
        "Invalid user" not in line
        and
        "Authentication failed" not in line
    ):
        continue

    ip_match = re.search(
        r'from\s+(\d+\.\d+\.\d+\.\d+)',
        line
    )

    if not ip_match:
        continue

    ip = ip_match.group(1)

    now = datetime.now()

    attack_tracker[ip].append(now)

    attack_tracker[ip] = [
        t
        for t in attack_tracker[ip]
        if (now - t).seconds <= ALERT_WINDOW
    ]

    count = len(attack_tracker[ip])

    print(f"[FAIL] {ip} -> {count}")

    if (
        count >= ALERT_THRESHOLD
        and
        ip not in alerted_ips
    ):

        print(f"[ALERT] {ip}")

        subject = "SSH Brute Force Alert"

        message = f"""
SSH Brute Force Detected

Attacker IP : {ip}
Failed Attempts : {count}
Window : {ALERT_WINDOW} seconds
"""

        os.system(
            f'python3 mailer.py "{subject}" "{message}"'
        )

        with open("alerted_ips.txt", "a") as f:
            f.write(ip + "\n")

        alerted_ips.add(ip)