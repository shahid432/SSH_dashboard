#!/bin/bash

SERVERS=(
"10.145.1.235"
"10.145.1.11"
"10.145.1.41"
"10.145.1.17"
"10.145.1.18"
"10.145.1.19"
"10.145.1.215"
"10.145.25.13"
"10.145.8.26"
)

LOG_FILE="syslog.log"

EMAIL="ssh.alert.project@gmail.com"
EMAIL_PASSWORD="bjhovlzjtjflptfd"

ALERT_THRESHOLD=5
ALERT_WINDOW=60