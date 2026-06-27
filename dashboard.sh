#!/bin/bash
source config.sh

clear
echo "SSH Login Dashboard - $(date)"
echo

SEARCH_IP=$1

# Run parser
python3 parser.py "$LOG_FILE" > output.tmp

# Header
printf "%-15s %-15s %-8s %-8s %-10s %-20s\n" \
"SERVER_IP" "CLIENT_IP" "SUCCESS" "FAIL" "SEVERITY" "REASONS"

echo "------------------------------------------------------------------------------------------"

# Read output
while IFS='|' read -r server_ip client_ip success fail severity reasons; do

    # Filter specific IP if provided
    if [[ -n "$SEARCH_IP" ]]; then
        if [[ "$client_ip" != "$SEARCH_IP" && "$server_ip" != "$SEARCH_IP" ]]; then
            continue
        fi
    fi

    # Colors
    if [[ "$severity" == "HIGH" ]]; then
        color="\e[1;31m"
    elif [[ "$severity" == "MEDIUM" ]]; then
        color="\e[1;33m"
    elif [[ "$severity" == "LOW" ]]; then
        color="\e[1;35m"
    else
        color="\e[1;32m"
    fi

    printf "${color}%-15s %-15s %-8s %-8s %-10s %-20s\e[0m\n" \
    "$server_ip" "$client_ip" "$success" "$fail" "$severity" "$reasons"

done < output.tmp

rm -f output.tmp