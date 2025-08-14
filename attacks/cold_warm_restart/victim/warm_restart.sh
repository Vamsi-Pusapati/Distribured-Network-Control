#!/bin/bash
LOGFILE="/tmp/restart_log.txt"
echo "$(date '+%Y-%m-%d %H:%M:%S') - Warm Restart INITIATED" >> "$LOGFILE"
echo "[h7] Executing warm restart..." >> "$LOGFILE"
sleep 1
echo "$(date '+%Y-%m-%d %H:%M:%S') - Application Restarted (Warm)" >> "$LOGFILE"
