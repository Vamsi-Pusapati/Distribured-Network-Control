#!/bin/bash
LOGFILE="/tmp/restart_log.txt"
echo "$(date '+%Y-%m-%d %H:%M:%S') - Cold Restart INITIATED" >> "$LOGFILE"
echo "[h7] Executing cold restart..." >> "$LOGFILE"
sleep 2
echo "$(date '+%Y-%m-%d %H:%M:%S') - Memory Cleared" >> "$LOGFILE"
# Simulate state reset by clearing a state file
> /tmp/h7_state.txt
sleep 3
echo "$(date '+%Y-%m-%d %H:%M:%S') - Application Restarted (Cold)" >> "$LOGFILE"
