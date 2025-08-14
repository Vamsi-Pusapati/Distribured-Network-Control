#!/bin/bash
LOGFILE="/tmp/restart_log.txt"

# Append a starting message to the log file
echo "Starting restart listener at $(date)" >> "$LOGFILE"
echo "Listener started on port 9999. Waiting for commands..." | tee -a "$LOGFILE"

while true; do
    # Listen on port 9999
    nc -l 9999 | while IFS= read -r command; do
        echo "[h7] Received command: $command" | tee -a "$LOGFILE"
        if [ "$command" = "RESTART:COLD" ]; then
            # Disable port 9999 by inserting an iptables rule.
            echo "[h7] Disabling port 9999 for 10 seconds..." | tee -a "$LOGFILE"
            sudo iptables -A INPUT -p tcp --dport 9999 -j DROP
            
            # Execute cold restart simulation.
            /tmp/cold_restart.sh
            
            # Keep port closed for 10 seconds.
            sleep 10

            # Re-enable port 9999 by deleting the iptables rule.
            echo "[h7] Re-enabling port 9999..." | tee -a "$LOGFILE"
            sudo iptables -D INPUT -p tcp --dport 9999 -j DROP
        elif [ "$command" = "RESTART:WARM" ]; then
            /tmp/warm_restart.sh
        else
            echo "[h7] Unknown command: $command" >> "$LOGFILE"
        fi
    done
done
