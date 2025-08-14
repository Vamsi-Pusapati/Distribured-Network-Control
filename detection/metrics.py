#!/usr/bin/env python3

import requests
import json
import subprocess
import time

import matplotlib.pyplot as plt

# ------------------------------------------------------------------------------
# CONFIG
# ------------------------------------------------------------------------------
# Onos config
ONOS_IP    = "172.20.0.5"   # IP or hostname of one ONOS node in your distributed cluster
ONOS_USER  = "onos"
ONOS_PASS  = "rocks"

# sFlow-RT config
SFLOW_RT_URL   = "http://127.0.0.1:8008"
SFLOW_FLOW_NAME= "linkFlow"  
# Or "flow5tuple" or whichever name you've assigned to your flow definition 
# that measures bits/sec, bytes/sec, or similar

# Ping target host (for latency measurement)
# (In your topology, e.g. "10.0.0.1" if you want to measure from your host machine.)
# If running from inside Mininet, you might adapt the script. Usually you'd run externally
# and ping a reachable IP in the Mininet network.
PING_TARGET = "10.0.0.1"

# Polling intervals and total duration
POLL_INTERVAL  = 5   # seconds between polls
TOTAL_RUN_TIME = 60  # total seconds to run. After this, we'll plot & exit.

# ------------------------------------------------------------------------------
# HELPER FUNCTIONS
# ------------------------------------------------------------------------------
def get_onos_flow_count():
    """
    Return total # of flows in ONOS. Optionally filter for 'state=ADDED' if desired.
    """
    url = f"http://{ONOS_IP}:8181/onos/v1/flows"
    try:
        resp = requests.get(url, auth=(ONOS_USER, ONOS_PASS), timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            flows = data.get("flows", [])
            return len(flows)
        else:
            print(f"[ONOS] Error {resp.status_code} => {resp.text}")
    except requests.RequestException as e:
        print("[ONOS] Connection error:", e)
    return 0

def get_sflow_throughput():
    """
    Query sFlow-RT for a flow definition (e.g. "linkFlow") that returns numeric 'value'.
    Summing them for a total. Adapt if your definition measures bits/sec vs. bytes.
    """
    url = f"{SFLOW_RT_URL}/activeflows/ALL/{SFLOW_FLOW_NAME}/json"
    try:
        resp = requests.get(url, timeout=5)
        if resp.status_code == 200:
            flows = resp.json()
            # sum 'value' across all flows
            total_val = sum(f.get("value", 0) for f in flows)
            return total_val
        else:
            print(f"[sFlow-RT] Error {resp.status_code} => {resp.text}")
    except requests.RequestException as e:
        print("[sFlow-RT] Connection error:", e)
    return 0

def measure_ping_latency(target):
    """
    Ping the 'target' host once. Return the latency in ms or 0 on failure.
    """
    cmd = ["ping", "-c", "1", "-W", "1", target]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        if res.returncode == 0:
            for line in res.stdout.split("\n"):
                if "time=" in line:
                    # e.g. "time=0.042 ms"
                    part = line.split("time=")[1].split(" ")[0]
                    return float(part)
        else:
            print("[Ping] error =>", res.stdout, res.stderr)
    except Exception as e:
        print("[Ping] exception:", e)
    return 0.0

# ------------------------------------------------------------------------------
# MAIN SCRIPT
# ------------------------------------------------------------------------------
def main():
    start_time = time.time()

    # time-series data
    timeline        = []
    flow_counts     = []
    throughput_vals = []
    latencies       = []

    while True:
        now = time.time()
        elapsed = now - start_time
        if elapsed > TOTAL_RUN_TIME:
            break

        # 1) Flow count in ONOS
        fc = get_onos_flow_count()

        # 2) sFlow throughput (bits or bytes, depending on your definition)
        thr = get_sflow_throughput()

        # 3) Ping latency
        lat = measure_ping_latency(PING_TARGET)

        # Store
        timeline.append(elapsed)
        flow_counts.append(fc)
        throughput_vals.append(thr)
        latencies.append(lat)

        print(f"[Metrics] Time={elapsed:.1f}s | Flows={fc} | Throughput={thr} | Latency={lat:.2f}ms")

        time.sleep(POLL_INTERVAL)

    # ----------------------------------------------------------------------------
    # PLOTTING
    # ----------------------------------------------------------------------------
    plt.figure(figsize=(10,8))

    # Subplot 1: Flow count
    plt.subplot(3,1,1)
    plt.plot(timeline, flow_counts, 'b-o', label='Flow Count')
    plt.title("ONOS Flow Count Over Time")
    plt.xlabel("Time (s)")
    plt.ylabel("Count")
    plt.grid(True)
    plt.legend()

    # Subplot 2: sFlow throughput
    plt.subplot(3,1,2)
    plt.plot(timeline, throughput_vals, 'g-s', label='Throughput')
    plt.title("sFlow-RT Throughput")
    plt.xlabel("Time (s)")
    plt.ylabel("Value (bits/s or bytes/s?)")
    plt.grid(True)
    plt.legend()

    # Subplot 3: Ping latency
    plt.subplot(3,1,3)
    plt.plot(timeline, latencies, 'r-^', label='Ping Latency')
    plt.title(f"Latency to {PING_TARGET}")
    plt.xlabel("Time (s)")
    plt.ylabel("Round-trip (ms)")
    plt.grid(True)
    plt.legend()

    plt.tight_layout()
    plt.show()

if __name__ == "__main__":
    main()
