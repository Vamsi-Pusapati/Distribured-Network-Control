#!/usr/bin/env python3
"""
Augmented version of your main loop that writes every sample
to flow_values.csv:  epoch,srcIP,dstIP,bytes
"""
import csv
import time
import requests
from datetime import datetime
from pathlib import Path

SFLOW_RT_URL   = "http://127.0.0.1:8008"
FLOW_NAME      = "flowIPports"
POLL_INTERVAL  = 1                # seconds
CSV_FILE       = Path("flow_values.csv")

def get_flows():
    url = f"{SFLOW_RT_URL}/activeflows/ALL/{FLOW_NAME}/json"
    resp = requests.get(url, timeout=5)
    return resp.json() if resp.status_code == 200 else []

def main():
    # create CSV + header if it doesn't exist
    if not CSV_FILE.exists():
        with CSV_FILE.open("w", newline="") as f:
            csv.writer(f).writerow(["timestamp", "srcIP", "dstIP", "bytes"])

    print("[collector] writing samples to", CSV_FILE.resolve())
    try:
        now = 0.0
        while True:
            now +=POLL_INTERVAL
            for rec in get_flows():
                key = rec.get("key", "")
                val = float(rec.get("value", 0.0))
                parts = key.split(",")
                if len(parts) < 2:
                    continue
                src_ip, dst_ip = parts[0], parts[1]

                # append one row per record
                with CSV_FILE.open("a", newline="") as f:
                    csv.writer(f).writerow([now, src_ip, dst_ip, val])

            time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:
        print("\n[collector] stopped at", datetime.now())

if __name__ == "__main__":
    main()
#!/usr/bin/env python3
"""
Augmented version of your main loop that writes every sample
to flow_values.csv:  epoch,srcIP,dstIP,bytes
"""
import csv
import time
import requests
from datetime import datetime
from pathlib import Path

SFLOW_RT_URL   = "http://127.0.0.1:8008"
FLOW_NAME      = "flowIPports"
POLL_INTERVAL  = 0.25                # seconds
CSV_FILE       = Path("flow_values.csv")
def define_flow():
    """
    Define (or update) an sFlow-RT flow definition that includes IP protocol 
    and ports (TCP/UDP/ICMP). We'll still unify by IP ignoring direction in Python,
    but sFlow-RT will provide these fields in the flow records.
    """
    url = f"{SFLOW_RT_URL}/flow/{FLOW_NAME}/json"
    flow_definition = {
        # For example:
        #   ipsource, ipdestination, ipprotocol,
        #   or:tcpsourceport:udpsourceport:icmptype,
        #   or:tcpdestinationport:udpdestinationport:icmpcode
        "keys": (
            "ipsource,ipdestination,ipprotocol,"
            "or:tcpsourceport:udpsourceport:icmptype,"
            "or:tcpdestinationport:udpdestinationport:icmpcode"
        ),
        "value": "bytes",  
        "t": 1,
        "n": 100
    }
    try:
        resp = requests.put(url, json=flow_definition, timeout=5)
        if resp.status_code in [200, 204]:
            print(f"Flow '{FLOW_NAME}' defined successfully.")
        else:
            print(f"Error defining flow '{FLOW_NAME}': {resp.status_code} => {resp.text}")
    except requests.exceptions.RequestException as e:
        print("Connection error while defining flow:", e)

def get_flows():
    url = f"{SFLOW_RT_URL}/activeflows/ALL/{FLOW_NAME}/json"
    resp = requests.get(url, timeout=5)
    
    return resp.json() if resp.status_code == 200 else []

def main():
    # create CSV + header if it doesn't exist
    if not CSV_FILE.exists():
        with CSV_FILE.open("w", newline="") as f:
            csv.writer(f).writerow(["timestamp", "srcIP", "dstIP", "bytes"])

    print("[collector] writing samples to", CSV_FILE.resolve())
    try:
        while True:
            now = time.time()
            
            for rec in get_flows():
                print(rec)
                key = rec.get("key", "")
                val = float(rec.get("value", 0.0))
                parts = key.split(",")
                if len(parts) < 2:
                    continue
                src_ip, dst_ip = parts[0], parts[1]
                print([now, src_ip, dst_ip, val])
                # append one row per record
                with CSV_FILE.open("a", newline="") as f:
                    csv.writer(f).writerow([now, src_ip, dst_ip, val])

            time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:
        print("\n[collector] stopped at", datetime.now())

if __name__ == "__main__":
    define_flow()
    main()
