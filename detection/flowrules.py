#!/usr/bin/env python3

import requests

SFLOW_RT_URL = "http://127.0.0.1:8008"
FLOW_NAME = "trafficflow"

def define_flow():
    """
    Use PUT to define or update a flow in sFlow-RT that groups by:
      ipsource, ipdestination, ipprotocol, tcpsourceport, tcpdestinationport
    and measures total 'bytes'.
    """
    url = f"{SFLOW_RT_URL}/flow/{FLOW_NAME}/json"
    flow_definition = {
        "keys": "ipsource,ipdestination,or:tcpsourceport:udpsourceport:icmptype,or:tcpdestinationport:udpdestinationport:icmpcode,direction",
        "value": "bytes",
        "t": 1,     # refresh interval (seconds)
        "n": 100    # up to 100 flows
        # Optionally add "filter": "..." if you want to limit traffic
    }

    try:
        resp = requests.put(url, json=flow_definition, timeout=5)
        if resp.status_code == 200 or resp.status_code == 204 :
            print(f"Flow '{FLOW_NAME}' defined/updated successfully.")
        else:
            print(f"Error defining flow '{FLOW_NAME}':", resp.status_code, resp.text)
    except requests.exceptions.RequestException as e:
        print("Connection error while defining flow:", e)

def get_flows_and_store():
    """
    Retrieve the flows from sFlow-RT and store them in a dictionary keyed by
    (ipsource, ipdestination, tcpsourceport, tcpdestinationport).
    Each entry will contain 'bytes' and 'timestamp'.
    """
    url = f"{SFLOW_RT_URL}/activeflows/ALL/{FLOW_NAME}/json"
    flow_dict = {}

    try:
        resp = requests.get(url, timeout=5)
        if resp.status_code != 200:
            print(f"Error fetching flows: {resp.status_code} {resp.text}")
            return

        data = resp.json()  # sFlow-RT returns a list of flow records

        print("data")
        print(data)
        # Example record:
        # {
        #   "key": ["10.0.0.1","192.168.1.10","6","53020","80"],
        #   "value": 12345,
        #   "time": 1679076217.3
        # }
        
        for record in data:
            key_list = record.get("key", [])
            if len(key_list) < 5:
                continue  # skip if it doesn't have all 5 elements

            # Convert the list into a tuple so it can be used as a dict key
            flow_key = tuple(key_list)  # (ipsource, ipdestination, ipprotocol, tcpsourceport, tcpdestinationport)

            bytes_val = record.get("value", 0)
            timestamp_val = record.get("time", None)

            flow_dict[flow_key] = {
                "bytes": bytes_val,
                "timestamp": timestamp_val
            }

        # Print the final dictionary
        print("\n--- Current Flow Dictionary ---")
        for k, v in flow_dict.items():
            print(f"Flow {k}: {v}")

    except requests.exceptions.RequestException as e:
        print("Connection error while fetching flows:", e)

def main():
    define_flow()
    get_flows_and_store()

if __name__ == "__main__":
    main()