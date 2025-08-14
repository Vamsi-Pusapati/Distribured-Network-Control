#!/usr/bin/env python3
import requests
import json

# sFlow‑RT REST API endpoint for flow records.
# Ensure that your sFlow‑RT instance is running and accessible.
SFLOW_RT_URL = "http://localhost:8008/flows/json"

def get_flow_data():
    """
    Retrieves flow data from sFlow‑RT using the REST API.
    """
    try:
        response = requests.get(SFLOW_RT_URL)
        response.raise_for_status()
        flows = response.json()
        return flows
    except requests.RequestException as e:
        print("Error retrieving flow data:", e)
        return []

def parse_flow_record(flow):
    """
    Extracts source, destination, timestamp, and bytes transferred from a flow record.
    Assumes the flow record contains:
      - "flowKeys": a comma-separated string with the source and destination.
      - "start": a timestamp (in milliseconds) when the flow started.
      - "value": numeric value representing bytes transferred.
    """
    # Initialize values with defaults
    source = None
    destination = None

    # Extract the flow keys (assuming format: "ipsource,ipdestination")
    if "flowKeys" in flow:
        keys = flow["flowKeys"].split(",")
        if len(keys) >= 2:
            source = keys[0].strip()
            destination = keys[1].strip()

    # Use the "start" timestamp if available; otherwise, try "end"
    timestamp = flow.get("start") or flow.get("end")

    # Extract the byte count from the "value" field
    bytes_transferred = flow.get("value")

    return {
        "source": source,
        "destination": destination,
        "timestamp": timestamp,
        "bytes": bytes_transferred
    }

def build_flow_dict(flows):
    """
    Processes a list of flow records and stores the extracted data in a dictionary.
    The key is a composite string of source, destination, and timestamp.
    """
    flow_dict = {}
    for flow in flows:
        parsed = parse_flow_record(flow)
        # Create a composite key. If any field is missing, it will be shown as 'None'.
        key = f"{parsed['source']}_{parsed['destination']}_{parsed['timestamp']}"
        flow_dict[key] = parsed
    return flow_dict

def main():
    flows = get_flow_data()
    if flows:
        flow_dict = build_flow_dict(flows)
        # Pretty-print the dictionary with extracted flow information.
        print(json.dumps(flow_dict, indent=2))
    else:
        print("No flow data retrieved.")

if __name__ == "__main__":
    main()
