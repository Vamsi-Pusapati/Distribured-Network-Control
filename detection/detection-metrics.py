#!/usr/bin/env python3
import requests
import time
import json
from datetime import datetime
from collections import defaultdict

# Import the helper function from block_ip.py
from block_ip import block_ip_in_onos

# ------------------------------------------------------------------------------
# CONFIG / CONSTANTS
# ------------------------------------------------------------------------------
SFLOW_RT_URL = "http://127.0.0.1:8008"
FLOW_NAME = "flow5tuple"        
POLL_INTERVAL = 1               # Poll sFlow-RT every 1 second
AGGREGATION_WINDOW = 45         # Window length (seconds) before sending data
GATEWAY_URL = "https://4n77kiq6fl.execute-api.us-east-1.amazonaws.com/test/detect"  # Your API Gateway endpoint

# ONOS controller details (only one node needed in a distributed cluster)
ONOS_CONTROLLER_IP = "172.20.0.5"
ONOS_USER = "onos"
ONOS_PASS = "rocks"
DEVICE_ID = "of:0000000000000001"  # The device/switch ID
APP_ID = "ddosApp"

# ------------------------------------------------------------------------------
# 1) DEFINE FLOW
# ------------------------------------------------------------------------------
def define_flow():
    url = f"{SFLOW_RT_URL}/flow/{FLOW_NAME}/json"
    flow_definition = {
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
            print(f"[{datetime.now()}] Flow '{FLOW_NAME}' defined/updated successfully.")
        else:
            print(f"[{datetime.now()}] Error defining flow '{FLOW_NAME}':", resp.status_code, resp.text)
    except requests.exceptions.RequestException as e:
        print(f"[{datetime.now()}] Connection error while defining flow:", e)

# ------------------------------------------------------------------------------
# 2) COLLECTING FLOWS
# ------------------------------------------------------------------------------
def get_flows():
    url = f"{SFLOW_RT_URL}/activeflows/ALL/{FLOW_NAME}/json"
    try:
        resp = requests.get(url, timeout=5)
        if resp.status_code == 200:
            return resp.json()
        else:
            print(f"[{datetime.now()}] Error {resp.status_code} fetching flows: {resp.text}")
    except requests.exceptions.RequestException as e:
        print(f"[{datetime.now()}] Connection error while fetching flows:", e)
    return []

# ------------------------------------------------------------------------------
# 3) CONVERSATION KEY HELPER
# ------------------------------------------------------------------------------
def make_conversation_key(key_list):
    if isinstance(key_list, str):
        key_list = key_list.split(',')
    if len(key_list) < 5:
        return None, None

    ipsrc, ipdst, ipproto, sport, dport = key_list
    src_tuple = (ipsrc, sport)
    dst_tuple = (ipdst, dport)

    if src_tuple < dst_tuple:
        conv_key = (src_tuple, dst_tuple, ipproto)
        return conv_key, True
    else:
        conv_key = (dst_tuple, src_tuple, ipproto)
        return conv_key, False

# ------------------------------------------------------------------------------
# 4) DETECTION API CALL
# ------------------------------------------------------------------------------
def detection_api_call(aggregated_list):
    # Log the moment we send aggregated data (i.e., attack start time as seen by the detection system)
    attack_start_time = datetime.now()
    print(f"[{attack_start_time}] [DETECTION] Aggregated flows sent to detection API: {GATEWAY_URL}")
    
    try:
        resp = requests.post(GATEWAY_URL, json=aggregated_list, timeout=5)
        if resp.status_code == 200:
            try:
                response_top = json.loads(resp.text)
                inner_body = response_top.get("body", "{}")
                resp_json = json.loads(inner_body)

                if resp_json.get("status") == "DDoS Attack":
                    # Log detection time
                    detection_time = datetime.now()
                    print(f"[{detection_time}] [DETECTION] Attack detected!")

                    unique_ips = set()
                    for attack in resp_json.get("attacks", []):
                        attacker_ip = attack.get("srcIP")
                        if attacker_ip:
                            unique_ips.add(attacker_ip)

                    for attacker_ip in unique_ips:
                        # Log time when blocking is triggered
                        block_time = datetime.now()
                        print(f"[{block_time}] [DETECTION] Blocking attacker IP in ONOS => {attacker_ip}")
                        block_ip_in_onos(
                            ip_address=attacker_ip,
                            device_id=DEVICE_ID,
                            onos_ip=ONOS_CONTROLLER_IP,
                            onos_user=ONOS_USER,
                            onos_pass=ONOS_PASS,
                            app_id=APP_ID
                        )
                else:
                    print(f"[{datetime.now()}] [DETECTION] Response indicates normal traffic or no attacks.")
            except json.JSONDecodeError:
                print(f"[{datetime.now()}] [DETECTION] Could not parse JSON from API response.")
        else:
            print(f"[{datetime.now()}] [DETECTION] Error from API: {resp.status_code} => {resp.text}")
    except requests.exceptions.RequestException as e:
        print(f"[{datetime.now()}] [DETECTION] Error calling detection API:", e)

# ------------------------------------------------------------------------------
# 5) AGGREGATION & MAIN LOOP
# ------------------------------------------------------------------------------
def main():
    define_flow()

    conversation_stats = defaultdict(lambda: {
        "fwd_pkts": 0,
        "bwd_pkts": 0,
        "fwd_bytes": 0.0,
        "bwd_bytes": 0.0
    })

    window_start = time.time()

    while True:
        try:
            flow_data = get_flows()
            for record in flow_data:
                key_list = record.get("key", [])
                conv_key, is_forward = make_conversation_key(key_list)
                if not conv_key:
                    continue

                flow_count = 1
                bytes_val = record.get("value", 0.0)
                stats = conversation_stats[conv_key]
                if is_forward:
                    stats["fwd_pkts"] += flow_count
                    stats["fwd_bytes"] += bytes_val
                else:
                    stats["bwd_pkts"] += flow_count
                    stats["bwd_bytes"] += bytes_val

            elapsed = time.time() - window_start
            if elapsed >= AGGREGATION_WINDOW:
                aggregated_list = []
                for conv_key, st in conversation_stats.items():
                    (sideA, sideB, proto) = conv_key
                    fwd_pkts = st["fwd_pkts"]
                    bwd_pkts = st["bwd_pkts"]
                    fwd_bytes = st["fwd_bytes"]
                    bwd_bytes = st["bwd_bytes"]
                    total_pkts = fwd_pkts + bwd_pkts
                    total_bytes = fwd_bytes + bwd_bytes
                    fwd_len_mean = fwd_bytes / fwd_pkts if fwd_pkts else 0
                    bwd_len_mean = bwd_bytes / bwd_pkts if bwd_pkts else 0

                    aggregated_list.append({
                        "srcIP": sideA[0],
                        "srcPort": sideA[1],
                        "dstIP": sideB[0],
                        "dstPort": sideB[1],
                        "protocol": proto,
                        "ForwardPackets": fwd_pkts,
                        "BackwardPackets": bwd_pkts,
                        "TotalPackets": total_pkts,
                        "ForwardBytes": fwd_bytes,
                        "BackwardBytes": bwd_bytes,
                        "TotalBytes": total_bytes,
                        "FwdPktLenMean": fwd_len_mean,
                        "BwdPktLenMean": bwd_len_mean
                    })

                # **** New Debug Print: Print aggregated statistics being sent ****
                print(f"[{datetime.now()}] [DEBUG] Aggregated statistics to send to Lambda:\n{json.dumps(aggregated_list, indent=2)}")
                
                # Call detection API with time logging inside the function
                detection_api_call(aggregated_list)
                conversation_stats.clear()
                window_start = time.time()

            time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            print(f"[{datetime.now()}] Stopped by user.")
            break
        except Exception as e:
            print(f"[{datetime.now()}] Error:", e)
            time.sleep(2)

if __name__ == "__main__":
    main()
