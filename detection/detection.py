#!/usr/bin/env python3

import requests
import time
import json
import math
from datetime import datetime
from collections import defaultdict

import csv
import os

from block_ip import block_ip_in_onos
from isolate_ip import isolate_ip_in_onos

# ------------------------------------------------------------------------------
# CONFIG / CONSTANTS
# ------------------------------------------------------------------------------
SFLOW_RT_URL = "http://127.0.0.1:8008"
FLOW_NAME = "flowIPports"
POLL_INTERVAL = 1
AGGREGATION_WINDOW = 1
GATEWAY_URL = "https://4n77kiq6fl.execute-api.us-east-1.amazonaws.com/test/detect"

ONOS_CONTROLLER_IP = "172.20.0.5"
ONOS_USER = "onos"
ONOS_PASS = "rocks"
DEVICE_ID = "of:0000000000000001"

CSV_FILE           = "onos_latency.csv"          # ← new

# ──────────────────────────────────────────────────────────────────────────────
# CSV HELPER
# ──────────────────────────────────────────────────────────────────────────────
def log_latency(event_type: str, ip_address: str, latency_ms: float) -> None:
    """
    Append a latency measurement to onos_latency.csv.
    Creates the file and header row on first call.
    """
    file_exists = os.path.isfile(CSV_FILE)
    with open(CSV_FILE, mode="a", newline="") as csvfile:
        writer = csv.writer(csvfile)
        if not file_exists:
            writer.writerow(["timestamp", "event_type", "ip_address", "latency_ms"])
        writer.writerow([
            datetime.utcnow().isoformat(timespec="seconds"),
            event_type,
            ip_address,
            f"{latency_ms:.2f}"
        ])


# ------------------------------------------------------------------------------
# 1) DEFINE FLOW
# ------------------------------------------------------------------------------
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

# ------------------------------------------------------------------------------
# 2) FETCH FLOWS
# ------------------------------------------------------------------------------
def get_flows():
    """
    Retrieve flow records from sFlow-RT for the definition above.
    You should see fields for IP addresses, protocol, and whichever
    port/ICMP fields were matched (e.g. tcpsourceport, udpsourceport, etc.).
    """
    url = f"{SFLOW_RT_URL}/activeflows/ALL/{FLOW_NAME}/json"
    try:
        resp = requests.get(url, timeout=5)
        if resp.status_code == 200:
            return resp.json()
        else:
            print(f"Error {resp.status_code} fetching flows: {resp.text}")
    except requests.exceptions.RequestException as e:
        print("Connection error while fetching flows:", e)
    return []

# ------------------------------------------------------------------------------
# 3) DATA STRUCTURE FOR AGGREGATION
# ------------------------------------------------------------------------------
class FlowStats:
    """
    Track flow statistics for a (srcIP, dstIP) ignoring direction, but store
    the protocol and ports from the FIRST forward packet we see. 
    """
    def __init__(self, src_ip, dst_ip):
        self.src_ip = src_ip
        self.dst_ip = dst_ip

        # We'll fill these once from the first forward packet
        self.protocol = None
        self.src_port = None
        self.dst_port = None

        # Packet counters / stats
        self.fwd_pkts = 0
        self.bwd_pkts = 0
        self.fwd_bytes = 0.0
        self.bwd_bytes = 0.0

        # For min, max, mean, stdev of forward/backward/all
        self.fwd_len_min = float('inf')
        self.fwd_len_max = 0.0
        self.fwd_len_sum_sq = 0.0

        self.bwd_len_min = float('inf')
        self.bwd_len_max = 0.0
        self.bwd_len_sum_sq = 0.0

        self.all_pkt_min = float('inf')
        self.all_pkt_max = 0.0
        self.all_pkt_sum = 0.0
        self.all_pkt_sum_sq = 0.0
        self.all_pkt_count = 0

        # Timestamps for flow duration
        self.first_ts = None
        self.last_ts = None

    def update_stats(
        self,
        packet_len,
        timestamp,
        is_forward,
        maybe_proto=None,
        maybe_srcport=None,
        maybe_dstport=None
    ):
        # If this is the first forward packet, store protocol/ports if not already set
        if is_forward and self.protocol is None:
            self.protocol = maybe_proto
        if is_forward and self.src_port is None and maybe_srcport is not None:
            self.src_port = maybe_srcport
        if is_forward and self.dst_port is None and maybe_dstport is not None:
            self.dst_port = maybe_dstport

        # Update forward/backward counters
        if is_forward:
            self.fwd_pkts += 1
            self.fwd_bytes += packet_len
            self.fwd_len_min = min(self.fwd_len_min, packet_len)
            self.fwd_len_max = max(self.fwd_len_max, packet_len)
            self.fwd_len_sum_sq += (packet_len ** 2)
        else:
            self.bwd_pkts += 1
            self.bwd_bytes += packet_len
            self.bwd_len_min = min(self.bwd_len_min, packet_len)
            self.bwd_len_max = max(self.bwd_len_max, packet_len)
            self.bwd_len_sum_sq += (packet_len ** 2)

        # Update overall packet stats
        self.all_pkt_count += 1
        self.all_pkt_sum += packet_len
        self.all_pkt_sum_sq += (packet_len ** 2)
        self.all_pkt_min = min(self.all_pkt_min, packet_len)
        self.all_pkt_max = max(self.all_pkt_max, packet_len)

        # Update timestamps
        if self.first_ts is None or timestamp < self.first_ts:
            self.first_ts = timestamp
        if self.last_ts is None or timestamp > self.last_ts:
            self.last_ts = timestamp

    def compute_metrics(self):
        # flow ID as an example: "srcIP:srcPort-dstIP:dstPort-proto"
        flow_id = f"{self.src_ip}:{self.src_port}-{self.dst_ip}:{self.dst_port}-{self.protocol}"

        flow_duration_us = 0.0
        if self.first_ts and self.last_ts:
            flow_duration_us = (self.last_ts - self.first_ts) * 1e6

        # Summaries
        tot_fwd_pkts = self.fwd_pkts
        tot_bwd_pkts = self.bwd_pkts
        tot_fwd_bytes = self.fwd_bytes
        tot_bwd_bytes = self.bwd_bytes
        total_pkts = tot_fwd_pkts + tot_bwd_pkts
        total_bytes = tot_fwd_bytes + tot_bwd_bytes

        # Mean, std helpers
        def safe_std(count, sum_x, sum_x2):
            if count <= 1:
                return 0.0
            mean_x = sum_x / count
            var = (sum_x2 / count) - (mean_x ** 2)
            return math.sqrt(var) if var > 0 else 0.0

        # Forward
        fwd_pkt_len_mean = (tot_fwd_bytes / tot_fwd_pkts) if tot_fwd_pkts else 0.0
        fwd_pkt_len_std = safe_std(tot_fwd_pkts, tot_fwd_bytes, self.fwd_len_sum_sq)

        # Backward
        bwd_pkt_len_mean = (tot_bwd_bytes / tot_bwd_pkts) if tot_bwd_pkts else 0.0
        bwd_pkt_len_std = safe_std(tot_bwd_pkts, tot_bwd_bytes, self.bwd_len_sum_sq)

        # Overall
        all_pkt_len_mean = (self.all_pkt_sum / self.all_pkt_count) if self.all_pkt_count else 0.0
        all_pkt_len_std = safe_std(self.all_pkt_count, self.all_pkt_sum, self.all_pkt_sum_sq)
        all_pkt_len_var = all_pkt_len_std ** 2

        flow_byts_s = (total_bytes / (flow_duration_us / 1e6)) if flow_duration_us > 0 else 0.0
        flow_pkts_s = (total_pkts / (flow_duration_us / 1e6)) if flow_duration_us > 0 else 0.0

        # Return the dict with the requested fields
        return {
            "flowID": flow_id,
            "srcIP": self.src_ip,
            "srcPort": self.src_port,
            "dstIP": self.dst_ip,
            "dstPort": self.dst_port,
            "protocol": self.protocol,
            "timestamp": self.first_ts,  # or last_ts, as you prefer
            "flowDuration": flow_duration_us,
            "totFwdPkts": tot_fwd_pkts,
            "totBwdPkts": tot_bwd_pkts,
            "totLenFwdPkts": tot_fwd_bytes,
            "totLenBwdPkts": tot_bwd_bytes,
            "totLenPkts": total_bytes,
            "fwdPktLenMax": self.fwd_len_max if tot_fwd_pkts > 0 else 0,
            "fwdPktLenMin": self.fwd_len_min if tot_fwd_pkts > 0 else 0,
            "fwdPktLenMean": fwd_pkt_len_mean,
            "fwdPktLenStd": fwd_pkt_len_std,
            "bwdPktLenMax": self.bwd_len_max if tot_bwd_pkts > 0 else 0,
            "bwdPktLenMin": self.bwd_len_min if tot_bwd_pkts > 0 else 0,
            "bwdPktLenMean": bwd_pkt_len_mean,
            "bwdPktLenStd": bwd_pkt_len_std,
            "flowByts/s": flow_byts_s,
            "flowPkts/s": flow_pkts_s,
            "pktLenMin": self.all_pkt_min if self.all_pkt_count else 0,
            "pktLenMax": self.all_pkt_max if self.all_pkt_count else 0,
            "pktLenMean": all_pkt_len_mean,
            "pktLenStd": all_pkt_len_std,
            "pktLenVar": all_pkt_len_var
        }

# ------------------------------------------------------------------------------
# 4) DETECTION API CALL
# ------------------------------------------------------------------------------
def detection_api_call(aggregated_list):
    """
    Sends aggregated flows to detection API, handles response.
    """
    print("[DETECTION] Posting aggregated data to:", GATEWAY_URL)
    start_api = time.time()

    try:
        #print(aggregated_list)
        resp = requests.post(GATEWAY_URL, json=aggregated_list, timeout=5)
        elapsed_ms = (time.time() - start_api) * 1000
        #print(f"[DETECTION] API call took {elapsed_ms:.2f} ms.")

        if resp.status_code == 200:
            # parse response
            try:
                response_top = json.loads(resp.text)
                inner_body = response_top.get("body", "{}")
                resp_json = json.loads(inner_body)

                status_val = resp_json.get("status", "Unknown")
                if status_val == "DDoS Attack":
                    # Block IP logic
                    unique_ips = set()
                    for attack in resp_json.get("attacks", []):
                        if "srcIP" in attack:
                            unique_ips.add(attack["srcIP"])
                    for attacker_ip in unique_ips:
                        print(f"[DETECTION] Blocking IP => {attacker_ip}")
                        start_block = time.time()
                        block_ip_in_onos(
                            ip_address=attacker_ip,
                            device_id=DEVICE_ID,
                            onos_ip=ONOS_CONTROLLER_IP,
                            onos_user=ONOS_USER,
                            onos_pass=ONOS_PASS,
                            app_id="ddosApp"
                        )
                        latency = 1000*(time.time() - start_block)
                        print(f"[DETECTION] ONOS flow update took {latency:.2f} ms.")
                        log_latency("block", attacker_ip, latency)   # ← CSV log

                elif status_val in ["Cold Restart Attack", "Warm Restart Attack"]:
                    # Isolation logic
                    unique_ips = set()
                    for attack in resp_json.get("attacks", []):
                        if "srcIP" in attack:
                            unique_ips.add(attack["srcIP"])
                    for attacker_ip in unique_ips:
                        print(f"[DETECTION] Isolating IP => {attacker_ip}")
                        start_iso = time.time()
                        isolate_ip_in_onos(
                            ip_address=attacker_ip,
                            device_id=DEVICE_ID,
                            onos_ip=ONOS_CONTROLLER_IP,
                            onos_user=ONOS_USER,
                            onos_pass=ONOS_PASS,
                            app_id="isolateApp"
                        )
                        print(f"[DETECTION] ONOS isolation flow took {1000*(time.time() - start_iso):.2f} ms.")
                else:
                    print("[DETECTION] Response indicates normal traffic or unrecognized status.")

            except json.JSONDecodeError:
                print("[DETECTION] Could not parse JSON response.")
        else:
            print(f"[DETECTION] API error: {resp.status_code} => {resp.text}")

    except requests.exceptions.RequestException as e:
        print("[DETECTION] Error calling detection API:", e)

# ------------------------------------------------------------------------------
# 5) MAIN LOOP
# ------------------------------------------------------------------------------
def main():
    # Define the flow in sFlow-RT
    define_flow()

    # A dict keyed by the tuple (lowerIP, higherIP) => FlowStats
    conversation_stats = {}
    window_start = time.time()

    while True:
        try:
            flow_data = get_flows()
            # Each record might look like:
            # {
            #   "key": "10.0.0.1,10.0.0.2,6,12345,80",  # depends on your config
            #   "value": ...   # total bytes
            #   "time": ...    # timestamp
            #   ...
            # }
            #
            # In practice, you may also see named fields for source/dest ports, protocol, etc.
            for record in flow_data:
                key_str = record.get("key", "")
                if not key_str:
                    continue

                # key_str might be something like: "10.0.0.1,10.0.0.2,6,12345,80"
                # That is [ipsource, ipdestination, ipprotocol, or:tcpsourceport..., or:tcpdestinationport...]
                parts = key_str.split(',')
                if len(parts) < 5:
                    continue

                ipsrc = parts[0]
                ipdst = parts[1]
                ipproto = parts[2]
                srcport_or_icmptype = parts[3]  # might be "12345" if TCP, or "53" if UDP, or "8" if ICMP type, etc.
                dstport_or_icmpcode = parts[4]

                # We unify ignoring direction by sorting IP addresses
                if ipsrc < ipdst:
                    conv_key = (ipsrc, ipdst)
                    is_forward = True
                else:
                    conv_key = (ipdst, ipsrc)
                    is_forward = False

                # Create or retrieve FlowStats
                if conv_key not in conversation_stats:
                    conversation_stats[conv_key] = FlowStats(conv_key[0], conv_key[1])

                fs = conversation_stats[conv_key]

                # For packet length, sFlow-RT "value" might be aggregated bytes. 
                # Adjust as needed. We'll treat it as one big "packet" for demonstration
                # or you can break it down further if you also have a "packets" field.
                packet_len = float(record.get("value", 0.0))

                # Timestamp
                timestamp = record.get("time", time.time())

                # Protocol (store numeric or convert to string)
                try:
                    proto_val = int(ipproto)
                except ValueError:
                    proto_val = ipproto  # fallback

                # We'll store the "first forward" ports in FlowStats. 
                # If it's TCP, then srcport_or_icmptype is the TCP/UDP source port, etc.
                try:
                    possible_srcport = int(srcport_or_icmptype)
                except ValueError:
                    possible_srcport = None

                try:
                    possible_dstport = int(dstport_or_icmpcode)
                except ValueError:
                    possible_dstport = None

                fs.update_stats(
                    packet_len=packet_len,
                    timestamp=timestamp,
                    is_forward=is_forward,
                    maybe_proto=proto_val,
                    maybe_srcport=possible_srcport,
                    maybe_dstport=possible_dstport
                )

            # Every 45 seconds, compute metrics & send to detection
            if time.time() - window_start >= AGGREGATION_WINDOW:
                aggregated_list = []
                for _, stats_obj in conversation_stats.items():
                    aggregated_list.append(stats_obj.compute_metrics())

                #print(f"[{datetime.now()}] [DEBUG] Aggregated stats:\n"
                #      f"{json.dumps(aggregated_list, indent=2)}")
                detection_api_call(aggregated_list)

                # Reset
                conversation_stats.clear()
                window_start = time.time()

            time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            print("Stopped by user.")
            break
        except Exception as e:
            print("Error in main loop:", e)
            time.sleep(2)

if __name__ == "__main__":
    main()
