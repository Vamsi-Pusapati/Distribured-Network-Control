#!/usr/bin/env python3
"""
Floodlight‑compatible detection loop for *centralized* SDN.
It polls sFlow‑RT exactly as your original script did, aggregates
conversation‑level metrics, queries the ML API, and—depending on
the prediction—pushes either a DROP rule or a VLAN‑200 isolation
rule through Floodlight’s Static‑Flow‑Pusher REST interface.
"""

import requests
import time
import json
import math
from datetime import datetime
from collections import defaultdict

# --------------------------------------------------------------------------
# Floodlight helpers (from block_ip_floodlight.py & isolate_ip_floodlight.py)
# --------------------------------------------------------------------------
from block_ip_floodlight   import block_ip_in_floodlight
from isolate_ip_floodlight import isolate_ip_in_floodlight

# --------------------------------------------------------------------------
# CONFIG / CONSTANTS
# --------------------------------------------------------------------------
SFLOW_RT_URL        = "http://127.0.0.1:8008"
FLOW_NAME           = "flowIPports"
POLL_INTERVAL       = 0.25          # seconds between sFlow‑RT polls
AGGREGATION_WINDOW  = 45            # seconds per statistics window
GATEWAY_URL         = (
    "https://4n77kiq6fl.execute-api.us-east-1.amazonaws.com/test/detect"
)

FLOOD_CTRL_IP       = "13.218.240.240"   # <— Your Floodlight host
SWITCH_DPID         = "00:00:00:00:00:00:00:01"   # edit to match Mininet switch

# --------------------------------------------------------------------------
# 1) DEFINE FLOW IN SFLOW‑RT (unchanged)                                    :contentReference[oaicite:1]{index=1}:contentReference[oaicite:2]{index=2}
# --------------------------------------------------------------------------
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
        if resp.status_code in (200, 204):
            print(f"[SFLOW‑RT] Flow '{FLOW_NAME}' defined.")
        else:
            print(f"[SFLOW‑RT] Error defining flow: {resp.status_code} {resp.text}")
    except requests.RequestException as e:
        print("[SFLOW‑RT] Connection error:", e)

# --------------------------------------------------------------------------
# 2) FETCH FLOWS (unchanged)                                                :contentReference[oaicite:3]{index=3}:contentReference[oaicite:4]{index=4}
# --------------------------------------------------------------------------
def get_flows():
    url = f"{SFLOW_RT_URL}/activeflows/ALL/{FLOW_NAME}/json"
    try:
        resp = requests.get(url, timeout=5)
        if resp.status_code == 200:
            return resp.json()
        print(f"[SFLOW‑RT] Fetch error {resp.status_code}: {resp.text}")
    except requests.RequestException as e:
        print("[SFLOW‑RT] Connection error:", e)
    return []

# --------------------------------------------------------------------------
# 3) DATA STRUCTURE FOR AGGREGATION (unchanged)                             :contentReference[oaicite:5]{index=5}:contentReference[oaicite:6]{index=6}
# --------------------------------------------------------------------------
class FlowStats:
    def __init__(self, src_ip, dst_ip):
        self.src_ip, self.dst_ip = src_ip, dst_ip
        self.protocol = self.src_port = self.dst_port = None
        self.fwd_pkts = self.bwd_pkts = 0
        self.fwd_bytes = self.bwd_bytes = 0.0
        self.fwd_len_min = self.bwd_len_min = self.all_pkt_min = float('inf')
        self.fwd_len_max = self.bwd_len_max = self.all_pkt_max = 0.0
        self.fwd_len_sum_sq = self.bwd_len_sum_sq = 0.0
        self.all_pkt_sum = self.all_pkt_sum_sq = 0.0
        self.all_pkt_count = 0
        self.first_ts = self.last_ts = None

    # --- update_stats and compute_metrics identical to original --- #
    def update_stats(self, packet_len, timestamp, is_forward,
                     maybe_proto=None, maybe_srcport=None, maybe_dstport=None):
        if is_forward and self.protocol is None:
            self.protocol = maybe_proto
        if is_forward and self.src_port is None and maybe_srcport is not None:
            self.src_port = maybe_srcport
        if is_forward and self.dst_port is None and maybe_dstport is not None:
            self.dst_port = maybe_dstport

        if is_forward:
            self.fwd_pkts += 1
            self.fwd_bytes += packet_len
            self.fwd_len_min = min(self.fwd_len_min, packet_len)
            self.fwd_len_max = max(self.fwd_len_max, packet_len)
            self.fwd_len_sum_sq += packet_len ** 2
        else:
            self.bwd_pkts += 1
            self.bwd_bytes += packet_len
            self.bwd_len_min = min(self.bwd_len_min, packet_len)
            self.bwd_len_max = max(self.bwd_len_max, packet_len)
            self.bwd_len_sum_sq += packet_len ** 2

        self.all_pkt_count += 1
        self.all_pkt_sum += packet_len
        self.all_pkt_sum_sq += packet_len ** 2
        self.all_pkt_min = min(self.all_pkt_min, packet_len)
        self.all_pkt_max = max(self.all_pkt_max, packet_len)

        self.first_ts = timestamp if self.first_ts is None else min(self.first_ts, timestamp)
        self.last_ts  = timestamp if self.last_ts  is None else max(self.last_ts,  timestamp)

    def compute_metrics(self):
        flow_id = f"{self.src_ip}:{self.src_port}-{self.dst_ip}:{self.dst_port}-{self.protocol}"
        duration_us = (self.last_ts - self.first_ts) * 1e6 if self.first_ts and self.last_ts else 0.0
        tot_fwd_pkts, tot_bwd_pkts = self.fwd_pkts, self.bwd_pkts
        tot_fwd_bytes, tot_bwd_bytes = self.fwd_bytes, self.bwd_bytes
        total_pkts  = tot_fwd_pkts + tot_bwd_pkts
        total_bytes = tot_fwd_bytes + tot_bwd_bytes

        def safe_std(count, sum_x, sum_x2):
            if count <= 1:
                return 0.0
            mean_x = sum_x / count
            var = (sum_x2 / count) - mean_x ** 2
            return math.sqrt(var) if var > 0 else 0.0

        fwd_mean = tot_fwd_bytes / tot_fwd_pkts if tot_fwd_pkts else 0.0
        bwd_mean = tot_bwd_bytes / tot_bwd_pkts if tot_bwd_pkts else 0.0
        all_mean = self.all_pkt_sum / self.all_pkt_count if self.all_pkt_count else 0.0
        return {
            "flowID": flow_id,
            "srcIP": self.src_ip,
            "srcPort": self.src_port,
            "dstIP": self.dst_ip,
            "dstPort": self.dst_port,
            "protocol": self.protocol,
            "timestamp": self.first_ts,
            "flowDuration": duration_us,
            "totFwdPkts": tot_fwd_pkts,
            "totBwdPkts": tot_bwd_pkts,
            "totLenFwdPkts": tot_fwd_bytes,
            "totLenBwdPkts": tot_bwd_bytes,
            "totLenPkts": total_bytes,
            "fwdPktLenMax": self.fwd_len_max if tot_fwd_pkts else 0,
            "fwdPktLenMin": self.fwd_len_min if tot_fwd_pkts else 0,
            "fwdPktLenMean": fwd_mean,
            "fwdPktLenStd": safe_std(tot_fwd_pkts, tot_fwd_bytes, self.fwd_len_sum_sq),
            "bwdPktLenMax": self.bwd_len_max if tot_bwd_pkts else 0,
            "bwdPktLenMin": self.bwd_len_min if tot_bwd_pkts else 0,
            "bwdPktLenMean": bwd_mean,
            "bwdPktLenStd": safe_std(tot_bwd_pkts, tot_bwd_bytes, self.bwd_len_sum_sq),
            "flowByts/s": (total_bytes / (duration_us / 1e6)) if duration_us else 0.0,
            "flowPkts/s": (total_pkts  / (duration_us / 1e6)) if duration_us else 0.0,
            "pktLenMin": self.all_pkt_min if self.all_pkt_count else 0,
            "pktLenMax": self.all_pkt_max if self.all_pkt_count else 0,
            "pktLenMean": all_mean,
            "pktLenStd": safe_std(self.all_pkt_count,
                                  self.all_pkt_sum,
                                  self.all_pkt_sum_sq),
            "pktLenVar": (safe_std(self.all_pkt_count,
                                   self.all_pkt_sum,
                                   self.all_pkt_sum_sq)) ** 2
        }

# --------------------------------------------------------------------------
# 4) DETECTION API CALL — now pushes rules via Floodlight                 :contentReference[oaicite:7]{index=7}:contentReference[oaicite:8]{index=8}
# --------------------------------------------------------------------------
def detection_api_call(aggregated_flows):
    print("[DETECTION] Sending", len(aggregated_flows), "records →", GATEWAY_URL)
    t_api = time.time()
    try:
        resp = requests.post(GATEWAY_URL, json=aggregated_flows, timeout=5)
        print(f"[DETECTION] API latency {(time.time()-t_api)*1000:.2f} ms")
    except requests.RequestException as e:
        print("[DETECTION] API request error:", e)
        return

    if resp.status_code != 200:
        print(f"[DETECTION] API error {resp.status_code}: {resp.text}")
        return

    # Parse nested JSON just like your original script
    try:
        outer = resp.json()
        inner = json.loads(outer.get("body", "{}"))
    except json.JSONDecodeError:
        print("[DETECTION] JSON parse error")
        return

    status = inner.get("status", "Unknown")
    if status == "DDoS Attack":
        offenders = {atk["srcIP"] for atk in inner.get("attacks", []) if "srcIP" in atk}
        for ip in offenders:
            t0 = time.time()
            block_ip_in_floodlight(ip_address=ip,
                                   switch_dpid=SWITCH_DPID,
                                   controller_ip=FLOOD_CTRL_IP)
            print(f"[LAT] Floodlight DROP push {(time.time()-t0)*1000:.2f} ms")
    elif status in ("Cold Restart Attack", "Warm Restart Attack"):
        offenders = {atk["srcIP"] for atk in inner.get("attacks", []) if "srcIP" in atk}
        for ip in offenders:
            t0 = time.time()
            isolate_ip_in_floodlight(ip_address=ip,
                                     switch_dpid=SWITCH_DPID,
                                     controller_ip=FLOOD_CTRL_IP)
            print(f"[LAT] Floodlight VLAN push {(time.time()-t0)*1000:.2f} ms")
    else:
        print("[DETECTION] No threat detected or unrecognized status.")

# --------------------------------------------------------------------------
# 5) MAIN LOOP (unchanged logic)                                           :contentReference[oaicite:9]{index=9}:contentReference[oaicite:10]{index=10}
# --------------------------------------------------------------------------
def main():
    define_flow()
    conv_stats = {}
    window_start = time.time()

    while True:
        try:
            for rec in get_flows():
                key = rec.get("key", "")
                if not key:
                    continue
                parts = key.split(',')
                if len(parts) < 5:
                    continue
                ipsrc, ipdst, ipproto, srcport, dstport = parts[:5]
                conv_key = tuple(sorted((ipsrc, ipdst)))
                is_fwd = (ipsrc, ipdst) == conv_key

                if conv_key not in conv_stats:
                    conv_stats[conv_key] = FlowStats(*conv_key)
                fs = conv_stats[conv_key]

                pkt_len = float(rec.get("value", 0.0))
                ts = rec.get("time", time.time())
                fs.update_stats(pkt_len, ts, is_fwd,
                                maybe_proto=int(ipproto),
                                maybe_srcport=int(srcport),
                                maybe_dstport=int(dstport))

            if time.time() - window_start >= AGGREGATION_WINDOW:
                aggregated = [s.compute_metrics() for s in conv_stats.values()]
                print(f"[{datetime.now()}] Window complete — {len(aggregated)} flows")
                detection_api_call(aggregated)
                conv_stats.clear()
                window_start = time.time()

            time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            print("\n[CTRL‑C] Stopping detection loop.")
            break
        except Exception as e:
            print("[ERROR] Main loop:", e)
            time.sleep(2)

if __name__ == "__main__":
    main()
