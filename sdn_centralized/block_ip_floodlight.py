#!/usr/bin/env python3
"""
Install a *drop* flow on a Floodlight‑managed switch that matches
IPv4 source == ip_address.  Use Static Flow Pusher REST API.

Usage:  python3 block_ip_floodlight.py <ip_addr> <switch_dpid>
        python3 block_ip_floodlight.py 10.0.0.8 00:00:00:00:00:00:00:01
"""
import requests, json, sys, time

CTRL_IP   = "13.218.240.240"          # controller REST host
REST_PORT = 8080
PRIORITY  = 40000

def block_ip_in_floodlight(ip_address: str,
                           switch_dpid: str,
                           controller_ip: str = CTRL_IP,
                           priority: int = PRIORITY,
                           flow_prefix: str = "block") -> None:

    url = f"http://{controller_ip}:{REST_PORT}/wm/staticflowpusher/json"
    flow_body = {
        "switch":   switch_dpid,
        "name":     f"{flow_prefix}_{ip_address.replace('.', '_')}",
        "cookie":   "0",
        "priority": str(priority),
        "eth_type": "0x0800",
        "ipv4_src": f"{ip_address}/32",
        "active":   "true",
        "actions":  ""                    # empty string ⇒ DROP
    }

    t0 = time.time()
    try:
        resp = requests.post(url, data=json.dumps(flow_body), timeout=5)
        dt  = 1000*(time.time() - t0)
        if resp.status_code == 200:
            print(f"[Floodlight] DROP rule for {ip_address} pushed in {dt:.2f} ms")
        else:
            print(f"[Floodlight] Error {resp.status_code}: {resp.text}")
    except requests.RequestException as e:
        print("[Floodlight] REST error:", e)

if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: block_ip_floodlight.py <ip_addr> <switch_dpid>")
    block_ip_in_floodlight(sys.argv[1], sys.argv[2])
