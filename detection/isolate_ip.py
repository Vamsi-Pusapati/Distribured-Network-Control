#!/usr/bin/env python3
import requests
import json

def isolate_ip_in_onos(ip_address,
                       device_id,
                       onos_ip="127.0.0.1",
                       onos_user="onos",
                       onos_pass="rocks",
                       app_id="isolateApp"):

    flow_rule = {
        "priority": 40000,
        "timeout": 0,
        "isPermanent": True,
        "deviceId": device_id,
        "treatment": {
            "instructions": [
                { "type": "L2MODIFICATION", "subtype": "VLAN_PUSH" },
                { "type": "L2MODIFICATION", "subtype": "VLAN_ID", "vlanId": 200 }
            ]
        },
        "selector": {
            "criteria": [
                { "type": "ETH_TYPE", "ethType": "0x0800" },
                { "type": "IPV4_SRC", "ip": f"{ip_address}/32" }
            ]
        }
    }

    flow_body = { "flows": [flow_rule] }
    url = f"http://{onos_ip}:8181/onos/v1/flows?appId={app_id}"
    headers = {"Content-Type": "application/json"}

    try:
        resp = requests.post(
            url,
            auth=(onos_user, onos_pass),
            headers=headers,
            data=json.dumps(flow_body),
            timeout=5
        )
        if resp.status_code in [200, 201, 204]:
            print(f"[ONOS] VLAN 200 isolation applied to {ip_address} on {device_id}.")
        else:
            print(f"[ONOS] VLAN isolation error: {resp.status_code} => {resp.text}")
    except requests.RequestException as e:
        print("[ONOS] Isolation connection error:", e)

# Optional CLI usage
if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3:
        print("Usage: isolate_ip.py <ip_address> <device_id>")
        sys.exit(1)
    isolate_ip_in_onos(sys.argv[1], sys.argv[2])
