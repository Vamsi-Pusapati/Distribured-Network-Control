#!/usr/bin/env python3
import requests
import json

def block_ip_in_onos(ip_address,
                     device_id,
                     onos_ip="127.0.0.1",
                     onos_user="onos",
                     onos_pass="rocks",
                     app_id="ddosApp"):

    # Single flow definition
    single_flow = {
        "priority": 40000,
        "timeout": 0,
        "isPermanent": True,
        "deviceId": device_id,
        "treatment": {
            "instructions": []
        },
        "selector": {
            "criteria": [
                {"type": "ETH_TYPE", "ethType": "0x0800"},     # IPv4
                {"type": "IPV4_SRC", "ip": f"{ip_address}/32"} # match src IP
            ]
        }
    }

    # Wrap that in a "flows" array
    flow_body = {
        "flows": [ single_flow ]
    }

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
            print(f"[ONOS] Installed drop-flow for src={ip_address} on {device_id}.")
        else:
            print(f"[ONOS] Error installing flow: {resp.status_code} => {resp.text}")
    except requests.RequestException as e:
        print("[ONOS] Connection error:", e)
