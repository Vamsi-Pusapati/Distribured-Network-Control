#!/usr/bin/env python3
"""
Topology:
  • Floodlight @ 172.20.0.10:6653
  • 10 OVS switches in a ring (OpenFlow 1.3)
  • 20 hosts (two per switch)
Launch with:  sudo python3 centralized_sdn.py
Drop into the Mininet CLI to run pings, iperf, etc.
"""
from mininet.net  import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli  import CLI
from mininet.log  import setLogLevel, info

CTRL_IP   = "13.218.240.240"   # ← edit if different
CTRL_PORT = 6653

def main() -> None:
    net = Mininet(controller=RemoteController, switch=OVSSwitch)

    info("*** Controller\n")
    c0 = net.addController("c0",
                           controller=RemoteController,
                           ip=CTRL_IP,
                           port=CTRL_PORT)

    info("*** Switches + hosts\n")
    switches = [net.addSwitch(f"s{i+1}", cls=OVSSwitch,
                              protocols="OpenFlow13")
                for i in range(10)]
    hosts    = [net.addHost(f"h{i+1}", ip=f"10.0.0.{i+1}/24")
                for i in range(20)]

    for i, sw in enumerate(switches):
        net.addLink(sw, hosts[2*i])
        net.addLink(sw, hosts[2*i+1])

    info("*** Ring inter‑switch links\n")
    for i in range(len(switches)-1):
        net.addLink(switches[i], switches[i+1])
    net.addLink(switches[-1], switches[0])

    info("*** Bring‑up\n")
    net.start()
    for sw in switches:
        sw.start([c0])

    CLI(net)
    net.stop()

if __name__ == "__main__":
    setLogLevel("info")
    main()
