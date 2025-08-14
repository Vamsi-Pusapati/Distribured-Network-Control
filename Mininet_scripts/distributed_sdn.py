#!/usr/bin/env python

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

def create_distributed_sdn():
    """
    Creates a Mininet topology with:
    - 3 Remote ONOS controllers (forming a cluster)
    - 10 OVS switches (OpenFlow 1.3)
    - 20 hosts (2 per switch)
    - A ring topology among the switches
    - Each switch connects to exactly one controller.
    """

    net = Mininet(controller=RemoteController, switch=OVSSwitch)

    info('*** Adding 3 ONOS Controllers\n')
    # Update with your ONOS controller IPs/ports.
    c1 = net.addController('c1', controller=RemoteController, ip='controller 1 ip', port=6653)
    c2 = net.addController('c2', controller=RemoteController, ip='controller 2 ip', port=6653)
    c3 = net.addController('c3', controller=RemoteController, ip='controller 3 ip', port=6653)
    controllers = [c1, c2, c3]

    info('*** Adding 10 OVS switches (OpenFlow 1.3)\n')
    switches = []
    for i in range(1, 11):
        sw = net.addSwitch(f's{i}', cls=OVSSwitch, protocols='OpenFlow13')
        switches.append(sw)

    info('*** Adding 20 hosts (2 per switch)\n')
    hosts = []
    for i in range(1, 21):
        host_ip = f"10.0.0.{i}/24"
        host = net.addHost(f'h{i}', ip=host_ip)
        hosts.append(host)

    info('*** Creating links between hosts and switches\n')
    # Connect 2 hosts to each switch
    for i, sw in enumerate(switches):
        net.addLink(sw, hosts[2*i])
        net.addLink(sw, hosts[2*i + 1])

    info('*** Creating ring topology among switches\n')
    # Link switches in a ring: s1->s2->s3->...->s10->s1
    for i in range(len(switches) - 1):
        net.addLink(switches[i], switches[i + 1])
    net.addLink(switches[-1], switches[0])

    info('*** Starting the network\n')
    net.start()

    info('*** Connecting each switch to exactly one controller\n')
    # Round-robin assignment of switches to controllers
    for i, sw in enumerate(switches):
        controller_index = i % 3  # 0, 1, or 2
        sw.start([controllers[controller_index]])

    info('*** Running CLI\n')
    CLI(net)

    info('*** Stopping network\n')
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    create_distributed_sdn()
