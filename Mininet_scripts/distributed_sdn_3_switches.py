#!/usr/bin/env python

import random
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

def create_custom_topo():
    """
    Creates a Mininet topology with:
    - 3 Remote Controllers (each controlling one switch)
    - 3 OVSSwitches (OpenFlow 1.3)
    - Each switch is randomly assigned 3 or 4 hosts
    - The switches are interconnected in a ring: s1-s2, s2-s3, and s3-s1.
    """
    random.seed(42)

    net = Mininet(controller=RemoteController, switch=OVSSwitch)

    info('*** Adding 3 Remote Controllers\n')
    # Replace these IPs/ports with your actual controller information.
    c1 = net.addController('c1', controller=RemoteController, ip='controller 1 ip', port=6653)
    c2 = net.addController('c2', controller=RemoteController, ip='controller 2 ip', port=6653)
    c3 = net.addController('c3', controller=RemoteController, ip='controller 3 ip', port=6653)
    controllers = [c1, c2, c3]

    info('*** Adding 3 OVSSwitches (OpenFlow 1.3)\n')
    switches = []
    for i in range(1, 4):
        sw = net.addSwitch(f's{i}', cls=OVSSwitch, protocols='OpenFlow13')
        switches.append(sw)

    info('*** Adding Hosts to each switch (3 or 4 per switch, randomly selected)\n')
    host_count = 1  # Global counter for host numbering
    for sw in switches:
        # Randomly choose 3 or 4 hosts for this switch
        num_hosts = random.randint(3, 4)
        info(f"*** Adding {num_hosts} hosts to {sw.name}\n")
        for _ in range(num_hosts):
            host_ip = f"10.0.0.{host_count}/24"
            host = net.addHost(f'h{host_count}', ip=host_ip)
            net.addLink(sw, host)
            host_count += 1

    info('*** Creating ring topology among switches\n')
    # Link the switches in a ring: s1-s2, s2-s3, and s3-s1.
    net.addLink(switches[0], switches[1])
    net.addLink(switches[1], switches[2])
    net.addLink(switches[2], switches[0])

    info('*** Starting the network\n')
    net.start()

    info('*** Connecting each switch to its designated controller\n')
    # Each switch is connected to its corresponding controller (s1->c1, s2->c2, s3->c3)
    for i, sw in enumerate(switches):
        sw.start([controllers[i]])

    info('*** Running CLI\n')
    CLI(net)

    info('*** Stopping network\n')
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    create_custom_topo()
