#!/usr/bin/env python

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

def create_distributed_topo():
    net = Mininet(controller=RemoteController, switch=OVSSwitch)

    info('*** Adding 3 ONOS controllers\n')
    c1 = net.addController('c1', controller=RemoteController, ip='172.20.0.5', port=6653)
    c2 = net.addController('c2', controller=RemoteController, ip='172.20.0.6', port=6653)
    c3 = net.addController('c3', controller=RemoteController, ip='172.20.0.7', port=6653)
    
    info('*** Adding switches\n')
    switches = { f's{i}': net.addSwitch(f's{i}', cls=OVSSwitch, protocols='OpenFlow13')
                 for i in range(1,13) }

    info('*** Linking switches per your diagram\n')
    links = [
      # left triangle
      ('s1','s2'),('s2','s3'),('s3','s1'),
      # backbone
      ('s3','s4'),('s4','s5'),('s5','s10'),
      # spine & top cluster
      ('s9','s4'),('s9','s5'),('s7','s9'),
      ('s6','s7'),('s7','s8'),('s8','s6'),
      # right triangle
      ('s10','s11'),('s11','s12'),('s12','s10'),
    ]
    for a,b in links:
        net.addLink(switches[a], switches[b])

    info('*** Attaching hosts\n')
    hidx = 1
    for sw in switches.values():
        h1 = net.addHost(f'h{hidx}',   ip=f'10.0.0.{hidx}/24')
        h2 = net.addHost(f'h{hidx+1}', ip=f'10.0.0.{hidx+1}/24')
        net.addLink(sw, h1)
        net.addLink(sw, h2)
        hidx += 2

    info('*** Starting network\n')
    net.start()

    info('*** Assigning switches to controllers explicitly\n')
    mapping = {
      's1': c1, 's2': c1, 's3': c1, 's4': c1,
      's9': c2, 's6': c2, 's7': c2, 's8': c2,
      's5': c3, 's10':c3, 's11':c3, 's12':c3
    }
    for name, sw in switches.items():
        sw.start([ mapping[name] ])

    info('*** Running CLI\n')
    CLI(net)
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    create_distributed_topo()
