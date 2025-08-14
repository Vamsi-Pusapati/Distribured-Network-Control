# Distributed Network Control System

A comprehensive framework for implementing distributed Software-Defined Networking (SDN) solutions with integrated attack detection and mitigation capabilities.

## 🎯 Overview

This project provides a complete distributed network control system that combines:
- **Distributed SDN Controllers** using ONOS clusters
- **Attack Detection & Mitigation** with real-time monitoring
- **Network Simulation** using Mininet for testing
- **Machine Learning Integration** for intelligent threat detection
- **RESTful APIs** for system management and monitoring

## 🏗️ System Architecture

### High-Level Architecture

The system follows a **three-tier distributed architecture** designed for scalability, fault tolerance, and real-time threat detection:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           Application Layer                              │
├─────────────────────────────────────────────────────────────────────────┤
│  • RESTful APIs (Flask)  │  • Web Dashboard  │  • Management Console   │
│  • ML Model APIs         │  • Real-time Monitoring │  • Alert System    │
└─────────────────────────────────────────────────────────────────────────┘
                              │ REST/JSON APIs
┌─────────────────────────────────────────────────────────────────────────┐
│                         Control & Processing Layer                       │
├─────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────┐  ┌─────────────────────┐  ┌─────────────────┐ │
│  │   Detection Engine  │  │   ONOS Controllers  │  │   Atomix Raft   │ │
│  │   - Flow Analysis   │  │   - 3-node cluster  │  │   - Consensus   │ │
│  │   - ML Detection    │  │   - Network Apps    │  │   - Coordination│ │
│  │   - Alert System    │  │   - Flow Rules    │  │   - State Sync  │ │
│  └─────────────────────┘  └─────────────────────┘  └─────────────────┘ │
└─────────────────────────────────────────────────────────────────────────┘
                              │ gRPC/OpenFlow
┌─────────────────────────────────────────────────────────────────────────┐
│                          Data & Network Layer                            │
├─────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────────────┐  ┌─────────────────────┐  ┌─────────────────┐ │
│  │   Mininet Networks  │  │   Physical Switches │  │   Host Systems  │ │
│  │   - 3-switch topo   │  │   - OpenFlow 1.3    │  │   - Linux VMs   │ │
│  │   - DNP3 attacks    │  │   - Flow tables     │  │   - Attack tools  │ │
│  │   - Test scenarios  │  │   - Port mirroring  │  │   - Monitoring  │ │
│  └─────────────────────┘  └─────────────────────┘  └─────────────────┘ │
└─────────────────────────────────────────────────────────────────────────┘
```

### Detailed Component Architecture

#### 1. **Distributed Control Plane**
- **ONOS Cluster**: 3-node cluster with leader election
- **Atomix Raft**: Distributed consensus for state synchronization
- **Network Applications**: Custom ONOS apps for traffic engineering
- **Flow Rule Management**: Dynamic flow programming via REST/gRPC

#### 2. **Detection & Analytics Engine**
- **Real-time Processing**: 
  - Packet capture via libpcap
  - Flow aggregation using NetFlow/IPFIX
  - Statistical analysis with sliding windows
- **ML Pipeline**:
  - Feature extraction (packet size, inter-arrival times, flow duration)
  - Model inference using pre-trained Keras models
  - Anomaly scoring with configurable thresholds
- **Alert System**:
  - Webhook notifications
  - Syslog integration
  - Email alerts

#### 3. **Data Storage & State Management**
- **Configuration Store**: JSON files for network topology
- **Runtime State**: In-memory caches with Redis backup
- **Metrics Database**: Time-series data with InfluxDB
- **Log Aggregation**: Centralized logging with ELK stack

#### 4. **Communication Patterns**
```
┌─────────────────────────────────────────────────────────────┐
│                    Communication Flow                        │
├─────────────────────────────────────────────────────────────┤
│  Web Dashboard → Flask API → Detection Engine → ONOS        │
│                    ↓                                        │
│  Mininet ← OpenFlow ← ONOS ← gRPC ← Atomix                │
│                    ↓                                        │
│  Attack Scripts → Host Systems → Network Traffic → Switches │
└─────────────────────────────────────────────────────────────┘
```

### Deployment Architecture

#### **Development Environment**
```bash
# Single machine deployment
├── Controller VM (ONOS + Detection)
├── Mininet VM (Network Simulation)
└── Management VM (Web Interface)
```

#### **Production Environment**
```bash
# Distributed deployment
├── Controller Cluster (3 VMs)
├── Detection Nodes (2 VMs)
├── Monitoring Stack (ELK)
└── Simulation Environment (Isolated)
```

### Technology Stack

| Layer | Technology | Purpose |
|-------|------------|---------|
| **Controllers** | ONOS 2.x | Distributed SDN control |
| **Coordination** | Atomix Raft | Consensus & state sync |
| **Detection** | Python 3.8+ | ML-based threat detection |
| **APIs** | Flask REST | Management interfaces |
| **Simulation** | Mininet 2.3+ | Network emulation |
| **Storage** | Redis/InfluxDB | Metrics & state |
| **Monitoring** | ELK Stack | Centralized logging |

### Network Topology Examples

#### **3-Switch Distributed Topology**
```
Host1 ─ Switch1 ─ Switch2 ─ Host2
         │    │    │
         │    └── Switch3 ─ Host3
         │
      Controller Cluster
```

#### **Star Topology with Redundancy**
```
      Controller1
         /   \
    Switch1  Switch2
      / | \   / | \
   Host1-3   Host4-6
```

### Security Architecture

#### **Defense in Depth**
1. **Perimeter**: Network segmentation & access control
2. **Detection**: ML-based anomaly detection
3. **Response**: Automated mitigation & isolation
4. **Recovery**: Controller failover & state restoration

#### **Attack Surface Analysis**
- **Northbound APIs**: REST endpoints with authentication
- **Southbound APIs**: OpenFlow with TLS encryption
- **East-West**: gRPC with mutual TLS
- **Management**: SSH keys & certificate-based auth

### Scalability Considerations

#### **Horizontal Scaling**
- Controller cluster can expand to 5+ nodes
- Detection engine supports multi-threading
- Load balancing across detection nodes

#### **Performance Optimization**
- Connection pooling for database access
- Caching layer for frequently accessed data
- Asynchronous processing for non-critical tasks

## 📁 Project Structure

```
Distributed-Network-Control/
├── atomix-configs/          # Atomix distributed coordination configs
│   ├── atomix-1-conf/
│   ├── atomix-2-conf/
│   └── atomix-3-conf/
├── attacks/                 # Attack simulation scripts
│   └── cold_warm_restart/   # Restart attack scenarios
├── detection/              # Network monitoring & detection
│   ├── ddos_detection.py   # DDoS detection algorithms
│   ├── detection.py        # Main detection engine
│   ├── flow_collector.py   # Network flow collection
│   ├── metrics.py          # Performance metrics
│   └── isolate_ip.py       # IP blocking utilities
├── flask/                  # RESTful API services
│   ├── app.py             # Main Flask application
│   └── detection/         # ML-based detection API
├── Mininet_scripts/        # Network simulation scripts
│   ├── distributed_sdn.py # Basic distributed SDN
│   ├── distributed_sdn_3_switches.py # 3-switch topology
│   └── simulate_dnp3_attacks.py # DNP3 attack simulation
├── onos-configs/          # ONOS cluster configurations
│   ├── cluster-1.json
│   ├── cluster-2.json
│   └── cluster-3.json
└── sdn_centralized/       # Centralized SDN implementations
    ├── centralized_sdn.py
    ├── detection_floodlight.py
    └── block_ip_floodlight.py
```

## 🚀 Quick Start

### Prerequisites

- Python 3.7+
- Mininet
- ONOS (Open Network Operating System)
- Docker (for containerized deployment)

### Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/your-repo/Distributed-Network-Control.git
   cd Distributed-Network-Control
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Start ONOS cluster**
   ```bash
   # Using provided configurations
   onos-service start
   ```

4. **Launch Mininet simulation**
   ```bash
   cd Mininet_scripts
   sudo python distributed_sdn.py
   ```

### Basic Usage

#### 1. Start Distributed SDN Network
```bash
cd Mininet_scripts
sudo python distributed_sdn_3_switches.py
```

#### 2. Run Detection System
```bash
cd detection
python detection.py --interface eth0 --threshold 1000
```

#### 3. Access REST API
```bash
cd flask
python app.py
# Access at http://localhost:5000
```

## 🔧 Configuration

### ONOS Cluster Setup
Configure the 3-node ONOS cluster using the provided JSON configurations:
- `onos-configs/cluster-1.json`
- `onos-configs/cluster-2.json`
- `onos-configs/cluster-3.json`

### Atomix Configuration
Distributed coordination settings:
- `atomix-configs/atomix-*-conf/atomix.conf`

## 🛡️ Security Features

### Attack Detection
- **DDoS Detection**: Real-time monitoring for distributed denial-of-service attacks
- **Flow Analysis**: Deep packet inspection and flow pattern analysis
- **Anomaly Detection**: ML-based detection of unusual network behavior

### Mitigation Strategies
- **IP Blocking**: Automatic blocking of malicious IP addresses
- **Rate Limiting**: Dynamic throttling of suspicious traffic
- **Isolation**: Network segmentation for compromised hosts

### Attack Simulations
- **Cold/Warm Restart Attacks**: Testing controller resilience
- **DNP3 Attacks**: SCADA protocol attack simulation
- **Network Partitioning**: Testing distributed system robustness

## 📊 Monitoring & Metrics

### Real-time Dashboard
Access the web dashboard at `http://localhost:5000` for:
- Network topology visualization
- Traffic flow monitoring
- Attack detection alerts
- Performance metrics

### Key Metrics
- Packet loss rate
- Flow table utilization
- Controller response time
- Attack detection accuracy



## 🤝 Contributing

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request


## 🐛 Troubleshooting

### Common Issues

**ONOS Connection Failed**
```bash
# Check ONOS service status
onos-service status
# Restart if needed
onos-service restart
```

**Mininet Permission Denied**
```bash
# Run with sudo
sudo python Mininet_scripts/distributed_sdn.py
```

**Detection Not Working**
```bash
# Check interface configuration
ifconfig
# Verify detection script permissions
chmod +x detection/detection.py
```

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.


## 🔗 References

- [ONOS Documentation](https://wiki.onosproject.org/)
- [Mininet Tutorials](http://mininet.org/tutorials/)


---

