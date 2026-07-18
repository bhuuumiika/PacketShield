# PacketShield: Advanced Packet Sniffer & ARP Spoofing Detector

PacketShield is a real-time command-line network security monitor written in Python. It leverages **Scapy** for packet parsing and sniffing, and **Rich** to render a beautiful terminal dashboard. It is designed to capture and analyze network packets (TCP, UDP, ICMP, ARP) and dynamically monitor the local area network (LAN) for ARP Spoofing / Poisoning attacks.

## Features

- **Real-Time Traffic Parsing**: Decodes Ethernet headers, IPv4 mappings, TCP/UDP port associations, TCP flags, and ICMP types.
- **ARP Poisoning Detection (MITM)**: Raises immediate warnings/critical alerts if an IP address maps to conflicting MAC addresses or if a default gateway's MAC changes.
- **Unsolicited ARP Reply Detection**: Identifies suspicious ARP replies sent to the network without a corresponding ARP request query.
- **Duplicate MAC Scanner**: Flags devices running with the same MAC address claiming multiple distinct IP addresses.
- **Interactive Controls**:
  - `S` - Pause / Resume packet capturing.
  - `P` - Toggle recording captured traffic into a standard PCAP file.
  - `C` - Clear bindings database, counters, and alert log screen.
  - `Q` - Stop all threads and exit safely.
- **Active Gateway Monitoring**: Periodically sends unicast requests to verify the default gateway is alive and un-spoofed.
- **Local Logging**: Automatically logs threat events to `packetshield_alerts.log`.

## Repository Structure

```text
PacketShield/
├── .gitignore              # Ignores temp caches, logs, and pcap files
├── launcher.bat            # Sets environment path variables & launches app
├── packetshield.py         # App entry point & live interactive console UI
├── arp_detector.py         # Core ARP Spoofing Detection Engine
└── packet_analyzer.py      # Core Packet Parsing & Decoding module
```

## Setup & Running

### Prerequisites
Make sure Python 3.8+ is installed on your computer.

1. **Install Python dependencies**:
   ```bash
   pip install scapy rich
   ```
2. **Install Npcap** (Required for Windows raw network packet captures):
   - Download and install [Npcap](https://npcap.com/) (select "Install Npcap in WinPcap API-compatible Mode" during installation).

### Execution
Run the environment launcher script inside a command prompt or PowerShell with administrator privileges:
```cmd
launcher.bat
```

## Security Notice & Disclaimer
This tool is built for educational, lab testing, and authorized network monitoring purposes. Always seek permission before sniffing network interfaces on networks that you do not own or administer.
