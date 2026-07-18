import sys
from scapy.all import Packet
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet import IP, TCP, UDP, ICMP

# Map of common IP protocol numbers to human-readable names
IP_PROTOCOLS = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    89: "OSPF",
}

# Map of ICMP types to description
ICMP_TYPES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    4: "Source Quench",
    5: "Redirect",
    8: "Echo Request",
    9: "Router Advertisement",
    10: "Router Selection",
    11: "Time Exceeded",
    12: "Parameter Problem",
    13: "Timestamp",
    14: "Timestamp Reply",
}

def get_tcp_flags(tcp_layer):
    """Decode TCP flags into a readable string format."""
    flags = []
    f_val = tcp_layer.flags
    if f_val & 0x01: flags.append("FIN")
    if f_val & 0x02: flags.append("SYN")
    if f_val & 0x04: flags.append("RST")
    if f_val & 0x08: flags.append("PSH")
    if f_val & 0x10: flags.append("ACK")
    if f_val & 0x20: flags.append("URG")
    if f_val & 0x40: flags.append("ECE")
    if f_val & 0x80: flags.append("CWR")
    return "+".join(flags) if flags else "None"

def get_payload_preview(packet, max_len=60):
    """Extract a clean, printable ASCII or hex preview of the packet payload."""
    payload = None
    # Find the innermost payload
    if packet.haslayer(TCP) and packet[TCP].payload:
        payload = bytes(packet[TCP].payload)
    elif packet.haslayer(UDP) and packet[UDP].payload:
        payload = bytes(packet[UDP].payload)
    elif packet.haslayer(ICMP) and packet[ICMP].payload:
        payload = bytes(packet[ICMP].payload)
    
    if not payload:
        return ""

    # Check if mostly printable ASCII
    try:
        # Check printable printable characters percentage
        text = payload.decode('ascii', errors='ignore')
        printable = "".join(c for c in text if 32 <= ord(c) < 127 or c in '\r\n\t')
        if len(printable) > len(payload) * 0.7 and len(printable.strip()) > 0:
            preview = printable.strip().replace('\r', '').replace('\n', ' \\n ')
            if len(preview) > max_len:
                return preview[:max_len] + "..."
            return preview
    except Exception:
        pass

    # Fallback to hex
    hex_str = payload.hex()
    if len(hex_str) > max_len:
        return hex_str[:max_len] + "..."
    return hex_str

def analyze_packet(pkt: Packet) -> dict:
    """
    Parse a Scapy packet and return a structured dictionary containing
    decoded headers (L2, L3, L4), summary message, protocol type, and payload info.
    """
    info = {
        "timestamp": pkt.time,
        "len": len(pkt),
        "src_mac": "Unknown",
        "dst_mac": "Unknown",
        "proto": "Ethernet",
        "src_ip": "Unknown",
        "dst_ip": "Unknown",
        "src_port": None,
        "dst_port": None,
        "details": "",
        "payload": ""
    }

    # Layer 2: Ethernet
    if pkt.haslayer(Ether):
        info["src_mac"] = pkt[Ether].src
        info["dst_mac"] = pkt[Ether].dst

    # Layer 3: ARP
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        info["proto"] = "ARP"
        op_name = "Request" if arp.op == 1 else "Reply" if arp.op == 2 else f"Op:{arp.op}"
        info["src_ip"] = arp.psrc
        info["dst_ip"] = arp.pdst
        
        if arp.op == 1: # Request: Who has pdst? Tell psrc
            info["details"] = f"ARP Request: Who has {arp.pdst}? Tell {arp.psrc}"
        elif arp.op == 2: # Reply: pdst is at hwsrc
            info["details"] = f"ARP Reply: {arp.psrc} is at {arp.hwsrc}"
        else:
            info["details"] = f"ARP Op={arp.op} ({arp.hwsrc} -> {arp.hwdst})"
        return info

    # Layer 3: IP (IPv4)
    if pkt.haslayer(IP):
        ip = pkt[IP]
        info["src_ip"] = ip.src
        info["dst_ip"] = ip.dst
        proto_num = ip.proto
        info["proto"] = IP_PROTOCOLS.get(proto_num, f"IP({proto_num})")

        # Layer 4: TCP
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            info["src_port"] = tcp.sport
            info["dst_port"] = tcp.dport
            flags = get_tcp_flags(tcp)
            info["details"] = f"TCP {ip.src}:{tcp.sport} > {ip.dst}:{tcp.dport} [{flags}] Seq={tcp.seq} Ack={tcp.ack}"
            info["payload"] = get_payload_preview(pkt)

        # Layer 4: UDP
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            info["src_port"] = udp.sport
            info["dst_port"] = udp.dport
            info["details"] = f"UDP {ip.src}:{udp.sport} > {ip.dst}:{udp.dport} Len={udp.len}"
            info["payload"] = get_payload_preview(pkt)

        # Layer 4: ICMP
        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            type_desc = ICMP_TYPES.get(icmp.type, f"Type {icmp.type}")
            info["details"] = f"ICMP {ip.src} > {ip.dst}: {type_desc} (Code={icmp.code})"
            info["payload"] = get_payload_preview(pkt)

        else:
            # Other L4 over IP
            info["details"] = f"{info['proto']} {ip.src} > {ip.dst} TTL={ip.ttl} Len={ip.len}"

    # Basic fallback summary if details is still empty
    if not info["details"]:
        info["details"] = pkt.summary()

    return info
