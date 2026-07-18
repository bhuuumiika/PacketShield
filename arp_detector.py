import time
import logging
import threading
from scapy.all import ARP, Ether, sendp, conf
from packet_analyzer import analyze_packet

# Configure logging for file output
logging.basicConfig(
    filename="packetshield_alerts.log",
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    filemode="a"
)

class ARPDetector:
    def __init__(self, interface=None, gateway_ip=None):
        self.interface = interface
        self.lock = threading.Lock()
        
        # IP-to-MAC bindings: { ip_address: { "mac": mac, "first_seen": timestamp, "last_seen": timestamp, "count": count, "is_gateway": bool } }
        self.ip_mac_table = {}
        
        # Track ARP requests to identify unsolicited replies
        # { ip_address: timestamp }
        self.sent_requests = {}      # Sent by us
        self.network_requests = {}   # Sent by anyone on the subnet
        
        # List of alerts raised: [ { "timestamp": t, "severity": s, "type": ty, "message": msg } ]
        self.alerts = []
        
        # Autodetect default gateway if not specified
        self.gateway_ip = gateway_ip
        if not self.gateway_ip:
            try:
                # conf.route.route("0.0.0.0") returns (iface, local_ip, gateway_ip)
                route_info = conf.route.route("0.0.0.0")
                if route_info and len(route_info) >= 3:
                    self.gateway_ip = route_info[2]
            except Exception:
                pass
                
        self.gateway_mac = None
        self.monitoring = False
        self.monitor_thread = None

    def add_alert(self, severity, alert_type, message):
        """Record an alert in-memory and write to log file."""
        alert = {
            "timestamp": time.time(),
            "severity": severity,      # "WARNING" or "CRITICAL"
            "type": alert_type,        # "Spoofing" / "Unsolicited Reply" / "Duplicate MAC"
            "message": message
        }
        with self.lock:
            self.alerts.append(alert)
            # Keep alerts list bounded to last 100 entries
            if len(self.alerts) > 100:
                self.alerts.pop(0)
                
        # Write to local file
        log_msg = f"[{severity}] [{alert_type}] {message}"
        if severity == "CRITICAL":
            logging.critical(log_msg)
        else:
            logging.warning(log_msg)

    def process_arp_packet(self, pkt, parsed_info):
        """Analyze a sniffed ARP packet for spoofing or anomalies."""
        if not pkt.haslayer(ARP):
            return

        arp = pkt[ARP]
        op = arp.op  # 1 = request, 2 = reply
        src_ip = arp.psrc
        src_mac = arp.hwsrc
        dst_ip = arp.pdst
        dst_mac = arp.hwdst
        curr_time = time.time()

        # Update requests tracking
        if op == 1:
            # An ARP Request: Someone is asking "who has dst_ip?"
            with self.lock:
                self.network_requests[dst_ip] = curr_time
            
            # Record the sender's details in mapping table
            self._update_mapping(src_ip, src_mac)
            
        elif op == 2:
            # An ARP Reply: "src_ip is at src_mac"
            is_solicited = False
            
            with self.lock:
                # Check if this reply was requested by us or by the network recently (within 10s)
                by_us = self.sent_requests.get(src_ip)
                by_net = self.network_requests.get(src_ip)
                
                if (by_us and (curr_time - by_us < 10.0)) or (by_net and (curr_time - by_net < 10.0)):
                    is_solicited = True
                    # Clean up sent request tracking
                    if src_ip in self.sent_requests:
                        del self.sent_requests[src_ip]

            # Update mapping table and check for spoofing
            is_conflict = self._update_mapping(src_ip, src_mac)

            # Check if this is the gateway
            if src_ip == self.gateway_ip:
                if self.gateway_mac is None:
                    self.gateway_mac = src_mac
                elif self.gateway_mac != src_mac:
                    self.add_alert(
                        "CRITICAL",
                        "Spoofing",
                        f"Gateway ARP Spoofing Detected! Gateway IP {src_ip} changed MAC from {self.gateway_mac} to {src_mac}!"
                    )
                    self.gateway_mac = src_mac

            # If it's a conflict, it's a critical alert
            if is_conflict:
                old_mac = self.ip_mac_table[src_ip]["mac"]
                self.add_alert(
                    "CRITICAL",
                    "Spoofing",
                    f"ARP Poisoning Alert! IP address {src_ip} mapped to multiple MACs: original {old_mac}, new {src_mac}!"
                )
            # If not a conflict, but unsolicited reply, it is a warning
            elif not is_solicited:
                # Ignore gratuitous ARP if MAC hasn't changed (regular updates)
                # True unsolicited replies where MAC is brand new might indicate scanning or spoofing prep.
                self.add_alert(
                    "WARNING",
                    "Unsolicited Reply",
                    f"Unsolicited ARP Reply received from IP {src_ip} claiming MAC {src_mac} without matching request."
                )

        # Check for Duplicate MAC attack (one MAC claiming multiple active IPs)
        # Exclude common gateway MAC and multicast/broadcast addresses
        self._check_duplicate_macs(src_mac, src_ip)

    def _update_mapping(self, ip, mac):
        """
        Updates the IP-to-MAC mapping.
        Returns True if a MAC conflict is detected for this IP, False otherwise.
        """
        with self.lock:
            if ip in self.ip_mac_table:
                old_entry = self.ip_mac_table[ip]
                if old_entry["mac"] != mac:
                    # Conflict! Do not overwrite immediately to preserve original, but update last_seen
                    old_entry["last_seen"] = time.time()
                    old_entry["count"] += 1
                    return True
                else:
                    # Normal update
                    old_entry["last_seen"] = time.time()
                    old_entry["count"] += 1
                    return False
            else:
                # Brand new IP-to-MAC mapping
                self.ip_mac_table[ip] = {
                    "mac": mac,
                    "first_seen": time.time(),
                    "last_seen": time.time(),
                    "count": 1,
                    "is_gateway": (ip == self.gateway_ip)
                }
                return False

    def _check_duplicate_macs(self, mac, active_ip):
        """Alerts if a single MAC address is mapped to multiple distinct IPs."""
        # Limit to check when we have multiple mappings
        with self.lock:
            matching_ips = [ip for ip, details in self.ip_mac_table.items() if details["mac"] == mac]
            
        if len(matching_ips) > 2:
            # Exclude broadcast/multicast and gateway if appropriate
            # If a MAC maps to 3 or more IPs, it's highly suspicious (potential MITM routing everything through itself)
            if self.gateway_mac != mac:
                self.add_alert(
                    "WARNING",
                    "Duplicate MAC",
                    f"Suspicious MAC detected: {mac} is associated with multiple IPs: {', '.join(matching_ips)}"
                )

    def start_active_gateway_check(self, interval=10.0):
        """Start a background thread that periodically sends ARP queries to the gateway."""
        if not self.gateway_ip:
            self.add_alert("WARNING", "Configuration", "Cannot start gateway monitor: Gateway IP could not be resolved.")
            return

        self.monitoring = True
        self.monitor_thread = threading.Thread(target=self._gateway_monitor_loop, args=(interval,), daemon=True)
        self.monitor_thread.start()

    def stop_active_gateway_check(self):
        """Stop the background gateway check thread."""
        self.monitoring = False

    def _gateway_monitor_loop(self, interval):
        """Periodically requests the gateway MAC address to verify it has not changed."""
        while self.monitoring:
            if not self.gateway_ip:
                break
                
            try:
                # Construct Ethernet destination broadcast, ARP request
                # sendp is used to send layer 2 packets in Scapy
                ether = Ether(dst="ff:ff:ff:ff:ff:ff")
                arp = ARP(op=1, pdst=self.gateway_ip)
                pkt = ether / arp
                
                with self.lock:
                    self.sent_requests[self.gateway_ip] = time.time()
                
                # Send packet
                if self.interface:
                    sendp(pkt, iface=self.interface, verbose=False)
                else:
                    sendp(pkt, verbose=False)
                    
            except Exception as e:
                self.add_alert("WARNING", "Monitor Error", f"Failed to send gateway check query: {e}")

            time.sleep(interval)
            
    def get_mappings_list(self):
        """Thread-safe getter for mappings table, sorted by IP address."""
        with self.lock:
            return sorted(
                [{"ip": ip, **details} for ip, details in self.ip_mac_table.items()],
                key=lambda x: [int(part) for part in x["ip"].split(".")] if x["ip"].replace(".", "").isdigit() else [0]
            )

    def get_recent_alerts(self, limit=10):
        """Thread-safe getter for alerts."""
        with self.lock:
            return list(reversed(self.alerts))[:limit]
            
    def clear_mappings(self):
        """Clear mappings table and reset gateway MAC cache."""
        with self.lock:
            self.ip_mac_table.clear()
            self.gateway_mac = None
            self.alerts.clear()
            self.sent_requests.clear()
            self.network_requests.clear()
        self.add_alert("INFO", "System", "IP-MAC bindings table and alerts cleared by user.")
