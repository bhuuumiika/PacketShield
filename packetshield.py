import os
import sys
import time
import threading
import msvcrt
from datetime import datetime

# Set local directory for Scapy cache before importing Scapy
os.environ["XDG_CACHE_HOME"] = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".cache")

from scapy.all import sniff, conf, PcapWriter
from scapy.layers.l2 import ARP

from packet_analyzer import analyze_packet, IP_PROTOCOLS
from arp_detector import ARPDetector

# Rich UI Imports
from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.live import Live
from rich.text import Text
from rich.align import Align
from rich.columns import Columns

# Global State Variables
console = Console()
selected_iface = None
sniffer_running = True
sniffer_active = True
pcap_enabled = False
pcap_writer = None
total_packets = 0
protocol_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "ARP": 0, "Other": 0}
packet_log_buffer = []  # Holds last 12 parsed packets for UI
detector = None

# Threading Lock for statistics and log buffer updates
state_lock = threading.Lock()

def get_interfaces():
    """Retrieve interfaces that have valid IP addresses (excluding local loopbacks)."""
    interfaces = []
    for idx, iface in enumerate(conf.ifaces.values()):
        ip = iface.ip
        if ip and not ip.startswith("127.") and ip != "0.0.0.0":
            # Guess subnet
            subnet = ".".join(ip.split(".")[:3]) + ".0/24"
            interfaces.append({
                "index": idx,
                "scapy_name": iface.name,
                "description": iface.description,
                "ip": ip,
                "subnet": subnet,
                "raw_iface": iface
            })
    return interfaces

def select_interface():
    """Display interface options in a beautiful table and let the user select one."""
    ifaces = get_interfaces()
    if not ifaces:
        console.print("[bold red]Error: No active network interfaces found! Please connect to a network.[/bold red]")
        sys.exit(1)

    console.clear()
    console.print(Panel(
        Align.center("[bold cyan]PacketShield: Advanced Packet Sniffer & ARP Spoofing Detector[/bold cyan]\n"
                     "[dim]Please select a network interface to begin monitoring[/dim]"),
        border_style="cyan"
    ))

    table = Table(title="Available Interfaces", expand=True)
    table.add_column("No.", style="cyan", justify="center", width=6)
    table.add_column("Description", style="white", width=45)
    table.add_column("IP Address", style="green", width=18)
    table.add_column("Subnet", style="yellow", width=18)
    table.add_column("System Name", style="magenta", width=25)

    for i, iface in enumerate(ifaces):
        table.add_row(
            str(i + 1),
            iface["description"],
            iface["ip"],
            iface["subnet"],
            iface["scapy_name"]
        )

    console.print(table)
    console.print()

    while True:
        try:
            choice = input("Enter interface number (1-" + str(len(ifaces)) + "): ").strip()
            idx = int(choice) - 1
            if 0 <= idx < len(ifaces):
                return ifaces[idx]
            else:
                console.print("[red]Invalid choice. Try again.[/red]")
        except ValueError:
            console.print("[red]Please enter a valid number.[/red]")

def packet_callback(pkt):
    """Callback function executed by Scapy for every sniffed packet."""
    global total_packets, pcap_writer, protocol_counts, packet_log_buffer

    if not sniffer_active:
        return

    try:
        # 1. Parse packet fields
        info = analyze_packet(pkt)
        
        # 2. Update global stats (Thread-safe)
        with state_lock:
            total_packets += 1
            
            # Update protocol counts
            proto = info["proto"]
            if proto in protocol_counts:
                protocol_counts[proto] += 1
            else:
                protocol_counts["Other"] += 1
                
            # Append to real-time log buffer (keep last 12)
            packet_log_buffer.append(info)
            if len(packet_log_buffer) > 12:
                packet_log_buffer.pop(0)

        # 3. Write to PCAP file if enabled
        if pcap_enabled and pcap_writer:
            try:
                pcap_writer.write(pkt)
            except Exception:
                pass

        # 4. Pass ARP packets to the Spoofing Detection Engine
        if pkt.haslayer(ARP) and detector:
            detector.process_arp_packet(pkt, info)

    except Exception as e:
        # Prevent callback crashes from breaking the sniffing loop
        pass

def sniffing_worker(iface_obj):
    """Background thread worker for Scapy packet sniffer."""
    global sniffer_running
    while sniffer_running:
        if sniffer_active:
            try:
                # Sniff in small 1-second batches so we can respond to stop signals quickly
                sniff(iface=iface_obj, prn=packet_callback, store=False, timeout=1.0)
            except Exception as e:
                # If sniffing fails (e.g. interface disconnected), log and pause
                time.sleep(1.0)
        else:
            time.sleep(0.2)

def generate_dashboard_layout():
    """Configure the screen Layout divisions."""
    layout = Layout()
    layout.split(
        Layout(name="header", size=6),
        Layout(name="body", ratio=1),
        Layout(name="footer", size=3)
    )
    layout["body"].split_row(
        Layout(name="left", ratio=2),
        Layout(name="right", ratio=3)
    )
    layout["right"].split(
        Layout(name="packet_stream", ratio=2),
        Layout(name="alerts_console", ratio=1)
    )
    return layout

def make_header_panel(iface_info):
    """Build the header dashboard panel containing configuration and status."""
    status_text = "[bold green]Sniffing[/bold green]" if sniffer_active else "[bold yellow]Paused[/bold yellow]"
    pcap_text = "[bold green]Enabled (captured_traffic.pcap)[/bold green]" if pcap_enabled else "[bold red]Disabled[/bold red]"
    
    gw_mac_str = detector.gateway_mac if detector and detector.gateway_mac else "Resolving..."
    gw_ip_str = detector.gateway_ip if detector and detector.gateway_ip else "N/A"

    info_cols = Table.grid(expand=True)
    info_cols.add_column(ratio=1)
    info_cols.add_column(ratio=1)
    
    info_cols.add_row(
        Text.from_markup(f"[cyan]Interface:[/cyan] {iface_info['description']} ({iface_info['ip']})"),
        Text.from_markup(f"[cyan]Gateway IP:[/cyan] {gw_ip_str}")
    )
    info_cols.add_row(
        Text.from_markup(f"[cyan]Status:[/cyan] {status_text}"),
        Text.from_markup(f"[cyan]Gateway MAC:[/cyan] {gw_mac_str}")
    )
    info_cols.add_row(
        Text.from_markup(f"[cyan]Total Packets:[/cyan] {total_packets}"),
        Text.from_markup(f"[cyan]PCAP Log:[/cyan] {pcap_text}")
    )

    return Panel(
        info_cols,
        title="[bold white]PacketShield v1.0 - Dashboard Settings[/bold white]",
        border_style="cyan"
    )

def make_left_panel():
    """Build the left column containing protocol distribution and IP-MAC mappings."""
    # Stats table
    stats_table = Table.grid(expand=True)
    stats_table.add_column(style="cyan", justify="left")
    stats_table.add_column(style="white", justify="right")
    
    tcp_pct = (protocol_counts["TCP"] / max(total_packets, 1)) * 100
    udp_pct = (protocol_counts["UDP"] / max(total_packets, 1)) * 100
    icmp_pct = (protocol_counts["ICMP"] / max(total_packets, 1)) * 100
    arp_pct = (protocol_counts["ARP"] / max(total_packets, 1)) * 100
    other_pct = (protocol_counts["Other"] / max(total_packets, 1)) * 100

    stats_table.add_row("TCP Packets:", f"{protocol_counts['TCP']} ({tcp_pct:.1f}%)")
    stats_table.add_row("UDP Packets:", f"{protocol_counts['UDP']} ({udp_pct:.1f}%)")
    stats_table.add_row("ICMP Packets:", f"{protocol_counts['ICMP']} ({icmp_pct:.1f}%)")
    stats_table.add_row("ARP Packets:", f"{protocol_counts['ARP']} ({arp_pct:.1f}%)")
    stats_table.add_row("Other Packets:", f"{protocol_counts['Other']} ({other_pct:.1f}%)")

    # Mappings table
    mappings_table = Table(expand=True, box=None)
    mappings_table.add_column("IP Address", style="yellow")
    mappings_table.add_column("MAC Address", style="white")
    mappings_table.add_column("Role", style="magenta", justify="center")
    mappings_table.add_column("Count", style="green", justify="right")

    if detector:
        mappings = detector.get_mappings_list()
        for m in mappings:
            role = "Gateway" if m["is_gateway"] else "Node"
            mappings_table.add_row(
                m["ip"],
                m["mac"],
                role,
                str(m["count"])
            )

    left_content = Table.grid(expand=True)
    left_content.add_row(Panel(stats_table, title="Protocol Distribution", border_style="cyan"))
    left_content.add_row(Panel(mappings_table, title="IP-to-MAC Dynamic Bindings", border_style="yellow", expand=True))

    return left_content

def make_packet_log_panel():
    """Build the packet stream logs table."""
    table = Table(expand=True, box=None)
    table.add_column("Time", style="cyan", width=10)
    table.add_column("Proto", style="magenta", width=8)
    table.add_column("Src IP", style="yellow", width=16)
    table.add_column("Dst IP", style="yellow", width=16)
    table.add_column("Summary Details", style="white")

    with state_lock:
        logs = list(packet_log_buffer)

    for item in logs:
        t_str = datetime.fromtimestamp(item["timestamp"]).strftime("%H:%M:%S")
        table.add_row(
            t_str,
            item["proto"],
            item["src_ip"],
            item["dst_ip"],
            item["details"]
        )

    return Panel(table, title="Real-Time Network Activity Log", border_style="magenta")

def make_alerts_panel():
    """Build the alerts log console panel."""
    # Find if we have critical alerts to light up red borders
    border_style = "green"
    alert_text = Text()

    if detector:
        alerts = detector.get_recent_alerts(limit=5)
        if alerts:
            # Check if any critical alert is present
            if any(a["severity"] == "CRITICAL" for a in alerts):
                border_style = "red"
            else:
                border_style = "yellow"

            for a in alerts:
                t_str = datetime.fromtimestamp(a["timestamp"]).strftime("%H:%M:%S")
                sev_color = "red" if a["severity"] == "CRITICAL" else "yellow"
                alert_text.append(f"[{t_str}] ", style="cyan")
                alert_text.append(f"[{a['severity']}] ", style=f"bold {sev_color}")
                alert_text.append(f"[{a['type']}] {a['message']}\n", style="white")
        else:
            alert_text.append("No security anomalies detected. System is safe.\n", style="green")

    return Panel(alert_text, title="Security & ARP Alerts Console", border_style=border_style)

def make_footer_panel():
    """Build the interactive control bar panel."""
    pcap_toggle_action = "Disable PCAP" if pcap_enabled else "Enable PCAP"
    status_action = "Pause Sniffing" if sniffer_active else "Resume Sniffing"
    
    help_text = (
        f"[bold white]Controls:[/bold white] "
        f"[cyan]\[S][/cyan] {status_action} | "
        f"[cyan]\[P][/cyan] {pcap_toggle_action} | "
        f"[cyan]\[C][/cyan] Clear Tables | "
        f"[cyan]\[Q][/cyan] Quit PacketShield"
    )
    return Panel(Align.center(help_text), border_style="cyan")

def main():
    global selected_iface, sniffer_running, sniffer_active, pcap_enabled, pcap_writer, detector, total_packets, protocol_counts, packet_log_buffer

    # Step 1: Select Interface
    iface_info = select_interface()
    selected_iface = iface_info["raw_iface"]

    # Step 2: Initialize Detection Engine
    detector = ARPDetector(interface=selected_iface.name)
    detector.start_active_gateway_check(interval=10.0)
    
    # Write start logs
    detector.add_alert("INFO", "System", f"PacketShield started monitoring on {iface_info['description']} (IP: {iface_info['ip']})")

    # Step 3: Launch Sniffing thread
    sniff_thread = threading.Thread(target=sniffing_worker, args=(selected_iface,), daemon=True)
    sniff_thread.start()

    # Step 4: Configure Live Dashboard
    layout = generate_dashboard_layout()
    
    with Live(layout, screen=True, refresh_per_second=4) as live:
        try:
            while sniffer_running:
                # Update Layout Panels
                layout["header"].update(make_header_panel(iface_info))
                layout["left"].update(make_left_panel())
                layout["packet_stream"].update(make_packet_log_panel())
                layout["alerts_console"].update(make_alerts_panel())
                layout["footer"].update(make_footer_panel())

                # Check Keyboard Actions (Non-blocking)
                if msvcrt.kbhit():
                    key = msvcrt.getch().decode('utf-8', errors='ignore').lower()
                    
                    if key == 'q':
                        detector.add_alert("INFO", "System", "PacketShield shutting down...")
                        sniffer_running = False
                        detector.stop_active_gateway_check()
                        
                    elif key == 's':
                        sniffer_active = not sniffer_active
                        action = "resumed" if sniffer_active else "paused"
                        detector.add_alert("INFO", "System", f"Sniffing engine {action} by user.")
                        
                    elif key == 'p':
                        pcap_enabled = not pcap_enabled
                        if pcap_enabled:
                            try:
                                pcap_writer = PcapWriter("captured_traffic.pcap", append=True, sync=True)
                                detector.add_alert("INFO", "System", "PCAP logging enabled. Saving to captured_traffic.pcap.")
                            except Exception as ex:
                                pcap_enabled = False
                                detector.add_alert("WARNING", "System", f"Failed to open PCAP file: {ex}")
                        else:
                            if pcap_writer:
                                try:
                                    pcap_writer.close()
                                except Exception:
                                    pass
                                pcap_writer = None
                            detector.add_alert("INFO", "System", "PCAP logging disabled.")
                            
                    elif key == 'c':
                        detector.clear_mappings()
                        with state_lock:
                            total_packets = 0
                            for k in protocol_counts:
                                protocol_counts[k] = 0
                            packet_log_buffer.clear()

                time.sleep(0.1)
        except KeyboardInterrupt:
            # Handle Ctrl+C gracefully
            detector.stop_active_gateway_check()
            sniffer_running = False

    # Close PCAP writer if open
    if pcap_writer:
        try:
            pcap_writer.close()
        except Exception:
            pass

    console.clear()
    console.print("[bold green]PacketShield stopped successfully. Goodbye![/bold green]")

if __name__ == "__main__":
    main()
