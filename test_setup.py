from scapy.all import conf
import socket
import struct

def get_all_local_subnets():
    subnets = []
    for iface in conf.ifaces.values():
        ip = iface.ip
        if ip and not ip.startswith("127.") and ip != "0.0.0.0":
            subnet = ".".join(ip.split(".")[:3]) + ".0/24"
            subnets.append({"interface": iface.description, "ip": ip, "subnet": subnet})
    return subnets

if __name__ == "__main__":
    subnets = get_all_local_subnets()
    for s in subnets:
        print(f"Interface: {s['interface']:<40} IP: {s['ip']:<18} Subnet: {s['subnet']}")