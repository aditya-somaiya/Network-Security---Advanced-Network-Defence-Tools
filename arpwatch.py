from scapy.all import *
import os
import argparse

def read_arp_cache():
    arp_cache = {}
    with os.popen("arp -n") as f:
        for line in f:
            if "Address" in line:
                continue
            parts = line.split()
            ip = parts[0]
            mac = parts[2]
            arp_cache[ip] = mac
    return arp_cache

def arp_monitor(interface=None):
    arp_cache = read_arp_cache()

    print("Initial ARP cache:", arp_cache)

    def arp_monitor_callback(pkt):
        if ARP in pkt and pkt[ARP].op in (1, 2):
            arp_src_ip = pkt[ARP].psrc
            arp_src_mac = pkt[ARP].hwsrc

            if arp_src_ip in arp_cache:
                if arp_src_mac != arp_cache[arp_src_ip]:
                    print(f"WARNING: ARP spoofing detected for {arp_src_ip}! Original MAC: {arp_cache[arp_src_ip]}, New MAC: {arp_src_mac}")

    print("Starting ARP monitor on interface:", interface if interface else "default")
    sniff(prn=arp_monitor_callback, filter="arp", store=0, iface=interface)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='ARP Watch Tool')
    parser.add_argument('-i', '--interface', help='Specify the network interface', required=False)
    args = parser.parse_args()

    arp_monitor(args.interface)
