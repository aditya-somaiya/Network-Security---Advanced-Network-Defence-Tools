import argparse
from scapy.all import sniff, IP, conf
from scapy.layers.http import HTTPRequest
from scapy.layers.tls.all import TLS, TLS_Ext_ServerName
from datetime import datetime
from scapy.all import *
import re

def parse_args():
    parser = argparse.ArgumentParser(description="Network Sniffer")
    parser.add_argument("-i", "--interface", help="Interface to capture packets from", default=None)
    parser.add_argument("-r", "--tracefile", help="Tracefile to read packets from", default=None)
    parser.add_argument("expression", nargs="?", help="BPF filter expression", default="")
    return parser.parse_args()

def parse_http(packet):
    if packet.haslayer(HTTPRequest):
        method = packet[HTTPRequest].Method.decode()
        uri = packet[HTTPRequest].Path.decode()
        host = packet[HTTPRequest].Host.decode()
        return method, uri, host
    return None, None, None

def is_tls_client_hello(tcp_payload):
    try:
        if len(tcp_payload) < 43:
            return False
        content_type = tcp_payload[0]
        handshake_type = tcp_payload[5]
        return content_type == 0x16 and handshake_type == 0x01
    except IndexError:
        return False

def parse_tls_client_hello(tcp_payload):
    tls_version = f"{tcp_payload[9]}.{tcp_payload[10]}"
    session_id_length = tcp_payload[43]
    current_pos = 44 + session_id_length
    cipher_suites_length = int.from_bytes(tcp_payload[current_pos:current_pos + 2], 'big')
    current_pos += 2 + cipher_suites_length
    compression_methods_length = tcp_payload[current_pos]
    current_pos += 1 + compression_methods_length
    extensions_length = int.from_bytes(tcp_payload[current_pos:current_pos + 2], 'big')
    current_pos += 2

    while current_pos < (44 + session_id_length + 2 + cipher_suites_length + 1 + compression_methods_length + 2 + extensions_length):
        extension_type = int.from_bytes(tcp_payload[current_pos:current_pos + 2], 'big')
        extension_length = int.from_bytes(tcp_payload[current_pos + 2:current_pos + 4], 'big')
        current_pos += 4
        if extension_type == 0x00:
            current_pos += 2
            if tcp_payload[current_pos] == 0x00:
                current_pos += 1
                name_length = int.from_bytes(tcp_payload[current_pos:current_pos + 2], 'big')
                current_pos += 2
                server_name = tcp_payload[current_pos:current_pos + name_length].decode()
                return tls_version, server_name
        current_pos += extension_length
    return tls_version, None

def process_packet(packet):
    if packet.haslayer(TCP):
        tcp_payload = bytes(packet[TCP].payload)
        if is_tls_client_hello(tcp_payload):
            version, servername = parse_tls_client_hello(tcp_payload)
            version = tls_version_to_string(version)
            return version, servername
    return None, None

def tls_version_to_string(version):
    tls_versions = {
        "3.0": "SSL 3.0",
        "3.1": "TLS 1.0",
        "3.2": "TLS 1.1",
        "3.3": "TLS 1.2",
        "3.4": "TLS 1.3"
    }
    return tls_versions.get(version, None)

def analyze_packet(packet):
    timestamp = datetime.fromtimestamp(float(packet.time)).strftime('%m-%d-%y %H:%M:%S')
    if packet.haslayer(TCP) and packet[TCP].payload:
        src_ip, src_port, dst_ip, dst_port = packet[IP].src, packet[IP].sport, packet[IP].dst, packet[IP].dport
        if hasattr(packet[TCP], 'load'):
            payload = packet[TCP].load.decode(errors='ignore')
            if payload.startswith(('GET','POST')):
                lines = payload.split('\r\n')
                request_line = lines[0].split(' ')
                method = request_line[0]
                uri = request_line[1]
                host_line = [line for line in lines if line.startswith('Host:')]
                host = host_line[0].split(' ')[1] if host_line else 'Unknown'
                print(f"{timestamp}     HTTP  Source -> {src_ip}:{src_port}    Destination -> {dst_ip}:{dst_port} Host -> {host} Method -> {method} URI -> {uri}")
        elif packet.haslayer(IP) and packet.haslayer(HTTPRequest):
            method = packet[HTTPRequest].Method.decode()
            if method.upper() in ['GET', 'POST']:
                src_ip, src_port, dst_ip, dst_port = packet[IP].src, packet[IP].sport, packet[IP].dst, packet[IP].dport
                method, uri, host = parse_http(packet)
                print(f"{timestamp}     HTTP  Source -> {src_ip}:{src_port}    Destination -> {dst_ip}:{dst_port} Host -> {host} Method -> {method} URI -> {uri}")
    if packet.haslayer(IP) and packet.haslayer(TCP):
        src_ip, src_port, dst_ip, dst_port = packet[IP].src, packet[IP].sport, packet[IP].dst, packet[IP].dport
        version, servername = process_packet(packet)
        if version and servername:
            print(f"{timestamp}     {version}  Source -> {src_ip}:{src_port}    Destination -> {dst_ip}:{dst_port}    Servername -> {servername}")
        elif version:
            print(f"{timestamp}     {version}  Source -> {src_ip}:{src_port}    Destination -> {dst_ip}:{dst_port}    Servername -> Not found")

def main():
    args = parse_args()
    if args.tracefile:
        sniff(offline=args.tracefile, prn=analyze_packet, filter=args.expression, store=False)
    else:
        interface = args.interface if args.interface else conf.iface
        sniff(iface=interface, prn=analyze_packet, filter=args.expression, store=False)

if __name__ == "__main__":
    main()
