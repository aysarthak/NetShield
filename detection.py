from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP
import time
from database import insert_log

arp_table = {}
scan_count = {}
traffic_count = {}
alerted_ips = set()
portscan_alerted = set()

time_window = 5


def detect_port_scan(ip):
    current_time = time.time()

    if ip not in scan_count:
        scan_count[ip] = []

    scan_count[ip].append(current_time)

    scan_count[ip] = [t for t in scan_count[ip] if current_time - t < time_window]

    if len(scan_count[ip]) > 50 and ip not in portscan_alerted:
        print(f"[ALERT] Port Scan Detected from {ip}")
        insert_log(ip, "Port Scan Detected")
        portscan_alerted.add(ip)


def detect_arp(packet):
    ip = packet[ARP].psrc
    mac = packet[ARP].hwsrc

    if ip in arp_table and arp_table[ip] != mac:
        print(f"[ALERT] ARP Spoof Detected {ip}")
        insert_log(ip, "ARP Spoofing Detected")
    else:
        arp_table[ip] = mac


def detect_anomaly(ip):
    traffic_count[ip] = traffic_count.get(ip, 0) + 1

    if traffic_count[ip] > 200 and ip not in alerted_ips:
        print(f"[AI ALERT] Abnormal Traffic {ip}")
        insert_log(ip, "AI Anomaly Detected")
        alerted_ips.add(ip)


def process_packet(packet):
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst

        print(f"[INFO] {src} → {dst}")

        detect_anomaly(src)

        if packet.haslayer(TCP):
            detect_port_scan(src)

    if packet.haslayer(ARP):
        detect_arp(packet)