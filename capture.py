from scapy.all import sniff
from detection import process_packet

print("Starting NetShield...")

sniff(prn=process_packet, store=False)