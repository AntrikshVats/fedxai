from scapy.config import conf
conf.use_pcap = False
import scapy.supersocket as supersocket
conf.L3socket = supersocket.L3RawSocket

from scapy.all import sniff

def process_packet(packet):
    print("Got packet!", len(packet))

print("Starting sniff...")
sniff(count=3, prn=process_packet, store=False)
print("Done!")
