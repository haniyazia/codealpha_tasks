from scapy.all import sniff, TCP, IP, Raw
from scapy.utils import PcapWriter

# Create a pcap file to save packets
writer = PcapWriter("capture.pcap", append=True, sync=True)

def packet_sniffer(packet):
    # Only process TCP over IPv4 packets
    if packet.haslayer(IP) and packet.haslayer(TCP):
        ip = packet[IP]
        tcp = packet[TCP]

        # Print IPs and ports
        print(f"{ip.src}:{tcp.sport} -> {ip.dst}:{tcp.dport}  [Protocol: TCP]")

        # If packet has data (payload), show first 50 bytes
        if packet.haslayer(Raw):
            print("Payload:", packet[Raw].load[:50])

        print("-" * 60)  # separator for readability

        # Save packet to capture file
        writer.write(packet)

# Capture 10 TCP packets (you can increase count or remove count=10 for continuous capture)
sniff(filter="tcp", prn=packet_sniffer, count=10)