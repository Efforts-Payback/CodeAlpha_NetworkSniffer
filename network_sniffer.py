from scapy.all import sniff, IP, TCP, UDP, ICMP
import csv
from datetime import datetime
import sys
import threading

sys.stdout.reconfigure(encoding='utf-8')

# =======================
# Global counters
# =======================
total_packets = 0
tcp_count = 0
udp_count = 0
icmp_count = 0
other_count = 0
lock = threading.Lock()
stop_sniffing = False  # Flag to stop sniffing

# =======================
# CSV Setup
# =======================
filename = f"packet_log_{datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.csv"

with open(filename, mode='w', newline='') as file:
    writer = csv.writer(file)
    writer.writerow(["Timestamp", "Source IP", "Destination IP", "Protocol", "Payload"])

print(f"📁 Logging packets to file: {filename}\n")

# =======================
# Packet Analysis Function
# =======================
def analyze_packet(packet):
    global total_packets, tcp_count, udp_count, icmp_count, other_count

    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        # Identify protocol
        if packet.haslayer(TCP):
            proto_name = "TCP"
        elif packet.haslayer(UDP):
            proto_name = "UDP"
        elif packet.haslayer(ICMP):
            proto_name = "ICMP"
        else:
            proto_name = "OTHER"

        # Extract payload safely
        try:
            payload = bytes(packet.payload.payload).hex()[:100]
        except Exception:
            payload = "N/A"

        # Update counters safely
        with lock:
            total_packets += 1
            if proto_name == "TCP":
                tcp_count += 1
            elif proto_name == "UDP":
                udp_count += 1
            elif proto_name == "ICMP":
                icmp_count += 1
            else:
                other_count += 1

        # Print live packet info
        print(f"[+] {src_ip} --> {dst_ip} | Protocol: {proto_name}")
        # Print live counters dynamically
        print(f"Captured: {total_packets} | TCP: {tcp_count} | UDP: {udp_count} | ICMP: {icmp_count} | OTHER: {other_count}\n")

        # Save to CSV
        with open(filename, mode='a', newline='') as file:
            writer = csv.writer(file)
            writer.writerow([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), src_ip, dst_ip, proto_name, payload[:100]])

# =======================
# Stop filter for sniff()
# =======================
def stop_filter(x):
    return stop_sniffing

# =======================
# Start sniffing
# =======================
print("Starting packet capture... Press Ctrl+C to stop.\n")

try:
    sniff(prn=analyze_packet, store=False, stop_filter=stop_filter)
except KeyboardInterrupt:
    stop_sniffing = True  # Trigger stop
finally:
    # Print summary when sniffing stops
    print("\n\n-----------------------------")
    print("\n\n🧾 Capture Summary:")
    print(f"\tTotal Packets: {total_packets}")
    print(f"\tTCP: {tcp_count}")
    print(f"\tUDP: {udp_count}")
    print(f"\tICMP: {icmp_count}")
    print(f"\tOther: {other_count}")
    print(f"\nData saved in: {filename}")
