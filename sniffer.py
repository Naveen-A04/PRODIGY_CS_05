from scapy.all import AsyncSniffer
from scapy.layers.inet import IP, TCP, UDP, ICMP
from pynput import keyboard

def packet_sniffer(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if packet.haslayer(TCP):
            protocol = "TCP"
            payload = bytes(packet[TCP].payload)
        elif packet.haslayer(UDP):
            protocol = "UDP"
            payload = bytes(packet[UDP].payload)
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            payload = bytes(packet[ICMP].payload)
        else:
            protocol = "OTHER"
            payload = b""

        print("================================")
        print(f"Source IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")
        print(f"Protocol       : {protocol}")

        if payload:
            print(f"Payload (raw)  : {payload[:50]}")
        else:
            print("Payload        : None")


sniffer = AsyncSniffer(prn=packet_sniffer, store=0)
sniffer.start()

print("Sniffing started... Press ESC to stop")

def on_press(key):
    if key == keyboard.Key.esc:
        print("\nESC pressed. Stopping sniffer...")
        sniffer.stop()
        return False 

with keyboard.Listener(on_press=on_press) as listener:
    listener.join()