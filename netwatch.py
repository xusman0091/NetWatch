from scapy.all import sniff, TCP, UDP, IP, DNS, DNSQR, Raw
from datetime import datetime
import sys

# Colors like Wireshark
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RED = "\033[91m"
RESET = "\033[0m"

print(f"{CYAN}╔══════════════════════════════════════════╗")
print(f"║  NetWatch PRO - Like Wireshark           ║")
print(f"║  Press CTRL+C to stop & save .pcap        ║")
print(f"╚══════════════════════════════════════════╝{RESET}")
print(f"{YELLOW}Filter: python3 netwatch.py [http/dns/all]{RESET}\n")

# What to show?
filter_type = sys.argv[1] if len(sys.argv) > 1 else "all"

packets = []  # To save to pcap
count = 0

def show_packet(pkt):
    global count
    if not pkt.haslayer(IP):
        return
    
    packets.append(pkt)
    count += 1
    ip = pkt[IP]
    time = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    src = f"{ip.src}:{pkt[TCP].sport if pkt.haslayer(TCP) else pkt[UDP].sport if pkt.haslayer(UDP) else ''}"
    dst = f"{ip.dst}:{pkt[TCP].dport if pkt.haslayer(TCP) else pkt[UDP].dport if pkt.haslayer(UDP) else ''}"
    proto = "TCP" if pkt.haslayer(TCP) else "UDP" if pkt.haslayer(UDP) else "OTHER"
    length = len(pkt)

    # --- DNS Like Wireshark ---
    if pkt.haslayer(DNSQR):
        dns_name = pkt[DNSQR].qname.decode()
        if filter_type in ["all", "dns"]:
            print(f"{GREEN}[{count}] {time} DNS  {src} -> {dst}  Query: {dns_name}  Len:{length}{RESET}")
        return

    # --- HTTP Like Wireshark ---
    if pkt.haslayer(Raw):
        try:
            payload = pkt[Raw].load.decode(errors='ignore')
            if "HTTP" in payload or "GET " in payload or "Host:" in payload:
                # Get Host
                host = ""
                for line in payload.split("\r\n"):
                    if "Host:" in line:
                        host = line.replace("Host:", "").strip()
                if filter_type in ["all", "http"]:
                    print(f"{YELLOW}[{count}] {time} HTTP {src} -> {dst}  Host: {host}  Len:{length}{RESET}")
                    print(f"      {payload.splitlines()[0][:120]}")
                return
        except:
            pass

    # --- Normal TCP/UDP ---
    if filter_type == "all":
        color = CYAN if proto == "TCP" else RED
        print(f"{color}[{count}] {time} {proto}  {src} -> {dst}  Len:{length}{RESET}")

    # Show hex payload for first 100 packets like Wireshark bottom pane
    if pkt.haslayer(Raw) and count < 5:
        data = pkt[Raw].load[:48]
        print(f"      HEX: {data.hex()} | ASCII: {data}")

def save_pcap():
    from scapy.all import wrpcap
    filename = f"capture_{datetime.now().strftime('%H%M%S')}.pcap"
    wrpcap(filename, packets)
    print(f"\n{GREEN}Saved {len(packets)} packets to {filename}")
    print(f"Open it with: wireshark {filename}{RESET}")

try:
    sniff(prn=show_packet, store=False)
except KeyboardInterrupt:
    save_pcap()
