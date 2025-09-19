"""
Simple, lightweight packet sniffer using Scapy.
- Minimal memory use: store=0 (no packet list kept)
- Prints: timestamp, src -> dst, protocol, first N bytes of payload
Usage:
    sudo python3 simple_sniffer.py -i eth0 -n 50
    python simple_sniffer.py -i "Ethernet" -n 20   (Windows: run as Admin; install Npcap)
"""

import argparse
import time
import string
from scapy.all import sniff, IP, IPv6, TCP, UDP, Raw, get_if_list

PRINTABLE = set(bytes(string.printable, "ascii"))

def preview_bytes(b: bytes, length: int = 40):
    if not b:
        return ""
    b = b[:length]
    text = "".join((chr(x) if x in PRINTABLE else ".") for x in b)
    hexpart = " ".join(f"{x:02x}" for x in b)
    return f"{hexpart} | {text}"

def handle(pkt):
    ts = time.strftime("%H:%M:%S", time.localtime())
    src = "-"
    dst = "-"
    proto = pkt.summary().split()[0]

    if IP in pkt:
        ip = pkt[IP]
        src, dst = ip.src, ip.dst
        if TCP in pkt:
            proto = "TCP"
            payload = bytes(pkt[TCP].payload)
        elif UDP in pkt:
            proto = "UDP"
            payload = bytes(pkt[UDP].payload)
        else:
            payload = b""
    elif IPv6 in pkt:
        ipv6 = pkt[IPv6]
        src, dst = ipv6.src, ipv6.dst
        if TCP in pkt:
            proto = "TCPv6"
            payload = bytes(pkt[TCP].payload)
        elif UDP in pkt:
            proto = "UDPv6"
            payload = bytes(pkt[UDP].payload)
        else:
            payload = b""
    else:
        # non IP packet (ARP, etc.)
        payload = b""

    pv = preview_bytes(payload, 40)
    line = f"{ts} | {proto:6} | {src:21} -> {dst:21} | len={len(pkt):4}"
    if pv:
        line += f" | {pv}"
    print(line)

def list_ifaces():
    try:
        return get_if_list()
    except Exception:
        return []

def main():
    p = argparse.ArgumentParser(description="Simple packet sniffer")
    p.add_argument("-i", "--iface", help="Interface to listen on (e.g., eth0)")
    p.add_argument("-f", "--filter", default=None, help="BPF filter (optional)")
    p.add_argument("-n", "--count", type=int, default=0, help="Number of packets (0=unlimited)")
    args = p.parse_args()

    if not args.iface:
        print("Available interfaces:", ", ".join(list_ifaces()))
        print("Specify an interface with -i. Example: sudo python3 simple_sniffer.py -i eth0 -n 50")
        return

    print(f"Listening on {args.iface}  filter={args.filter}  count={args.count or 'unlimited'}")
    try:
        sniff(iface=args.iface, filter=args.filter, prn=handle, store=0, count=args.count or 0)
    except PermissionError:
        print("Permission denied: run as root/Administrator (sudo) or install WinPcap/Npcap on Windows.")
    except KeyboardInterrupt:
        print("\nStopped by user (Ctrl+C).")
    except Exception as e:
        print("Error:", e)

if __name__ == "__main__":
    main()
