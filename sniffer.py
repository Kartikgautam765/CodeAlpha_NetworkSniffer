"""Basic Network Sniffer - CodeAlpha Cyber Security, Task 1.

Capture traffic only on your own device or a network you are allowed to test.
"""
import argparse
from datetime import datetime

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, IPv6, Raw, sniff, wrpcap


def describe(packet):
    """Return (protocol, source, destination, details) for one packet."""
    if ARP in packet:
        arp = packet[ARP]
        kind = "request" if arp.op == 1 else "reply"
        return "ARP", arp.psrc, arp.pdst, kind

    if IP in packet:
        src, dst = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        src, dst = packet[IPv6].src, packet[IPv6].dst
    else:
        return "OTHER", "-", "-", packet.summary()

    proto, details = "IP", ""
    if TCP in packet:
        tcp = packet[TCP]
        proto = "TCP"
        details = f"port {tcp.sport} -> {tcp.dport}  flags={tcp.flags}"
    elif UDP in packet:
        udp = packet[UDP]
        proto = "UDP"
        details = f"port {udp.sport} -> {udp.dport}"
    elif ICMP in packet:
        proto = "ICMP"
        details = f"type={packet[ICMP].type} code={packet[ICMP].code}"

    if DNS in packet and DNSQR in packet:
        name = packet[DNSQR].qname.decode(errors="replace")
        proto = "DNS"
        details += f"  query={name}"

    return proto, src, dst, details


def payload_preview(packet, limit=64):
    """Printable preview of the raw payload; other bytes become dots."""
    if Raw not in packet:
        return ""
    data = bytes(packet[Raw].load)
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])
    more = "..." if len(data) > limit else ""
    return f"{text}{more} ({len(data)} bytes)"


class Sniffer:
    def __init__(self):
        self.count = 0
        self.stats = {}

    def handle(self, packet):
        self.count += 1
        proto, src, dst, details = describe(packet)
        self.stats[proto] = self.stats.get(proto, 0) + 1
        time = datetime.now().strftime("%H:%M:%S")
        print(f"[{self.count}] {time}  {proto:<5} {src} -> {dst}  {details}")
        payload = payload_preview(packet)
        if payload:
            print(f"      payload: {payload}")

    def summary(self):
        print(f"\nCaptured {self.count} packets")
        for proto, number in sorted(self.stats.items(), key=lambda x: -x[1]):
            print(f"  {proto:<5} {number}")


def main():
    parser = argparse.ArgumentParser(description="Basic network sniffer")
    parser.add_argument("-i", "--interface", help="interface to listen on")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="packets to capture (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter", help='BPF filter, e.g. "tcp port 80"')
    parser.add_argument("-w", "--write", help="save packets to a .pcap file")
    args = parser.parse_args()

    sniffer = Sniffer()
    print("Sniffing... press Ctrl+C to stop\n")
    try:
        packets = sniff(iface=args.interface, filter=args.filter,
                        count=args.count, prn=sniffer.handle,
                        store=bool(args.write))
        if args.write:
            wrpcap(args.write, packets)
            print(f"\nSaved to {args.write}")
    except PermissionError:
        raise SystemExit("Permission denied: run with sudo / as Administrator.")
    sniffer.summary()


if __name__ == "__main__":
    main()
