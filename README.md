# CodeAlpha_NetworkSniffer

A Python network sniffer built with Scapy. It shows source and destination IPs, protocol, ports, DNS queries and a payload preview, then prints a protocol summary.

## Setup
    pip install -r requirements.txt

Windows: also install Npcap (https://npcap.com) and run the terminal as Administrator.
Linux and macOS: run with sudo.

## Usage
    python sniffer.py -c 20              # capture 20 packets
    python sniffer.py -f "udp port 53"   # DNS only
    python sniffer.py -w capture.pcap    # save for Wireshark (written when capture ends)

## Note
Capture only on your own device or a network you have permission to test.
HTTPS payloads are encrypted, so they appear as unreadable bytes.
