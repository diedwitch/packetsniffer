# packetsniffer

Raw socket packet sniffer. Hand-parsed headers, no scapy, no deps. Python 3.8+.

## what it decodes
Ethernet, ARP, IPv4, IPv6, ICMP, TCP, UDP, DNS, HTTP. Flags every layer itself and prints a hex dump of each packet.

## usage
    python packetsniffer.py                 capture on default interface
    python packetsniffer.py --list          list interfaces
    python packetsniffer.py -i 3            capture on interface 3
    python packetsniffer.py --filter tcp    only one protocol
    python packetsniffer.py --host 1.2.3.4  only traffic to/from that IP
    python packetsniffer.py --port 80       only that port
    python packetsniffer.py --dns           only DNS queries, decoded
    python packetsniffer.py --http          only HTTP, with headers and body
    python packetsniffer.py --count 50       stop after 50 packets
    python packetsniffer.py --save cap.txt   write everything to a file
    python packetsniffer.py --hex            force hex dump on every packet

Needs admin on Windows, sudo on Linux.

Ctrl+C stops and prints the protocol counter.
