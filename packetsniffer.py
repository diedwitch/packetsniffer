#!/usr/bin/env python3
"""
packetsniffer.py — raw socket packet sniffer, zero dependencies.

Captures live traffic off an interface/socket and hand-parses the headers
it sees: Ethernet, ARP, IPv4, IPv6, ICMP, TCP, UDP, DNS, HTTP.
No scapy, no libpcap, no third-party libs. Python 3.8+.

Usage:
    python packetsniffer.py                      # sniff everything, promisc
    python packetsniffer.py --filter tcp          # only TCP
    python packetsniffer.py --filter udp --port 53
    python packetsniffer.py --host 192.168.1.5    # only traffic to/from host
    python packetsniffer.py --count 100           # stop after 100 packets
    python packetsniffer.py --hex                  # full hex dump of payload
    python packetsniffer.py --save capture.txt    # write everything to file
    python packetsniffer.py --dns                 # only DNS queries, decoded
    python packetsniffer.py --http                # only HTTP, show method+path
    python packetsniffer.py --stats               # live protocol counter
    python packetsniffer.py --list                # list usable interfaces
    python packetsniffer.py --promisc off         # disable promiscuous mode

On Windows the raw socket needs admin. On Linux/macOS it needs sudo or
CAP_NET_RAW. Use --list to see interface names.
"""

import argparse
import socket
import struct
import sys
import time
import signal
from collections import defaultdict
from datetime import datetime

# ── colour helpers ──────────────────────────────────────────────────────────

RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"
RED     = "\033[91m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
BLUE    = "\033[94m"
MAGENTA = "\033[95m"
CYAN    = "\033[96m"
WHITE   = "\033[97m"

def c(text, *codes):
    return "".join(codes) + str(text) + RESET

# ── protocol tables ─────────────────────────────────────────────────────────

IP_PROTO = {
    1:  "ICMP",
    2:  "IGMP",
    6:  "TCP",
    17: "UDP",
    41: "IPv6-in-IPv4",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
    132: "SCTP",
}

TCP_FLAGS = [
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
]

ETHERTYPE = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x86DD: "IPv6",
    0x8035: "RARP",
    0x8847: "MPLS",
    0x8848: "MPLS",
    0x8863: "PPPoE-D",
    0x8864: "PPPoE-S",
    0x88CC: "LLDP",
    0x88F7: "PTP",
}

# ── parsers ────────────────────────────────────────────────────────────────

def parse_eth(data):
    """Parse Ethernet II frame. Returns (dst, src, ethertype, payload) or None."""
    if len(data) < 14:
        return None
    dst = data[0:6]
    src = data[6:12]
    ethertype = struct.unpack("!H", data[12:14])[0]
    payload = data[14:]
    return dst, src, ethertype, payload


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def parse_ipv4(data):
    """Parse IPv4 header. Returns dict or None."""
    if len(data) < 20:
        return None
    vihl = data[0]
    version = vihl >> 4
    ihl = (vihl & 0x0F) * 4
    if version != 4 or len(data) < ihl:
        return None
    tos = data[1]
    total_len = struct.unpack("!H", data[2:4])[0]
    ident = struct.unpack("!H", data[4:6])[0]
    flags_frag = struct.unpack("!H", data[6:8])[0]
    ttl = data[8]
    proto = data[9]
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    opts = data[20:ihl] if ihl > 20 else b""
    payload = data[ihl:total_len] if total_len else data[ihl:]
    return {
        "version": version,
        "ihl": ihl,
        "tos": tos,
        "total_len": total_len,
        "id": ident,
        "flags": flags_frag >> 13,
        "frag_offset": flags_frag & 0x1FFF,
        "ttl": ttl,
        "proto": proto,
        "proto_name": IP_PROTO.get(proto, str(proto)),
        "src": src,
        "dst": dst,
        "opts": opts,
        "payload": payload,
    }


def parse_ipv6(data):
    """Parse IPv6 header. Returns dict or None."""
    if len(data) < 40:
        return None
    vihl = data[0] >> 4
    if vihl != 6:
        return None
    traffic_class = (data[0] & 0x0F) << 4 | (data[1] >> 4)
    flow_label = struct.unpack("!H", data[1:4])[0] & 0xFFFFF
    payload_len = struct.unpack("!H", data[4:6])[0]
    next_hdr = data[6]
    hop_limit = data[7]
    src = socket.inet_ntop(socket.AF_INET6, data[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, data[24:40])
    payload = data[40:40 + payload_len] if payload_len else data[40:]
    return {
        "version": 6,
        "traffic_class": traffic_class,
        "flow_label": flow_label,
        "payload_len": payload_len,
        "next_hdr": next_hdr,
        "next_hdr_name": IP_PROTO.get(next_hdr, str(next_hdr)),
        "hop_limit": hop_limit,
        "src": src,
        "dst": dst,
        "payload": payload,
    }


def parse_arp(data):
    """Parse ARP packet. Returns dict or None."""
    if len(data) < 28:
        return None
    hw_type, proto_type = struct.unpack("!HH", data[0:4])
    hw_len, proto_len = data[4], data[5]
    op = struct.unpack("!H", data[6:8])[0]
    if hw_len != 6 or proto_len != 4:
        return None
    sender_mac = data[8:14]
    sender_ip = socket.inet_ntoa(data[14:18])
    target_mac = data[18:24]
    target_ip = socket.inet_ntoa(data[24:28])
    return {
        "hw_type": hw_type,
        "proto_type": proto_type,
        "op": op,
        "op_name": "request" if op == 1 else "reply" if op == 2 else str(op),
        "sender_mac": mac_str(sender_mac),
        "sender_ip": sender_ip,
        "target_mac": mac_str(target_mac),
        "target_ip": target_ip,
    }


def parse_icmp(data):
    """Parse ICMP. Returns dict or None."""
    if len(data) < 8:
        return None
    typ = data[0]
    code = data[1]
    chksum = struct.unpack("!H", data[2:4])[0]
    rest = data[4:]
    types = {
        0: "echo-reply", 3: "dest-unreachable", 4: "source-quench",
        5: "redirect", 8: "echo-request", 11: "time-exceeded",
        30: "traceroute",
    }
    return {
        "type": typ,
        "type_name": types.get(typ, str(typ)),
        "code": code,
        "chksum": chksum,
        "data": rest,
    }


def parse_tcp(data):
    """Parse TCP segment. Returns dict or None."""
    if len(data) < 20:
        return None
    src_port, dst_port = struct.unpack("!HH", data[0:4])
    seq = struct.unpack("!I", data[4:8])[0]
    ack = struct.unpack("!I", data[8:12])[0]
    data_off = (data[12] >> 4) * 4
    flags_byte = data[13]
    window = struct.unpack("!H", data[14:16])[0]
    chksum = struct.unpack("!H", data[16:18])[0]
    urg_ptr = struct.unpack("!H", data[18:20])[0]
    flags = [name for bit, name in TCP_FLAGS if flags_byte & bit]
    payload = data[data_off:] if data_off < len(data) else b""
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "data_offset": data_off,
        "flags": flags,
        "flags_byte": flags_byte,
        "window": window,
        "chksum": chksum,
        "urg_ptr": urg_ptr,
        "payload": payload,
    }


def parse_udp(data):
    """Parse UDP datagram. Returns dict or None."""
    if len(data) < 8:
        return None
    src_port, dst_port, length, chksum = struct.unpack("!HHHH", data[0:8])
    payload = data[8:length] if length else data[8:]
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "chksum": chksum,
        "payload": payload,
    }


def parse_dns(data):
    """Parse DNS query/response. Returns dict or None."""
    if len(data) < 12:
        return None
    tid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    pos = 12
    questions = []
    for _ in range(qdcount):
        labels = []
        while pos < len(data):
            ln = data[pos]
            if ln == 0:
                pos += 1
                break
            if ln & 0xC0:  # compression pointer
                pos += 2
                break
            labels.append(data[pos + 1:pos + 1 + ln].decode("ascii", errors="replace"))
            pos += 1 + ln
        if pos + 4 > len(data):
            break
        qtype, qclass = struct.unpack("!HH", data[pos:pos + 4])
        pos += 4
        questions.append({"name": ".".join(labels), "type": qtype, "class": qclass})
    qr = "response" if (flags & 0x8000) else "query"
    rcode = flags & 0x0F
    return {
        "id": tid,
        "qr": qr,
        "opcode": (flags >> 11) & 0xF,
        "rcode": rcode,
        "questions": questions,
        "answers": ancount,
        "authority": nscount,
        "additional": arcount,
    }


def parse_http(data):
    """Parse HTTP request or response. Returns dict or None."""
    try:
        text = data.decode("ascii", errors="replace")
    except Exception:
        return None
    lines = text.split("\r\n")
    if not lines:
        return None
    first = lines[0]
    if first.startswith("HTTP/"):
        parts = first.split(" ", 2)
        if len(parts) < 2:
            return None
        return {"kind": "response", "version": parts[0], "status": parts[1],
                "reason": parts[2] if len(parts) > 2 else "", "headers": lines[1:]}
    parts = first.split(" ", 2)
    if len(parts) < 3:
        return None
    return {"kind": "request", "method": parts[0], "path": parts[1],
            "version": parts[2], "headers": lines[1:]}


# ── formatting ─────────────────────────────────────────────────────────────

def fmt_payload(proto_name, payload, show_hex=False):
    if not payload:
        return ""
    if proto_name == "DNS":
        dns = parse_dns(payload)
        if dns and dns["questions"]:
            q = dns["questions"][0]
            return f"  DNS {dns['qr']} q={q['name']} type={q['type']}"
        return "  DNS"
    if proto_name in ("HTTP", "TCP") and payload:
        http = parse_http(payload)
        if http:
            if http["kind"] == "request":
                return f"  HTTP {http['method']} {http['path']} {http['version']}"
            return f"  HTTP {http['version']} {http['status']} {http['reason']}"
    if show_hex:
        hexstr = payload[:128].hex()
        spaced = " ".join(hexstr[i:i + 2] for i in range(0, len(hexstr), 2))
        return f"\n    {spaced}"
    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in payload[:80])
    return f"  {printable}"


def format_packet(ts, eth, ip, l4, payload, show_hex=False):
    """Build a coloured one-line (or multi-line) summary of a captured packet."""
    parts = []
    t = datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]
    parts.append(c(t, DIM))

    if eth:
        dst, src, ethertype = eth[0], eth[1], eth[2]
        eth_name = ETHERTYPE.get(ethertype, f"0x{ethertype:04x}")
        parts.append(c(f"[{eth_name}]", MAGENTA))
        parts.append(c(f"{mac_str(src)} → {mac_str(dst)}", DIM))

    if ip:
        proto_name = ip["proto_name"]
        parts.append(c(f"{ip['src']}:{ip['ttl']}", BLUE))
        parts.append(c("→", DIM))
        parts.append(c(f"{ip['dst']}", CYAN))
        parts.append(c(f"[{proto_name}]", YELLOW))
        if l4:
            if "src_port" in l4:
                parts.append(c(f":{l4['src_port']}→{l4['dst_port']}", GREEN))
            if "flags" in l4 and l4["flags"]:
                parts.append(c("[" + ",".join(l4["flags"]) + "]", RED))
    elif eth and eth[2] == 0x0806:
        arp = parse_arp(eth[3])
        if arp:
            parts.append(c(f"ARP {arp['op_name']}", MAGENTA))
            parts.append(c(f"{arp['sender_ip']} ({arp['sender_mac']}) → "
                           f"{arp['target_ip']} ({arp['target_mac']})", DIM))

    detail = fmt_payload(ip["proto_name"] if ip else "", payload, show_hex)
    if detail:
        parts.append(detail)

    return " ".join(parts)


# ── main capture loop ──────────────────────────────────────────────────────

def open_socket(promisc=True, proto=socket.IPPROTO_IP):
    """Open a raw socket. Tries AF_PACKET on Linux, SOCK_RAW on Windows."""
    errors = []
    # Try AF_PACKET first (Linux/macOS)
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_PROMISC, 1 if promisc else 0)
        return s, "AF_PACKET"
    except (AttributeError, OSError) as e:
        errors.append(f"AF_PACKET: {e}")
    # Fall back to SOCK_RAW
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        if promisc:
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTTL, 1)
            except OSError:
                pass
        return s, "SOCK_RAW"
    except OSError as e:
        errors.append(f"SOCK_RAW: {e}")
    raise OSError(" | ".join(errors))


def list_interfaces():
    """List available network interfaces."""
    print(f"\n{BOLD}Available interfaces:{RESET}\n")
    # Try AF_PACKET first
    try:
        ifaces = socket.if_nameindex()
        for idx, name in ifaces:
            print(f"  {idx:>3}  {name}")
        return
    except (AttributeError, OSError):
        pass
    # Fallback: just show the default
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        print(f"  (default)  {ip}")
    except OSError:
        print("  (could not determine interface)")


def sniff(args):
    """Main capture loop."""
    promisc = args.promisc != "off"
    proto_map = {"ip": socket.IPPROTO_IP, "tcp": socket.IPPROTO_TCP,
                 "udp": socket.IPPROTO_UDP, "icmp": socket.IPPROTO_ICMP}
    proto = proto_map.get(args.filter, socket.IPPROTO_IP)

    try:
        sock, mode = open_socket(promisc, proto)
    except OSError as e:
        print(c(f"[!] Could not open raw socket: {e}", RED))
        print(c("    Try running as administrator / with sudo.", DIM))
        sys.exit(1)

    print(c(f"[*] Sniffing ({mode}, promisc={'on' if promisc else 'off'}, "
            f"filter={args.filter})", GREEN))
    if args.host:
        print(c(f"[*] Filtering host: {args.host}", GREEN))
    if args.port:
        print(c(f"[*] Filtering port: {args.port}", GREEN))
    print(c("[*] Ctrl-C to stop\n", DIM))

    stats = defaultdict(int)
    count = 0
    out = open(args.save, "w", encoding="utf-8") if args.save else None
    stop = [False]

    def sigint(sig, frame):
        stop[0] = True
    signal.signal(signal.SIGINT, sigint)

    try:
        while not stop[0]:
            try:
                data, addr = sock.recvfrom(65535)
            except OSError:
                break
            ts = time.time()
            count += 1

            # Parse layers
            eth = None
            ip = None
            l4 = None
            payload = data

            # Try Ethernet first
            if len(data) >= 14:
                eth = parse_eth(data)
                if eth:
                    payload = eth[3]

            # Try IPv4
            if payload and len(payload) >= 20:
                ip = parse_ipv4(payload)
                if ip:
                    payload = ip["payload"]
                    proto_name = ip["proto_name"]
                    if proto_name == "TCP":
                        l4 = parse_tcp(payload)
                        if l4:
                            payload = l4["payload"]
                    elif proto_name == "UDP":
                        l4 = parse_udp(payload)
                        if l4:
                            payload = l4["payload"]
                    elif proto_name == "ICMP":
                        l4 = parse_icmp(payload)
                        if l4:
                            payload = l4["data"]

            # Try IPv6 if no IPv4
            if not ip and payload and len(payload) >= 40:
                ip6 = parse_ipv6(payload)
                if ip6:
                    ip = {"proto_name": ip6["next_hdr_name"], "src": ip6["src"],
                          "dst": ip6["dst"], "ttl": ip6["hop_limit"],
                          "proto": ip6["next_hdr"]}
                    payload = ip6["payload"]
                    if ip["proto_name"] == "TCP":
                        l4 = parse_tcp(payload)
                        if l4:
                            payload = l4["payload"]
                    elif ip["proto_name"] == "UDP":
                        l4 = parse_udp(payload)
                        if l4:
                            payload = l4["payload"]

            # Apply filters
            if args.filter == "tcp" and (not ip or ip["proto_name"] != "TCP"):
                continue
            if args.filter == "udp" and (not ip or ip["proto_name"] != "UDP"):
                continue
            if args.filter == "icmp" and (not ip or ip["proto_name"] != "ICMP"):
                continue
            if args.host and ip:
                if args.host not in (ip["src"], ip["dst"]):
                    continue
            if args.port and l4:
                if args.port not in (l4.get("src_port"), l4.get("dst_port")):
                    continue
            if args.dns and (not ip or ip["proto_name"] != "UDP" or
                             (l4 and l4.get("dst_port") != 53 and l4.get("src_port") != 53)):
                continue
            if args.http and (not ip or ip["proto_name"] != "TCP"):
                continue

            stats[ip["proto_name"] if ip else "other"] += 1

            line = format_packet(ts, eth, ip, l4, payload, args.hex)
            print(line)
            if out:
                out.write(line.replace("\033[", "").replace("m", "") + "\n")
                out.flush()

            if args.count and count >= args.count:
                break

            if args.stats and count % 50 == 0:
                print(c(f"\n  --- stats after {count} pkts ---", DIM))
                for k, v in sorted(stats.items(), key=lambda x: -x[1]):
                    print(c(f"  {k:>10}: {v}", DIM))
                print()

    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
        if out:
            out.close()

    print(c(f"\n[*] Captured {count} packets.", GREEN))
    for k, v in sorted(stats.items(), key=lambda x: -x[1]):
        print(c(f"    {k:>10}: {v}", DIM))


def main():
    p = argparse.ArgumentParser(
        description="packetsniffer — raw socket sniffer with hand-parsed headers",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--filter", choices=["all", "tcp", "udp", "icmp", "ip"],
                   default="all", help="protocol filter (default: all)")
    p.add_argument("--host", help="only show traffic to/from this IP")
    p.add_argument("--port", type=int, help="only show traffic on this port")
    p.add_argument("--count", type=int, help="stop after N packets")
    p.add_argument("--hex", action="store_true", help="hex dump payloads")
    p.add_argument("--save", metavar="FILE", help="write capture to file")
    p.add_argument("--dns", action="store_true", help="only DNS, decoded")
    p.add_argument("--http", action="store_true", help="only HTTP, show method+path")
    p.add_argument("--stats", action="store_true", help="live protocol counter")
    p.add_argument("--promisc", choices=["on", "off"], default="on",
                   help="promiscuous mode (default: on)")
    p.add_argument("--list", action="store_true", help="list interfaces and exit")
    args = p.parse_args()

    if args.list:
        list_interfaces()
        return

    sniff(args)


if __name__ == "__main__":
    main()