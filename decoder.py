from scapy.all import Ether, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, Raw

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"HTTP/")


def decode(pkt):
    p = {
        "time": float(pkt.time),
        "length": len(pkt),
        "layers": [],
        "proto": "OTHER",
        "src_mac": None, "dst_mac": None,
        "src_ip": None, "dst_ip": None,
        "sport": None, "dport": None,
        "tcp_flags": None, "icmp_type": None,
        "arp_op": None, "arp_psrc": None, "arp_hwsrc": None,
        "dns_query": None, "http_host": None, "ttl": None,
    }
    if pkt.haslayer(Ether):
        p["layers"].append("Ethernet")
        p["src_mac"], p["dst_mac"] = pkt[Ether].src, pkt[Ether].dst
    if pkt.haslayer(ARP):
        a = pkt[ARP]
        p["layers"].append("ARP")
        p["proto"] = "ARP"
        p["arp_op"], p["arp_psrc"], p["arp_hwsrc"] = int(a.op), a.psrc, a.hwsrc
        p["src_ip"], p["dst_ip"] = a.psrc, a.pdst
        return p
    if pkt.haslayer(IP):
        ip = pkt[IP]
        p["layers"].append("IPv4")
        p["src_ip"], p["dst_ip"], p["ttl"] = ip.src, ip.dst, ip.ttl
    if pkt.haslayer(TCP):
        t = pkt[TCP]
        p["layers"].append("TCP")
        p["proto"] = "TCP"
        p["sport"], p["dport"], p["tcp_flags"] = int(t.sport), int(t.dport), str(t.flags)
        if pkt.haslayer(Raw):
            data = bytes(pkt[Raw].load)
            if data.startswith(HTTP_METHODS):
                p["layers"].append("HTTP")
                p["proto"] = "HTTP"
                for line in data.split(b"\r\n"):
                    if line.lower().startswith(b"host:"):
                        p["http_host"] = line[5:].strip().decode(errors="ignore")
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        p["layers"].append("UDP")
        p["proto"] = "UDP"
        p["sport"], p["dport"] = int(u.sport), int(u.dport)
    elif pkt.haslayer(ICMP):
        p["layers"].append("ICMP")
        p["proto"] = "ICMP"
        p["icmp_type"] = int(pkt[ICMP].type)
    if pkt.haslayer(DNS):
        p["layers"].append("DNS")
        p["proto"] = "DNS"
        d = pkt[DNS]
        if d.qr == 0 and pkt.haslayer(DNSQR):
            p["dns_query"] = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
    return p
