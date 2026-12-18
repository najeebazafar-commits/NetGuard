import time


def _pkt(t, **kw):
    p = {"time": t, "length": 60, "layers": ["Ethernet", "IPv4"], "proto": "OTHER",
         "src_mac": None, "dst_mac": None, "src_ip": None, "dst_ip": None,
         "sport": None, "dport": None, "tcp_flags": None, "icmp_type": None,
         "arp_op": None, "arp_psrc": None, "arp_hwsrc": None,
         "dns_query": None, "http_host": None, "ttl": 64}
    p.update(kw)
    return p


def simulated_packets():
    t = time.time()
    pk = []
    for i in range(10):
        pk.append(_pkt(t + i * 0.1, proto="HTTP", layers=["Ethernet", "IPv4", "TCP", "HTTP"], length=540,
                       src_mac="08:00:27:10:10:10", dst_mac="08:00:27:20:20:20",
                       src_ip="192.168.56.10", dst_ip="192.168.56.20", sport=40000 + i, dport=80,
                       tcp_flags="PA", http_host="192.168.56.20"))
        pk.append(_pkt(t + i * 0.1 + 0.05, proto="DNS", layers=["Ethernet", "IPv4", "UDP", "DNS"], length=80,
                       src_mac="08:00:27:10:10:10", dst_mac="08:00:27:02:02:02",
                       src_ip="192.168.56.10", dst_ip="8.8.8.8", sport=40100 + i, dport=53, ttl=64,
                       dns_query="www.namal.edu.pk"))
    for port in range(20, 45):
        pk.append(_pkt(t + 1 + port * 0.01, proto="TCP", layers=["Ethernet", "IPv4", "TCP"], src_mac="08:00:27:66:66:66",
                       dst_mac="08:00:27:20:20:20",
                       src_ip="192.168.56.66", dst_ip="192.168.56.20", sport=55555, dport=port, tcp_flags="S"))
    for i in range(70):
        pk.append(_pkt(t + 2 + i * 0.02, proto="ICMP", layers=["Ethernet", "IPv4", "ICMP"], length=98,
                       src_mac="08:00:27:66:66:66", dst_mac="08:00:27:10:10:10",
                       src_ip="192.168.56.66", dst_ip="192.168.56.10", icmp_type=8))
    pk.append(_pkt(t + 4, proto="ARP", layers=["Ethernet", "ARP"], src_mac="08:00:27:aa:aa:01",
                   dst_mac="08:00:27:10:10:10", arp_op=2, arp_psrc="192.168.56.1", arp_hwsrc="08:00:27:aa:aa:01",
                   src_ip="192.168.56.1", dst_ip="192.168.56.10"))
    pk.append(_pkt(t + 4.5, proto="ARP", layers=["Ethernet", "ARP"], src_mac="08:00:27:66:66:66",
                   dst_mac="08:00:27:10:10:10", arp_op=2, arp_psrc="192.168.56.1", arp_hwsrc="08:00:27:66:66:66",
                   src_ip="192.168.56.1", dst_ip="192.168.56.10"))
    for i in range(35):
        pk.append(_pkt(t + 5 + i * 0.05, proto="DNS", layers=["Ethernet", "IPv4", "UDP", "DNS"],
                       src_ip="192.168.56.10", dst_ip="192.168.56.2", sport=50000 + i, dport=53,
                       dns_query=f"host{i}.example.com"))
    pk.append(_pkt(t + 7, proto="DNS", layers=["Ethernet", "IPv4", "UDP", "DNS"],
                   src_ip="192.168.56.11", dst_ip="192.168.56.2", sport=51000, dport=53,
                   dns_query="x7f9qk2mzl4p8wv0tr5ybn3c6hd1ga.evil-test.com"))
    return pk
