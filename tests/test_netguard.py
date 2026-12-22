import pytest
from scapy.all import Ether, IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, Raw
from core.config import CFG
CFG["DB_PATH"] = ":memory:"
import app as ng
from core.decoder import decode
from core.detector import Detector
from core.portcheck import check_ports

M = "08:00:27:aa:bb:cc"
M2 = "08:00:27:11:22:33"

def pkt(layer, src="192.168.1.5", dst="192.168.1.1", mac=M, t=1000.0):
    p = Ether(src=mac, dst=M2) / IP(src=src, dst=dst) / layer
    p.time = t
    return decode(p)

def arp(ip, mac, t=1000.0):
    p = Ether(src=mac) / ARP(op=2, psrc=ip, hwsrc=mac, pdst="192.168.1.9")
    p.time = t
    return decode(p)

def run(packets):
    d = Detector(CFG)
    return [a for p in packets for a in d.check(p)]

@pytest.fixture
def client():
    c = ng.app.test_client()
    c.post("/api/reset")
    return c

# decoder
def test_decode_http():
    p = pkt(TCP(dport=80, flags="PA") / Raw(b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n"))
    assert p["proto"] == "HTTP" and p["http_host"] == "a.com"

def test_decode_dns():
    p = pkt(UDP(dport=53) / DNS(qd=DNSQR(qname="example.com")))
    assert p["proto"] == "DNS" and p["dns_query"] == "example.com"

# detector
def test_port_scan():
    a = run(pkt(TCP(dport=i, flags="S")) for i in range(1, 16))
    assert [x["type"] for x in a] == ["Port scan"]

def test_below_port_scan_threshold():
    assert run(pkt(TCP(dport=i, flags="S")) for i in range(1, 15)) == []

def test_icmp_flood():
    a = run(pkt(ICMP(type=8), t=1000 + i * 0.01) for i in range(50))
    assert [x["type"] for x in a] == ["ICMP flood"]

def test_arp_spoof():
    a = run([arp("192.168.1.1", M), arp("192.168.1.1", M2)])
    assert a[0]["severity"] == "High"

def test_long_dns():
    a = run([pkt(UDP(dport=53) / DNS(qd=DNSQR(qname="a" * 60 + ".com")))])
    assert a[0]["severity"] == "Low"

# false positives
def test_normal_browsing_is_not_a_port_scan():
    a = run(pkt(TCP(dport=443, flags="S"), dst=f"93.184.216.{i}") for i in range(1, 16))
    assert a == []

def test_unconfigured_host_not_listed(client):
    ng.process(pkt(UDP(sport=68, dport=67), src="0.0.0.0", dst="255.255.255.255"))
    assert client.get("/api/devices").get_json() == []

# API
def test_port_check_refuses_public_ip():
    with pytest.raises(ValueError):
        check_ports("8.8.8.8")

def test_reset_needs_authentication(client):
    r = client.post("/api/reset", environ_base={"REMOTE_ADDR": "192.168.1.50"})
    assert r.status_code in (401, 403)
