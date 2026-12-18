import socket


def arp_scan(subnet, iface=None, timeout=2):
    from scapy.all import ARP, Ether, srp
    ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
                 timeout=timeout, iface=iface, verbose=False)
    found = []
    for _, r in ans:
        try:
            host = socket.gethostbyaddr(r.psrc)[0]
        except Exception:
            host = ""
        found.append({"ip": r.psrc, "mac": r.hwsrc, "hostname": host})
    return found
