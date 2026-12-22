import math
from collections import defaultdict, deque


def entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


class Detector:
    def __init__(self, cfg):
        self.cfg = cfg
        self.syn = defaultdict(deque)
        self.icmp = defaultdict(deque)
        self.dns = defaultdict(deque)
        self.ip_mac = {}
        self.mac_ips = defaultdict(set)
        self.last_alert = {}

    def _purge(self, q, now, window):
        while q and now - q[0][0] > window:
            q.popleft()

    def _alert(self, now, kind, severity, src, detail):
        key = (kind, src)
        if now - self.last_alert.get(key, -1e9) < self.cfg["ALERT_COOLDOWN"]:
            return None
        self.last_alert[key] = now
        return {"time": now, "type": kind, "severity": severity, "src": src, "detail": detail}

    def check(self, p):
        now = p["time"]
        out = []
        flags = p.get("tcp_flags") or ""
        if p["proto"] in ("TCP", "HTTP") and "S" in flags and "A" not in flags:
            q = self.syn[p["src_ip"]]
            q.append((now, p["dst_ip"], p["dport"]))
            self._purge(q, now, self.cfg["PORTSCAN_WINDOW"])
            ports = {(d, port) for _, d, port in q if d == p["dst_ip"]}
            if len(ports) >= self.cfg["PORTSCAN_PORTS"]:
                targets = sorted({d for d, _ in ports})
                out.append(self._alert(now, "Port scan", "High", p["src_ip"],
                    f"{len(ports)} ports probed on {', '.join(targets)} in {self.cfg['PORTSCAN_WINDOW']}s"))
        if p["proto"] == "ICMP" and p.get("icmp_type") == 8:
            q = self.icmp[p["src_ip"]]
            q.append((now,))
            self._purge(q, now, self.cfg["ICMP_WINDOW"])
            if len(q) >= self.cfg["ICMP_THRESHOLD"]:
                out.append(self._alert(now, "ICMP flood", "Medium", p["src_ip"],
                    f"{len(q)} echo requests in {self.cfg['ICMP_WINDOW']}s to {p['dst_ip']}"))
        if p["proto"] == "ARP" and p.get("arp_psrc") and p["arp_psrc"] != "0.0.0.0":
            ip, mac = p["arp_psrc"], p["arp_hwsrc"]
            old = self.ip_mac.get(ip)
            if old and old != mac:
                out.append(self._alert(now, "ARP spoofing", "High", ip,
                    f"MAC for {ip} changed from {old} to {mac}"))
            self.ip_mac[ip] = mac
            self.mac_ips[mac].add(ip)
            if len(self.mac_ips[mac]) >= self.cfg["ARP_MAX_IPS_PER_MAC"]:
                out.append(self._alert(now, "ARP spoofing", "Medium", mac,
                    f"MAC {mac} claims {len(self.mac_ips[mac])} IPs: {', '.join(sorted(self.mac_ips[mac]))}"))
        if p.get("dns_query"):
            name = p["dns_query"]
            q = self.dns[p["src_ip"]]
            q.append((now, name.lower()))
            self._purge(q, now, self.cfg["DNS_WINDOW"])
            unique = {n for _, n in q}
            if len(unique) >= self.cfg["DNS_THRESHOLD"]:
                out.append(self._alert(now, "Suspicious DNS", "Medium", p["src_ip"],
                    f"{len(unique)} different domains queried in {self.cfg['DNS_WINDOW']}s"))
            label = max(name.split("."), key=len)
            if len(name) > self.cfg["DNS_MAX_LEN"] or (
                    len(label) >= self.cfg["DNS_LABEL_MIN"] and entropy(label) > self.cfg["DNS_ENTROPY"]):
                out.append(self._alert(now, "Suspicious DNS", "Low", p["src_ip"],
                    f"Long or random-looking domain: {name[:80]}"))
        return [a for a in out if a]
