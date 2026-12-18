import threading
import time
from collections import Counter, deque

from core.netinfo import ICMP_TYPES, flag_names, os_guess, service_name, vendor


class TrafficMonitor:
    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        self.start = time.time()
        self.packets = 0
        self.bytes = 0
        self.proto = Counter()
        self.sent = Counter()
        self.recv = Counter()
        self.services = Counter()
        self.osi = Counter()
        self.pps = Counter()
        self.bps = Counter()
        self.ttl = {}
        self.recent = deque(maxlen=40)
        self.seq = 0

    def update(self, p):
        with self.lock:
            self.packets += 1
            self.bytes += p["length"]
            self.proto[p["proto"]] += 1
            if p.get("src_ip"):
                self.sent[p["src_ip"]] += p["length"]
                if p.get("ttl"):
                    self.ttl[p["src_ip"]] = p["ttl"]
            if p.get("dst_ip"):
                self.recv[p["dst_ip"]] += p["length"]
            svc = service_name(p.get("sport"), p.get("dport"))
            flags = p.get("tcp_flags") or ""
            if svc and flags != "S" and "R" not in flags:
                self.services[svc] += 1
            layers = p["layers"]
            if "Ethernet" in layers or "ARP" in layers:
                self.osi["L2 Data link"] += 1
            if "IPv4" in layers:
                self.osi["L3 Network"] += 1
            if "TCP" in layers or "UDP" in layers:
                self.osi["L4 Transport"] += 1
            if "DNS" in layers or "HTTP" in layers:
                self.osi["L7 Application"] += 1
            sec = int(p["time"])
            self.pps[sec] += 1
            self.bps[sec] += p["length"]
            if len(self.pps) > 120:
                for old in sorted(self.pps)[:-120]:
                    del self.pps[old]
                    self.bps.pop(old, None)
            self.seq += 1
            self.recent.appendleft({
                "id": self.seq,
                "time": time.strftime("%H:%M:%S", time.localtime(p["time"])),
                "src": p.get("src_ip") or p.get("src_mac") or "-",
                "dst": p.get("dst_ip") or p.get("dst_mac") or "-",
                "proto": p["proto"],
                "service": svc or "",
                "info": self._info(p),
                "length": p["length"],
                "detail": self._detail(p, svc),
            })

    def _info(self, p):
        if p["proto"] == "ARP":
            if p["arp_op"] == 1:
                return f"Who has {p['dst_ip']}? Tell {p['arp_psrc']}"
            return f"{p['arp_psrc']} is at {p['arp_hwsrc']}"
        if p.get("dns_query"):
            return f"Standard query {p['dns_query']}"
        if p.get("http_host"):
            return f"HTTP request to {p['http_host']}"
        if p.get("tcp_flags"):
            return f"{p['sport']} \u2192 {p['dport']} [{flag_names(p['tcp_flags'])}]"
        if p.get("icmp_type") is not None:
            return ICMP_TYPES.get(p["icmp_type"], f"ICMP type {p['icmp_type']}")
        if p.get("dport"):
            return f"{p['sport']} \u2192 {p['dport']}"
        return ""

    def _detail(self, p, svc):
        d = []
        if p.get("src_mac"):
            d.append({"layer": "Ethernet II", "osi": "Layer 2 \u00b7 Data link", "fields": {
                "Source MAC": f"{p['src_mac']} ({vendor(p['src_mac'])})",
                "Destination MAC": p["dst_mac"] + (" (broadcast)" if p["dst_mac"] == "ff:ff:ff:ff:ff:ff" else "")}})
        if p["proto"] == "ARP":
            d.append({"layer": "ARP", "osi": "Layer 2/3 \u00b7 Address resolution", "fields": {
                "Operation": "Request (who-has)" if p["arp_op"] == 1 else "Reply (is-at)",
                "Sender IP": p["arp_psrc"], "Sender MAC": p["arp_hwsrc"], "Target IP": p["dst_ip"]}})
        if "IPv4" in p["layers"]:
            guess, hops = os_guess(p.get("ttl"))
            f = {"Source IP": p["src_ip"], "Destination IP": p["dst_ip"], "TTL": p.get("ttl")}
            if guess:
                f["Sender OS (TTL guess)"] = guess
                f["Estimated hops away"] = hops
            d.append({"layer": "IPv4", "osi": "Layer 3 \u00b7 Network", "fields": f})
        if "TCP" in p["layers"]:
            d.append({"layer": "TCP", "osi": "Layer 4 \u00b7 Transport", "fields": {
                "Source port": p["sport"], "Destination port": f"{p['dport']}" + (f" ({svc})" if svc else ""),
                "Flags": f"{p['tcp_flags']} ({flag_names(p['tcp_flags'])})"}})
        if "UDP" in p["layers"]:
            d.append({"layer": "UDP", "osi": "Layer 4 \u00b7 Transport", "fields": {
                "Source port": p["sport"], "Destination port": f"{p['dport']}" + (f" ({svc})" if svc else "")}})
        if "ICMP" in p["layers"]:
            d.append({"layer": "ICMP", "osi": "Layer 3 \u00b7 Network control", "fields": {
                "Type": f"{p['icmp_type']} ({ICMP_TYPES.get(p['icmp_type'], 'other')})"}})
        if p.get("dns_query"):
            d.append({"layer": "DNS", "osi": "Layer 7 \u00b7 Application", "fields": {"Query": p["dns_query"]}})
        if "HTTP" in p["layers"]:
            d.append({"layer": "HTTP", "osi": "Layer 7 \u00b7 Application", "fields": {"Host": p.get("http_host") or "-"}})
        return d

    def host_info(self, ip):
        with self.lock:
            guess, hops = os_guess(self.ttl.get(ip))
            return {"os": guess, "hops": hops, "sent": self.sent.get(ip, 0), "recv": self.recv.get(ip, 0)}

    def snapshot(self):
        with self.lock:
            now = int(time.time())
            secs = range(now - 59, now + 1)
            last5 = sum(self.bps.get(s, 0) for s in range(now - 5, now))
            top = (self.sent + self.recv).most_common(8)
            return {
                "packets": self.packets,
                "bytes": self.bytes,
                "uptime": int(time.time() - self.start),
                "rate": round(sum(self.pps.get(s, 0) for s in range(now - 5, now)) / 5, 1),
                "kbps": round(last5 * 8 / 5 / 1000, 1),
                "protocols": dict(self.proto),
                "services": self.services.most_common(8),
                "osi": {k: self.osi.get(k, 0) for k in ("L2 Data link", "L3 Network", "L4 Transport", "L7 Application")},
                "top_talkers": [[h, self.sent[h], self.recv[h]] for h, _ in top],
                "pps": [[s, self.pps.get(s, 0)] for s in secs],
                "recent": list(self.recent),
                "ttl": dict(self.ttl),
            }
