# NetGuard – Intelligent Network Security & Monitoring Platform

CSC-251 Computer Networks semester project, Namal University.

NetGuard captures live traffic, decodes each packet layer by layer, discovers devices with ARP,
measures traffic per host and per protocol, checks open ports, detects four attacks
(port scan, ARP spoofing, ICMP flood, suspicious DNS) and shows everything on a live web dashboard.

## Files

| File | Module | What it does |
|---|---|---|
| `decoder.py` | 1. Packet capture and protocol analyser | Decodes Ethernet, ARP, IPv4, TCP, UDP, ICMP, DNS and HTTP with Scapy |
| `discovery.py` | 2. Device discovery | ARP scan of a subnet: IP, MAC, hostname |
| `monitor.py` | 3. Traffic monitor | Packets/bytes per protocol and per host, packets per second |
| `portcheck.py` | 4. Port and service checker | TCP connect check of common ports (private/loopback IPs only) |
| `detector.py` | 5. Threat detection engine | Four rule-based detectors with time windows and thresholds |
| `storage.py` | 6. Alerts and logging | SQLite database for alerts and devices (`netguard.db`) |
| `app.py`, `templates/index.html` | 7. Web dashboard | Flask backend, Chart.js dashboard refreshed every 2 s |
| `config.py` | – | Detection thresholds |
| `selftest.py` | – | Simulated attack packets for an offline demo |

## 1. Install (Ubuntu VM)

```bash
sudo apt update
sudo apt install -y python3-scapy python3-flask nmap hping3 dnsutils tshark
```

## 2. Run

Find your interface name:

```bash
ip a
```

Start NetGuard (root is needed to capture packets). This captures on the VM's network card and on loopback:

```bash
cd netguard
sudo python3 app.py --iface enp0s3,lo
```

Open http://127.0.0.1:5000 in Firefox inside the VM.

Dashboard only, without capture (for a quick demo): `python3 app.py --no-capture`

## 3. Tests (run in a second terminal)

| Test | Command | Expected result |
|---|---|---|
| Packet decoding | `ping -c 4 google.com` and `curl http://example.com` | ICMP, DNS and HTTP rows in the live decoder; compare with Wireshark |
| Device discovery | Dashboard → subnet `10.0.2.0/24` → Scan | Gateway and VirtualBox hosts listed with IP and MAC |
| Port checker | Dashboard → host `127.0.0.1` → Check | Port 5000 open (NetGuard itself) |
| Port scan | `sudo nmap -sS -p 1-200 127.0.0.1` | High "Port scan" alert |
| ICMP flood | `sudo ping -f -c 500 127.0.0.1` | Medium "ICMP flood" alert |
| DNS flood | `for i in $(seq 1 40); do dig +short test$i.example.com >/dev/null; done` | Medium "Suspicious DNS" alert |
| Random domain | `dig $(head -c 30 /dev/urandom \| base32 \| tr -d '=' \| tr 'A-Z' 'a-z').example.com` | Low "Suspicious DNS" alert |
| ARP spoofing | Dashboard → "Run self-test" | High "ARP spoofing" alert (MAC of 192.168.56.1 changed) |
| False alarms | Browse normally for 2 minutes | No alerts |

All tests run only on the VM itself (loopback) or the VM's own NAT network.

## 4. Dashboard features

- Live status bar: capture interface, uptime and overall threat level (Normal, Guarded, Elevated, High)
- KPIs: packets, data volume, packet rate, bandwidth, devices, alerts
- Charts: packets per second, protocol distribution, OSI layer activity, top services, top talkers (sent and received)
- Threat panel: status of each of the four detectors
- Alerts with a recommended mitigation for each attack, exportable to CSV
- Devices with MAC vendor (from the OUI) and an operating-system guess from the TTL
- Packet inspector: click any packet to see it decoded layer by layer (OSI layers 2, 3, 4 and 7)
- Live insights and rotating networking facts
- Full summary download as JSON (left menu)

## 5. Thresholds (`config.py`)

| Attack | Rule |
|---|---|
| Port scan | ≥ 15 different ports get a SYN from one source within 10 s |
| ICMP flood | ≥ 50 echo requests from one source within 5 s |
| ARP spoofing | The MAC for a known IP changes, or one MAC claims ≥ 3 IPs |
| Suspicious DNS | ≥ 25 different domain names queried by one host within 10 s, or a domain longer than 50 characters, or a label of 20+ characters with high entropy |

The same alert type from the same source is raised at most once every 20 s.
