# NetGuard – Intelligent Network Security & Monitoring Platform

CSC-251 Computer Networks semester project, Namal University Mianwali (Fall 2026).

**Team:** Najeeba (NUM-BSCS-2024-61), Kashif Ali (NUM-BSCS-2024-29), Najia Nayab (NUM-BSCS-2024-62), Ahmed Ali (NUM-BSCS-2024-02)

NetGuard captures live traffic, decodes each packet layer by layer, discovers devices with ARP,
measures traffic per host and per protocol, checks open ports, detects four attacks
(port scan, ARP spoofing, ICMP flood, suspicious DNS) and shows everything on a live web dashboard.

## Project structure

```
NetGuard/
├── app.py                  # Entry point: Flask web server + live packet capture
├── core/                   # Core modules
│   ├── config.py           # Detection thresholds
│   ├── decoder.py          # Module 1: packet capture and protocol decoding (Scapy)
│   ├── discovery.py        # Module 2: ARP-based device discovery
│   ├── monitor.py          # Module 3: traffic statistics per host and protocol
│   ├── portcheck.py        # Module 4: port and service checker
│   ├── detector.py         # Module 5: threat detection engine (4 rules)
│   ├── storage.py          # Module 6: SQLite alert and device log
│   └── netinfo.py          # Port names, MAC vendors, TTL OS guess, tips, facts
├── templates/
│   └── index.html          # Module 7: web dashboard (Chart.js)
├── tests/
│   └── selftest.py         # Simulated attack packets for an offline demo
├── scripts/
│   └── demo_traffic.sh     # Generates normal traffic for testing
├── docs/screenshots/       # Dashboard screenshots
├── requirements.txt
└── README.md
```

## Tech stack

Python 3 · Scapy · Flask · SQLite · Chart.js · tested on Ubuntu 24.04 (WSL2)

## 1. Install (Ubuntu / WSL)

```bash
sudo apt update
sudo apt install -y python3-scapy python3-flask nmap hping3 dnsutils tshark
```

## 2. Run

Find your interface name:

```bash
ip a
```

Start NetGuard (root is needed to capture packets). This captures on the network card and on loopback:

```bash
cd netguard
sudo python3 app.py --iface eth0,lo
```

(Use `enp0s3` instead of `eth0` in a VirtualBox VM.) In a second terminal, run `./scripts/demo_traffic.sh` to generate normal traffic.

Open http://localhost:5000 in a browser.

Dashboard only, without capture (for a quick demo): `python3 app.py --no-capture`

## 3. Tests (run in a second terminal)

| Test | Command | Expected result |
|---|---|---|
| Packet decoding | `ping -c 4 google.com` and `curl http://example.com` | ICMP, DNS and HTTP rows in the live decoder; compare with Wireshark |
| Device discovery | Dashboard → your subnet (e.g. `172.22.192.0/24`) → Scan | Gateway and VirtualBox hosts listed with IP and MAC |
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

## 5. Thresholds (`core/config.py`)

| Attack | Rule |
|---|---|
| Port scan | ≥ 15 different ports get a SYN from one source within 10 s |
| ICMP flood | ≥ 50 echo requests from one source within 5 s |
| ARP spoofing | The MAC for a known IP changes, or one MAC claims ≥ 3 IPs |
| Suspicious DNS | ≥ 25 different domain names queried by one host within 10 s, or a domain longer than 50 characters, or a label of 20+ characters with high entropy |

The same alert type from the same source is raised at most once every 20 s.

## Ethics

NetGuard is for networks you own or are authorised to monitor. All attack tests in this project were run only against the team's own machine (loopback) inside an isolated WSL2 environment.
