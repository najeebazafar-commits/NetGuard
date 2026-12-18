PORTS = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
         80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 143: "IMAP", 161: "SNMP", 443: "HTTPS",
         445: "SMB", 993: "IMAPS", 995: "POP3S", 1900: "SSDP", 3306: "MySQL", 3389: "RDP",
         5000: "NetGuard", 5353: "mDNS", 5355: "LLMNR", 8080: "HTTP-alt"}

OUI = {"08:00:27": "Oracle VirtualBox", "0a:00:27": "VirtualBox host adapter", "00:15:5d": "Microsoft Hyper-V / WSL",
       "00:50:56": "VMware", "00:0c:29": "VMware", "52:54:00": "QEMU / KVM", "00:16:3e": "Xen",
       "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "00:00:0c": "Cisco", "00:e0:4c": "Realtek",
       "00:00:00": "Loopback"}

TCP_FLAGS = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST", "P": "PSH", "U": "URG", "E": "ECE", "C": "CWR"}

ICMP_TYPES = {0: "Echo reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo request", 11: "Time exceeded"}

MITIGATION = {
    "Port scan": "Close unused ports and enable a host firewall (e.g. ufw) to drop unsolicited SYNs.",
    "ICMP flood": "Rate-limit ICMP echo requests on the router or firewall.",
    "ARP spoofing": "Use a static ARP entry for the gateway or enable Dynamic ARP Inspection on the switch.",
    "Suspicious DNS": "Inspect the host for malware and block unknown domains at the DNS resolver.",
}

FACTS = [
    "ARP has no authentication, so any host can claim any IP address. That is why ARP spoofing works.",
    "A TTL of 64 usually means Linux, Android or macOS; 128 usually means Windows; 255 often means a router.",
    "Every router a packet crosses lowers its TTL by 1. Traceroute uses this to map the path.",
    "TCP needs a three-way handshake (SYN, SYN-ACK, ACK) before any data is sent. UDP sends straight away.",
    "A SYN port scan never completes the handshake, which is why it is also called a half-open scan.",
    "DNS normally uses UDP port 53, but switches to TCP for large answers and zone transfers.",
    "The first 3 bytes of a MAC address (the OUI) identify the manufacturer of the network card.",
    "If the second hex digit of a MAC is 2, 6, A or E, the address is randomised. Phones do this for privacy.",
    "An Ethernet frame carries at most 1500 bytes of payload. This limit is called the MTU.",
    "HTTP sends everything in plain text on port 80. HTTPS on port 443 encrypts it with TLS.",
    "ICMP has no ports. Ping uses ICMP type 8 (echo request) and type 0 (echo reply).",
    "The broadcast MAC address is ff:ff:ff:ff:ff:ff. ARP requests are sent to it so every host hears them.",
    "Port numbers below 1024 are well-known ports and need root rights to listen on in Linux.",
    "Very long, random-looking domain names can be a sign of DNS tunnelling or malware.",
]


def service_name(sport, dport):
    for port in (dport, sport):
        if port in PORTS:
            return PORTS[port]
    return None


def vendor(mac):
    if not mac:
        return "-"
    mac = mac.lower()
    if mac[:8] in OUI:
        return OUI[mac[:8]]
    if len(mac) > 1 and mac[1] in "26ae":
        return "Randomised (private) MAC"
    return "Unknown vendor"


def os_guess(ttl):
    if not ttl:
        return None, None
    for start, name in ((64, "Linux / Android / macOS"), (128, "Windows"), (255, "Router / network device")):
        if ttl <= start:
            return name, start - ttl
    return "Unknown", None


def flag_names(flags):
    return "+".join(TCP_FLAGS.get(f, f) for f in flags or "")
