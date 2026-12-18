import ipaddress
import socket

COMMON_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
                110: "POP3", 143: "IMAP", 443: "HTTPS", 3306: "MySQL", 5000: "NetGuard/Flask", 8080: "HTTP-alt"}


def check_ports(host, timeout=0.5):
    ip = ipaddress.ip_address(socket.gethostbyname(host))
    if not (ip.is_private or ip.is_loopback):
        raise ValueError("Only private test-network or loopback addresses are allowed")
    result = []
    for port, name in COMMON_PORTS.items():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        state = "open" if s.connect_ex((str(ip), port)) == 0 else "closed"
        s.close()
        result.append({"port": port, "service": name, "state": state})
    return result
