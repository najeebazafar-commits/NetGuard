import argparse
import csv
import io
import ipaddress
import logging
import threading
import time

from flask import Flask, Response, jsonify, render_template, request

from core.config import CFG
from core.detector import Detector
from core.monitor import TrafficMonitor
from core.netinfo import FACTS, MITIGATION, os_guess, vendor
from core.storage import Storage
from tests import selftest

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
try:
    app.json.sort_keys = False
except AttributeError:
    pass
db = Storage(CFG["DB_PATH"])
detector = Detector(CFG)
monitor = TrafficMonitor()
state = {"ifaces": [], "capturing": False, "error": None}
seen_hosts = set()


def is_local(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private and not a.is_loopback
    except ValueError:
        return False


def process(p):
    monitor.update(p)
    if p["proto"] == "ARP" and p.get("arp_psrc") and p["arp_psrc"] != "0.0.0.0":
        key = (p["arp_psrc"], p["arp_hwsrc"])
        if key not in seen_hosts:
            seen_hosts.add(key)
            db.upsert_device(p["arp_psrc"], p["arp_hwsrc"], source="Passive (ARP)")
    elif p.get("src_ip") and p.get("src_mac") and is_local(p["src_ip"]) and p["src_ip"] != "0.0.0.0" and p["src_mac"] != "00:00:00:00:00:00":
        key = (p["src_ip"], p["src_mac"])
        if key not in seen_hosts:
            seen_hosts.add(key)
            db.upsert_device(p["src_ip"], p["src_mac"], source="Passive (IP)")
    for alert in detector.check(p):
        db.add_alert(alert)


def start_capture(ifaces, bpf):
    from scapy.all import sniff
    from core.decoder import decode

    def handle(pkt):
        try:
            process(decode(pkt))
        except Exception:
            pass

    def run():
        try:
            state["capturing"] = True
            sniff(iface=ifaces if len(ifaces) > 1 else ifaces[0], prn=handle, store=False, filter=bpf)
        except Exception as e:
            state["error"] = str(e)
        finally:
            state["capturing"] = False

    threading.Thread(target=run, daemon=True).start()


def threat_level():
    recent = db.alerts_since(time.time() - 600)
    if recent.get("High"):
        level = "High"
    elif recent.get("Medium"):
        level = "Elevated"
    elif recent.get("Low"):
        level = "Guarded"
    else:
        level = "Normal"
    return {"level": level, "counts": {k: recent.get(k, 0) for k in ("High", "Medium", "Low")}}


def insights(s):
    out = []
    if s["packets"]:
        name, count = max(s["protocols"].items(), key=lambda x: x[1])
        out.append(f"Most common protocol: {name} ({count * 100 // s['packets']}% of packets).")
        out.append(f"Average packet size: {s['bytes'] // s['packets']} bytes (Ethernet MTU is 1500).")
    if s["top_talkers"]:
        h = s["top_talkers"][0]
        out.append(f"Busiest host: {h[0]} with {(h[1] + h[2]) / 1024:.1f} KB of traffic.")
    if s["services"]:
        out.append(f"Most used service: {s['services'][0][0]} ({s['services'][0][1]} packets).")
    far = [(ip, t) for ip, t in s["ttl"].items() if not ipaddress.ip_address(ip).is_private]
    if far:
        ip, t = far[-1]
        guess, hops = os_guess(t)
        out.append(f"{ip} replied with TTL {t}: likely {guess}, about {hops} router hops away.")
    return out


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/stats")
def stats():
    s = monitor.snapshot()
    s["alert_counts"] = db.alert_counts()
    s["device_count"] = len(db.devices())
    s["capture"] = state
    s["threat"] = threat_level()
    s["insights"] = insights(s)
    s.pop("ttl")
    return jsonify(s)


@app.route("/api/facts")
def facts():
    return jsonify(FACTS)


@app.route("/api/alerts")
def alerts():
    rows = db.alerts()
    for a in rows:
        a["tip"] = MITIGATION.get(a["type"], "")
    return jsonify(rows)


@app.route("/api/devices")
def devices():
    rows = db.devices()
    for d in rows:
        d["vendor"] = vendor(d["mac"])
        d.update(monitor.host_info(d["ip"]))
    return jsonify(rows)


@app.route("/api/discover", methods=["POST"])
def discover():
    subnet = (request.get_json(silent=True) or {}).get("subnet", "")
    try:
        from core.discovery import arp_scan
        found = arp_scan(subnet, iface=state["ifaces"][0] if state["ifaces"] else None)
        for d in found:
            db.upsert_device(d["ip"], d["mac"], d["hostname"], source="Active (ARP scan)")
        return jsonify({"found": found})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/ports", methods=["POST"])
def ports():
    host = (request.get_json(silent=True) or {}).get("host", "")
    try:
        from core.portcheck import check_ports
        return jsonify({"host": host, "ports": check_ports(host)})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/selftest", methods=["POST"])
def run_selftest():
    pk = selftest.simulated_packets()
    for p in pk:
        process(p)
    return jsonify({"injected": len(pk)})


@app.route("/api/reset", methods=["POST"])
def reset():
    db.clear()
    monitor.reset()
    seen_hosts.clear()
    detector.__init__(CFG)
    return jsonify({"ok": True})


@app.route("/api/export/alerts.csv")
def export_alerts():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Time", "Type", "Severity", "Source", "Detail", "Recommended action"])
    for a in db.alerts(10000):
        w.writerow([a["time_str"], a["type"], a["severity"], a["src"], a["detail"], MITIGATION.get(a["type"], "")])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=netguard_alerts.csv"})


@app.route("/api/export/summary.json")
def export_summary():
    s = monitor.snapshot()
    s.pop("recent")
    data = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "interfaces": state["ifaces"],
            "statistics": s, "threat": threat_level(), "alert_counts": db.alert_counts(),
            "devices": devices().get_json(), "alerts": db.alerts(500)}
    return Response(jsonify(data).get_data(as_text=True), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=netguard_summary.json"})


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="NetGuard - network security and monitoring")
    ap.add_argument("--iface", default="", help="interface(s) to capture, e.g. eth0 or eth0,lo")
    ap.add_argument("--filter", default="", help="optional BPF filter")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--no-capture", action="store_true", help="dashboard and self-test only")
    a = ap.parse_args()
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    if not a.no_capture:
        state["ifaces"] = [i.strip() for i in a.iface.split(",") if i.strip()] or [None]
        start_capture(state["ifaces"], a.filter or "not tcp port %d" % a.port)
    print("=" * 56)
    print("  NetGuard - Network Security & Monitoring Platform")
    print("=" * 56)
    print(f"  Capture     : {'off' if a.no_capture else ', '.join(i or 'default' for i in state['ifaces'])}")
    print(f"  Dashboard   : http://localhost:{a.port}")
    print(f"  Database    : {CFG['DB_PATH']}")
    print("  Stop        : press Ctrl+C")
    print("=" * 56)
    app.run(host="127.0.0.1", port=a.port, debug=False, threaded=True)
