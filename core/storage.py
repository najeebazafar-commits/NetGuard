import sqlite3
import threading
import time


class Storage:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS alerts(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time REAL, type TEXT, severity TEXT, src TEXT, detail TEXT);
            CREATE TABLE IF NOT EXISTS devices(
                ip TEXT PRIMARY KEY, mac TEXT, hostname TEXT,
                first_seen REAL, last_seen REAL, source TEXT);
        """)
        self.db.commit()

    def add_alert(self, a):
        with self.lock:
            self.db.execute("INSERT INTO alerts(time,type,severity,src,detail) VALUES(?,?,?,?,?)",
                            (a["time"], a["type"], a["severity"], a["src"], a["detail"]))
            self.db.commit()

    def alerts(self, limit=100):
        with self.lock:
            rows = self.db.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r, time_str=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["time"]))) for r in rows]

    def alerts_since(self, t):
        with self.lock:
            rows = self.db.execute("SELECT severity, COUNT(*) c FROM alerts WHERE time >= ? GROUP BY severity", (t,)).fetchall()
        return {r["severity"]: r["c"] for r in rows}

    def alert_counts(self):
        with self.lock:
            rows = self.db.execute("SELECT type, COUNT(*) c FROM alerts GROUP BY type").fetchall()
        return {r["type"]: r["c"] for r in rows}

    def upsert_device(self, ip, mac, hostname="", source="passive"):
        now = time.time()
        with self.lock:
            cur = self.db.execute("SELECT hostname FROM devices WHERE ip=?", (ip,)).fetchone()
            if cur:
                self.db.execute("UPDATE devices SET mac=?, hostname=?, last_seen=?, source=? WHERE ip=?",
                                (mac, hostname or cur["hostname"], now, source, ip))
            else:
                self.db.execute("INSERT INTO devices VALUES(?,?,?,?,?,?)", (ip, mac, hostname, now, now, source))
            self.db.commit()

    def devices(self):
        with self.lock:
            rows = self.db.execute("SELECT * FROM devices ORDER BY ip").fetchall()
        return [dict(r, last_seen_str=time.strftime("%H:%M:%S", time.localtime(r["last_seen"]))) for r in rows]

    def clear(self):
        with self.lock:
            self.db.execute("DELETE FROM alerts")
            self.db.execute("DELETE FROM devices")
            self.db.commit()
