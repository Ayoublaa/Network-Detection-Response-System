import sqlite3
from datetime import datetime
import json

class DatabaseManager:
    def __init__(self, db_path="ndr.db"):
        self.db_path = db_path
        self.init_db()

    def init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            # Devices table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY,
                    ip TEXT,
                    mac TEXT UNIQUE,
                    ipv6 TEXT,
                    vendor TEXT,
                    os_guess TEXT,
                    fingerprint TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    status TEXT,
                    known INTEGER DEFAULT 0
                )
            ''')
            # Events table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY,
                    timestamp TEXT,
                    event_type TEXT,
                    ip TEXT,
                    mac TEXT,
                    details TEXT,
                    severity TEXT
                )
            ''')
            # Alerts table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY,
                    timestamp TEXT,
                    alert_type TEXT,
                    message TEXT,
                    severity TEXT,
                    resolved INTEGER DEFAULT 0
                )
            ''')
            conn.commit()

    def add_device(self, ip, mac, ipv6=None, vendor=None, os_guess=None, fingerprint=None, known=0):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            now = datetime.now().isoformat()
            cursor.execute('''
                INSERT OR REPLACE INTO devices (ip, mac, ipv6, vendor, os_guess, fingerprint, first_seen, last_seen, status, known)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
            ''', (ip, mac, ipv6, vendor, os_guess, fingerprint, now, now, known))
            conn.commit()

    def update_device_last_seen(self, mac):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            now = datetime.now().isoformat()
            cursor.execute('UPDATE devices SET last_seen = ? WHERE mac = ?', (now, mac))
            conn.commit()

    def get_devices(self):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM devices')
            return cursor.fetchall()

    def log_event(self, event_type, ip, mac, details, severity='low'):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            timestamp = datetime.now().isoformat()
            cursor.execute('INSERT INTO events (timestamp, event_type, ip, mac, details, severity) VALUES (?, ?, ?, ?, ?, ?)',
                           (timestamp, event_type, ip, mac, json.dumps(details), severity))
            conn.commit()

    def log_alert(self, alert_type, message, severity='medium'):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            timestamp = datetime.now().isoformat()
            cursor.execute('INSERT INTO alerts (timestamp, alert_type, message, severity) VALUES (?, ?, ?, ?)',
                           (timestamp, alert_type, message, severity))
            conn.commit()

    def get_events(self, limit=100):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM events ORDER BY timestamp DESC LIMIT ?', (limit,))
            return cursor.fetchall()

    def get_alerts(self, unresolved_only=True):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            if unresolved_only:
                cursor.execute('SELECT * FROM alerts WHERE resolved = 0 ORDER BY timestamp DESC')
            else:
                cursor.execute('SELECT * FROM alerts ORDER BY timestamp DESC')
            return cursor.fetchall()