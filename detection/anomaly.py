from sklearn.ensemble import IsolationForest
import numpy as np
from database.manager import DatabaseManager
from utils.helpers import get_vendor_from_mac, guess_os_from_ttl
import time

class AnomalyDetector:
    def __init__(self, db_manager):
        self.db = db_manager
        self.isolation_forest = IsolationForest(contamination=0.1, random_state=42)

    def fingerprint_device(self, ip, mac, ttl=None, open_ports=None):
        """Create device fingerprint"""
        vendor = get_vendor_from_mac(mac)
        os_guess = guess_os_from_ttl(ttl) if ttl else "Unknown"
        fingerprint = {
            'vendor': vendor,
            'os_guess': os_guess,
            'open_ports': open_ports or [],
            'ttl': ttl
        }
        self.db.add_device(ip, mac, vendor=vendor, os_guess=os_guess, fingerprint=str(fingerprint))
        return fingerprint

    def detect_ip_change(self, mac, new_ip):
        """Detect if IP changed for a MAC"""
        devices = self.db.get_devices()
        for device in devices:
            if device[2] == mac:  # mac column
                old_ip = device[1]  # ip column
                if old_ip and old_ip != new_ip:
                    self.db.log_alert('ip_change', f"IP changed for {mac}: {old_ip} -> {new_ip}", 'high')
                    return True
        return False

    def detect_new_ports(self, mac, new_ports):
        """Detect new open ports"""
        devices = self.db.get_devices()
        for device in devices:
            if device[2] == mac:
                old_fingerprint = device[6]  # fingerprint column
                if old_fingerprint:
                    import json
                    try:
                        old_data = json.loads(old_fingerprint)
                        old_ports = set(old_data.get('open_ports', []))
                        new_ports_set = set(new_ports)
                        if new_ports_set - old_ports:
                            self.db.log_alert('new_ports', f"New ports on {mac}: {list(new_ports_set - old_ports)}", 'medium')
                            return True
                    except:
                        pass
        return False

    def train_anomaly_model(self):
        """Train Isolation Forest on device behavior"""
        events = self.db.get_events(1000)  # Last 1000 events
        if len(events) < 10:
            return

        # Simple features: time since last seen, event frequency
        features = []
        for event in events:
            # Dummy features for demo
            features.append([time.time() - time.mktime(time.strptime(event[1], '%Y-%m-%dT%H:%M:%S.%f')), 1])

        if features:
            self.isolation_forest.fit(features)

    def detect_anomalies(self, device_data):
        """Use ML to detect anomalies"""
        # Dummy prediction
        score = self.isolation_forest.decision_function([device_data])[0]
        if score < -0.5:  # Anomaly threshold
            self.db.log_alert('behavior_anomaly', f"Anomalous behavior detected for {device_data}", 'high')
            return True
        return False

    def rule_based_anomaly(self, ip, mac, ports):
        """Rule-based detection"""
        suspicious_ports = [23, 445, 3389]  # Telnet, SMB, RDP
        if any(port in suspicious_ports for port in ports):
            self.db.log_alert('suspicious_ports', f"Suspicious ports open on {ip}: {ports}", 'high')
            return True
        return False