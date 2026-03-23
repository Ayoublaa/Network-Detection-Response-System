from flask import Flask, render_template, jsonify, request, session, redirect, url_for
from functools import wraps
from database.manager import DatabaseManager
from core.scanner import NetworkScanner
from detection.anomaly import AnomalyDetector
from response.alerts import AlertManager, FirewallManager
import threading
import time
import secrets

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # Clé secrète pour sessions

db = DatabaseManager()
scanner = NetworkScanner(db)
detector = AnomalyDetector(db)
alerter = AlertManager(db)
firewall = FirewallManager()

# Credentials (à garder sécurisé)
ADMIN_USER = "admin"
ADMIN_PASS = "AyoubLaafar2026!"  # À changer en production

# Global scan status
scan_status = {"running": False, "progress": 0}

# Décorateur pour protection
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = request.form.get('username')
        password = request.form.get('password')
        
        if user == ADMIN_USER and password == ADMIN_PASS:
            session['user'] = user
            session['authenticated'] = True
            return redirect(url_for('dashboard'))
        else:
            return render_template('login.html', error='Invalid credentials'), 401
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    return render_template('dashboard.html', user=session.get('user'))

@app.route('/api/devices')
@login_required
def api_devices():
    """Retourne tous les appareils"""
    devices = db.get_devices()
    result = []
    for d in devices:
        result.append({
            'id': d[0],
            'ip': d[1] or 'N/A',
            'mac': d[2] or 'N/A',
            'vendor': d[3] or 'Unknown',
            'os_guess': d[4] or 'Unknown',
            'status': d[8] or 'active',
            'last_seen': d[7] or 'Never',
            'ipv6': d[3] or '-',
            'fingerprint': d[6] or '{}'
        })
    return jsonify(result)

@app.route('/api/stats')
@login_required
def api_stats():
    """Retourne statistiques"""
    devices = db.get_devices()
    alerts = db.get_alerts()
    events = db.get_events(100)
    
    return jsonify({
        'total_devices': len(devices),
        'active_devices': len([d for d in devices if d[8] == 'active']),
        'critical_alerts': len([a for a in alerts if a[4] == 'critical']),
        'total_events': len(events)
    })

@app.route('/api/alerts')
@login_required
def api_alerts():
    """Retourne alertes non résolues"""
    alerts = db.get_alerts(unresolved_only=True)
    result = []
    for a in alerts:
        result.append({
            'id': a[0],
            'timestamp': a[1],
            'type': a[2],
            'message': a[3],
            'severity': a[4]
        })
    return jsonify(result)

@app.route('/api/events')
@login_required
def api_events():
    """Retourne événements récents"""
    events = db.get_events(50)
    result = []
    for e in events:
        result.append({
            'id': e[0],
            'timestamp': e[1],
            'type': e[2],
            'ip': e[3],
            'mac': e[4],
            'severity': e[6]
        })
    return jsonify(result)

@app.route('/api/scan', methods=['POST'])
@login_required
def api_scan():
    """Lance un scan réseau"""
    global scan_status
    
    if scan_status["running"]:
        return jsonify({'status': 'Scan already running'}), 400
    
    ip_range = request.json.get('range', '192.168.1.0/24')
    
    def run_scan():
        global scan_status
        scan_status["running"] = True
        scan_status["progress"] = 0
        try:
            devices = scanner.scan_network_arp(ip_range, timeout=2)
            scan_status["progress"] = 100
            time.sleep(1)
        finally:
            scan_status["running"] = False
    
    threading.Thread(target=run_scan, daemon=True).start()
    return jsonify({'status': 'Scan started', 'range': ip_range})

@app.route('/api/scan-status')
@login_required
def api_scan_status():
    """Retourne le statut du scan"""
    return jsonify(scan_status)

@app.route('/api/block', methods=['POST'])
@login_required
def api_block():
    """Bloque une IP"""
    ip = request.json.get('ip')
    try:
        if firewall.block_ip(ip):
            db.log_alert('ip_blocked', f"IP {ip} blocked via firewall", 'high')
            return jsonify({'status': 'IP Blocked', 'ip': ip})
    except Exception as e:
        return jsonify({'status': 'Error', 'message': str(e)}), 400
    return jsonify({'status': 'Failed'}), 400

@app.route('/api/unblock', methods=['POST'])
@login_required
def api_unblock():
    """Débloque une IP"""
    ip = request.json.get('ip')
    try:
        if firewall.unblock_ip(ip):
            db.log_alert('ip_unblocked', f"IP {ip} unblocked", 'normal')
            return jsonify({'status': 'IP Unblocked', 'ip': ip})
    except Exception as e:
        return jsonify({'status': 'Error', 'message': str(e)}), 400
    return jsonify({'status': 'Failed'}), 400

@app.route('/api/device/<mac>/ports', methods=['POST'])
@login_required
def api_scan_ports(mac):
    """Scan les ports d'un device"""
    devices = db.get_devices()
    ip = None
    for d in devices:
        if d[2] == mac:
            ip = d[1]
            break
    
    if not ip:
        return jsonify({'status': 'Device not found'}), 404
    
    def run_port_scan():
        ports = scanner.scan_ports_threaded(ip)
        classified = scanner.classify_ports(ports)
        detector.fingerprint_device(ip, mac, open_ports=ports)
        if any(classified.values()):
            detector.rule_based_anomaly(ip, mac, ports)
    
    threading.Thread(target=run_port_scan, daemon=True).start()
    return jsonify({'status': 'Port scan started', 'ip': ip})

# Error handling
@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Not found'}), 404

@app.errorhandler(500)
def internal_error(e):
    return jsonify({'error': 'Internal error'}), 500

if __name__ == '__main__':
    # En production, désactiver debug et utiliser WSGI
    app.run(debug=True, host='0.0.0.0', port=5000)
