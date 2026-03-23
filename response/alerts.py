import smtplib
from email.mime.text import MIMEText
import requests
import subprocess
import platform
from database.manager import DatabaseManager

class AlertManager:
    def __init__(self, db_manager, smtp_config=None, discord_webhook=None, slack_webhook=None):
        self.db = db_manager
        self.smtp_config = smtp_config
        self.discord_webhook = discord_webhook
        self.slack_webhook = slack_webhook

    def send_email_alert(self, subject, message, to_email):
        if not self.smtp_config:
            return
        msg = MIMEText(message)
        msg['Subject'] = subject
        msg['From'] = self.smtp_config['from']
        msg['To'] = to_email

        try:
            server = smtplib.SMTP(self.smtp_config['server'], self.smtp_config['port'])
            server.starttls()
            server.login(self.smtp_config['user'], self.smtp_config['pass'])
            server.sendmail(self.smtp_config['from'], to_email, msg.as_string())
            server.quit()
        except Exception as e:
            print(f"Email send failed: {e}")

    def send_discord_alert(self, message):
        if not self.discord_webhook:
            return
        data = {"content": message}
        try:
            requests.post(self.discord_webhook, json=data)
        except Exception as e:
            print(f"Discord send failed: {e}")

    def send_slack_alert(self, message):
        if not self.slack_webhook:
            return
        data = {"text": message}
        try:
            requests.post(self.slack_webhook, json=data)
        except Exception as e:
            print(f"Slack send failed: {e}")

    def alert_critical_anomaly(self, alert_type, message):
        """Send alerts for critical anomalies"""
        self.send_email_alert(f"NDR Alert: {alert_type}", message, "admin@example.com")
        self.send_discord_alert(f"🚨 {alert_type}: {message}")
        self.send_slack_alert(f"🚨 {alert_type}: {message}")

class FirewallManager:
    def __init__(self):
        self.os = platform.system()

    def block_ip(self, ip):
        """Cross-platform IP blocking"""
        if self.os == "Windows":
            cmd = f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}'
        elif self.os == "Linux":
            cmd = f'sudo iptables -A INPUT -s {ip} -j DROP'
        elif self.os == "Darwin":  # macOS
            cmd = f'sudo pfctl -t blocked -T add {ip}'
        else:
            raise NotImplementedError("Unsupported OS")

        try:
            subprocess.run(cmd, shell=True, check=True, capture_output=True)
            return True
        except subprocess.CalledProcessError:
            return False

    def unblock_ip(self, ip):
        """Cross-platform IP unblocking"""
        if self.os == "Windows":
            cmd = f'netsh advfirewall firewall delete rule name="Block {ip}"'
        elif self.os == "Linux":
            cmd = f'sudo iptables -D INPUT -s {ip} -j DROP'
        elif self.os == "Darwin":
            cmd = f'sudo pfctl -t blocked -T delete {ip}'
        else:
            raise NotImplementedError("Unsupported OS")

        try:
            subprocess.run(cmd, shell=True, check=True, capture_output=True)
            return True
        except subprocess.CalledProcessError:
            return False