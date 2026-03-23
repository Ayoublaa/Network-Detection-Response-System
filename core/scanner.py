import threading
import asyncio
from scapy.all import ARP, Ether, srp, IPv6, ICMPv6ND_NS, sr1, IP, TCP, sniff
from utils.helpers import validate_ip, validate_cidr
import socket
import time

class NetworkScanner:
    def __init__(self, db_manager):
        self.db = db_manager
        self.active_scans = {}

    def scan_network_arp(self, ip_range="192.168.1.1/24", timeout=2):
        """Active ARP scan"""
        if not validate_cidr(ip_range):
            raise ValueError("Invalid CIDR range")

        devices = []
        arp = ARP(pdst=ip_range)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp

        try:
            result = srp(packet, timeout=timeout, verbose=0)[0]
        except Exception as e:
            raise RuntimeError(f"Scan error: {e}")

        for sent, received in result:
            ip = received.psrc
            mac = received.hwsrc
            devices.append({'ip': ip, 'mac': mac})
            self.db.add_device(ip, mac)  # Update DB
            self.db.log_event('device_discovered', ip, mac, {'method': 'arp'})

        return devices

    def scan_network_ipv6(self, ipv6_range="fe80::/64", timeout=2):
        """Active IPv6 NDP scan"""
        devices = []
        ns = IPv6(dst=ipv6_range) / ICMPv6ND_NS()
        try:
            result = sr1(ns, timeout=timeout, verbose=0)
            if result and hasattr(result, 'lladdr'):
                ipv6 = result[IPv6].src
                mac = result.lladdr
                devices.append({'ipv6': ipv6, 'mac': mac})
                self.db.add_device(None, mac, ipv6=ipv6)
                self.db.log_event('device_discovered_ipv6', None, mac, {'ipv6': ipv6})
        except Exception:
            pass
        return devices

    def passive_sniff(self, interface=None, timeout=30):
        """Passive sniffing for ARP, DHCP, DNS"""
        def packet_handler(pkt):
            if pkt.haslayer(ARP):
                if pkt[ARP].op == 1:  # ARP request
                    ip = pkt[ARP].psrc
                    mac = pkt[ARP].hwsrc
                    self.db.add_device(ip, mac)
                    self.db.log_event('arp_request', ip, mac, {})
                elif pkt[ARP].op == 2:  # ARP reply
                    ip = pkt[ARP].psrc
                    mac = pkt[ARP].hwsrc
                    self.db.add_device(ip, mac)
                    self.db.log_event('arp_reply', ip, mac, {})

        sniff(iface=interface, prn=packet_handler, timeout=timeout, store=0)

    async def scan_ports_async(self, ip, ports=[22, 80, 443, 3389], timeout=1):
        """Async port scanning"""
        open_ports = []
        for port in ports:
            try:
                reader, writer = await asyncio.open_connection(ip, port)
                open_ports.append(port)
                writer.close()
                await writer.wait_closed()
            except:
                pass
        return open_ports

    def scan_ports_threaded(self, ip, ports=[22, 80, 443, 3389], timeout=1):
        """Threaded port scanning"""
        open_ports = []
        def check_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    open_ports.append(port)
                sock.close()
            except:
                pass

        threads = []
        for port in ports:
            t = threading.Thread(target=check_port, args=(port,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        return open_ports

    def classify_ports(self, open_ports):
        """Classify ports as safe/suspicious/critical"""
        classifications = {
            'safe': [80, 443],
            'suspicious': [22, 3389],
            'critical': [23, 445, 3389]  # Add more
        }
        result = {'safe': [], 'suspicious': [], 'critical': []}
        for port in open_ports:
            if port in classifications['critical']:
                result['critical'].append(port)
            elif port in classifications['suspicious']:
                result['suspicious'].append(port)
            else:
                result['safe'].append(port)
        return result