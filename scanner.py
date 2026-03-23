import json
import os
import socket
from scapy.all import ARP, Ether, srp, IPv6, ICMPv6ND_NS, ICMPv6ND_NA, sr1, sr, IP, TCP, UDP

def scan_network(ip_range="192.168.1.1/24", timeout=2):
    """Analyse le réseau local IPv4 et retourne une liste d'appareils avec IP/MAC."""
    devices = []
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    try:
        result = srp(packet, timeout=timeout, verbose=0)[0]
    except Exception as e:
        raise RuntimeError(f"Erreur lors du scan réseau : {e}")

    for sent, received in result:
        devices.append({'ip': received.psrc, 'mac': received.hwsrc})

    return devices


def scan_ipv6_network(ipv6_range="fe80::/64", timeout=2):
    """Analyse le réseau local IPv6 via NDP et retourne une liste d'appareils avec IPv6/MAC."""
    devices = []
    ns = IPv6(dst=ipv6_range) / ICMPv6ND_NS()
    try:
        result = sr1(ns, timeout=timeout, verbose=0)
        if result and ICMPv6ND_NA in result:
            devices.append({'ipv6': result[IPv6].src, 'mac': result[ICMPv6ND_NA].lladdr})
    except Exception as e:
        pass  # IPv6 peut échouer si pas configuré

    return devices


def scan_ports(ip, ports=[22, 80, 443, 3389], timeout=1):
    """Scan des ports ouverts sur une IP donnée."""
    open_ports = []
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            if result == 0:
                open_ports.append(port)
            sock.close()
        except:
            pass
    return open_ports


def block_ip_firewall(ip):
    """Ajoute une règle firewall Windows pour bloquer l'IP (nécessite admin)."""
    import subprocess
    try:
        cmd = f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}'
        subprocess.run(cmd, shell=True, check=True)
        return True
    except Exception as e:
        return False


def unblock_ip_firewall(ip):
    """Supprime la règle firewall pour l'IP."""
    import subprocess
    try:
        cmd = f'netsh advfirewall firewall delete rule name="Block {ip}"'
        subprocess.run(cmd, shell=True, check=True)
        return True
    except Exception as e:
        return False


def load_known_devices(file_path="known_devices.json"):
    """Charge les appareils connus (dictionnaire MAC->nom)."""
    if not os.path.exists(file_path):
        return {}

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data
            return {}
    except Exception:
        return {}


def load_known_ips(file_path="known_ips.json"):
    """Charge les adresses IP connues sous forme de liste."""
    if not os.path.exists(file_path):
        return []

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                return data
            return []
    except Exception:
        return []


def save_known_devices(devices, file_path="known_devices.json"):
    """Sauvegarde le dictionnaire des appareils connus."""
    try:
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(devices, f, ensure_ascii=False, indent=2)
    except Exception as e:
        raise RuntimeError(f"Impossible de sauvegarder known_devices : {e}")


def load_known_ips(file_path="known_ips.json"):
    """Charge la liste des adresses IP connues."""
    if not os.path.exists(file_path):
        return []

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                return data
            return []
    except Exception:
        return []


def save_known_ips(ips, file_path="known_ips.json"):
    """Sauvegarde la liste des adresses IP connues."""
    try:
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(ips, f, ensure_ascii=False, indent=2)
    except Exception as e:
        raise RuntimeError(f"Impossible de sauvegarder known_ips : {e}")


def load_blocked_ips(file_path="blocked_ips.json"):
    """Charge la liste des adresses IP bloquées."""
    if not os.path.exists(file_path):
        return []

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                return data
            return []
    except Exception:
        return []


def save_blocked_ips(ips, file_path="blocked_ips.json"):
    """Sauvegarde la liste des adresses IP bloquées."""
    try:
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(ips, f, ensure_ascii=False, indent=2)
    except Exception as e:
        raise RuntimeError(f"Impossible de sauvegarder blocked_ips : {e}")


def load_whitelist_cidr(file_path="whitelist_cidr.json"):
    """Charge la liste des sous-réseaux CIDR autorisés."""
    if not os.path.exists(file_path):
        return []

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                return data
            return []
    except Exception:
        return []


def save_whitelist_cidr(cidrs, file_path="whitelist_cidr.json"):
    """Sauvegarde la liste des sous-réseaux CIDR autorisés."""
    try:
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(cidrs, f, ensure_ascii=False, indent=2)
    except Exception as e:
        raise RuntimeError(f"Impossible de sauvegarder whitelist_cidr : {e}")


def is_ip_in_whitelist(ip_address, cidr_list):
    """Retourne True si l’adresse IP est dans l’un des CIDR de whitelist."""
    import ipaddress

    try:
        ip_obj = ipaddress.ip_address(ip_address)
    except Exception:
        return False

    for cidr in cidr_list:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if ip_obj in net:
                return True
        except Exception:
            continue

    return False


def is_ip_blocked(ip_address, blocked_ips):
    return ip_address in blocked_ips


