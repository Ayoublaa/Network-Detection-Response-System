import ipaddress
import re
import hashlib

def validate_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def validate_cidr(cidr):
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False

def format_mac(mac):
    """Formate un MAC en majuscules avec séparateurs : 00:11:22:33:44:55"""
    if not isinstance(mac, str):
        return ""

    cleaned = mac.strip().lower().replace("-", ":").replace("." , ":")
    parts = cleaned.split(":")
    if len(parts) == 6 and all(len(p) == 2 for p in parts):
        return ":".join(p.upper() for p in parts)

    # Tenter de reconstruire si le format est différent
    chars = [c for c in cleaned if c.isalnum()]
    if len(chars) == 12:
        return ":".join("".join(chars[i:i+2]).upper() for i in range(0, 12, 2))

    return mac.upper()

def get_vendor_from_mac(mac):
    """Lookup vendor from MAC OUI (simplified, in real app use a database)"""
    oui = mac[:8].upper()
    vendors = {
        "00:50:56": "VMware",
        "08:00:27": "VirtualBox",
        "00:0C:29": "VMware",
        "BC:09:1B": "Example Vendor",  # Add more as needed
    }
    return vendors.get(oui, "Unknown")

def guess_os_from_ttl(ttl):
    """Guess OS from TTL"""
    if ttl <= 64:
        return "Linux/Unix"
    elif ttl <= 128:
        return "Windows"
    else:
        return "Unknown"

def hash_log_entry(entry):
    """Create hash for log integrity"""
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()

import json  # For hash_log_entry