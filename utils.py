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