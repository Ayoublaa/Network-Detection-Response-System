import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from scanner import (
    scan_network,
    scan_ipv6_network,
    scan_ports,
    block_ip_firewall,
    unblock_ip_firewall,
    load_known_devices,
    load_known_ips,
    load_blocked_ips,
    load_whitelist_cidr,
    save_known_devices,
    save_known_ips,
    save_blocked_ips,
    save_whitelist_cidr,
    is_ip_in_whitelist,
    is_ip_blocked,
)
from utils import format_mac
import threading
import time
import json
import csv
from datetime import datetime

class NetworkScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("🔐 Détecteur de Connexions Réseau")
        self.root.geometry("900x550")
        self.root.configure(bg="#1e1e2f")

        self.known_devices = load_known_devices()
        self.known_ips = load_known_ips()
        self.blocked_ips = load_blocked_ips()
        self.whitelist_cidr = load_whitelist_cidr()
        self.scan_range = "192.168.1.1/24"

        self.scanned_devices = []
        self.scan_history = []
        self.alerted_macs = set()

        self.periodic_scan_interval = 10  # secondes
        self.tree = self.setup_ui()
        self.update_status_section()

        self.scan_network()

    def setup_ui(self):
        header = tk.Label(self.root, text="Appareils Connectés", font=("Helvetica", 18, "bold"), bg="#1e1e2f", fg="white")
        header.pack(pady=10)

        controls_frame = tk.Frame(self.root, bg="#1e1e2f")
        controls_frame.pack(pady=5)

        self.btn_refresh = tk.Button(controls_frame, text="🔄 Rafraîchir", command=self.scan_network, width=12)
        self.btn_refresh.grid(row=0, column=0, padx=4)

        self.btn_export_csv = tk.Button(controls_frame, text="Export CSV", command=lambda: self.export_devices("csv"), width=10)
        self.btn_export_csv.grid(row=0, column=1, padx=4)

        self.btn_export_json = tk.Button(controls_frame, text="Export JSON", command=lambda: self.export_devices("json"), width=10)
        self.btn_export_json.grid(row=0, column=2, padx=4)

        self.btn_export_txt = tk.Button(controls_frame, text="Export TXT", command=lambda: self.export_devices("txt"), width=10)
        self.btn_export_txt.grid(row=0, column=3, padx=4)

        self.btn_export_history = tk.Button(controls_frame, text="Export Historique", command=self.export_history, width=15)
        self.btn_export_history.grid(row=0, column=4, padx=4)

        self.btn_add_known = tk.Button(controls_frame, text="Ajouter connu", command=self.add_selected_known, width=12)
        self.btn_add_known.grid(row=1, column=0, pady=3)

        self.btn_remove_known = tk.Button(controls_frame, text="Supprimer connu", command=self.remove_selected_known, width=12)
        self.btn_remove_known.grid(row=1, column=1, pady=3)

        self.btn_block_ip = tk.Button(controls_frame, text="Bloquer IP", command=self.block_selected_ip, width=12)
        self.btn_block_ip.grid(row=1, column=2, pady=3)

        self.btn_unblock_ip = tk.Button(controls_frame, text="Débloquer IP", command=self.unblock_selected_ip, width=12)
        self.btn_unblock_ip.grid(row=1, column=3, pady=3)

        self.btn_scan_ipv6 = tk.Button(controls_frame, text="Scan IPv6", command=self.scan_ipv6, width=10)
        self.btn_scan_ipv6.grid(row=2, column=0, pady=3)

        self.btn_scan_ports = tk.Button(controls_frame, text="Scan Ports", command=self.scan_ports_selected, width=10)
        self.btn_scan_ports.grid(row=2, column=1, pady=3)

        self.btn_block_firewall = tk.Button(controls_frame, text="Bloquer Firewall", command=self.block_firewall_selected, width=15)
        self.btn_block_firewall.grid(row=2, column=2, pady=3)

        self.btn_unblock_firewall = tk.Button(controls_frame, text="Débloquer Firewall", command=self.unblock_firewall_selected, width=15)
        self.btn_unblock_firewall.grid(row=2, column=3, pady=3)

        cidr_frame = tk.Frame(self.root, bg="#1e1e2f")
        cidr_frame.pack(pady=4)

        tk.Label(cidr_frame, text="Whitelist CIDR (ex: 192.168.1.0/24)", font=("Helvetica", 10), bg="#1e1e2f", fg="white").grid(row=0, column=0, padx=4)
        self.cidr_entry = tk.Entry(cidr_frame, width=20)
        self.cidr_entry.grid(row=0, column=1, padx=4)
        tk.Button(cidr_frame, text="Ajouter CIDR", command=self.add_whitelist_cidr, width=12).grid(row=0, column=2, padx=2)
        tk.Button(cidr_frame, text="Retirer CIDR", command=self.remove_whitelist_cidr, width=12).grid(row=0, column=3, padx=2)

        scan_frame = tk.Frame(self.root, bg="#1e1e2f")
        scan_frame.pack(pady=4)

        tk.Label(scan_frame, text="Plage de scan (CIDR)", font=("Helvetica", 10), bg="#1e1e2f", fg="white").grid(row=0, column=0, padx=4)
        self.scan_entry = tk.Entry(scan_frame, width=22)
        self.scan_entry.insert(0, self.scan_range)
        self.scan_entry.grid(row=0, column=1, padx=4)
        tk.Button(scan_frame, text="Enregistrer plage", command=self.set_scan_range, width=14).grid(row=0, column=2, padx=2)
        tk.Button(scan_frame, text="Scan grand /16", command=self.scan_large_network, width=12).grid(row=0, column=3, padx=2)

        columns = ("IP", "MAC", "Statut", "Nom")
        tree = ttk.Treeview(self.root, columns=columns, show="headings", height=16)
        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=190 if col != "Nom" else 230)
        tree.pack(pady=10, fill="both", expand=True)

        tree.tag_configure("known", foreground="green")
        tree.tag_configure("unknown", foreground="red")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background="#292c36", foreground="white", fieldbackground="#292c36", font=("Helvetica", 11))
        style.configure("Treeview.Heading", font=("Helvetica", 12, "bold"), foreground="white", background="#3e3e3e")

        self.status_label = tk.Label(self.root, text="État: initialisation...", font=("Helvetica", 12), bg="#1e1e2f", fg="white")
        self.status_label.pack(pady=4)

        return tree

    def update_status_section(self):
        total = len(self.scanned_devices)
        known = 0
        blocked = 0
        for d in self.scanned_devices:
            mac = format_mac(d["mac"]).upper()
            ip = d["ip"]
            if ip in self.blocked_ips:
                blocked += 1
            if mac in self.known_devices or ip in self.known_ips:
                known += 1
        unknown = total - known
        self.status_label.config(text=f"Appareils totaux: {total} | Connus: {known} | Inconnus: {unknown} | Bloqués: {blocked} | Scan auto {self.periodic_scan_interval}s")

    def scan_network(self):
        threading.Thread(target=self._scan_network_thread, daemon=True).start()

    def _scan_network_thread(self):
        try:
            devices = scan_network(self.scan_range)
        except Exception as err:
            messagebox.showerror("Erreur Scan", f"Impossible d'effectuer le scan: {err}")
            return

        self.scanned_devices = devices
        self.scan_history.append({
            "timestamp": datetime.now().isoformat(),
            "devices": [dict(ip=d["ip"], mac=format_mac(d["mac"])) for d in devices]
        })

        self.root.after(0, self._display_devices)

        self.style_inactive_known_devices()

        # planifier scanner à nouveau après intervalle
        self.root.after(self.periodic_scan_interval * 1000, self.scan_network)

    def _display_devices(self):
        self.tree.delete(*self.tree.get_children())

        for device in self.scanned_devices:
            mac = format_mac(device["mac"])
            ip = device["ip"]
            known_by_mac = mac.upper() in self.known_devices
            known_by_ip = ip in self.known_ips
            blocked = is_ip_blocked(ip, self.blocked_ips)
            whitelisted = is_ip_in_whitelist(ip, self.whitelist_cidr) if self.whitelist_cidr else True

            if blocked:
                status = "❌ Bloqué"
                name = "BLOQUE"
                tag = "unknown"
            elif known_by_mac:
                status = "✅ Connu"
                name = self.known_devices.get(mac.upper(), "CONNU")
                tag = "known"
            elif known_by_ip:
                status = "✅ Connu (IP)"
                name = "CONNU (IP)"
                tag = "known"
            elif not whitelisted:
                status = "⚠️ Hors whitelist"
                name = "INCONNU"
                tag = "unknown"
            else:
                status = "⚠️ Inconnu"
                name = "INCONNU"
                tag = "unknown"

            self.tree.insert("", "end", values=(ip, mac, status, name), tags=(tag,))

            if not blocked and status in ["⚠️ Inconnu", "⚠️ Hors whitelist"] and mac not in self.alerted_macs:
                self.alerted_macs.add(mac)
                self.alert_new_device(ip, mac)

            self.log_soc_event(ip, mac, status)

        self.update_status_section()

    def style_inactive_known_devices(self):
        # Laisser un relais pour les appareils non vus (optionnel)
        pass

    def add_selected_known(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Ajouter connu", "Sélectionnez un appareil pour l'ajouter comme connu.")
            return

        ip, mac, status, name = self.tree.item(selected[0], "values")
        self.known_ips.append(ip)
        self.save_known_data()
        if mac:
            self.known_devices[mac.upper()] = name if name not in ["INCONNU", "CONNU (IP)", "BLOQUE"] else "PC_INCONNU"
            self.save_known_data()

        messagebox.showinfo("Ajouter connu", f"Appareil ajouté aux connus : {ip} / {mac}")
        self.update_status_section()

    def remove_selected_known(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Supprimer connu", "Sélectionnez un appareil à retirer de la liste des connus.")
            return

        ip, mac, status, name = self.tree.item(selected[0], "values")
        if ip in self.known_ips:
            self.known_ips.remove(ip)
            self.save_known_data()

        mac_key = format_mac(mac).upper()
        if mac_key in self.known_devices:
            del self.known_devices[mac_key]
            self.save_known_data()

        messagebox.showinfo("Supprimer connu", f"Appareil retiré des connus : {ip} / {mac}")
        self.update_status_section()

    def block_selected_ip(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Bloquer IP", "Sélectionnez un appareil à bloquer.")
            return

        ip, mac, status, name = self.tree.item(selected[0], "values")
        if ip not in self.blocked_ips:
            self.blocked_ips.append(ip)
            save_blocked_ips(self.blocked_ips)
            messagebox.showinfo("Bloquer IP", f"IP bloquée : {ip}")
            self.update_status_section()

    def unblock_selected_ip(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Débloquer IP", "Sélectionnez un appareil à débloquer.")
            return

        ip, mac, status, name = self.tree.item(selected[0], "values")
        if ip in self.blocked_ips:
            self.blocked_ips.remove(ip)
            save_blocked_ips(self.blocked_ips)
            messagebox.showinfo("Débloquer IP", f"IP débloquée : {ip}")
            self.update_status_section()

    def unblock_firewall_selected(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Débloquer Firewall", "Sélectionnez un appareil à débloquer.")
            return

        ip, mac, status, name = self.tree.item(selected[0], "values")
        if unblock_ip_firewall(ip):
            messagebox.showinfo("Débloquer Firewall", f"Règle firewall supprimée pour {ip}")
        else:
            messagebox.showerror("Erreur", f"Impossible de débloquer {ip}")

    def scan_ipv6(self):
        threading.Thread(target=self._scan_ipv6_thread, daemon=True).start()

    def _scan_ipv6_thread(self):
        try:
            devices = scan_ipv6_network()
            if devices:
                for d in devices:
                    print(f"IPv6 trouvé: {d['ipv6']} - MAC: {d['mac']}")
                messagebox.showinfo("Scan IPv6", f"{len(devices)} appareils IPv6 trouvés.")
            else:
                messagebox.showinfo("Scan IPv6", "Aucun appareil IPv6 trouvé.")
        except Exception as err:
            messagebox.showerror("Erreur Scan IPv6", f"Impossible d'effectuer le scan IPv6: {err}")

    def scan_ports_selected(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Scan Ports", "Sélectionnez un appareil pour scanner les ports.")
            return

        ip, mac, status, name = self.tree.item(selected[0], "values")
        threading.Thread(target=self._scan_ports_thread, args=(ip,), daemon=True).start()

    def _scan_ports_thread(self, ip):
        try:
            open_ports = scan_ports(ip)
            if open_ports:
                messagebox.showinfo("Scan Ports", f"Ports ouverts sur {ip}: {', '.join(map(str, open_ports))}")
            else:
                messagebox.showinfo("Scan Ports", f"Aucun port ouvert trouvé sur {ip}")
        except Exception as err:
            messagebox.showerror("Erreur Scan Ports", f"Impossible de scanner les ports: {err}")

    def block_firewall_selected(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Bloquer Firewall", "Sélectionnez un appareil à bloquer.")
            return

        ip, mac, status, name = self.tree.item(selected[0], "values")
        if block_ip_firewall(ip):
            messagebox.showinfo("Bloquer Firewall", f"Règle firewall ajoutée pour {ip}")
        else:
            messagebox.showerror("Erreur", f"Impossible de bloquer {ip} (nécessite admin)")

    def unblock_firewall_selected(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Débloquer Firewall", "Sélectionnez un appareil à débloquer.")
            return

        ip, mac, status, name = self.tree.item(selected[0], "values")
        if unblock_ip_firewall(ip):
            messagebox.showinfo("Débloquer Firewall", f"Règle firewall supprimée pour {ip}")
        else:
            messagebox.showerror("Erreur", f"Impossible de débloquer {ip}")

    def add_whitelist_cidr(self):
        cidr = self.cidr_entry.get().strip()
        if not cidr:
            messagebox.showwarning("Whitelist CIDR", "Indiquez un CIDR valide.")
            return

        if cidr not in self.whitelist_cidr:
            self.whitelist_cidr.append(cidr)
            save_whitelist_cidr(self.whitelist_cidr)
            messagebox.showinfo("Whitelist CIDR", f"CIDR ajouté : {cidr}")
            self.update_status_section()

    def remove_whitelist_cidr(self):
        cidr = self.cidr_entry.get().strip()
        if not cidr:
            messagebox.showwarning("Whitelist CIDR", "Indiquez un CIDR à retirer.")
            return

        if cidr in self.whitelist_cidr:
            self.whitelist_cidr.remove(cidr)
            save_whitelist_cidr(self.whitelist_cidr)
            messagebox.showinfo("Whitelist CIDR", f"CIDR retiré : {cidr}")
            self.update_status_section()

    def set_scan_range(self):
        self.scan_range = self.scan_entry.get().strip() or self.scan_range
        messagebox.showinfo("Plage de scan", f"Plage de scan définie sur : {self.scan_range}")

    def scan_large_network(self):
        self.scan_range = "192.168.0.0/16"
        self.scan_entry.delete(0, tk.END)
        self.scan_entry.insert(0, self.scan_range)
        messagebox.showinfo("Scan grand", f"Plage de scan définie sur : {self.scan_range}")
        self.scan_network()

    def save_known_data(self):
        save_known_devices(self.known_devices)
        save_known_ips(self.known_ips)

    def log_soc_event(self, ip, mac, status):
        entry = {
            "timestamp": datetime.now().isoformat(),
            "ip": ip,
            "mac": mac,
            "status": status,
            "known": mac.upper() in self.known_devices or ip in self.known_ips,
            "blocked": ip in self.blocked_ips,
            "whitelist_cidr": self.whitelist_cidr,
        }
        with open("soc_log.txt", "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def alert_new_device(self, ip, mac):
        message = f"Nouvel appareil détecté !\nIP: {ip}\nMAC: {mac}"
        print("[ALERTE]", message)
        messagebox.showwarning("⚠️ Intrus détecté", message)

    def export_devices(self, fmt):
        if not self.scanned_devices:
            messagebox.showinfo("Export", "Aucun appareil à exporter.")
            return

        if fmt == "csv":
            default = "devices.csv"
        elif fmt == "json":
            default = "devices.json"
        else:
            default = "devices.txt"

        file_path = filedialog.asksaveasfilename(defaultextension=f".{fmt}", filetypes=[(fmt.upper(), f"*.{fmt}"), ("Tous", "*.*")], initialfile=default)
        if not file_path:
            return

        data = []
        for device in self.scanned_devices:
            mac = format_mac(device["mac"])
            name = self.known_devices.get(mac, "INCONNU")
            status = "Connu" if name != "INCONNU" else "Inconnu"
            data.append({"ip": device["ip"], "mac": mac, "statut": status, "nom": name})

        try:
            if fmt == "csv":
                with open(file_path, "w", newline='', encoding="utf-8") as fp:
                    writer = csv.DictWriter(fp, fieldnames=["ip", "mac", "statut", "nom"])
                    writer.writeheader()
                    writer.writerows(data)

            elif fmt == "json":
                with open(file_path, "w", encoding="utf-8") as fp:
                    json.dump(data, fp, ensure_ascii=False, indent=2)

            else:
                with open(file_path, "w", encoding="utf-8") as fp:
                    for d in data:
                        fp.write(f"IP: {d['ip']}\tMAC: {d['mac']}\tStatut: {d['statut']}\tNom: {d['nom']}\n")

            messagebox.showinfo("Export", f"Export {fmt.upper()} réalisé dans {file_path}")
        except Exception as err:
            messagebox.showerror("Erreur Export", f"Impossible d'exporter : {err}")

    def export_history(self):
        if not self.scan_history:
            messagebox.showinfo("Export Historique", "Aucun historique disponible.")
            return

        file_path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json"), ("Tous", "*.*")], initialfile="scan_history.json")
        if not file_path:
            return

        try:
            with open(file_path, "w", encoding="utf-8") as fp:
                json.dump(self.scan_history, fp, ensure_ascii=False, indent=2)
            messagebox.showinfo("Export Historique", f"Historique exporté dans {file_path}")
        except Exception as err:
            messagebox.showerror("Erreur Export Historique", f"Impossible d'exporter l'historique: {err}")
