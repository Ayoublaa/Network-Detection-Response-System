# NDR Enterprise - Project Summary (ChatGPT prompt)

## Contexte
Ceci est un outil de détection réseau, anomalies et réponse (NDR) conçu pour un usage local / laboratoire, codé en Python (Flask + Scapy + SQLite).

## Structure principale
- `main.py` : point d'entrée qui lance `ui.web.app` sur `0.0.0.0:5000`
- `ui/web.py` : API Flask + authentification minimale + routes de scan, de blocage, d'événements/alertes
- `ui/templates/dashboard.html` : interface utilisateur
- `core/scanner.py` : ARP scanner, IPv6, port scan, score de criticité
- `database/manager.py` : SQLite gestion devices/events/alerts
- `detection/anomaly.py` : règles + IsolationForest
- `response/alerts.py` : email/Discord/Slack + firewall Windows/Linux/macOS
- `LICENSE.md` : droits propriétaires, interdit clone public

## Etat actuel (23/03/2026)
- Authentification ajoutée (login/logout) dans `ui/web.py`
- Dashboard stylisé + données auto-refresh
- Correctif `loadAlerts()`: seules les vraies alertes doivent s'afficher (plus d’injection d’événements low)
- `main.py` restauré au mode Flask
- Analyseur ARP renvoie souvent le même host dans client isolation

## Problème résolu
- `device_discovered` affiché en alerte a été masqué comme fallback
- alertes low/true sont maintenant colorées clairement

## Actions futures possibles
1. Ajouter filtres d’alerte (low/medium/high)
2. Ajouter colonne “Propriétaire”/`hostname` dans le tableau des devices
3. Ajouter tri et recherche dans alertes/traces
4. Export CSV/JSON pour sessions
5. Activer websocket SSE pour live patch

## Prompt à donner à ChatGPT
"A partir du code existant, vérifie la structure, enrichis le dashboard pour afficher des alertes de criticité du plus haut au plus bas, ajoute un filtre `Alerte`/`Événement`, et génère un rapport `project_changelog.md` avec un historique des modifications."