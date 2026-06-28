from __future__ import annotations

import socket
from typing import Dict, List


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.4):
            return True
    except OSError:
        return False


def get_local_targets() -> List[Dict]:
    """Cibles proposées dans l'UI.

    PHANTOM se scanne lui-même par défaut. Ajoute tes propres applications
    locales via le champ « URL personnalisée » de l'interface, ou en éditant
    cette liste. N'inclure que des cibles que tu es autorisé à tester.
    """
    targets = [
        {
            "id": "phantom",
            "name": "PHANTOM (self-scan)",
            "url": "http://127.0.0.1:8765",
            "project": "pulse",
            "description": "Scan du war room lui-même — API + frontend",
        },
        {
            "id": "local-3000",
            "name": "Serveur local :3000",
            "url": "http://127.0.0.1:3000",
            "project": "local",
            "description": "Exemple — ton app de dev sur le port 3000",
        },
        {
            "id": "local-8080",
            "name": "Serveur local :8080",
            "url": "http://127.0.0.1:8080",
            "project": "local",
            "description": "Exemple — serveur static local sur le port 8080",
        },
    ]

    for t in targets:
        parsed_port = int(t["url"].split(":")[2].split("/")[0])
        t["online"] = _port_open("127.0.0.1", parsed_port)

    # Cible de test publique, volontairement vulnérable et autorisée (Acunetix)
    targets.append({
        "id": "vulnweb",
        "name": "testphp.vulnweb.com",
        "url": "http://testphp.vulnweb.com",
        "project": "external",
        "description": "Cible de test publique légale (Acunetix)",
        "online": True,
    })

    return targets