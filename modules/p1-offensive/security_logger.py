
#!/usr/bin/env python3
"""
Security Logger — journalisation des événements de sécurité.

Responsabilités :
- Enregistrer les événements de sécurité au format JSONL.
- Ajouter automatiquement un timestamp UTC.
- Créer le dossier de logs si nécessaire.
- Séparer les journaux du Circuit Breaker et du réseau.
- Protéger les données sensibles par masquage récursif.
- Garantir une écriture cohérente entre threads.
- Refuser les données qui ne peuvent pas être sérialisées en JSON strict.
- Propager les erreurs de journalisation (fail-closed).
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"

CIRCUIT_BREAKER_LOG = LOG_DIR / "circuit_breaker.jsonl"
NETWORK_EVENTS_LOG = LOG_DIR / "network_events.jsonl"
RATE_LIMITER_LOG = LOG_DIR / "rate_limiter.jsonl"

_LOG_LOCK = threading.Lock()

SENSITIVE_KEYS = {
    "password",
    "passwd",
    "pwd",
    "token",
    "accesstoken",
    "refreshtoken",
    "authorization",
    "cookie",
    "setcookie",
    "secret",
    "clientsecret",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "credentials",
    "session",
    "sessionid",
}


def _normaliser_cle(cle: Any) -> str:
    """Normalise une clé pour détecter les variantes de noms sensibles."""
    return "".join(
        caractere.lower()
        for caractere in str(cle)
        if caractere.isalnum()
    )


def _masquer_donnees_sensibles(valeur: Any) -> Any:
    """
    Masque récursivement les valeurs associées à des clés sensibles.

    Les dictionnaires et listes imbriqués sont également parcourus.
    Les valeurs non sérialisables restent soumises à la validation JSON.
    """

    if isinstance(valeur, dict):
        resultat = {}

        for cle, contenu in valeur.items():
            if _normaliser_cle(cle) in SENSITIVE_KEYS:
                resultat[cle] = "[REDACTED]"
            else:
                resultat[cle] = _masquer_donnees_sensibles(contenu)

        return resultat

    if isinstance(valeur, (list, tuple)):
        return [
            _masquer_donnees_sensibles(element)
            for element in valeur
        ]

    return valeur


def enregistrer_evenement(
    event: str,
    details: dict[str, Any],
    fichier: str | Path = CIRCUIT_BREAKER_LOG,
) -> None:
    """
    Ajoute un événement dans un fichier JSONL.

    Les erreurs de validation, de sérialisation ou d'écriture
    sont propagées à l'appelant.
    """

    if not isinstance(event, str) or not event.strip():
        raise ValueError(
            "Le nom de l'événement doit être une chaîne non vide."
        )

    if not isinstance(details, dict):
        raise TypeError(
            "Les détails de l'événement doivent être un dictionnaire."
        )

    if not isinstance(fichier, (str, Path)):
        raise TypeError(
            "Le chemin du fichier de log doit être une chaîne ou un Path."
        )

    chemin = Path(fichier)

    evenement = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "details": _masquer_donnees_sensibles(details),
    }

    # Sérialisation avant ouverture : aucune ligne partielle en cas d'erreur.
    ligne = json.dumps(
        evenement,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ) + "\n"

    with _LOG_LOCK:
        chemin.parent.mkdir(parents=True, exist_ok=True)

        with chemin.open(
            "a",
            encoding="utf-8",
            newline="\n",
        ) as log_file:
            log_file.write(ligne)
            log_file.flush()
