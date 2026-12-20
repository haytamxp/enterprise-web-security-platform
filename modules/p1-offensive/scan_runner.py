
#!/usr/bin/env python3
"""
Scan Runner — orchestrateur central du scan actif P1.

Journalise le cycle de vie de chaque exécution dans un fichier JSONL
distinct des événements réseau.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from core import charger_baseline, charger_whitelist
from circuit_breaker import CircuitBreaker
from network_client import NetworkClient, OperationReseauRefusee
from rate_limiter import RateLimiter
from scan_loop import executer_scan, ResumeScan
from target_gate import TargetGate
from timeout_config import TimeoutConfig
from security_logger import enregistrer_evenement


SCAN_EXECUTIONS_LOG = (
    Path(__file__).resolve().parent / "logs" / "scan_executions.jsonl"
)


@dataclass
class ScanRunnerResult:
    """Résultat global de l'exécution."""

    success: bool
    message: str
    resume: Optional[ResumeScan] = None


def _extraire_hote(url: str) -> str:
    """Extrait uniquement le nom d'hôte, sans chemin ni paramètres."""

    try:
        return urlsplit(url).hostname or "unknown"
    except (TypeError, ValueError):
        return "unknown"


def lancer_scan(
    url: str,
    user_confirmed: bool,
    nb_requetes: int = 5,
    attendre_reellement: bool = False,
    rate_limiter: Optional[RateLimiter] = None,
    timeouts: Optional[TimeoutConfig] = None,
) -> ScanRunnerResult:
    """Prépare, journalise et lance un scan contrôlé."""

    execution_id = str(uuid.uuid4())
    host = _extraire_hote(url)
    debut = time.perf_counter()

    def journaliser(event: str, **details) -> None:
        """Journalise sans exposer l'URL complète."""

        donnees = {
            "execution_id": execution_id,
            "host": host,
            **details,
        }

        enregistrer_evenement(
            event=event,
            details=donnees,
            fichier=SCAN_EXECUTIONS_LOG,
        )

    def echec(
        message: str,
        stage: str,
        erreur: Exception,
    ) -> ScanRunnerResult:
        """Journalise un échec sans enregistrer le texte de l'exception."""

        try:
            journaliser(
                "scan_execution_failed",
                stage=stage,
                error_type=type(erreur).__name__,
                duration_ms=round(
                    (time.perf_counter() - debut) * 1000,
                    2,
                ),
            )
        except Exception:
            return ScanRunnerResult(
                success=False,
                message=(
                    "Échec de l'opération et de sa journalisation. "
                    "Scan interrompu ou résultat non journalisé."
                ),
            )

        return ScanRunnerResult(
            success=False,
            message=message,
        )

    def refus(message: str, reason: str) -> ScanRunnerResult:
        """Journalise un refus de sécurité."""

        try:
            journaliser(
                "scan_execution_refused",
                reason=reason,
                duration_ms=round(
                    (time.perf_counter() - debut) * 1000,
                    2,
                ),
            )
        except Exception:
            return ScanRunnerResult(
                success=False,
                message="Refus du scan : journalisation indisponible.",
            )

        return ScanRunnerResult(
            success=False,
            message=message,
        )

    # 1. Confirmation humaine obligatoire.
    if user_confirmed is not True:
        return refus(
            "Scan refusé : confirmation humaine absente.",
            "human_confirmation_missing",
        )

    # 2. Enregistrer le début avant toute préparation du scan.
    try:
        journaliser(
            "scan_execution_started",
            nb_requetes=nb_requetes,
        )
    except Exception:
        return ScanRunnerResult(
            success=False,
            message=(
                "Scan interrompu : impossible de journaliser "
                "le début de l'exécution."
            ),
        )

    # 3. Charger la whitelist.
    try:
        whitelist = charger_whitelist()
    except Exception as erreur:
        return echec(
            f"Impossible de charger la whitelist : {erreur}",
            "load_whitelist",
            erreur,
        )

    # 4. Initialiser le Target Gate.
    try:
        target_gate = TargetGate(whitelist)
    except Exception as erreur:
        return echec(
            f"Initialisation du Target Gate impossible : {erreur}",
            "initialize_target_gate",
            erreur,
        )

    # 5. Valider la cible avant toute initialisation du scan.
    try:
        decision = target_gate.validate(url, user_confirmed)
    except Exception as erreur:
        return echec(
            f"Erreur lors de la validation de la cible : {erreur}",
            "validate_target",
            erreur,
        )

    if not decision.authorized:
        return refus(
            f"Cible refusée par le Target Gate : {decision.reason}",
            "target_gate_denied",
        )

    # 6. Charger la baseline.
    try:
        baseline = charger_baseline()
    except Exception as erreur:
        return echec(
            f"Baseline indisponible ou invalide : {erreur}",
            "load_baseline",
            erreur,
        )

    # 7. Initialiser le Circuit Breaker.
    try:
        breaker = CircuitBreaker.depuis_baseline(baseline)
    except Exception as erreur:
        return echec(
            f"Initialisation du Circuit Breaker impossible : {erreur}",
            "initialize_circuit_breaker",
            erreur,
        )

    # 8. Initialiser le client réseau.
    try:
        options_client = {
            "url": url,
            "target_gate": target_gate,
            "breaker": breaker,
            "user_confirmed": user_confirmed,
        }

        if rate_limiter is not None:
            options_client["rate_limiter"] = rate_limiter

        if timeouts is not None:
            options_client["timeouts"] = timeouts

        client = NetworkClient(**options_client)

    except Exception as erreur:
        return echec(
            f"Initialisation du client réseau impossible : {erreur}",
            "initialize_network_client",
            erreur,
        )

    # 9. Exécuter la boucle de scan.
    try:
        resume = executer_scan(
            envoyer=client.envoyer,
            breaker=breaker,
            nb_requetes=nb_requetes,
            attendre_reellement=attendre_reellement,
        )

    except OperationReseauRefusee as erreur:
        return refus(
            f"Opération réseau refusée : {erreur}",
            "network_operation_refused",
        )

    except Exception as erreur:
        return echec(
            f"Échec du scan : {erreur}",
            "execute_scan",
            erreur,
        )

    # 10. Journaliser la fin de l'exécution.
    try:
        journaliser(
            "scan_execution_completed",
            success=True,
            duration_ms=round(
                (time.perf_counter() - debut) * 1000,
                2,
            ),
            nb_requetes=nb_requetes,
        )
    except Exception:
        return ScanRunnerResult(
            success=False,
            message=(
                "Scan exécuté, mais impossible de journaliser "
                "sa fin. Vérifier le journal d'exécution."
            ),
        )

    return ScanRunnerResult(
        success=True,
        message="Exécution du scan terminée.",
        resume=resume,
    )
