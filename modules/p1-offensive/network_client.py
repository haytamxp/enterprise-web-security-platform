
#!/usr/bin/env python3
"""
Client réseau sécurisé pour le module P1.

Responsabilités :
- Valider chaque opération avec le Target Gate.
- Appliquer les limites de débit et de concurrence.
- Effectuer uniquement des requêtes HTTP GET.
- Ne jamais suivre automatiquement les redirections.
- Mesurer le temps de réponse.
- Transmettre les résultats au Circuit Breaker.
- Refuser les opérations hors périmètre.
- Utiliser la configuration centralisée des timeouts.
- Journaliser les événements réseau sans exposer les URL complètes.
"""

from __future__ import annotations

import math
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from circuit_breaker import (
    CircuitBreaker,
    Etat,
    ResultatRequete,
)
from target_gate import TargetGate
from rate_limiter import RateLimiter, RateLimitExceeded
from timeout_config import TimeoutConfig, DEFAULT_TIMEOUTS
from security_logger import (
    enregistrer_evenement,
    NETWORK_EVENTS_LOG,
)


class OperationReseauRefusee(Exception):
    """Une opération réseau a été refusée par les contrôles de sécurité."""


class RedirectHandler(urllib.request.HTTPRedirectHandler):
    """Empêche tout suivi automatique des redirections."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class NetworkClient:
    """Client HTTP contrôlé par les garde-fous P1."""

    def __init__(
        self,
        url: str,
        target_gate: TargetGate,
        breaker: CircuitBreaker,
        user_confirmed: bool,
        timeout: float | None = None,
        rate_limiter: RateLimiter | None = None,
        timeouts: TimeoutConfig | None = None,
    ):
        configuration = timeouts or DEFAULT_TIMEOUTS

        if not isinstance(configuration, TimeoutConfig):
            raise TypeError(
                "timeouts doit être une instance de TimeoutConfig"
            )

        if timeout is not None:
            if (
                isinstance(timeout, bool)
                or not isinstance(timeout, (int, float))
                or not math.isfinite(timeout)
                or timeout <= 0
            ):
                raise ValueError(
                    "Le timeout doit être un nombre fini strictement positif"
                )

            self.timeout = float(timeout)
        else:
            self.timeout = configuration.http

        self.url = url
        self.target_gate = target_gate
        self.breaker = breaker
        self.user_confirmed = user_confirmed
        self.rate_limiter = rate_limiter or RateLimiter()

        self.opener = urllib.request.build_opener(
            RedirectHandler()
        )

    def _contexte_evenement(self) -> dict:
        """
        Retourne uniquement des informations non sensibles.

        Le chemin, les paramètres, les fragments et les identifiants
        éventuellement présents dans l'URL ne sont jamais journalisés.
        """
        try:
            hostname = urlsplit(self.url).hostname
        except (TypeError, ValueError):
            hostname = None

        return {
            "host": hostname or "unknown",
            "method": "GET",
        }

    def _journaliser(
        self,
        event: str,
        details: dict | None = None,
    ) -> None:
        """Enregistre un événement réseau sans ignorer les erreurs."""
        donnees = self._contexte_evenement()

        if details:
            donnees.update(details)

        enregistrer_evenement(
            event=event,
            details=donnees,
            fichier=NETWORK_EVENTS_LOG,
        )

    def envoyer(self, est_sonde: bool = False) -> ResultatRequete:
        """
        Envoie une requête GET contrôlée.

        Une sonde est autorisée pendant l'état CRITIQUE.
        Une requête de scan normale ne l'est jamais.
        """

        # 1. Vérifier l'état du Circuit Breaker.
        if self.breaker.etat() == Etat.CRITIQUE and not est_sonde:
            self._journaliser(
                "network_request_refused",
                {
                    "reason": "circuit_breaker_critical",
                    "probe": False,
                },
            )

            raise OperationReseauRefusee(
                "Opération refusée : Circuit Breaker en état critique."
            )

        # 2. Vérifier le périmètre avant toute opération réseau.
        decision = self.target_gate.validate(
            self.url,
            self.user_confirmed,
        )

        if not decision.authorized:
            self._journaliser(
                "network_request_refused",
                {
                    "reason": "target_gate_denied",
                    "probe": est_sonde,
                },
            )

            raise OperationReseauRefusee(
                "Opération refusée par le Target Gate : "
                f"{decision.reason}"
            )

        # 3. Préparer une requête GET légère.
        requete = urllib.request.Request(
            self.url,
            method="GET",
            headers={
                "User-Agent": "P1-Security-Scanner/1.0",
                "Range": "bytes=0-0",
                "Accept": "*/*",
                "Connection": "close",
            },
        )

        # 4. Appliquer les limites avant l'accès réseau.
        try:
            with self.rate_limiter.operation():

                debut = time.perf_counter()

                try:
                    with self.opener.open(
                        requete,
                        timeout=self.timeout,
                    ) as reponse:
                        statut = reponse.status

                    duree_ms = (
                        time.perf_counter() - debut
                    ) * 1000

                    resultat = ResultatRequete(
                        temps_reponse_ms=duree_ms,
                        erreur_5xx=500 <= statut <= 599,
                        injoignable=False,
                    )

                    self._journaliser(
                        "network_request_success"
                        if statut < 400
                        else "network_request_error",
                        {
                            "status_code": statut,
                            "latency_ms": round(duree_ms, 2),
                            "probe": est_sonde,
                        },
                    )

                    return resultat

                except urllib.error.HTTPError as erreur:
                    duree_ms = (
                        time.perf_counter() - debut
                    ) * 1000

                    resultat = ResultatRequete(
                        temps_reponse_ms=duree_ms,
                        erreur_5xx=500 <= erreur.code <= 599,
                        injoignable=False,
                    )

                    self._journaliser(
                        "network_request_error",
                        {
                            "status_code": erreur.code,
                            "latency_ms": round(duree_ms, 2),
                            "probe": est_sonde,
                        },
                    )

                    return resultat

                except (
                    urllib.error.URLError,
                    TimeoutError,
                    ConnectionError,
                    OSError,
                ):
                    duree_ms = (
                        time.perf_counter() - debut
                    ) * 1000

                    resultat = ResultatRequete(
                        temps_reponse_ms=duree_ms,
                        erreur_5xx=False,
                        injoignable=True,
                    )

                    self._journaliser(
                        "network_request_unreachable",
                        {
                            "latency_ms": round(duree_ms, 2),
                            "probe": est_sonde,
                        },
                    )

                    return resultat

        except RateLimitExceeded as erreur:
            self._journaliser(
                "network_request_refused",
                {
                    "reason": "rate_limit_exceeded",
                    "probe": est_sonde,
                },
            )

            raise OperationReseauRefusee(
                "Opération refusée par le Rate Limiter."
            ) from erreur
