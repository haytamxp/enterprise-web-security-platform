
#!/usr/bin/env python3
"""
Rate Limiter — contrôle centralisé du débit et de la concurrence P1.

Responsabilités :
- Limiter le nombre de requêtes par seconde.
- Limiter le nombre de requêtes par minute.
- Limiter les opérations réseau simultanées.
- Imposer un délai d'attente maximal global.
- Journaliser les refus dans un fichier dédié.
- Garantir un comportement thread-safe et fail-closed.
"""

from __future__ import annotations

import math
import threading
import time

from collections import deque
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from security_logger import enregistrer_evenement


RATE_LIMITER_LOG = (
    Path(__file__).resolve().parent / "logs" / "rate_limiter.jsonl"
)


class RateLimitExceeded(Exception):
    """Une opération dépasse les limites de débit ou de concurrence."""


class RateLimiter:
    """Contrôle les accès réseau selon des fenêtres glissantes."""

    def __init__(
        self,
        requetes_par_seconde: int = 2,
        requetes_par_minute: int = 60,
        concurrence_max: int = 2,
        attente_max: float = 5.0,
    ) -> None:

        if (
            isinstance(requetes_par_seconde, bool)
            or not isinstance(requetes_par_seconde, int)
            or requetes_par_seconde < 1
        ):
            raise ValueError("requetes_par_seconde doit être un entier positif")

        if (
            isinstance(requetes_par_minute, bool)
            or not isinstance(requetes_par_minute, int)
            or requetes_par_minute < 1
        ):
            raise ValueError("requetes_par_minute doit être un entier positif")

        if (
            isinstance(concurrence_max, bool)
            or not isinstance(concurrence_max, int)
            or concurrence_max < 1
        ):
            raise ValueError("concurrence_max doit être un entier positif")

        if (
            isinstance(attente_max, bool)
            or not isinstance(attente_max, (int, float))
            or not math.isfinite(attente_max)
            or attente_max <= 0
        ):
            raise ValueError("attente_max doit être strictement positif")

        self.requetes_par_seconde = requetes_par_seconde
        self.requetes_par_minute = requetes_par_minute
        self.concurrence_max = concurrence_max
        self.attente_max = float(attente_max)

        self._historique_seconde: deque[float] = deque()
        self._historique_minute: deque[float] = deque()

        self._lock = threading.Lock()
        self._semaphore = threading.BoundedSemaphore(concurrence_max)

    def _journaliser_refus(self, raison: str) -> None:
        """Journalise un refus dans un fichier séparé."""

        enregistrer_evenement(
            event="rate_limiter_refusal",
            details={
                "reason": raison,
                "max_requests_per_second": self.requetes_par_seconde,
                "max_requests_per_minute": self.requetes_par_minute,
                "max_concurrent_requests": self.concurrence_max,
                "max_wait_seconds": self.attente_max,
            },
            fichier=RATE_LIMITER_LOG,
        )

    def _reserver_debit(self, deadline: float) -> None:
        """
        Réserve une place dans les deux fenêtres glissantes.

        Les réservations sont atomiques entre threads.
        """

        while True:
            with self._lock:
                maintenant = time.monotonic()

                while (
                    self._historique_seconde
                    and maintenant - self._historique_seconde[0] >= 1.0
                ):
                    self._historique_seconde.popleft()

                while (
                    self._historique_minute
                    and maintenant - self._historique_minute[0] >= 60.0
                ):
                    self._historique_minute.popleft()

                seconde_disponible = (
                    len(self._historique_seconde)
                    < self.requetes_par_seconde
                )

                minute_disponible = (
                    len(self._historique_minute)
                    < self.requetes_par_minute
                )

                if seconde_disponible and minute_disponible:
                    self._historique_seconde.append(maintenant)
                    self._historique_minute.append(maintenant)
                    return

                attentes = []

                if not seconde_disponible:
                    attentes.append(
                        self._historique_seconde[0] + 1.0 - maintenant
                    )

                if not minute_disponible:
                    attentes.append(
                        self._historique_minute[0] + 60.0 - maintenant
                    )

                attente_necessaire = max(0.0, min(attentes))
                temps_restant = deadline - maintenant

            if temps_restant <= 0 or attente_necessaire > temps_restant:
                raison = "Délai maximal dépassé pour obtenir une autorisation de débit."
                self._journaliser_refus(raison)
                raise RateLimitExceeded(raison)

            time.sleep(min(attente_necessaire, temps_restant))

    @contextmanager
    def operation(self) -> Iterator[None]:
        """
        Autorise une opération réseau.

        Le délai maximal couvre à la fois :
        - l'attente d'un emplacement concurrent ;
        - l'attente d'une autorisation de débit.

        Le sémaphore est toujours libéré, même en cas d'exception.
        """

        deadline = time.monotonic() + self.attente_max

        temps_restant = max(0.0, deadline - time.monotonic())

        if not self._semaphore.acquire(timeout=temps_restant):
            raison = "Délai maximal dépassé : concurrence maximale atteinte."
            self._journaliser_refus(raison)
            raise RateLimitExceeded(raison)

        try:
            self._reserver_debit(deadline)
            yield

        finally:
            self._semaphore.release()
