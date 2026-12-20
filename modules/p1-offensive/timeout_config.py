
#!/usr/bin/env python3
"""
Timeout Configuration — configuration centralisée des délais réseau P1.
"""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class TimeoutConfig:
    """Délais maximaux utilisés par les opérations réseau."""

    http: float = 5.0
    dns_query: float = 3.0
    dns_lifetime: float = 5.0

    def __post_init__(self) -> None:
        valeurs = {
            "http": self.http,
            "dns_query": self.dns_query,
            "dns_lifetime": self.dns_lifetime,
        }

        for nom, valeur in valeurs.items():
            if (
                isinstance(valeur, bool)
                or not isinstance(valeur, (int, float))
                or not math.isfinite(valeur)
                or valeur <= 0
            ):
                raise ValueError(
                    f"Le timeout {nom} doit être un nombre fini strictement positif."
                )


# Configuration par défaut partagée par les composants P1.
DEFAULT_TIMEOUTS = TimeoutConfig()
