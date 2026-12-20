
"""
Integration ARTEX <-> P1.

ARTEX reste responsable de l'exécution HTTP.
P1 contrôle l'autorisation, le périmètre, le Circuit Breaker,
la concurrence, la limitation de débit et la journalisation.

Une session humaine est créée exclusivement par un composant P1
de confiance. La création de session n'est jamais exposée à ARTEX.
"""

from __future__ import annotations

import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

from artex_bridge import ArtexBridge, BridgeError
from circuit_breaker import CircuitBreaker, ResultatRequete
from rate_limiter import RateLimiter
from security_logger import enregistrer_evenement
from target_gate import TargetGate


@dataclass
class AuthorizationSession:
    session_id: str
    target: str
    expires_at: float
    consumed: bool = False


class AuthorizationSessionRegistry:
    """Registre interne des sessions temporaires P1."""

    def __init__(self, ttl_seconds: int = 300):
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or ttl_seconds <= 0
        ):
            raise ValueError("Le TTL des sessions doit être positif.")

        self.ttl_seconds = ttl_seconds
        self._sessions: dict[str, AuthorizationSession] = {}
        self._lock = threading.RLock()

    def issue_session(self, target: str, human_confirmed: bool) -> str:
        """
        Création interne d'une session après confirmation par le composant
        P1 de confiance. Cette méthode ne doit pas être exposée par l'API ARTEX.
        """
        if human_confirmed is not True:
            raise BridgeError("Confirmation humaine absente.")

        if not isinstance(target, str) or not target.strip():
            raise BridgeError("Cible invalide.")

        session_id = secrets.token_urlsafe(32)

        session = AuthorizationSession(
            session_id=session_id,
            target=target.strip(),
            expires_at=time.time() + self.ttl_seconds,
        )

        with self._lock:
            self._sessions[session_id] = session

        return session_id

    def consume_session(self, session_id: str, target: str) -> bool:
        """Consomme atomiquement une session correspondant à la cible."""

        if not isinstance(session_id, str) or not session_id:
            return False

        if not isinstance(target, str):
            return False

        with self._lock:
            session = self._sessions.get(session_id)

            if session is None:
                return False

            if session.consumed or time.time() >= session.expires_at:
                self._sessions.pop(session_id, None)
                return False

            if not secrets.compare_digest(
                session.target,
                target.strip(),
            ):
                return False

            session.consumed = True
            self._sessions.pop(session_id, None)
            return True

    def revoke_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()


class P1ArtexIntegration:
    """Assemble les contrôles P1 et construit le Bridge ARTEX."""

    def __init__(
        self,
        whitelist: list,
        baseline_path: Optional[str] = None,
        lease_ttl: int = 120,
    ):
        if not isinstance(whitelist, list) or not whitelist:
            raise ValueError("Whitelist absente ou invalide.")

        self.target_gate = TargetGate(whitelist)
        self.sessions = AuthorizationSessionRegistry()
        self.rate_limiter = RateLimiter()

        self._breaker_lock = threading.RLock()
        self._closed = False
        self._close_lock = threading.Lock()

        if baseline_path is None:
            baseline_path = os.getenv("P1_CIRCUIT_BREAKER_BASELINE")

        if not baseline_path:
            raise ValueError(
                "Baseline absente. Définir P1_CIRCUIT_BREAKER_BASELINE."
            )

        if not os.path.isfile(baseline_path):
            raise FileNotFoundError(
                f"Fichier baseline introuvable : {baseline_path}"
            )

        self.circuit_breaker = CircuitBreaker.depuis_fichier(
            baseline_path
        )

        self.bridge = ArtexBridge(
            authorize_target=self._authorize_target,
            check_breaker=self._check_breaker,
            acquire_capacity=self._acquire_capacity,
            record_outcome=self._record_outcome,
            log_event=self._log_event,
            lease_ttl=lease_ttl,
        )

    @staticmethod
    def _target_origin(target: str) -> str:
        """Retourne uniquement le schéma et l'hôte pour les journaux."""
        try:
            parsed = urlsplit(target)

            if not parsed.scheme or not parsed.hostname:
                return "invalid-target"

            host = parsed.hostname

            if ":" in host:
                host = f"[{host}]"

            port = parsed.port

            if port is not None:
                default_port = (
                    parsed.scheme.lower() == "http" and port == 80
                ) or (
                    parsed.scheme.lower() == "https" and port == 443
                )

                if not default_port:
                    host = f"{host}:{port}"

            return f"{parsed.scheme.lower()}://{host}"

        except (TypeError, ValueError):
            return "invalid-target"

    def create_authorization_session_from_p1_ui(
        self,
        target: str,
        human_confirmed: bool,
    ) -> str:
        """
        À appeler uniquement depuis l'interface ou le composant P1 de confiance.

        Ne pas ajouter cette méthode aux routes HTTP du serveur ARTEX.
        """
        if self._closed:
            raise BridgeError("L'intégration P1 est fermée.")

        if human_confirmed is not True:
            raise BridgeError("Confirmation humaine absente.")

        decision = self.target_gate.validate(
            target,
            user_confirmed=True,
        )

        self._log_event(
            "authorization_precheck",
            {
                "authorized": decision.authorized,
                "reason": decision.reason,
                "checks": decision.checks,
                "target_origin": self._target_origin(target),
            },
        )

        if not decision.authorized:
            raise BridgeError("La cible n'est pas autorisée par P1.")

        session_id = self.sessions.issue_session(
            target=target,
            human_confirmed=True,
        )

        try:
            self._log_event(
                "authorization_session_issued",
                {
                    "target_origin": self._target_origin(target),
                    "ttl_seconds": self.sessions.ttl_seconds,
                },
            )
        except Exception:
            self.sessions.revoke_session(session_id)
            raise

        return session_id

    def _authorize_target(self, target: str, session_id: str) -> bool:
        """
        Appelé par le Bridge lors du preflight ARTEX.

        La session doit avoir été créée côté P1 et correspondre exactement
        à la cible demandée.
        """
        if self._closed:
            return False

        decision = self.target_gate.validate(
            target,
            user_confirmed=True,
        )

        self._log_event(
            "target_gate_decision",
            {
                "authorized": decision.authorized,
                "reason": decision.reason,
                "checks": decision.checks,
                "target_origin": self._target_origin(target),
            },
        )

        if not decision.authorized:
            return False

        return self.sessions.consume_session(session_id, target)

    def _check_breaker(self, target: str) -> bool:
        """Bloque les nouvelles opérations si le Circuit Breaker est critique."""
        with self._breaker_lock:
            state = self.circuit_breaker.etat()
            state_name = getattr(state, "name", str(state))

            return state_name != "CRITIQUE"

    def _acquire_capacity(
        self,
        target: Optional[str] = None,
        operation_id: Optional[str] = None,
    ):
        """
        Réserve la concurrence et le débit P1 jusqu'à la fin de l'opération
        ARTEX. Accepte la signature attendue par ArtexBridge.
        La fonction retournée est idempotente.
        """
        reservation = self.rate_limiter.operation()
        reservation.__enter__()

        released = False
        lock = threading.Lock()

        def release():
            nonlocal released

            with lock:
                if released:
                    return

                released = True
                reservation.__exit__(None, None, None)

        return release

    def _record_outcome(
        self,
        target: str,
        status_code: Optional[int],
        latency_ms: float,
        error_type: Optional[str],
    ) -> None:
        erreur_5xx = (
            isinstance(status_code, int)
            and not isinstance(status_code, bool)
            and 500 <= status_code <= 599
        )

        injoignable = error_type in {
            "timeout",
            "connection_error",
        }

        result = ResultatRequete(
            temps_reponse_ms=latency_ms,
            erreur_5xx=erreur_5xx,
            injoignable=injoignable,
        )

        with self._breaker_lock:
            self.circuit_breaker.enregistrer_resultat(result)

    def _log_event(self, event: str, details: dict) -> None:
        enregistrer_evenement(
            event=event,
            details=details,
        )

    def close(self) -> None:
        """Arrête proprement le bridge et invalide les sessions en attente."""
        with self._close_lock:
            if self._closed:
                return

            self._closed = True
            self.sessions.clear()
            self.bridge.close()


def create_p1_artex_integration(
    whitelist: list,
    baseline_path: Optional[str] = None,
) -> P1ArtexIntegration:
    """Point d'entrée pour initialiser l'intégration."""
    return P1ArtexIntegration(
        whitelist=whitelist,
        baseline_path=baseline_path,
    )
